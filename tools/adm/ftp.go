package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type ftpOptions struct {
	plaintext        bool
	maxBytes         int64
	expected, budget string
	timeout          time.Duration
	tlsConfig        *tls.Config // internal test injection; CLI always uses system trust
}

func parseFTP(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "ftp" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || len(u.Path) > 4096 || !strings.HasPrefix(u.Path, "/") || u.Path == "/" || strings.HasSuffix(u.Path, "/") || path.Clean(u.Path) != u.Path || strings.Contains(u.Path, "\\") {
		return nil, errors.New("expected exact canonical ftp:// file URL without credentials, query or fragment")
	}
	if !utf8.ValidString(u.Path) {
		return nil, errors.New("invalid FTP path encoding")
	}
	for _, c := range u.Path {
		if c < 32 || c == 127 {
			return nil, errors.New("invalid FTP path")
		}
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("invalid FTP port")
		}
	}
	return u, nil
}

type ftpControl struct {
	conn net.Conn
	r    *bufio.Reader
}

func (c *ftpControl) line() (string, error) {
	b, err := c.r.ReadSlice('\n')
	if err != nil || len(b) < 2 || b[len(b)-2] != '\r' {
		return "", errors.New("invalid or oversized FTP reply")
	}
	return string(b[:len(b)-2]), nil
}
func (c *ftpControl) reply() (int, string, error) {
	line, err := c.line()
	if err != nil {
		return 0, "", err
	}
	if len(line) < 4 {
		return 0, "", errors.New("invalid FTP response")
	}
	code, err := strconv.Atoi(line[:3])
	if err != nil || code < 100 || code > 599 || (line[3] != ' ' && line[3] != '-') {
		return 0, "", errors.New("invalid FTP response")
	}
	if line[3] == ' ' {
		return code, line[4:], nil
	}
	prefix := line[:3] + " "
	for i := 0; i < 32; i++ {
		line, err = c.line()
		if err != nil {
			return 0, "", err
		}
		if strings.HasPrefix(line, prefix) {
			return code, line[4:], nil
		}
	}
	return 0, "", errors.New("FTP multiline response exceeds limit")
}
func (c *ftpControl) command(cmd string) (int, string, error) {
	if len(cmd) > 8192 || !utf8.ValidString(cmd) || strings.ContainsAny(cmd, "\r\n\x00") {
		return 0, "", errors.New("invalid FTP command")
	}
	if _, err := io.WriteString(c.conn, cmd+"\r\n"); err != nil {
		return 0, "", errors.New("FTP command failed")
	}
	return c.reply()
}
func (c *ftpControl) expect(cmd string, codes ...int) (string, error) {
	code, text, err := c.command(cmd)
	if err != nil {
		return "", err
	}
	for _, n := range codes {
		if code == n {
			return text, nil
		}
	}
	return "", fmt.Errorf("FTP operation refused (reply %d)", code)
}
func epsvPort(s string) (int, error) {
	start, end := strings.IndexByte(s, '('), strings.IndexByte(s, ')')
	if start < 0 || end < start+6 {
		return 0, errors.New("invalid extended passive reply")
	}
	v := s[start+1 : end]
	d := v[0]
	if d < 33 || d > 126 || v[1] != d || v[2] != d || v[len(v)-1] != d {
		return 0, errors.New("invalid extended passive reply")
	}
	p, err := strconv.Atoi(v[3 : len(v)-1])
	if err != nil || p < 1 || p > 65535 {
		return 0, errors.New("invalid extended passive port")
	}
	return p, nil
}
func ftpTransfer(ctx context.Context, u *url.URL, o ftpOptions, w io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	port := u.Port()
	if port == "" {
		port = "21"
	}
	d := &net.Dialer{Timeout: 20 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return errors.New("FTP control connection failed")
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	if err := raw.SetDeadline(deadline); err != nil {
		return err
	}
	c := &ftpControl{raw, bufio.NewReaderSize(raw, 4096)}
	code, _, err := c.reply()
	if err != nil || code != 220 {
		return errors.New("FTP greeting refused")
	}
	var tc *tls.Config
	if !o.plaintext {
		if _, err := c.expect("AUTH TLS", 234); err != nil {
			return errors.New("explicit FTPS required; TLS upgrade refused")
		}
		if c.r.Buffered() != 0 {
			return errors.New("unexpected plaintext following TLS upgrade")
		}
		tc = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname(), ClientSessionCache: tls.NewLRUClientSessionCache(4)}
		if o.tlsConfig != nil {
			tc = o.tlsConfig.Clone()
			tc.ServerName = u.Hostname()
			tc.MinVersion = tls.VersionTLS12
			tc.InsecureSkipVerify = false
		}
		secure := tls.Client(raw, tc)
		if err := secure.HandshakeContext(ctx); err != nil {
			return errors.New("FTPS control certificate or handshake verification failed")
		}
		c.conn = secure
		c.r = bufio.NewReaderSize(secure, 4096)
	}
	code, _, err = c.command("USER anonymous")
	if err != nil {
		return err
	}
	if code == 331 {
		if _, err := c.expect("PASS anonymous@", 230); err != nil {
			return err
		}
	} else if code != 230 {
		return errors.New("anonymous FTP login refused")
	}
	if !o.plaintext {
		if _, err := c.expect("PBSZ 0", 200); err != nil {
			return err
		}
		if _, err := c.expect("PROT P", 200); err != nil {
			return errors.New("encrypted FTPS data required")
		}
	}
	if _, err := c.expect("TYPE I", 200); err != nil {
		return err
	}
	code, sizeText, err := c.command("SIZE " + u.Path)
	if err != nil {
		return err
	}
	size := int64(-1)
	if code == 213 {
		size, err = strconv.ParseInt(strings.TrimSpace(sizeText), 10, 64)
		if err != nil || size < 0 || size > o.maxBytes {
			return errors.New("invalid or excessive FTP file size")
		}
	} else if code != 500 && code != 502 && code != 504 {
		return errors.New("FTP size query refused")
	}
	setTotal(ctx, size)
	passive, err := c.expect("EPSV", 229)
	if err != nil {
		return errors.New("extended passive FTP required")
	}
	dp, err := epsvPort(passive)
	if err != nil {
		return err
	}
	// Connect only to the already-connected control peer, never a server-supplied host.
	peer, ok := raw.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return errors.New("invalid FTP peer")
	}
	host := peer.IP.String()
	if peer.Zone != "" {
		host += "%" + peer.Zone
	}
	data, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(dp)))
	if err != nil {
		return errors.New("FTP passive connection failed")
	}
	defer data.Close()
	stopData := context.AfterFunc(ctx, func() { data.Close() })
	defer stopData()
	if err := data.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err := c.expect("RETR "+u.Path, 125, 150); err != nil {
		return err
	}
	var reader io.Reader = data
	if tc != nil {
		secure := tls.Client(data, tc)
		if err := secure.HandshakeContext(ctx); err != nil {
			return errors.New("FTPS data certificate or handshake verification failed")
		}
		reader = secure
	}
	resetStaged(ctx)
	n, err := io.Copy(w, io.LimitReader(meteredReader{ctx, reader, true}, o.maxBytes+1))
	if n > o.maxBytes {
		return errors.New("FTP file exceeds configured maximum")
	}
	if err != nil {
		return errors.New("FTP data transfer failed")
	}
	if size >= 0 && n != size {
		return errors.New("FTP file size mismatch")
	}
	data.Close()
	code, _, err = c.reply()
	if err != nil || (code != 226 && code != 250) {
		return errors.New("FTP transfer completion not confirmed")
	}
	return ctx.Err()
}
func ftpDownload(ctx context.Context, raw, out string, o ftpOptions) (string, error) {
	u, err := parseFTP(raw)
	if err != nil {
		return "", err
	}
	if o.maxBytes < 1 || o.maxBytes > 64<<30 || !isSHA256(o.expected) || o.timeout <= 0 {
		return "", errors.New("FTP requires trusted SHA-256, positive timeout and bounded maximum size")
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		return "", errors.New("output exists or cannot be inspected")
	}
	dir := out + ".gcadm"
	if o.budget != "" {
		if o.budget == out || withinRoot(out, o.budget) || withinRoot(o.budget, out) {
			return "", errors.New("budget overlaps output")
		}
		lease, err := reserveDisk(ctx, o.budget, dir, o.maxBytes)
		if err != nil {
			return "", err
		}
		defer lease.Close()
	}
	lock, err := safeWork(dir)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		return "", errors.New("output exists")
	}
	if _, err := os.Lstat(filepath.Join(dir, "identity.json")); !os.IsNotExist(err) {
		return "", errors.New("segmented recovery exists; refusing FTP stream")
	}
	if err := prepareWork(dir, identity{}); err != nil {
		return "", err
	}
	if err := removePending(dir); err != nil {
		return "", err
	}
	if err := checkSpace(dir, o.maxBytes); err != nil {
		return "", err
	}
	if err := atomicFile(dir, "assembled", func(f *os.File) error { return ftpTransfer(ctx, u, o, f) }); err != nil {
		return "", err
	}
	return publishAssembled(ctx, dir, out, o.expected)
}
func runFTP(ctx context.Context, args []string, out, logs io.Writer) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(out, "Usage: gc-adm ftp get --out FILE --sha256 HEX --max-mib N [--allow-plaintext] [--budget-dir DIR] ftp://HOST/PATH")
		return 0
	}
	if args[0] != "get" {
		return 2
	}
	fs := flag.NewFlagSet("ftp get", flag.ContinueOnError)
	fs.SetOutput(logs)
	dest := fs.String("out", "", "explicit output path")
	sha := fs.String("sha256", "", "trusted expected SHA-256")
	maxMiB := fs.Int64("max-mib", 0, "required maximum size (1-65536 MiB)")
	timeout := fs.Duration("timeout", 30*time.Minute, "whole FTP session timeout")
	plain := fs.Bool("allow-plaintext", false, "explicitly use unencrypted anonymous FTP instead of required explicit FTPS")
	budget := fs.String("budget-dir", "", "existing private shared disk budget directory")
	progress := fs.Bool("progress", false, "live transfer progress to stderr")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 || *dest == "" || !isSHA256(*sha) || *maxMiB < 1 || *maxMiB > 65536 || *timeout <= 0 {
		return 2
	}
	if _, err := parseFTP(fs.Arg(0)); err != nil {
		fmt.Fprintln(logs, err)
		return 2
	}
	abs, err := filepath.Abs(*dest)
	if err != nil {
		return 2
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return 2
	}
	target := filepath.Join(parent, filepath.Base(abs))
	if strings.HasSuffix(target, ".gcadm") || strings.HasSuffix(target, ".gcmirrors") {
		return 2
	}
	b := ""
	if *budget != "" {
		b, err = filepath.Abs(*budget)
		if err != nil {
			return 2
		}
	}
	var mu sync.Mutex
	jc, finish := observe(ctx, *progress, 1, logs, &mu)
	sum, err := ftpDownload(jc, fs.Arg(0), target, ftpOptions{plaintext: *plain, expected: *sha, maxBytes: *maxMiB << 20, timeout: *timeout, budget: b})
	finish()
	if err != nil {
		fmt.Fprintln(logs, err)
		if ctx.Err() != nil {
			return 130
		}
		return 1
	}
	fmt.Fprintln(out, "SHA-256:", sum)
	return 0
}
