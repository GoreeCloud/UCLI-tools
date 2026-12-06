package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type ftpFixtureOptions struct {
	secure, refuseProtection, unknownSize, wrongCompletion, plaintextData bool
	payload                                                               string
}
type ftpFixture struct {
	raw      string
	config   *tls.Config
	mu       sync.Mutex
	commands []string
}

func (f *ftpFixture) record(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commands = append(f.commands, s)
}
func (f *ftpFixture) has(s string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.commands {
		if c == s {
			return true
		}
	}
	return false
}
func startFTPFixture(t *testing.T, o ftpFixtureOptions) *ftpFixture {
	t.Helper()
	certSource := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	cert := certSource.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(certSource.Certificate())
	certSource.Close()
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &ftpFixture{raw: "ftp://" + ln.Addr().String() + "/file.bin", config: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(5 * time.Second))
		var conn net.Conn = raw
		r := bufio.NewReader(conn)
		write := func(s string) bool { _, err := io.WriteString(conn, s+"\r\n"); return err == nil }
		if !write("220-fixture") || !write("220 ready") {
			return
		}
		var passive net.Listener
		defer func() {
			if passive != nil {
				passive.Close()
			}
		}()
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.TrimSuffix(line, "\r\n")
			f.record(cmd)
			switch {
			case cmd == "AUTH TLS":
				if !o.secure {
					write("500 unsupported")
					continue
				}
				if !write("234 start TLS") {
					return
				}
				s := tls.Server(raw, config)
				if s.Handshake() != nil {
					return
				}
				conn = s
				r = bufio.NewReader(s)
			case cmd == "USER anonymous":
				if !write("331 password") {
					return
				}
			case cmd == "PASS anonymous@":
				if !write("230 logged in") {
					return
				}
			case cmd == "PBSZ 0":
				if !write("200 ok") {
					return
				}
			case cmd == "PROT P":
				if o.refuseProtection {
					write("534 protection refused")
					continue
				}
				if !write("200 encrypted") {
					return
				}
			case cmd == "TYPE I":
				if !write("200 binary") {
					return
				}
			case cmd == "SIZE /file.bin":
				if o.unknownSize {
					if !write("502 unavailable") {
						return
					}
				} else if !write(fmt.Sprintf("213 %d", len(o.payload))) {
					return
				}
			case cmd == "EPSV":
				passive, err = net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return
				}
				passive.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
				if !write(fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", passive.Addr().(*net.TCPAddr).Port)) {
					return
				}
			case cmd == "RETR /file.bin":
				if passive == nil || !write("150 opening") {
					return
				}
				dc, err := passive.Accept()
				if err != nil {
					return
				}
				dc.SetDeadline(time.Now().Add(5 * time.Second))
				var data net.Conn = dc
				if o.secure && !o.plaintextData {
					s := tls.Server(dc, config)
					if s.Handshake() != nil {
						dc.Close()
						return
					}
					data = s
				}
				io.WriteString(data, o.payload)
				data.Close()
				passive.Close()
				if o.wrongCompletion {
					write("426 failed")
				} else {
					write("226 complete")
				}
				return
			default:
				if !write("500 unsupported") {
					return
				}
			}
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		select {
		case <-done:
		case <-time.After(6 * time.Second):
			t.Error("FTP fixture did not stop")
		}
	})
	return f
}
func ftpTestOptions(f *ftpFixture) ftpOptions {
	return ftpOptions{maxBytes: 1 << 20, expected: digest("payload"), timeout: 4 * time.Second, tlsConfig: f.config}
}
func TestNativeFTPSControlAndData(t *testing.T) {
	f := startFTPFixture(t, ftpFixtureOptions{secure: true, payload: "payload"})
	out := filepath.Join(t.TempDir(), "file")
	sum, err := ftpDownload(context.Background(), f.raw, out, ftpTestOptions(f))
	if err != nil || sum != digest("payload") {
		t.Fatal(sum, err)
	}
	b, err := os.ReadFile(out)
	if err != nil || string(b) != "payload" {
		t.Fatal("invalid output")
	}
	for _, cmd := range []string{"AUTH TLS", "PBSZ 0", "PROT P", "EPSV", "RETR /file.bin"} {
		if !f.has(cmd) {
			t.Fatal("missing protocol command", cmd)
		}
	}
}
func TestAnonymousPlainFTPExplicitOptIn(t *testing.T) {
	f := startFTPFixture(t, ftpFixtureOptions{payload: "payload"})
	o := ftpTestOptions(f)
	o.plaintext = true
	out := filepath.Join(t.TempDir(), "file")
	if _, err := ftpDownload(context.Background(), f.raw, out, o); err != nil {
		t.Fatal(err)
	}
	if f.has("AUTH TLS") || f.has("PROT P") {
		t.Fatal("plaintext mode unexpectedly negotiated TLS")
	}
}
func TestFTPNoTLSFallback(t *testing.T) {
	f := startFTPFixture(t, ftpFixtureOptions{payload: "payload"})
	out := filepath.Join(t.TempDir(), "file")
	if _, err := ftpDownload(context.Background(), f.raw, out, ftpTestOptions(f)); err == nil {
		t.Fatal("TLS downgrade accepted")
	}
	if f.has("USER anonymous") {
		t.Fatal("login occurred after denied TLS upgrade")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("unexpected output")
	}
}
func TestFTPSCertificateAndProtectionRefusal(t *testing.T) {
	for _, mode := range []string{"untrusted", "prot", "plain-data"} {
		t.Run(mode, func(t *testing.T) {
			f := startFTPFixture(t, ftpFixtureOptions{secure: true, payload: "payload", refuseProtection: mode == "prot", plaintextData: mode == "plain-data"})
			o := ftpTestOptions(f)
			if mode == "untrusted" {
				o.tlsConfig = &tls.Config{RootCAs: x509.NewCertPool()}
			}
			out := filepath.Join(t.TempDir(), "file")
			if _, err := ftpDownload(context.Background(), f.raw, out, o); err == nil {
				t.Fatal("insecure FTPS accepted")
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatal("unexpected output")
			}
		})
	}
}
func TestFTPIntegritySizeAndCompletion(t *testing.T) {
	for _, mode := range []string{"hash", "oversize", "completion"} {
		t.Run(mode, func(t *testing.T) {
			payload := "payload"
			if mode == "hash" {
				payload = "wrong"
			}
			f := startFTPFixture(t, ftpFixtureOptions{secure: true, payload: payload, unknownSize: mode == "oversize", wrongCompletion: mode == "completion"})
			o := ftpTestOptions(f)
			if mode == "oversize" {
				o.maxBytes = 3
			}
			out := filepath.Join(t.TempDir(), "file")
			if _, err := ftpDownload(context.Background(), f.raw, out, o); err == nil {
				t.Fatal("invalid transfer accepted")
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatal("unverified output published")
			}
		})
	}
}
func TestFTPInputAndPassiveValidation(t *testing.T) {
	for _, raw := range []string{"ftp://user:pass@example.org/file", "ftp://example.org/a%0d%0aNOOP", "ftp://example.org/a/../b", "ftp://example.org/", "ftps://example.org/file", "ftp://example.org/file?x=y"} {
		if _, err := parseFTP(raw); err == nil {
			t.Fatal("unsafe URL accepted")
		}
	}
	for _, s := range []string{"(|||0|)", "(|||65536|)", "(1,2,3,4,5,6)", "(|||x|)", "(||1|)"} {
		if _, err := epsvPort(s); err == nil {
			t.Fatal("invalid passive response accepted")
		}
	}
	if p, err := epsvPort("Entering (|||12345|)"); err != nil || p != 12345 {
		t.Fatal(p, err)
	}
}

func TestFTPInvalidUTF8Refused(t *testing.T) {
	for _, raw := range []string{"ftp://example.org/%FFfile", "ftp://example.org/%C0%AF", "ftp://example.org/%ED%A0%80"} {
		if _, err := parseFTP(raw); err == nil {
			t.Fatal("invalid FTP encoding accepted")
		}
	}
	if _, err := parseFTP("ftp://example.org/caf%C3%A9"); err != nil {
		t.Fatal(err)
	}
	c := ftpControl{}
	if _, _, err := c.command("RETR /\xfffile"); err == nil {
		t.Fatal("invalid command accepted")
	}
}
