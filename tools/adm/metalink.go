package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const metalinkNS = "urn:ietf:params:xml:ns:metalink"

type metalinkDocument struct {
	XMLName xml.Name       `xml:"urn:ietf:params:xml:ns:metalink metalink"`
	Files   []metalinkFile `xml:"urn:ietf:params:xml:ns:metalink file"`
}
type metalinkFile struct {
	Name   string         `xml:"name,attr"`
	Sizes  []string       `xml:"urn:ietf:params:xml:ns:metalink size"`
	Hashes []metalinkHash `xml:"urn:ietf:params:xml:ns:metalink hash"`
	URLs   []metalinkURL  `xml:"urn:ietf:params:xml:ns:metalink url"`
}
type metalinkHash struct {
	Type  string `xml:"type,attr"`
	Value string `xml:",chardata"`
}
type metalinkURL struct {
	Priority string `xml:"priority,attr"`
	Value    string `xml:",chardata"`
}
type metalinkPlan struct {
	Name   string   `json:"name"`
	SHA256 string   `json:"sha256"`
	Size   *int64   `json:"size_bytes,omitempty"`
	URLs   []string `json:"urls"`
}

func isSHA256(s string) bool { b, err := hex.DecodeString(s); return err == nil && len(b) == 32 }
func parseMetalink(r io.Reader, name string) (metalinkPlan, error) {
	var doc metalinkDocument
	if err := boundedXML(r, &doc); err != nil {
		return metalinkPlan{}, err
	}
	if len(doc.Files) < 1 || len(doc.Files) > 128 {
		return metalinkPlan{}, errors.New("manifest file count outside limits")
	}
	var selected *metalinkFile
	names := map[string]bool{}
	for i := range doc.Files {
		f := &doc.Files[i]
		if len(f.Name) == 0 || len(f.Name) > 512 || names[f.Name] {
			return metalinkPlan{}, errors.New("invalid or duplicate file name")
		}
		for _, c := range f.Name {
			if c < 32 || c == 127 {
				return metalinkPlan{}, errors.New("invalid file name")
			}
		}
		names[f.Name] = true
		if f.Name == name {
			selected = f
		}
	}
	if selected == nil {
		return metalinkPlan{}, errors.New("explicit manifest file selection required")
	}
	p := metalinkPlan{Name: selected.Name}
	for _, h := range selected.Hashes {
		if h.Type != "sha-256" {
			continue
		}
		value := strings.ToLower(strings.TrimSpace(h.Value))
		if !isSHA256(value) || p.SHA256 != "" && p.SHA256 != value {
			return metalinkPlan{}, errors.New("invalid or conflicting manifest SHA-256")
		}
		p.SHA256 = value
	}
	if p.SHA256 == "" {
		return metalinkPlan{}, errors.New("manifest must include file SHA-256")
	}
	if len(selected.Sizes) > 1 {
		return metalinkPlan{}, errors.New("duplicate manifest size")
	}
	if len(selected.Sizes) == 1 {
		n, err := strconv.ParseInt(strings.TrimSpace(selected.Sizes[0]), 10, 64)
		if err != nil || n < 0 {
			return metalinkPlan{}, errors.New("invalid manifest size")
		}
		p.Size = &n
	}
	if len(selected.URLs) < 1 || len(selected.URLs) > 64 {
		return metalinkPlan{}, errors.New("manifest mirror count outside limits")
	}
	type entry struct {
		raw      string
		priority int
	}
	var entries []entry
	seen := map[string]bool{}
	for _, u := range selected.URLs {
		raw := strings.TrimSpace(u.Value)
		parsed, err := validateURL(raw, false)
		// Unsupported sources and signed URLs are not auto-dispatched.
		if err != nil || parsed.RawQuery != "" || parsed.ForceQuery || len(raw) > 4096 {
			continue
		}
		pri := 999999
		if u.Priority != "" {
			pri, err = strconv.Atoi(u.Priority)
			if err != nil || pri < 1 || pri > 999999 {
				return metalinkPlan{}, errors.New("invalid mirror priority")
			}
		}
		if seen[raw] {
			return metalinkPlan{}, errors.New("duplicate HTTPS mirror")
		}
		seen[raw] = true
		entries = append(entries, entry{raw, pri})
	}
	if len(entries) < 1 || len(entries) > 8 {
		return metalinkPlan{}, errors.New("one to eight supported HTTPS mirrors required")
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].priority < entries[j].priority })
	for _, x := range entries {
		p.URLs = append(p.URLs, x.raw)
	}
	return p, nil
}
func originKey(raw string) (string, error) {
	u, err := validateURL(raw, false)
	if err != nil {
		return "", err
	}
	// Explicit effective origin; port is retained, default 443 canonicalized.
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return "https://" + host + ":" + port, nil
}
func approvedOrigins(raws []string, origins []string) error {
	if len(origins) < 1 || len(origins) > 8 {
		return errors.New("explicit approved HTTPS origins required")
	}
	allow := map[string]bool{}
	for _, raw := range origins {
		u, err := url.Parse(raw)
		if err != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil {
			return errors.New("invalid approved origin")
		}
		k, err := originKey(raw)
		if err != nil {
			return errors.New("invalid approved origin")
		}
		allow[k] = true
	}
	for _, raw := range raws {
		k, err := originKey(raw)
		if err != nil || !allow[k] {
			return errors.New("manifest includes unapproved HTTPS origin")
		}
	}
	return nil
}
func runMetalink(ctx context.Context, args []string, out, logs io.Writer) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(out, "Usage: gc-adm metalink inspect --manifest FILE --file NAME | gc-adm metalink get --manifest FILE --file NAME --out PATH --sha256 HEX --max-mib N --allow-origin HTTPS_ORIGIN")
		return 0
	}
	mode := args[0]
	if mode != "inspect" && mode != "get" {
		return 2
	}
	fs := flag.NewFlagSet("metalink "+mode, flag.ContinueOnError)
	fs.SetOutput(logs)
	manifest := fs.String("manifest", "", "local Metalink v4 XML")
	name := fs.String("file", "", "exact file entry name")
	dest := fs.String("out", "", "explicit destination")
	sha := fs.String("sha256", "", "independently trusted expected SHA-256")
	budget := fs.String("budget-dir", "", "existing private shared disk budget directory")
	capMiB := fs.Int64("max-mib", 0, "required maximum file size in MiB")
	threads := fs.Int("threads", 8, "range workers")
	var origins urlFlags
	fs.Var(&origins, "allow-origin", "explicit HTTPS origin; repeat")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || *manifest == "" || *name == "" {
		return 2
	}
	fd, err := syscall.Open(*manifest, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		fmt.Fprintln(logs, "manifest unavailable")
		return 1
	}
	f := os.NewFile(uintptr(fd), "manifest")
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > xmlMax {
		f.Close()
		fmt.Fprintln(logs, "manifest must be bounded regular file")
		return 2
	}
	p, err := parseMetalink(f, *name)
	f.Close()
	if err != nil {
		fmt.Fprintln(logs, err)
		return 2
	}
	if mode == "inspect" {
		if err := json.NewEncoder(out).Encode(p); err != nil {
			return 1
		}
		return 0
	}
	if *dest == "" || !isSHA256(*sha) || !strings.EqualFold(*sha, p.SHA256) || *capMiB < 1 || *capMiB > 65536 || approvedOrigins(p.URLs, origins) != nil {
		fmt.Fprintln(logs, "get requires explicit output, matching independently trusted SHA-256, size limit and all mirror origins approved")
		return 2
	}
	capBytes := *capMiB << 20
	if p.Size != nil && *p.Size > capBytes {
		fmt.Fprintln(logs, "manifest size exceeds limit")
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
	budgetPath := ""
	if *budget != "" {
		budgetPath, err = filepath.Abs(*budget)
		if err != nil {
			return 2
		}
	}
	e, err := newEngine(options{BudgetDir: budgetPath, Threads: *threads, Retries: 2, Chunk: 8 << 20, MaxBytes: capBytes, ExactSize: p.Size, SameOrigin: true, Expected: *sha, Timeout: 30 * time.Minute})
	if err != nil {
		fmt.Fprintln(logs, err)
		return 2
	}
	defer e.client.CloseIdleConnections()
	sum, err := downloadMetalink(ctx, e, p, target)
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

func downloadMetalink(ctx context.Context, e *engine, p metalinkPlan, target string) (string, error) {
	if !e.opt.SameOrigin || e.opt.AllowHTTP || e.opt.Credential != nil || e.opt.MaxBytes <= 0 || !strings.EqualFold(e.opt.Expected, p.SHA256) || !isSHA256(p.SHA256) {
		return "", errors.New("invalid manifest transfer policy")
	}
	if p.Size != nil && (e.opt.ExactSize == nil || *e.opt.ExactSize != *p.Size) {
		return "", errors.New("manifest size policy mismatch")
	}
	if len(p.URLs) == 1 {
		return e.download(ctx, p.URLs[0], target)
	}
	sum, _, err := e.mirrors(ctx, p.URLs, target, nil)
	return sum, err
}
