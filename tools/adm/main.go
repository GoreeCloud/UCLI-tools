package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const version = "0.6.3-dev"

type job struct{ raw, out string }
type result struct {
	Job    int    `json:"job"`
	Status string `json:"status"`
	SHA256 string `json:"sha256,omitempty"`
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "GoreeCloud CLI Advanced Download Manager "+version)
	fmt.Fprintln(w, "Usage: gc-adm get [options] URL... | gc-adm status OUTPUT | gc-adm ftp --help | gc-adm metalink --help | gc-adm dav --help | gc-adm mirror --help | gc-adm queue --help | gc-adm api --help | gc-adm mcp --help | gc-adm version")
	fmt.Fprintln(w, "Run gc-adm get -help for options. HTTPS by default. No telemetry.")
}
func outputName(raw string, allow bool) (string, error) {
	u, err := validateURL(raw, allow)
	if err != nil {
		return "", err
	}
	name := path.Base(u.Path)
	if name == "/" || name == "." || name == ".." || strings.HasPrefix(name, ".") || (strings.HasSuffix(name, ".gcadm") || strings.HasSuffix(name, ".gcmirrors")) || strings.ContainsAny(name, "/\\\x00\r\n\t") || len(name) > 200 {
		return "", errors.New("URL needs an explicit safe --out filename")
	}
	for _, r := range name {
		if r < 32 || r == 127 {
			return "", errors.New("unsafe URL filename")
		}
	}
	return name, nil
}
func loadList(p string) ([]string, error) {
	if p == "" {
		return nil, nil
	}
	var f io.Reader = os.Stdin
	if p != "-" {
		fd, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		defer fd.Close()
		f = fd
	}
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 4096), 1<<20)
	var out []string
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
			if len(out) > 10000 {
				return nil, errors.New("URL list exceeds 10000 entries")
			}
		}
	}
	return out, s.Err()
}
func runGet(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	fs.SetOutput(stderr)
	threads := fs.Int("threads", 8, "concurrent range workers per download (1–32)")
	jobs := fs.Int("jobs", 2, "concurrent files (1–16)")
	autoChunk := fs.Bool("auto-chunk", false, "select deterministic segment size from remote file size")
	chunk := fs.Int64("chunk-mib", 8, "segment size in MiB (1–256)")
	rate := fs.Int64("rate-kib", 0, "shared transfer rate limit in KiB/s (0 unlimited)")
	retries := fs.Int("retries", 3, "retry count per request (0–10)")
	timeout := fs.Duration("timeout", 30*time.Minute, "maximum duration per HTTP request")
	out := fs.String("out", "", "explicit output path (single URL)")
	dir := fs.String("dir", ".", "existing destination directory")
	list := fs.String("list", "", "newline-delimited URLs, or - for stdin")
	sha := fs.String("sha256", "", "expected SHA-256 (single URL)")
	credentialFile := fs.String("credential-file", "", "owner-only JSON credential for one exact HTTPS URL")
	allow := fs.Bool("allow-http", false, "explicitly allow unencrypted HTTP; HTTPS downgrade still denied")
	progress := fs.Bool("progress", false, "show per-file progress and transfer rate on stderr")
	budget := fs.String("budget-dir", "", "existing private shared disk budget directory")
	maxMiB := fs.Int64("max-mib", 0, "maximum bytes per file in MiB (0 unlimited)")
	strictSize := fs.Int64("strict-size", -1, "exact positive byte size; one HTTPS URL, SHA-256, explicit output, no redirects")
	machine := fs.Bool("json", false, "emit a JSON result per job")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	more, err := loadList(*list)
	if err != nil {
		fmt.Fprintln(stderr, "Cannot read URL list")
		return 2
	}
	raws := append(fs.Args(), more...)
	if len(raws) == 0 || len(raws) > 10000 || *jobs < 1 || *jobs > 16 || *threads < 1 || *threads > 32 || *jobs**threads > 128 || *chunk < 1 || *chunk > 256 || *maxMiB < 0 || *maxMiB > 1<<40 || *rate < 0 || *rate > 1<<30 || (len(raws) > 1 && (*out != "" || *sha != "")) {
		fmt.Fprintln(stderr, "Invalid download count, limits, or single-file options")
		return 2
	}
	var exactSize *int64
	maxBytes := *maxMiB << 20
	if *strictSize != -1 {
		if *strictSize <= 0 || len(raws) != 1 || *allow || *sha == "" || *out == "" || (maxBytes > 0 && *strictSize > maxBytes) {
			fmt.Fprintln(stderr, "Strict transfer requires exact positive size, one HTTPS URL, SHA-256 and explicit output")
			return 2
		}
		exactSize = strictSize
		maxBytes = *strictSize
	}
	var cred *credential
	if *credentialFile != "" {
		if len(raws) != 1 || *allow || *sha == "" || *maxMiB <= 0 || *out == "" {
			fmt.Fprintln(stderr, "Authenticated download requires one HTTPS URL, explicit output, SHA-256 and maximum size")
			return 2
		}
		cred, err = readCredential(*credentialFile, raws[0])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	budgetPath := ""
	if *budget != "" {
		budgetPath, err = filepath.Abs(*budget)
		if err != nil {
			return 2
		}
	}
	e, err := newEngine(options{BudgetDir: budgetPath, Credential: cred, Threads: *threads, Retries: *retries, Chunk: *chunk << 20, AutoChunk: *autoChunk, Rate: *rate << 10, Expected: *sha, MaxBytes: maxBytes, ExactSize: exactSize, NoRedirect: exactSize != nil, AllowHTTP: *allow, Timeout: *timeout})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	defer e.client.CloseIdleConnections()
	targets := make([]job, 0, len(raws))
	seen := map[string]bool{}
	for _, raw := range raws {
		if _, err := validateURL(raw, *allow); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		target := *out
		if target == "" {
			name, err := outputName(raw, *allow)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 2
			}
			target = filepath.Join(*dir, name)
		}
		abs, err := filepath.Abs(target)
		if err != nil {
			fmt.Fprintln(stderr, "Invalid output path")
			return 2
		}
		parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
		if err != nil {
			fmt.Fprintln(stderr, "Destination parent must exist")
			return 2
		}
		target = filepath.Join(parent, filepath.Base(abs))
		if seen[target] || strings.HasSuffix(target, ".gcadm") || strings.HasSuffix(target, ".gcmirrors") {
			fmt.Fprintln(stderr, "Duplicate or reserved output path")
			return 2
		}
		seen[target] = true
		targets = append(targets, job{raw, target})
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	failed := false
	indices := make(chan int)
	for w := 0; w < min(*jobs, len(targets)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range indices {
				mu.Lock()
				fmt.Fprintf(stderr, "[%d/%d] Starting\n", i+1, len(targets))
				mu.Unlock()
				start := time.Now()
				jobCtx, finish := observe(ctx, *progress, i+1, stderr, &mu)
				sum, err := e.download(jobCtx, targets[i].raw, targets[i].out)
				finish()
				mu.Lock()
				r := result{Job: i + 1, Status: "complete", SHA256: sum}
				if err != nil {
					failed = true
					r.Status = "failed"
					fmt.Fprintf(stderr, "[%d/%d] Failed: %s\n", i+1, len(targets), err)
				} else {
					fmt.Fprintf(stderr, "[%d/%d] Complete in %s\n", i+1, len(targets), time.Since(start).Round(time.Millisecond))
				}
				if *machine {
					json.NewEncoder(stdout).Encode(r)
				} else if err == nil {
					fmt.Fprintln(stdout, "SHA-256:", sum)
				}
				mu.Unlock()
			}
		}()
	}
send:
	for i := range targets {
		select {
		case indices <- i:
		case <-ctx.Done():
			break send
		}
	}
	close(indices)
	wg.Wait()
	if ctx.Err() != nil {
		return 130
	}
	if failed {
		return 1
	}
	return 0
}
func run(ctx context.Context, args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		usage(errOut)
		return 2
	}
	switch args[0] {
	case "version", "--version":
		fmt.Fprintln(out, version)
		return 0
	case "help", "--help", "-h":
		usage(out)
		return 0
	case "get":
		return runGet(ctx, args[1:], out, errOut)
	case "ftp":
		return runFTP(ctx, args[1:], out, errOut)
	case "metalink":
		return runMetalink(ctx, args[1:], out, errOut)
	case "dav":
		return runDAV(ctx, args[1:], out, errOut)
	case "mirror":
		return runMirror(ctx, args[1:], out, errOut)
	case "api", "mcp":
		return runScoped(ctx, args[1:], args[0] == "mcp", os.Stdin, out, errOut)
	case "queue":
		return runQueue(ctx, args[1:], out, errOut)
	case "status":
		if len(args) != 2 {
			usage(errOut)
			return 2
		}
		if st, err := os.Lstat(args[1]); err == nil && st.Mode().IsRegular() {
			fmt.Fprintln(out, "published", st.Size(), "bytes")
			return 0
		}
		p := args[1] + ".gcadm"
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() {
			fmt.Fprintln(errOut, "No download state")
			return 1
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			return 1
		}
		var n int
		var size int64
		for _, x := range entries {
			if strings.HasPrefix(x.Name(), "part-") && !strings.HasSuffix(x.Name(), ".sha256") {
				if st, err := x.Info(); err == nil && st.Mode().IsRegular() {
					n++
					size += st.Size()
				}
			}
		}
		fmt.Fprintf(out, "Unpublished recovery: %d staged segments, %d bytes (not yet verified)\n", n, size)
		return 0
	default:
		usage(errOut)
		return 2
	}
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
