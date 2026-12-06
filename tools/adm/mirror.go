package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type urlFlags []string

func (u *urlFlags) String() string { return fmt.Sprintf("%d mirrors", len(*u)) }
func (u *urlFlags) Set(raw string) error {
	if len(*u) >= 8 {
		return errors.New("at most eight mirrors")
	}
	*u = append(*u, raw)
	return nil
}

const mirrorMarker = "gcadm-mirror-v1"
const mirrorText = "GoreeCloud CLI-ADM mirror directory v1\n"

func validateMirrors(raws []string) error {
	if len(raws) < 2 || len(raws) > 8 {
		return errors.New("two to eight mirrors required")
	}
	seen := map[string]bool{}
	for _, raw := range raws {
		u, err := validateURL(raw, false)
		if err != nil || u.RawQuery != "" || u.ForceQuery || len(raw) > 4096 || seen[raw] {
			return errors.New("mirrors must be distinct query-free HTTPS URLs")
		}
		seen[raw] = true
	}
	return nil
}
func prepareMirrorRoot(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	marker := filepath.Join(dir, mirrorMarker)
	if len(entries) == 0 {
		return atomicFile(dir, mirrorMarker, func(f *os.File) error { _, err := f.WriteString(mirrorText); return err })
	}
	st, err := os.Lstat(marker)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() != int64(len(mirrorText)) {
		return errors.New("unrecognized mirror recovery directory")
	}
	b, err := os.ReadFile(marker)
	if err != nil || string(b) != mirrorText {
		return errors.New("invalid mirror recovery marker")
	}
	return nil
}
func (e *engine) mirrors(ctx context.Context, raws []string, out string, report func(int)) (string, int, error) {
	if err := validateMirrors(raws); err != nil {
		return "", 0, err
	}
	if e.opt.Expected == "" || e.opt.MaxBytes <= 0 || e.opt.AllowHTTP || e.opt.Credential != nil || !e.opt.SameOrigin {
		return "", 0, errors.New("mirror mode requires trusted checksum, size cap and same-origin HTTPS policy")
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		return "", 0, errors.New("output already exists or cannot be inspected")
	}
	dir := out + ".gcmirrors"
	if b := e.opt.BudgetDir; b != "" && (b == dir || withinRoot(dir, b) || withinRoot(b, dir)) {
		return "", 0, errors.New("budget directory overlaps mirror state")
	}
	lock, err := safeWork(dir)
	if err != nil {
		return "", 0, err
	}
	defer lock.Close()
	if err := prepareMirrorRoot(dir); err != nil {
		return "", 0, err
	}
	for i, raw := range raws {
		if ctx.Err() != nil {
			return "", 0, ctx.Err()
		}
		if _, err := os.Lstat(out); !os.IsNotExist(err) {
			return "", 0, errors.New("output exists; stop mirror failover")
		}
		resetStaged(ctx)
		setTotal(ctx, -1)
		if report != nil {
			report(i + 1)
		}
		// Different mirrors never share chunks, even if ETag and size match.
		child := filepath.Join(dir, digest(raw+"\x00"+strings.ToLower(e.opt.Expected))+".gcadm")
		sum, err := e.downloadAt(ctx, raw, out, child)
		if err == nil {
			return sum, i + 1, nil
		}
		// Publication may have succeeded before durability/cleanup failed. Do not
		// report success or try a different source when an output now exists.
		if _, se := os.Lstat(out); !os.IsNotExist(se) {
			return sum, i + 1, errors.New("output may have been published; inspect before retry")
		}
	}
	return "", 0, errors.New("all mirrors failed; recovery retained by source")
}
func runMirror(ctx context.Context, args []string, out, logs io.Writer) int {
	fs := flag.NewFlagSet("mirror", flag.ContinueOnError)
	fs.SetOutput(logs)
	dest := fs.String("out", "", "explicit destination file")
	sha := fs.String("sha256", "", "trusted expected SHA-256 (required)")
	budget := fs.String("budget-dir", "", "existing private shared disk budget directory")
	capMiB := fs.Int64("max-mib", 0, "required maximum per source (1-65536 MiB)")
	threads := fs.Int("threads", 8, "range workers (1-32)")
	retries := fs.Int("retries", 2, "retry count per request")
	progress := fs.Bool("progress", false, "live progress to stderr")
	var raws urlFlags
	fs.Var(&raws, "url", "explicit HTTPS mirror URL; repeat in preferred order")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || *dest == "" || *sha == "" || *capMiB < 1 || *capMiB > 65536 || validateMirrors(raws) != nil {
		fmt.Fprintln(logs, "Mirror mode requires two to eight distinct HTTPS URLs, output, trusted SHA-256 and maximum size")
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
	e, err := newEngine(options{BudgetDir: budgetPath, Threads: *threads, Retries: *retries, Chunk: 8 << 20, MaxBytes: *capMiB << 20, SameOrigin: true, Expected: *sha, Timeout: 30 * time.Minute})
	if err != nil {
		fmt.Fprintln(logs, err)
		return 2
	}
	defer e.client.CloseIdleConnections()
	var mu sync.Mutex
	jc, finish := observe(ctx, *progress, 1, logs, &mu)
	sum, index, err := e.mirrors(jc, raws, target, func(i int) { mu.Lock(); fmt.Fprintf(logs, "Trying mirror %d/%d\n", i, len(raws)); mu.Unlock() })
	finish()
	if err != nil {
		fmt.Fprintln(logs, err)
		if ctx.Err() != nil {
			return 130
		}
		return 1
	}
	fmt.Fprintf(out, "SHA-256: %s (mirror %d)\n", sum, index)
	return 0
}
