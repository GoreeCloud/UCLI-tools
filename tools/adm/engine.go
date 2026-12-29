package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type options struct {
	Threads, Retries int
	Chunk, Rate      int64
	MaxBytes         int64
	BudgetDir        string
	ExactSize        *int64
	AllowHTTP        bool
	AutoChunk        bool
	SameOrigin       bool
	NoRedirect       bool
	Credential       *credential
	Expected         string
	Timeout          time.Duration
}
type identity struct {
	Source      string
	ETag        string
	Size, Chunk int64
}
type engine struct {
	opt     options
	client  *http.Client
	limiter *limiter
}
type limiter struct {
	mu   sync.Mutex
	rate int64
	next time.Time
}

func (l *limiter) wait(ctx context.Context, n int) error {
	if l.rate == 0 {
		return nil
	}
	l.mu.Lock()
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	l.next = l.next.Add(time.Duration(float64(n) / float64(l.rate) * float64(time.Second)))
	delay := time.Until(l.next)
	l.mu.Unlock()
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type pacedReader struct {
	ctx context.Context
	r   io.Reader
	l   *limiter
}

func (r pacedReader) Read(p []byte) (int, error) {
	if len(p) > 32768 {
		p = p[:32768]
	}
	n, err := r.r.Read(p)
	if n > 0 {
		if e := r.l.wait(r.ctx, n); e != nil {
			return 0, e
		}
	}
	return n, err
}
func validateURL(raw string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && !(allowHTTP && u.Scheme == "http")) {
		return nil, errors.New("invalid URL: HTTPS required by default; URL credentials and fragments are unsupported")
	}
	return u, nil
}
func newEngine(o options) (*engine, error) {
	if o.Threads < 1 || o.Threads > 32 || o.Retries < 0 || o.Retries > 10 || o.Chunk < 1<<20 || o.Chunk > 256<<20 || o.Rate < 0 || o.MaxBytes < 0 || o.Timeout <= 0 {
		return nil, errors.New("invalid transfer limits")
	}
	if o.BudgetDir != "" && (o.MaxBytes <= 0 || o.MaxBytes > 64<<30) {
		return nil, errors.New("budget directory requires explicit max size up to 64 GiB")
	}
	if o.ExactSize != nil && (*o.ExactSize < 0 || o.MaxBytes > 0 && *o.ExactSize > o.MaxBytes) {
		return nil, errors.New("invalid expected file size")
	}
	if o.Expected != "" {
		b, e := hex.DecodeString(o.Expected)
		if e != nil || len(b) != 32 {
			return nil, errors.New("expected SHA-256 must be 64 hex characters")
		}
	}
	if o.Credential != nil {
		if o.AllowHTTP || o.Expected == "" || o.MaxBytes <= 0 {
			return nil, errors.New("authenticated transfers require HTTPS, trusted SHA-256 and explicit size cap")
		}
		if err := o.Credential.validate(o.Credential.URL); err != nil {
			return nil, err
		}
	}
	tr := &http.Transport{
		DialContext:     (&net.Dialer{Timeout: 20 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 30 * time.Second,
		DisableCompression: true, MaxIdleConns: 64, MaxIdleConnsPerHost: o.Threads, MaxConnsPerHost: o.Threads,
		IdleConnTimeout: 30 * time.Second,
	}
	c := &http.Client{Transport: tr, Timeout: o.Timeout, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		r.Header.Del("Referer")
		if o.NoRedirect {
			return errors.New("redirect blocked by strict transfer policy")
		}
		if o.Credential != nil {
			return errors.New("authenticated redirects are disabled")
		}
		if o.SameOrigin && (r.URL.Scheme != via[0].URL.Scheme || !strings.EqualFold(r.URL.Host, via[0].URL.Host)) {
			return errors.New("cross-origin redirect blocked by scoped policy")
		}

		if len(via) >= 10 {
			return errors.New("redirect limit")
		}
		if _, err := validateURL(r.URL.String(), o.AllowHTTP); err != nil {
			return err
		}
		if via[len(via)-1].URL.Scheme == "https" && r.URL.Scheme != "https" {
			return errors.New("HTTPS downgrade blocked")
		}
		return nil
	}}
	return &engine{o, c, &limiter{rate: o.Rate}}, nil
}
func digest(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func strong(tag string) bool {
	return len(tag) >= 2 && tag[0] == '"' && tag[len(tag)-1] == '"' && !strings.ContainsAny(tag[1:len(tag)-1], "\"\r\n")
}
func (e *engine) request(ctx context.Context, raw, rg, etag string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", raw, nil)
	if err != nil {
		return nil, errors.New("request construction failed")
	}
	req.Header.Set("User-Agent", "GoreeCloud-CLI-ADM/"+version)
	req.Header.Set("Accept-Encoding", "identity")
	if e.opt.Credential != nil {
		if err := e.opt.Credential.apply(req); err != nil {
			return nil, permanent("credential target mismatch")
		}
	}
	if rg != "" {
		req.Header.Set("Range", rg)
	}
	if etag != "" {
		req.Header.Set("If-Match", etag)
		req.Header.Set("If-Range", etag)
	}
	res, err := e.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("network request failed")
	}
	if enc := res.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		res.Body.Close()
		return nil, errors.New("unexpected content encoding")
	}
	return res, nil
}
func (e *engine) probe(ctx context.Context, raw string) (identity, string, error) {
	res, err := e.request(ctx, raw, "bytes=0-0", "")
	if err != nil {
		return identity{}, "", err
	}
	defer res.Body.Close()
	final := res.Request.URL.String()
	if res.StatusCode == 200 || res.StatusCode == 416 {
		return identity{}, final, nil
	}
	if res.StatusCode != 206 {
		return identity{}, "", statusError(res.StatusCode)
	}
	p := res.Header.Get("Content-Range")
	n, err := strconv.ParseInt(strings.TrimPrefix(p, "bytes 0-0/"), 10, 64)
	if err != nil || n < 1 || p != fmt.Sprintf("bytes 0-0/%d", n) {
		return identity{}, "", errors.New("invalid range probe")
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 2))
	if err != nil || len(b) != 1 {
		return identity{}, "", errors.New("invalid probe body")
	}
	tag := res.Header.Get("ETag")
	if !strong(tag) {
		return identity{}, final, nil
	}
	chunk := e.opt.Chunk
	if e.opt.AutoChunk {
		chunk = chooseChunk(n)
	}
	source := digest(raw + "\x00" + final)
	if e.opt.Credential != nil {
		source = digest(source + "\x00authenticated\x00" + strings.ToLower(e.opt.Expected))
	}
	return identity{source, tag, n, chunk}, final, nil
}
func retry(ctx context.Context, n int, fn func() error) error {
	var err error
	for i := 0; i <= n; i++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err = fn(); err == nil {
			return nil
		}
		var pe permanentError
		if errors.As(err, &pe) {
			return err
		}
		if i < n {
			t := time.NewTimer(time.Duration(1<<min(i, 4)) * 250 * time.Millisecond)
			select {
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			case <-t.C:
			}
		}
	}
	return err
}
func safeWork(path string) (*os.File, error) {
	if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
		return nil, err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("unsafe work directory: must be owner-only")
	}
	fd, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(fd.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		fd.Close()
		return nil, errors.New("download already active")
	}
	return fd, nil
}
func atomicFile(dir, name string, write func(*os.File) error) error {
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = write(f); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func sameSize(p string, n int64) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode().IsRegular() && st.Size() == n
}
func fileHash(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func validSegment(p string, n int64) bool {
	if !sameSize(p, n) || !sameSize(p+".sha256", 64) {
		return false
	}
	want, err := os.ReadFile(p + ".sha256")
	if err != nil {
		return false
	}
	got, err := fileHash(p)
	return err == nil && got == string(want)
}
func (e *engine) segment(ctx context.Context, raw, final, dir string, id identity, i int64) error {
	start := i * id.Chunk
	end := start + min(id.Chunk, id.Size-start) - 1
	name := fmt.Sprintf("part-%08d", i)
	n := end - start + 1
	if validSegment(filepath.Join(dir, name), n) {
		addStaged(ctx, n)
		return nil
	}
	return retry(ctx, e.opt.Retries, func() error {
		res, err := e.request(ctx, raw, fmt.Sprintf("bytes=%d-%d", start, end), id.ETag)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode != 206 {
			return statusError(res.StatusCode)
		}
		if res.Header.Get("ETag") != id.ETag || res.Request.URL.String() != final || res.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", start, end, id.Size) {
			return permanent("range identity or bounds changed; refusing unsafe data")
		}
		if err := atomicFile(dir, name, func(f *os.File) error {
			got, err := io.Copy(f, io.LimitReader(meteredReader{ctx, pacedReader{ctx, res.Body, e.limiter}, false}, n+1))
			if err != nil {
				return err
			}
			if got != n {
				return errors.New("range length mismatch")
			}
			return nil
		}); err != nil {
			return err
		}
		sum, err := fileHash(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		if err := atomicFile(dir, name+".sha256", func(f *os.File) error { _, err := f.WriteString(sum); return err }); err != nil {
			return err
		}
		addStaged(ctx, n)
		return nil
	})
}
func (e *engine) parallel(ctx context.Context, raw, final, dir string, id identity) error {
	count := (id.Size-1)/id.Chunk + 1
	if count > 1000000 {
		return errors.New("too many segments; increase chunk size")
	}
	meta := filepath.Join(dir, "identity.json")
	encoded, _ := json.Marshal(id)
	if b, err := os.ReadFile(meta); err == nil {
		if string(b) != string(encoded) {
			return errors.New("saved download identity differs; use a new output path or inspect and remove the old work directory")
		}
	} else if os.IsNotExist(err) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if entry.Name() == workMarker {
				continue
			}
			if !pendingName.MatchString(entry.Name()) || !entry.Type().IsRegular() {
				return errors.New("unrecognized recovery state; inspect work directory")
			}
			if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
				return err
			}
		}
		if err = atomicFile(dir, "identity.json", func(f *os.File) error { _, err := f.Write(encoded); return err }); err != nil {
			return err
		}
	} else {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan int64)
	errs := make(chan error, 1)
	var wg sync.WaitGroup
	for w := 0; w < min(e.opt.Threads, int(count)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if err := e.segment(ctx, raw, final, dir, id, i); err != nil {
					select {
					case errs <- err:
					default:
					}
					cancel()
					return
				}
			}
		}()
	}
send:
	for i := int64(0); i < count; i++ {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break send
		}
	}
	close(jobs)
	wg.Wait()
	select {
	case err := <-errs:
		return err
	default:
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return atomicFile(dir, "assembled", func(f *os.File) error {
		for i := int64(0); i < count; i++ {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			p := filepath.Join(dir, fmt.Sprintf("part-%08d", i))
			n := min(id.Chunk, id.Size-i*id.Chunk)
			if !validSegment(p, n) {
				return errors.New("missing or incorrect recovery segment")
			}
			in, err := os.Open(p)
			if err != nil {
				return err
			}
			got, err := io.Copy(f, in)
			in.Close()
			if err != nil {
				return err
			}
			if got != n {
				return errors.New("segment changed during assembly")
			}
		}
		return nil
	})
}
func (e *engine) stream(ctx context.Context, raw, dir string) error {
	if _, err := os.Lstat(filepath.Join(dir, "identity.json")); !os.IsNotExist(err) {
		return errors.New("segmented recovery state exists; refusing stream fallback")
	}
	return retry(ctx, e.opt.Retries, func() error {
		res, err := e.request(ctx, raw, "", "")
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return statusError(res.StatusCode)
		}
		resetStaged(ctx)
		setTotal(ctx, res.ContentLength)
		if e.opt.ExactSize != nil && res.ContentLength >= 0 && res.ContentLength != *e.opt.ExactSize {
			return permanent("file size does not match manifest")
		}
		if e.opt.MaxBytes > 0 && res.ContentLength > e.opt.MaxBytes {
			return permanent("file exceeds configured maximum")
		}
		if res.ContentLength > 0 {
			if err := checkSpace(dir, res.ContentLength); err != nil {
				return err
			}
		}
		return atomicFile(dir, "assembled", func(f *os.File) error {
			var reader io.Reader = meteredReader{ctx, pacedReader{ctx, res.Body, e.limiter}, true}
			if e.opt.MaxBytes > 0 && e.opt.MaxBytes < 1<<63-1 {
				reader = io.LimitReader(reader, e.opt.MaxBytes+1)
			}
			n, err := io.Copy(f, reader)
			if e.opt.MaxBytes > 0 && n > e.opt.MaxBytes {
				return permanent("file exceeds configured maximum")
			}
			if err != nil {
				return err
			}
			if e.opt.ExactSize != nil && n != *e.opt.ExactSize {
				return permanent("file size does not match manifest")
			}
			if res.ContentLength >= 0 && n != res.ContentLength {
				return errors.New("stream length mismatch")
			}
			return nil
		})
	})
}
func (e *engine) download(ctx context.Context, raw, out string) (string, error) {
	return e.downloadAt(ctx, raw, out, out+".gcadm")
}
func (e *engine) downloadAt(ctx context.Context, raw, out, dir string) (string, error) {
	if e.opt.BudgetDir != "" {
		if e.opt.BudgetDir == out || withinRoot(e.opt.BudgetDir, out) || withinRoot(out, e.opt.BudgetDir) {
			return "", errors.New("budget directory overlaps output")
		}
		lease, err := reserveDisk(ctx, e.opt.BudgetDir, dir, e.opt.MaxBytes)
		if err != nil {
			return "", err
		}
		defer lease.Close()
	}

	if _, err := validateURL(raw, e.opt.AllowHTTP); err != nil {
		return "", err
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		return "", errors.New("output already exists or cannot be inspected")
	}
	lock, err := safeWork(dir)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	// Recheck after acquiring the per-output lock.
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		return "", errors.New("output already exists")
	}
	var id identity
	var final string
	err = retry(ctx, e.opt.Retries, func() error { var er error; id, final, er = e.probe(ctx, raw); return er })
	if err != nil {
		return "", err
	}
	if err = prepareWork(dir, id); err != nil {
		return "", err
	}
	if err = removePending(dir); err != nil {
		return "", err
	}
	if id.Size > 0 {
		if e.opt.ExactSize != nil && id.Size != *e.opt.ExactSize {
			return "", permanent("file size does not match manifest")
		}
		if e.opt.MaxBytes > 0 && id.Size > e.opt.MaxBytes {
			return "", permanent("file exceeds configured maximum")
		}
		setTotal(ctx, id.Size)
		// Conservative admission: include staging plus assembly, even on resume.
		if id.Size > 1<<62-1 {
			return "", permanent("file too large")
		}
		if err := checkSpace(dir, id.Size*2); err != nil {
			return "", err
		}
		err = e.parallel(ctx, raw, final, dir, id)
	} else {
		err = e.stream(ctx, raw, dir)
	}
	if err != nil {
		return "", err
	}
	return publishAssembled(ctx, dir, out, e.opt.Expected)
}
func publishAssembled(ctx context.Context, dir, out, expected string) (string, error) {
	p := filepath.Join(dir, "assembled")
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	f.Close()
	if err != nil {
		return "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if expected != "" && !strings.EqualFold(sum, expected) {
		return "", errors.New("SHA-256 mismatch; output not published")
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	moved, err := publishNoReplace(p, out)
	if err != nil {
		return "", fmt.Errorf("atomic no-overwrite publish failed: %w", err)
	}
	// A durable parent directory entry is required before discarding recovery data.
	parent, err := os.Open(filepath.Dir(out))
	if err == nil {
		err = parent.Sync()
		parent.Close()
	}
	if err != nil {
		return sum, errors.New("output published but directory sync failed; inspect output and retained state")
	}
	// A rename changes both source and destination directory entries.
	if moved {
		source, e := os.Open(dir)
		if e == nil {
			e = source.Sync()
			source.Close()
		}
		if e != nil {
			return sum, errors.New("output published but source directory sync failed; inspect output and retained state")
		}
	}
	if err = cleanupWork(dir); err != nil {
		return sum, errors.New("output published; recovery cleanup failed")
	}
	return sum, nil
}
