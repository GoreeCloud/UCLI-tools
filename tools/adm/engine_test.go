package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testOptions() options {
	return options{Threads: 4, Retries: 0, Chunk: 1 << 20, AllowHTTP: true, Timeout: 10 * time.Second}
}
func payload() []byte { return bytes.Repeat([]byte("0123456789abcdef"), 300000) }
func makeRange(t *testing.T, data []byte, hook func(http.ResponseWriter, *http.Request, int, int) bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rg := r.Header.Get("Range")
		if rg == "" {
			w.Write(data)
			return
		}
		var a, b int
		if _, err := fmt.Sscanf(rg, "bytes=%d-%d", &a, &b); err != nil || a < 0 || b < a || b >= len(data) {
			w.WriteHeader(416)
			return
		}
		if hook != nil && hook(w, r, a, b) {
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", a, b, len(data)))
		w.WriteHeader(206)
		w.Write(data[a : b+1])
	}))
}
func TestParallelExactAndNoClobber(t *testing.T) {
	data := payload()
	var active, peak atomic.Int32
	s := makeRange(t, data, func(w http.ResponseWriter, r *http.Request, a, b int) bool {
		if b == 0 {
			return false
		}
		n := active.Add(1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		time.Sleep(60 * time.Millisecond)
		active.Add(-1)
		if r.Header.Get("If-Match") != `"v1"` {
			t.Error("missing validator")
		}
		return false
	})
	defer s.Close()
	e, _ := newEngine(testOptions())
	out := filepath.Join(t.TempDir(), "file")
	if _, err := e.download(context.Background(), s.URL, out); err != nil {
		t.Fatal(err)
	}
	if peak.Load() < 2 {
		t.Fatal("no concurrent ranges")
	}
	got, _ := os.ReadFile(out)
	if !bytes.Equal(got, data) {
		t.Fatal("wrong assembled bytes")
	}
	if _, err := e.download(context.Background(), s.URL, out); err == nil {
		t.Fatal("overwrote output")
	}
	if _, err := os.Stat(out + ".gcadm"); !os.IsNotExist(err) {
		t.Fatal("state remains")
	}
}
func TestRecoveryAndCorruption(t *testing.T) {
	data := payload()
	var fail atomic.Bool
	fail.Store(true)
	var hits atomic.Int32
	s := makeRange(t, data, func(w http.ResponseWriter, r *http.Request, a, b int) bool {
		if b > 0 && a == 0 {
			hits.Add(1)
		}
		if a >= 1<<20 && fail.Load() {
			w.WriteHeader(503)
			return true
		}
		return false
	})
	defer s.Close()
	o := testOptions()
	o.Threads = 1
	e, _ := newEngine(o)
	out := filepath.Join(t.TempDir(), "file")
	if _, err := e.download(context.Background(), s.URL, out); err == nil {
		t.Fatal("expected interrupted transfer")
	}
	part := filepath.Join(out+".gcadm", "part-00000000")
	if !validSegment(part, 1<<20) {
		t.Fatal("first segment not persisted")
	}
	fail.Store(false)
	// Corrupt an otherwise full-length segment and demand redownload.
	if err := os.WriteFile(part, bytes.Repeat([]byte("x"), 1<<20), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.download(context.Background(), s.URL, out); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 2 {
		t.Fatalf("corrupt segment reused, hits %d", hits.Load())
	}
	got, _ := os.ReadFile(out)
	if !bytes.Equal(got, data) {
		t.Fatal("recovery corruption")
	}
}
func TestResumeSkipsVerifiedSegment(t *testing.T) {
	data := payload()
	var fail atomic.Bool
	fail.Store(true)
	var hits atomic.Int32
	s := makeRange(t, data, func(w http.ResponseWriter, r *http.Request, a, b int) bool {
		if b > 0 && a == 0 {
			hits.Add(1)
		}
		if a >= 1<<20 && fail.Load() {
			w.WriteHeader(503)
			return true
		}
		return false
	})
	defer s.Close()
	o := testOptions()
	o.Threads = 1
	e, _ := newEngine(o)
	out := filepath.Join(t.TempDir(), "file")
	if _, err := e.download(context.Background(), s.URL, out); err == nil {
		t.Fatal("expected failure")
	}
	fail.Store(false)
	if _, err := e.download(context.Background(), s.URL, out); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatal("verified segment downloaded twice")
	}
}
func TestRangeChangeRejected(t *testing.T) {
	data := payload()
	s := makeRange(t, data, func(w http.ResponseWriter, r *http.Request, a, b int) bool {
		if b == 0 {
			return false
		}
		w.Header().Set("ETag", `"changed"`)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", a, b, len(data)))
		w.WriteHeader(206)
		w.Write(data[a : b+1])
		return true
	})
	defer s.Close()
	e, _ := newEngine(testOptions())
	out := filepath.Join(t.TempDir(), "file")
	if _, err := e.download(context.Background(), s.URL, out); err == nil {
		t.Fatal("accepted changed ETag")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("published unsafe file")
	}
}
func TestStreamAndChecksum(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("test")) }))
	defer s.Close()
	o := testOptions()
	o.Expected = digest("not test")
	e, _ := newEngine(o)
	out := filepath.Join(t.TempDir(), "file")
	if _, err := e.download(context.Background(), s.URL, out); err == nil {
		t.Fatal("accepted wrong checksum")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("published mismatched output")
	}
	o.Expected = digest("test")
	e, _ = newEngine(o)
	if _, err := e.download(context.Background(), s.URL, out); err != nil {
		t.Fatal(err)
	}
}
func TestHTTPSDefaultAndNames(t *testing.T) {
	for _, s := range []string{"http://example.org/file", "file:///etc/passwd", "https://u:p@example.org/file", "https://example.org/file#x"} {
		if _, err := validateURL(s, false); err == nil {
			t.Fatalf("allowed %s", s)
		}
	}
	if _, err := outputName("https://example.org/.gcadm", false); err == nil {
		t.Fatal("unsafe filename")
	}
	if n, err := outputName("https://example.org/sample%20file", false); err != nil || n != "sample file" {
		t.Fatal(n, err)
	}
}
func TestWorkDirectorySymlinkAndLock(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "work")
	if err := os.Symlink(d, p); err != nil {
		t.Fatal(err)
	}
	if fd, err := safeWork(p); err == nil {
		fd.Close()
		t.Fatal("symlink accepted")
	}
	q := filepath.Join(d, "lock")
	fd, err := safeWork(q)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	if fd2, err := safeWork(q); err == nil {
		fd2.Close()
		t.Fatal("second lock accepted")
	}
}
func TestCLIJSONBatch(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("test")) }))
	defer s.Close()
	var out, logs bytes.Buffer
	code := run(context.Background(), []string{"get", "--allow-http", "--json", "--dir", t.TempDir(), s.URL + "/a", s.URL + "/b"}, &out, &logs)
	if code != 0 || strings.Count(out.String(), `"status":"complete"`) != 2 {
		t.Fatal(code, out.String(), logs.String())
	}
}
func TestCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e, _ := newEngine(testOptions())
	out := filepath.Join(t.TempDir(), "file")
	if _, err := e.download(ctx, "http://127.0.0.1:1/x", out); err == nil {
		t.Fatal("cancellation ignored")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("published after cancellation")
	}
}
