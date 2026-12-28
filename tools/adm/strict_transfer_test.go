package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestStrictTransferRedirectDenied(t *testing.T) {
	var hits atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			hits.Add(1)
			w.Write([]byte("payload"))
			return
		}
		http.Redirect(w, r, "/target", http.StatusFound)
	}))
	defer origin.Close()
	o := testOptions()
	o.AllowHTTP = false
	o.NoRedirect = true
	o.Expected = digest("payload")
	n := int64(7)
	o.ExactSize = &n
	o.MaxBytes = n
	e, err := trustFixture(origin)(o)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "out")
	if _, err = e.download(context.Background(), origin.URL, out); err == nil {
		t.Fatal("redirect followed")
	}
	if hits.Load() != 0 {
		t.Fatal("redirect target contacted")
	}
	if _, err = os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("unexpected output")
	}
}

func TestStrictGetInvalidOptions(t *testing.T) {
	for _, args := range [][]string{
		{"--strict-size", "0", "https://example.invalid/file"},
		{"--strict-size", "7", "--allow-http", "--sha256", digest("payload"), "--out", "out", "http://example.invalid/file"},
		{"--strict-size", "7", "--out", "out", "https://example.invalid/file"},
		{"--strict-size", "7", "--sha256", digest("payload"), "https://example.invalid/file"},
		{"--strict-size", "1048577", "--max-mib", "1", "--sha256", digest("payload"), "--out", "out", "https://example.invalid/file"},
	} {
		var out, logs bytes.Buffer
		if n := runGet(context.Background(), args, &out, &logs); n != 2 {
			t.Fatal(n, logs.String())
		}
	}
}

func TestStrictTransferResumesAuthenticatedSize(t *testing.T) {
	data := payload()
	var fail atomic.Bool
	fail.Store(true)
	var first atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a, b int
		if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &a, &b); err != nil || a < 0 || b < a || b >= len(data) {
			w.WriteHeader(416)
			return
		}
		if a == 0 && b > 0 {
			first.Add(1)
		}
		if fail.Load() && a >= 1<<20 {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("ETag", `"strict-v1"`)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", a, b, len(data)))
		w.WriteHeader(206)
		w.Write(data[a : b+1])
	}))
	defer origin.Close()
	o := testOptions()
	o.AllowHTTP = false
	o.NoRedirect = true
	o.Threads = 1
	o.Expected = digest(string(data))
	n := int64(len(data))
	o.ExactSize = &n
	o.MaxBytes = n
	e, err := trustFixture(origin)(o)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "out")
	if _, err = e.download(context.Background(), origin.URL, out); err == nil {
		t.Fatal("expected interruption")
	}
	if _, err = os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("partial output published")
	}
	if !validSegment(filepath.Join(out+".gcadm", "part-00000000"), 1<<20) {
		t.Fatal("verified segment missing")
	}
	fail.Store(false)
	if _, err = e.download(context.Background(), origin.URL, out); err != nil {
		t.Fatal(err)
	}
	if first.Load() != 1 {
		t.Fatal("verified segment downloaded twice")
	}
	got, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("wrong final payload")
	}
}
