package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestQueueCommandsAndPrivacy(t *testing.T) {
	d := t.TempDir()
	q := filepath.Join(d, "queue")
	out := filepath.Join(d, "file")
	var b, logs bytes.Buffer
	cmd := func(args ...string) int {
		return run(context.Background(), append([]string{"queue", "--state", q}, args...), &b, &logs)
	}
	if cmd("add", "--out", out, "https://example.org/file?token=x") == 0 {
		t.Fatal("query persisted")
	}
	if cmd("add", "--out", filepath.Join(q, "secret"), "https://example.org/file") == 0 {
		t.Fatal("queue output allowed within state")
	}
	if cmd("add", "--out", out, "--priority", "9", "https://example.org/private/file") != 0 {
		t.Fatal(logs.String())
	}
	if cmd("add", "--out", out, "https://example.org/file") == 0 {
		t.Fatal("duplicate output accepted")
	}
	if cmd("pause", "1") != 0 || cmd("list") != 0 {
		t.Fatal(logs.String())
	}
	if !strings.Contains(b.String(), "paused") || strings.Contains(b.String(), "example.org") || strings.Contains(b.String(), out) {
		t.Fatal("wrong or sensitive list", b.String())
	}
	if cmd("resume", "1") != 0 {
		t.Fatal(logs.String())
	}
	st, err := os.Stat(filepath.Join(q, "queue.json"))
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("unsafe permissions")
	}
	if cmd("remove", "1") != 0 {
		t.Fatal(logs.String())
	}
	v, err := queueRead(q)
	if err != nil || len(v.Items) != 0 || v.Next != 2 {
		t.Fatal(v, err)
	}
}
func TestQueuePriorityAndRecovery(t *testing.T) {
	var mu sync.Mutex
	var order []string
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.Header.Get("Range") == "" {
			order = append(order, r.URL.Path)
		}
		mu.Unlock()
		w.Write([]byte("payload"))
	}))
	defer s.Close()
	d := t.TempDir()
	dir := filepath.Join(d, "q")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	q := queueData{Schema: 1, Next: 5, Items: []queueItem{
		{ID: 1, URL: s.URL + "/low", Output: filepath.Join(d, "low"), Priority: 1, State: "pending"},
		{ID: 2, URL: s.URL + "/high", Output: filepath.Join(d, "high"), Priority: 9, State: "running"},
		{ID: 3, URL: s.URL + "/uncertain", Output: filepath.Join(d, "existing"), Priority: 9, State: "running"},
		{ID: 4, URL: s.URL + "/paused", Output: filepath.Join(d, "paused"), Priority: 9, State: "paused"},
	}}
	if err := os.WriteFile(q.Items[2].Output, []byte("do not overwrite"), 0600); err != nil {
		t.Fatal(err)
	}
	factory := func(o options) (*engine, error) {
		e, err := newEngine(o)
		if err == nil {
			e.client = s.Client()
		}
		return e, err
	}
	code := executeQueue(context.Background(), dir, &q, 1, 2, 0, false, io.Discard, io.Discard, factory)
	if code != 1 {
		t.Fatal("uncertain state should remain visible", code)
	}
	if len(order) != 2 || order[0] != "/high" || order[1] != "/low" {
		t.Fatal(order)
	}
	saved, err := queueRead(dir)
	if err != nil {
		t.Fatal(err)
	}
	states := []string{"complete", "complete", "uncertain", "paused"}
	for i, want := range states {
		if saved.Items[i].State != want {
			t.Fatal(saved.Items)
		}
	}
	b, _ := os.ReadFile(q.Items[2].Output)
	if string(b) != "do not overwrite" {
		t.Fatal("clobbered output")
	}
}
func TestQueueCancellation(t *testing.T) {
	d := t.TempDir()
	dir := filepath.Join(d, "q")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	q := queueData{Schema: 1, Next: 2, Items: []queueItem{{ID: 1, URL: "https://example.org/file", Output: filepath.Join(d, "out"), State: "pending"}}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := executeQueue(ctx, dir, &q, 1, 1, 0, false, io.Discard, io.Discard, newEngine); code != 130 {
		t.Fatal(code)
	}
	saved, err := queueRead(dir)
	if err != nil || saved.Items[0].State != "pending" {
		t.Fatal(saved, err)
	}
}
func TestMaxBytesKnownAndChunked(t *testing.T) {
	for _, chunked := range []bool{false, true} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if chunked {
				w.(http.Flusher).Flush()
			}
			w.Write(bytes.Repeat([]byte("x"), 2048))
		}))
		o := testOptions()
		o.MaxBytes = 1024
		e, _ := newEngine(o)
		out := filepath.Join(t.TempDir(), "file")
		if _, err := e.download(context.Background(), s.URL, out); err == nil {
			t.Fatal("size cap ignored")
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatal("published oversize file")
		}
		s.Close()
	}
}
func TestRetryClassification(t *testing.T) {
	for _, x := range []struct{ status, want int }{{404, 1}, {403, 1}, {412, 1}, {429, 2}, {503, 2}} {
		n := 0
		err := retry(context.Background(), 1, func() error { n++; return statusError(x.status) })
		if err == nil || n != x.want {
			t.Fatal(x, n, err)
		}
	}
}
func TestProgressAndSpace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var b bytes.Buffer
	var mu sync.Mutex
	ctx, finish := observe(ctx, true, 7, &b, &mu)
	setTotal(ctx, 1024)
	r := meteredReader{ctx, strings.NewReader(strings.Repeat("x", 512)), true}
	io.Copy(io.Discard, r)
	finish()
	if !strings.Contains(b.String(), "50.0%") || !strings.Contains(b.String(), "512/1024") {
		t.Fatal(b.String())
	}
	if err := checkSpace(t.TempDir(), 1<<62); err == nil {
		t.Fatal("disk check accepted impossible request")
	}
}
func TestConcurrentQueueJobs(t *testing.T) {
	var mu sync.Mutex
	active, peak := 0, 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") == "" {
			mu.Lock()
			active++
			peak = max(active, peak)
			mu.Unlock()
			time.Sleep(100 * time.Millisecond)
			mu.Lock()
			active--
			mu.Unlock()
		}
		w.Write([]byte("ok"))
	}))
	defer s.Close()
	d := t.TempDir()
	dir := filepath.Join(d, "q")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	q := queueData{Schema: 1, Next: 3, Items: []queueItem{{ID: 1, URL: s.URL + "/a", Output: filepath.Join(d, "a"), State: "pending"}, {ID: 2, URL: s.URL + "/b", Output: filepath.Join(d, "b"), State: "pending"}}}
	factory := func(o options) (*engine, error) {
		e, err := newEngine(o)
		if err == nil {
			e.client = s.Client()
		}
		return e, err
	}
	if code := executeQueue(context.Background(), dir, &q, 2, 1, 0, false, io.Discard, io.Discard, factory); code != 0 {
		t.Fatal(code)
	}
	if peak < 2 {
		t.Fatal("no concurrent downloads")
	}
}
