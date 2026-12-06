package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testScoped(t *testing.T, raw string, write bool, ids []int, limit int, factory func(options) (*engine, error)) (*scopedSession, string, string) {
	t.Helper()
	d := t.TempDir()
	root := filepath.Join(d, "downloads")
	dir := filepath.Join(d, "queue")
	for _, p := range []string{root, dir} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	q := queueData{Schema: 1, Next: 3, Items: []queueItem{
		{ID: 1, URL: raw, Output: filepath.Join(root, "a"), Expected: digest("payload"), State: "pending"},
		{ID: 2, URL: raw, Output: filepath.Join(root, "b"), Expected: digest("payload"), State: "pending"},
	}}
	if err := queueSave(dir, q); err != nil {
		t.Fatal(err)
	}
	s, err := newScoped(context.Background(), dir, root, q, ids, write, limit, 1, 1<<20, factory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.close(); err != nil {
			t.Error(err)
		}
	})
	return s, dir, root
}
func awaitState(t *testing.T, s *scopedSession, id int, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, v := range s.list() {
			if v.ID == id && v.State == want {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("job %d did not reach %s: %+v", id, want, s.list())
}
func trustFixture(server *httptest.Server) func(options) (*engine, error) {
	return func(o options) (*engine, error) {
		e, err := newEngine(o)
		if err != nil {
			return nil, err
		}
		roots := x509.NewCertPool()
		roots.AddCert(server.Certificate())
		e.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
		return e, nil
	}
}
func TestScopedPauseResumeAndAllowlist(t *testing.T) {
	var blocking atomic.Bool
	blocking.Store(true)
	entered := make(chan struct{}, 1)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") == "" && blocking.Load() {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-r.Context().Done()
			return
		}
		w.Write([]byte("payload"))
	}))
	defer origin.Close()
	s, dir, root := testScoped(t, origin.URL, true, []int{1}, 1, trustFixture(origin))
	if len(s.list()) != 1 {
		t.Fatal("list leaked nonallowed job")
	}
	if _, err := s.start(2); err == nil {
		t.Fatal("unapproved job started")
	}
	if v, err := s.start(1); err != nil || v.State != "running" {
		t.Fatal(v, err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("job did not start")
	}
	if _, err := s.start(1); err == nil {
		t.Fatal("duplicate active start")
	}
	if v, err := s.pause(1); err != nil || v.State != "stopping" {
		t.Fatal(v, err)
	}
	awaitState(t, s, 1, "paused")
	q, err := queueRead(dir)
	if err != nil || q.Items[0].State != "paused" {
		t.Fatal(q, err)
	}
	blocking.Store(false)
	if _, err := s.start(1); err != nil {
		t.Fatal(err)
	}
	awaitState(t, s, 1, "complete")
	b, err := os.ReadFile(filepath.Join(root, "a"))
	if err != nil || string(b) != "payload" {
		t.Fatal("bad output", err)
	}
	q, err = queueRead(dir)
	if err != nil || q.Items[0].SHA256 != digest("payload") || q.Items[1].State != "pending" {
		t.Fatal(q, err)
	}
}
func TestScopedReadOnlyAndProtocol(t *testing.T) {
	s, _, _ := testScoped(t, "https://example.org/private/path", false, []int{1}, 1, newEngine)
	in := strings.NewReader(strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"adm_list","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"adm_start","arguments":{"id":1}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"adm_list","arguments":{"path":"/etc/passwd"}}}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"adm_start","arguments":{"id":1}}}`,
	}, "\n"))
	var out bytes.Buffer
	if err := serveScoped(context.Background(), s, true, in, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatal(out.String())
	}
	for _, line := range lines {
		if !json.Valid([]byte(line)) {
			t.Fatal("invalid JSON")
		}
	}
	if !strings.Contains(lines[0], "initialize first") || !strings.Contains(lines[1], "2025-06-18") || strings.Contains(lines[2], "adm_start") || !strings.Contains(lines[3], "pending") || !strings.Contains(lines[4], "operation denied") || !strings.Contains(lines[5], "invalid arguments") {
		t.Fatal(out.String())
	}
	if strings.Contains(out.String(), "example.org") || strings.Contains(out.String(), "/etc/passwd") {
		t.Fatal("private input disclosed")
	}
	if s.list()[0].State != "pending" {
		t.Fatal("read-only mutation")
	}
}
func TestScopedAPI(t *testing.T) {
	s, _, _ := testScoped(t, "https://example.org/file", false, []int{2}, 1, newEngine)
	var out bytes.Buffer
	in := strings.NewReader(`{"jsonrpc":"2.0","id":"a","method":"adm/list","params":{}}
{"jsonrpc":"2.0","id":"b","method":"adm/start","params":{"id":2}}
{"jsonrpc":"2.0","id":"c","method":"adm/list","params":{"url":"https://example.org/x"}}`)
	if err := serveScoped(context.Background(), s, false, in, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"id":2`) || strings.Contains(out.String(), `"id":1`) || !strings.Contains(out.String(), "operation denied") || !strings.Contains(out.String(), "invalid arguments") {
		t.Fatal(out.String())
	}
}
func TestScopedOriginRedirectDenied(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.Write([]byte("payload")) }))
	defer target.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
	defer origin.Close()
	s, _, _ := testScoped(t, origin.URL, true, []int{1}, 1, trustFixture(origin))
	if _, err := s.start(1); err != nil {
		t.Fatal(err)
	}
	awaitState(t, s, 1, "failed")
	if hits.Load() != 0 {
		t.Fatal("cross-origin redirect reached target")
	}
}
func TestScopedScopeAndChecksumRequirements(t *testing.T) {
	d := t.TempDir()
	root := filepath.Join(d, "root")
	os.Mkdir(root, 0700)
	q := queueData{Schema: 1, Next: 2, Items: []queueItem{{ID: 1, URL: "https://example.org/f", Output: filepath.Join(d, "outside"), State: "pending"}}}
	if s, err := newScoped(context.Background(), d, root, q, []int{1}, true, 1, 1, 1<<20, newEngine); err == nil {
		s.close()
		t.Fatal("outside root accepted")
	}
	q.Items[0].Output = filepath.Join(root, "f")
	if s, err := newScoped(context.Background(), d, root, q, []int{1}, true, 1, 1, 1<<20, newEngine); err == nil {
		s.close()
		t.Fatal("unverified download allowed")
	}
}
func TestScopedShutdownAndConcurrentReservation(t *testing.T) {
	entered := make(chan struct{}, 2)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") == "" {
			entered <- struct{}{}
			<-r.Context().Done()
			return
		}
		w.Write([]byte("payload"))
	}))
	defer origin.Close()
	s, dir, _ := testScoped(t, origin.URL, true, []int{1, 2}, 2, trustFixture(origin))
	for _, i := range []int{1, 2} {
		if _, err := s.start(i); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("parallel job not started")
		}
	}
	s.mu.Lock()
	var total int64
	for _, n := range s.reserved {
		total += n
	}
	s.mu.Unlock()
	if total != 6<<20 {
		t.Fatal("incorrect session reservation", total)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	q, err := queueRead(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range q.Items {
		if j.State != "paused" {
			t.Fatal(q.Items)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.active) != 0 {
		t.Fatal("active jobs survived close")
	}
	for _, n := range s.reserved {
		if n != 0 {
			t.Fatal("reservation not released")
		}
	}
}
func TestScopedOversizeFrame(t *testing.T) {
	s, _, _ := testScoped(t, "https://example.org/file", false, []int{1}, 1, newEngine)
	if err := serveScoped(context.Background(), s, false, strings.NewReader(strings.Repeat("x", 70<<10)), io.Discard); err == nil {
		t.Fatal("oversize frame accepted")
	}
}
