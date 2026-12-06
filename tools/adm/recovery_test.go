package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestUnknownRecoveryFilesPreserved(t *testing.T) {
	for _, segmented := range []bool{false, true} {
		var s *httptest.Server
		if segmented {
			s = makeRange(t, payload(), nil)
		} else {
			s = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("payload")) }))
		}
		out := filepath.Join(t.TempDir(), "out")
		dir := out + ".gcadm"
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "important.txt")
		if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
			t.Fatal(err)
		}
		e, _ := newEngine(testOptions())
		if _, err := e.download(context.Background(), s.URL, out); err == nil {
			t.Fatal("unrecognized directory accepted")
		}
		b, err := os.ReadFile(path)
		if err != nil || string(b) != "keep" {
			t.Fatal("unrelated content removed")
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatal("unexpected output")
		}
		s.Close()
	}
}
func TestLegacySegmentRecovery(t *testing.T) {
	data := payload()
	s := makeRange(t, data, nil)
	defer s.Close()
	e, _ := newEngine(testOptions())
	id, _, err := e.probe(context.Background(), s.URL)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "out")
	dir := out + ".gcadm"
	os.Mkdir(dir, 0700)
	b, _ := json.Marshal(id)
	if err := os.WriteFile(filepath.Join(dir, "identity.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.download(context.Background(), s.URL, out); err != nil {
		t.Fatal(err)
	}
}
func TestAutoChunk(t *testing.T) {
	for _, x := range []struct{ size, want int64 }{{1, 1 << 20}, {32 << 20, 1 << 20}, {33 << 20, 2 << 20}, {1 << 40, 256 << 20}} {
		if got := chooseChunk(x.size); got != x.want {
			t.Fatal(x, got)
		}
	}
	s := makeRange(t, payload(), nil)
	defer s.Close()
	o := testOptions()
	o.AutoChunk = true
	o.Chunk = 8 << 20
	e, _ := newEngine(o)
	id, _, err := e.probe(context.Background(), s.URL)
	if err != nil || id.Chunk != 1<<20 {
		t.Fatal(id, err)
	}
}
