package main

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestAtomicPublishNoClobber(t *testing.T) {
	d := t.TempDir()
	src := filepath.Join(d, "source")
	dst := filepath.Join(d, "dest")
	if err := os.WriteFile(src, []byte("candidate"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := publishNoReplace(src, dst); !errors.Is(err, os.ErrExist) {
		t.Fatal("expected atomic collision", err)
	}
	for p, want := range map[string]string{src: "candidate", dst: "existing"} {
		got, err := os.ReadFile(p)
		if err != nil || string(got) != want {
			t.Fatal("file changed", err)
		}
	}
}
func TestAtomicPublishConcurrentRace(t *testing.T) {
	d := t.TempDir()
	dst := filepath.Join(d, "dest")
	paths := []string{filepath.Join(d, "a"), filepath.Join(d, "b")}
	for i, p := range paths {
		if err := os.WriteFile(p, []byte{byte('a' + i)}, 0600); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	start := make(chan struct{})
	for _, p := range paths {
		wg.Add(1)
		go func(p string) { defer wg.Done(); <-start; _, err := publishNoReplace(p, dst); results <- err }(p)
	}
	close(start)
	wg.Wait()
	close(results)
	successes, collisions := 0, 0
	for err := range results {
		if err == nil {
			successes++
		} else if errors.Is(err, os.ErrExist) {
			collisions++
		} else {
			t.Fatal(err)
		}
	}
	if successes != 1 || collisions != 1 {
		t.Fatal(successes, collisions)
	}
	b, err := os.ReadFile(dst)
	if err != nil || len(b) != 1 || (b[0] != 'a' && b[0] != 'b') {
		t.Fatal("invalid destination", err)
	}
}
