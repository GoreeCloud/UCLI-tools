//go:build linux && !android

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManagedStreamPublication(t *testing.T) {
	root := t.TempDir()
	dir, e := os.Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer dir.Close()
	data := []byte("synthetic verified stream")
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	ctx := context.Background()
	check := func() error { return nil }
	publish := func(stage, out string, b []byte, n int64, hash string) error {
		return managedPublish(ctx, dir, check, stage, out, bytes.NewReader(b), n, hash)
	}
	if e = publish("stage", "output", data, int64(len(data)), digest); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"stage", "output"} {
		b, e := os.ReadFile(filepath.Join(root, name))
		if e != nil || !bytes.Equal(b, data) {
			t.Fatal(name, e)
		}
		st, e := os.Stat(filepath.Join(root, name))
		if e != nil || st.Mode().Perm() != 0600 {
			t.Fatal(name, e)
		}
	}
	if e = publish("stage2", "output", data, int64(len(data)), digest); e == nil {
		t.Fatal("overwrite admitted")
	}
	if b, e := os.ReadFile(filepath.Join(root, "output")); e != nil || !bytes.Equal(b, data) {
		t.Fatal("existing output changed")
	}
	for _, c := range []struct {
		name string
		b    []byte
		n    int64
		hash string
	}{
		{"short", data[:2], int64(len(data)), digest},
		{"long", append(append([]byte{}, data...), 1), int64(len(data)), digest},
		{"wrong", data, int64(len(data)), strings.Repeat("0", 64)},
	} {
		if e = publish(c.name, c.name+"-out", c.b, c.n, c.hash); e == nil {
			t.Fatal("invalid stream accepted", c.name)
		}
		if _, e = os.Lstat(filepath.Join(root, c.name+"-out")); !os.IsNotExist(e) {
			t.Fatal("invalid stream published")
		}
	}
	if e = os.Symlink("output", filepath.Join(root, "alias")); e != nil {
		t.Fatal(e)
	}
	if e = publish("alias", "alias-out", data, int64(len(data)), digest); e == nil {
		t.Fatal("symlink stage admitted")
	}
	if e = publish("stage3", "alias", data, int64(len(data)), digest); e == nil {
		t.Fatal("symlink output replaced")
	}
	if e = publish("../escape", "escape-out", data, int64(len(data)), digest); e == nil {
		t.Fatal("traversal accepted")
	}
	if e = publish("huge", "huge-out", data, managedStreamMax+1, digest); e == nil {
		t.Fatal("oversize admitted")
	}
}

func TestManagedStreamRecheck(t *testing.T) {
	root := t.TempDir()
	dir, e := os.Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer dir.Close()
	data := []byte("fixture")
	s := sha256.Sum256(data)
	digest := hex.EncodeToString(s[:])
	calls := 0
	check := func() error {
		calls++
		if calls >= 2 {
			return errors.New("admission changed")
		}
		return nil
	}
	if e = managedPublish(context.Background(), dir, check, "stage", "output", bytes.NewReader(data), int64(len(data)), digest); e == nil {
		t.Fatal("changed admission published")
	}
	if _, e = os.Lstat(filepath.Join(root, "output")); !os.IsNotExist(e) {
		t.Fatal("unexpected output")
	}
	if b, e := os.ReadFile(filepath.Join(root, "stage")); e != nil || !bytes.Equal(b, data) {
		t.Fatal("stage not retained", e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e = managedPublish(ctx, dir, func() error { return nil }, "cancel-stage", "cancel-out", bytes.NewReader(data), int64(len(data)), digest); e == nil {
		t.Fatal("cancel admitted")
	}
	if _, e = os.Lstat(filepath.Join(root, "cancel-stage")); !os.IsNotExist(e) {
		t.Fatal("cancel created stage")
	}
}

func TestManagedStreamUncertainPublication(t *testing.T) {
	root := t.TempDir()
	dir, e := os.Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer dir.Close()
	data := []byte("synthetic uncertain publication")
	sum := sha256.Sum256(data)
	calls := 0
	check := func() error {
		calls++
		if calls >= 3 {
			return errors.New("post-publication admission changed")
		}
		return nil
	}
	e = managedPublish(context.Background(), dir, check, "stage", "output", bytes.NewReader(data), int64(len(data)), hex.EncodeToString(sum[:]))
	if e == nil || !strings.Contains(e.Error(), "output may exist") {
		t.Fatal("uncertainty not reported", e)
	}
	for _, n := range []string{"stage", "output"} {
		b, e := os.ReadFile(filepath.Join(root, n))
		if e != nil || !bytes.Equal(b, data) {
			t.Fatal("evidence not retained", n, e)
		}
	}
}
