package main

import (
	"bytes"
	"context"
	"errors"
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

func TestQueuePersistenceFailureBeforeTransfer(t *testing.T) {
	for _, failAt := range []int{1, 2} {
		dir := t.TempDir()
		q := queueData{Schema: 1, Next: 2, Items: []queueItem{{ID: 1, URL: "https://example.org/file", Output: filepath.Join(t.TempDir(), "out"), State: "pending"}}}
		saves, factories := 0, 0
		var out, logs bytes.Buffer
		save := func(dir string, q queueData) error {
			saves++
			if saves == failAt {
				return errors.New("fixture save failure")
			}
			return queueSave(dir, q)
		}
		factory := func(options) (*engine, error) { factories++; return nil, errors.New("unexpected factory call") }
		code := executeQueueWithSave(context.Background(), dir, &q, 1, 1, 0, false, &out, &logs, factory, save)
		if code != 1 || saves != failAt || factories != 0 || out.Len() != 0 || !strings.Contains(logs.String(), "Queue persistence failed") {
			t.Fatalf("code=%d saves=%d factories=%d out=%q logs=%q", code, saves, factories, out.String(), logs.String())
		}
		if q.Items[0].State != "pending" {
			t.Fatal("unadmitted state retained", q.Items[0].State)
		}
	}
}

func TestQueuePersistenceFailureAfterPublication(t *testing.T) {
	for _, afterWrite := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-write", true: "after-write"}[afterWrite], func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("payload")) }))
			defer server.Close()
			dir := t.TempDir()
			dest := filepath.Join(t.TempDir(), "out")
			q := queueData{Schema: 1, Next: 3, Items: []queueItem{
				{ID: 1, URL: server.URL + "/one", Output: dest, Priority: 9, State: "pending"},
				{ID: 2, URL: server.URL + "/two", Output: filepath.Join(filepath.Dir(dest), "other"), State: "pending"},
			}}
			saves := 0
			save := func(dir string, q queueData) error {
				saves++
				if saves == 3 {
					if afterWrite {
						if err := queueSave(dir, q); err != nil {
							return err
						}
					}
					return errors.New("fixture uncertain completion")
				}
				return queueSave(dir, q)
			}
			factory := func(o options) (*engine, error) {
				e, err := newEngine(o)
				if err == nil {
					e.client = server.Client()
				}
				return e, err
			}
			var out, logs bytes.Buffer
			code := executeQueueWithSave(context.Background(), dir, &q, 1, 1, 0, false, &out, &logs, factory, save)
			if code != 1 || saves != 3 || out.String() != "1\tpersistence-uncertain\n" || !strings.Contains(logs.String(), "Queue persistence failed") {
				t.Fatalf("code=%d saves=%d out=%q logs=%q", code, saves, out.String(), logs.String())
			}
			if got, err := os.ReadFile(dest); err != nil || string(got) != "payload" {
				t.Fatal("published file not preserved", err)
			}
			if _, err := os.Lstat(q.Items[1].Output); !os.IsNotExist(err) {
				t.Fatal("second job started")
			}
			saved, err := queueRead(dir)
			if err != nil {
				t.Fatal(err)
			}
			want := "running"
			if afterWrite {
				want = "complete"
			}
			if saved.Items[0].State != want || saved.Items[1].State != "pending" {
				t.Fatal("unexpected persisted state", saved.Items)
			}
		})
	}
}

func TestQueueConcurrentPersistenceFailureStopsFurtherSaves(t *testing.T) {
	var gateMu sync.Mutex
	seen := map[string]bool{}
	gate := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gateMu.Lock()
		seen[r.URL.Path] = true
		if len(seen) == 2 {
			select {
			case <-gate:
			default:
				close(gate)
			}
		}
		gateMu.Unlock()
		select {
		case <-gate:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte("payload"))
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dir := t.TempDir()
	dest := t.TempDir()
	q := queueData{Schema: 1, Next: 3, Items: []queueItem{
		{ID: 1, URL: server.URL + "/one", Output: filepath.Join(dest, "one"), State: "pending"},
		{ID: 2, URL: server.URL + "/two", Output: filepath.Join(dest, "two"), State: "pending"},
	}}
	saves := 0
	save := func(dir string, q queueData) error {
		saves++
		if saves == 4 {
			return errors.New("fixture uncertain completion")
		}
		return queueSave(dir, q)
	}
	factory := func(o options) (*engine, error) {
		e, err := newEngine(o)
		if err == nil {
			e.client = server.Client()
		}
		return e, err
	}
	var out bytes.Buffer
	code := executeQueueWithSave(ctx, dir, &q, 2, 1, 0, false, &out, io.Discard, factory, save)
	if code != 1 || saves != 4 || strings.Count(out.String(), "persistence-uncertain") != 2 || strings.Contains(out.String(), "complete") {
		t.Fatalf("code=%d saves=%d out=%q", code, saves, out.String())
	}
	saved, err := queueRead(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range saved.Items {
		if j.State != "running" {
			t.Fatal("uncertain state rewritten", j.State)
		}
	}
}
