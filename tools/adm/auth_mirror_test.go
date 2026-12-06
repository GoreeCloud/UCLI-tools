package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCredentialFileAndScope(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "credential.json")
	c := credential{URL: "https://example.org/file", Type: "bearer", Token: "synthetic-fixture-token"}
	b, _ := json.Marshal(c)
	if err := os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readCredential(p, c.URL)
	if err != nil || got.Token != c.Token {
		t.Fatal("valid credential rejected")
	}
	if _, err := readCredential(p, "https://example.org/other"); err == nil {
		t.Fatal("different target accepted")
	}
	if _, err := readCredential(p, "http://example.org/file"); err == nil {
		t.Fatal("HTTP accepted")
	}
	link := filepath.Join(d, "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readCredential(link, c.URL); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readCredential(p, c.URL); err == nil {
		t.Fatal("public file accepted")
	}
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	c.Token = "bad\r\nheader"
	b, _ = json.Marshal(c)
	os.WriteFile(p, b, 0600)
	if _, err := readCredential(p, c.URL); err == nil {
		t.Fatal("control characters accepted")
	}
}
func TestAuthenticatedHTTPS(t *testing.T) {
	for _, kind := range []string{"basic", "bearer"} {
		t.Run(kind, func(t *testing.T) {
			var hits atomic.Int32
			origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				ok := false
				if kind == "basic" {
					u, p, valid := r.BasicAuth()
					ok = valid && u == "fixture" && p == "example-password"
				}
				if kind == "bearer" {
					ok = r.Header.Get("Authorization") == "Bearer fixture-token"
				}
				if !ok {
					w.WriteHeader(401)
					return
				}
				w.Write([]byte("payload"))
			}))
			defer origin.Close()
			c := &credential{URL: origin.URL, Type: kind}
			if kind == "basic" {
				c.Username = "fixture"
				c.Password = "example-password"
			} else {
				c.Token = "fixture-token"
			}
			o := testOptions()
			o.AllowHTTP = false
			o.Credential = c
			o.Expected = digest("payload")
			o.MaxBytes = 1 << 20
			e, err := trustFixture(origin)(o)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "out")
			if sum, err := e.download(context.Background(), origin.URL, path); err != nil || sum != o.Expected {
				t.Fatal(sum, err)
			}
			b, _ := os.ReadFile(path)
			if string(b) != "payload" || hits.Load() < 2 {
				t.Fatal("auth transfer failed")
			}
			if _, err := e.request(context.Background(), origin.URL+"/different", "", ""); err == nil {
				t.Fatal("auth scope bypass")
			}
		})
	}
}
func TestAuthenticatedRedirectAndMissingBounds(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.Write([]byte("payload")) }))
	defer target.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, 302) }))
	defer origin.Close()
	o := testOptions()
	o.AllowHTTP = false
	o.Credential = &credential{URL: origin.URL, Type: "bearer", Token: "fixture-token"}
	if _, err := newEngine(o); err == nil {
		t.Fatal("missing checksum and size accepted")
	}
	o.Expected = digest("payload")
	o.MaxBytes = 1 << 20
	e, err := trustFixture(origin)(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.download(context.Background(), origin.URL, filepath.Join(t.TempDir(), "out")); err == nil {
		t.Fatal("redirect accepted")
	}
	if hits.Load() != 0 {
		t.Fatal("redirect target reached")
	}
}
func TestAuthenticatedSegmentMetadataDoesNotContainSecret(t *testing.T) {
	body := bytes.Repeat([]byte("A"), 2<<20)
	var fail atomic.Bool
	fail.Store(true)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-secret" {
			w.WriteHeader(401)
			return
		}
		rg := r.Header.Get("Range")
		switch rg {
		case "bytes=0-0":
			w.Header().Set("ETag", `"fixture"`)
			w.Header().Set("Content-Range", "bytes 0-0/2097152")
			w.WriteHeader(206)
			w.Write(body[:1])
		case "bytes=0-1048575":
			w.Header().Set("ETag", `"fixture"`)
			w.Header().Set("Content-Range", "bytes 0-1048575/2097152")
			w.WriteHeader(206)
			w.Write(body[:1<<20])
		case "bytes=1048576-2097151":
			if fail.Load() {
				w.WriteHeader(503)
				return
			}
			w.Header().Set("ETag", `"fixture"`)
			w.Header().Set("Content-Range", "bytes 1048576-2097151/2097152")
			w.WriteHeader(206)
			w.Write(body[1<<20:])
		default:
			w.WriteHeader(400)
		}
	}))
	defer origin.Close()
	o := testOptions()
	o.AllowHTTP = false
	o.Threads = 1
	o.Expected = digest(string(body))
	o.MaxBytes = 3 << 20
	o.Credential = &credential{URL: origin.URL, Type: "bearer", Token: "fixture-secret"}
	e, err := trustFixture(origin)(o)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "out")
	if _, err := e.download(context.Background(), origin.URL, path); err == nil {
		t.Fatal("interruption not observed")
	}
	b, err := os.ReadFile(filepath.Join(path+".gcadm", "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "fixture-secret") || strings.Contains(string(b), origin.URL) {
		t.Fatal("secret or raw URL persisted")
	}
	fail.Store(false)
	if _, err := e.download(context.Background(), origin.URL, path); err != nil {
		t.Fatal(err)
	}
}
func TestMirrorChecksumFailover(t *testing.T) {
	var a, b atomic.Int32
	first := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { a.Add(1); w.Write([]byte("wrong!!")) }))
	defer first.Close()
	second := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { b.Add(1); w.Write([]byte("payload")) }))
	defer second.Close()
	o := testOptions()
	o.AllowHTTP = false
	o.SameOrigin = true
	o.Expected = digest("payload")
	o.MaxBytes = 1 << 20
	e, err := newEngine(o)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(first.Certificate())
	roots.AddCert(second.Certificate())
	e.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
	out := filepath.Join(t.TempDir(), "out")
	sum, index, err := e.mirrors(context.Background(), []string{first.URL, second.URL}, out, nil)
	if err != nil || index != 2 || sum != o.Expected || a.Load() < 2 || b.Load() < 2 {
		t.Fatal(sum, index, err)
	}
	got, _ := os.ReadFile(out)
	if string(got) != "payload" {
		t.Fatal("incorrect output")
	}
	dir := out + ".gcmirrors"
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatal("failed mirror state not retained")
	}
	if _, _, err := e.mirrors(context.Background(), []string{first.URL, second.URL}, out, nil); err == nil {
		t.Fatal("existing output accepted")
	}
}
func TestMirrorScopeAndUnknownRecovery(t *testing.T) {
	for _, raws := range [][]string{{"https://example.org/a"}, {"https://example.org/a", "https://example.org/a"}, {"https://example.org/a?x=y", "https://example.org/b"}, {"http://example.org/a", "https://example.org/b"}} {
		if validateMirrors(raws) == nil {
			t.Fatal("invalid mirror list accepted")
		}
	}
	o := testOptions()
	o.AllowHTTP = false
	o.SameOrigin = true
	o.Expected = digest("payload")
	o.MaxBytes = 1 << 20
	e, _ := newEngine(o)
	out := filepath.Join(t.TempDir(), "out")
	dir := out + ".gcmirrors"
	os.Mkdir(dir, 0700)
	p := filepath.Join(dir, "keep.txt")
	os.WriteFile(p, []byte("keep"), 0600)
	if _, _, err := e.mirrors(context.Background(), []string{"https://example.org/a", "https://example.org/b"}, out, nil); err == nil {
		t.Fatal("unknown directory accepted")
	}
	b, _ := os.ReadFile(p)
	if string(b) != "keep" {
		t.Fatal("unrelated data altered")
	}
}
