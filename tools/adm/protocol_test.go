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
)

func fixtureMetalink(contents string) string {
	return `<metalink xmlns="urn:ietf:params:xml:ns:metalink"><file name="payload.bin">` + contents + `</file></metalink>`
}
func TestMetalinkPriorityAndApproval(t *testing.T) {
	sha := digest("payload")
	xml := fixtureMetalink(`<size>7</size><hash type="sha-256">` + sha + `</hash><url priority="3">https://second.example.org/file</url><url priority="1">https://first.example.org/file</url><url>ftp://example.org/file</url>`)
	p, err := parseMetalink(strings.NewReader(xml), "payload.bin")
	if err != nil || p.SHA256 != sha || p.Size == nil || *p.Size != 7 || len(p.URLs) != 2 || p.URLs[0] != "https://first.example.org/file" {
		t.Fatal(p, err)
	}
	if approvedOrigins(p.URLs, []string{"https://first.example.org"}) == nil {
		t.Fatal("unapproved origin accepted")
	}
	if err := approvedOrigins(p.URLs, []string{"https://first.example.org:443", "https://second.example.org"}); err != nil {
		t.Fatal(err)
	}
	if approvedOrigins(p.URLs, []string{"https://first.example.org/file", "https://second.example.org"}) == nil {
		t.Fatal("non-origin accepted")
	}
}
func TestMetalinkRejectsMalformed(t *testing.T) {
	sha := digest("payload")
	hash := `<hash type="sha-256">` + sha + `</hash>`
	u := `<url>https://example.org/file</url>`
	for _, raw := range []string{
		fixtureMetalink(u), fixtureMetalink(hash + hash + u + u), fixtureMetalink(hash + `<hash type="sha-256">` + digest("different") + `</hash>` + u),
		fixtureMetalink(hash + `<size>1</size><size>2</size>` + u), fixtureMetalink(hash + `<url priority="0">https://example.org/file</url>`),
		fixtureMetalink(hash + `<url>https://example.org/file?token=abc</url>`),
		`<!DOCTYPE metalink [<!ENTITY x SYSTEM "file:///etc/passwd">]>` + fixtureMetalink(hash+u),
		strings.Repeat(" ", xmlMax+1), fixtureMetalink(hash+u) + fixtureMetalink(hash+u),
		strings.Replace(fixtureMetalink(hash+u), metalinkNS, "urn:wrong", 1),
	} {
		if _, err := parseMetalink(strings.NewReader(raw), "payload.bin"); err == nil {
			t.Fatal("invalid manifest accepted")
		}
	}
	if _, err := parseMetalink(strings.NewReader(fixtureMetalink(hash+u)), "other"); err == nil {
		t.Fatal("missing selection accepted")
	}
}
func TestMetalinkOfflineInspectionAndConsent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "manifest.meta4")
	sha := digest("payload")
	raw := fixtureMetalink(`<hash type="sha-256">` + sha + `</hash><url>https://example.org/file</url>`)
	if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	var out, logs bytes.Buffer
	if n := runMetalink(context.Background(), []string{"inspect", "--manifest", p, "--file", "payload.bin"}, &out, &logs); n != 0 || !strings.Contains(out.String(), sha) {
		t.Fatal(n, logs.String())
	}
	dest := filepath.Join(t.TempDir(), "out")
	if n := runMetalink(context.Background(), []string{"get", "--manifest", p, "--file", "payload.bin", "--out", dest, "--sha256", sha, "--max-mib", "1"}, &out, &logs); n != 2 {
		t.Fatal("missing origin authorization", n)
	}
	if n := runMetalink(context.Background(), []string{"get", "--manifest", p, "--file", "payload.bin", "--out", dest, "--sha256", digest("wrong"), "--max-mib", "1", "--allow-origin", "https://example.org"}, &out, &logs); n != 2 {
		t.Fatal("wrong independently trusted hash accepted", n)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("output unexpectedly created")
	}
}
func TestManifestExactSizeEnforced(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("payload")) }))
	defer origin.Close()
	o := testOptions()
	o.AllowHTTP = false
	o.SameOrigin = true
	o.Expected = digest("payload")
	o.MaxBytes = 1 << 20
	size := int64(8)
	o.ExactSize = &size
	e, err := trustFixture(origin)(o)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "out")
	if _, err := e.download(context.Background(), origin.URL, out); err == nil {
		t.Fatal("wrong size published")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("output exists")
	}
	size = 7
	if _, err := e.download(context.Background(), origin.URL, out); err != nil {
		t.Fatal(err)
	}
}
func davResponseXML(href, props string) string {
	return `<D:response><D:href>` + href + `</D:href><D:propstat><D:prop>` + props + `</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`
}
func davXML(rs string) string {
	return `<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">` + rs + `</D:multistatus>`
}
func TestDAVReadOnlyAuthenticatedDiscovery(t *testing.T) {
	var hits atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != "PROPFIND" || r.Header.Get("Depth") != "1" || r.Header.Get("Authorization") != "Bearer fixture-token" {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(207)
		fmt.Fprint(w, davXML(davResponseXML("/files/", `<D:resourcetype><D:collection/></D:resourcetype>`)+davResponseXML("/files/file%20one.bin", `<D:resourcetype/><D:getcontentlength>7</D:getcontentlength><D:getetag>"fixture"</D:getetag>`)+davResponseXML("/files/sub/", `<D:resourcetype><D:collection/></D:resourcetype>`)))
	}))
	defer origin.Close()
	raw := origin.URL + "/files/"
	cred := &credential{URL: raw, Type: "bearer", Token: "fixture-token"}
	o := testOptions()
	o.AllowHTTP = false
	e, err := trustFixture(origin)(o)
	if err != nil {
		t.Fatal(err)
	}
	items, err := discoverDAV(context.Background(), e.client, raw, cred)
	if err != nil || hits.Load() != 1 || len(items) != 2 || items[0].Size == nil || *items[0].Size != 7 || items[0].Collection || !items[1].Collection {
		t.Fatal(items, err)
	}
	if items[0].URL != origin.URL+"/files/file%20one.bin" {
		t.Fatal(items)
	}
}
func TestDAVRejectsScopeEscapes(t *testing.T) {
	root, err := davRoot("https://example.org/files/")
	if err != nil {
		t.Fatal(err)
	}
	props := `<D:resourcetype/>`
	for _, href := range []string{"https://evil.example.org/files/a", "/files/sub/a", "/files/%2e%2e/a", "/files/%2Fetc", "/files/%252e%252e", "/files/../files/a", "/else/a", "//evil.example.org/files/a", "/files/a?token=x", "relative"} {
		if _, err := parseDAV(strings.NewReader(davXML(davResponseXML(href, props))), root); err == nil {
			t.Fatal("accepted unsafe href", href)
		}
	}
	if _, err := parseDAV(strings.NewReader(davXML(davResponseXML("/files/a", props)+davResponseXML("/files/a/", props))), root); err == nil {
		t.Fatal("duplicate resource accepted")
	}
}
func TestDAVRedirectRefusal(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(207) }))
	defer target.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL+"/files/", 307) }))
	defer origin.Close()
	o := testOptions()
	o.AllowHTTP = false
	e, err := trustFixture(origin)(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := discoverDAV(context.Background(), e.client, origin.URL+"/files/", nil); err == nil {
		t.Fatal("redirect accepted")
	}
	if hits.Load() != 0 {
		t.Fatal("redirect reached target")
	}
}
func TestBoundedXML(t *testing.T) {
	var doc metalinkDocument
	for _, s := range []string{strings.Repeat("<x>", 33) + strings.Repeat("</x>", 33), `<?evil x?><x/>`, `<x/>junk`, strings.Repeat("x", xmlMax+1)} {
		if boundedXML(strings.NewReader(s), &doc) == nil {
			t.Fatal("unsafe XML accepted")
		}
	}
}

func TestMetalinkManifestTransferFailover(t *testing.T) {
	var wrong, right atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/wrong":
			wrong.Add(1)
			w.Write([]byte("badfile"))
		case "/right":
			right.Add(1)
			w.Write([]byte("payload"))
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	sha := digest("payload")
	raw := fixtureMetalink(`<size>7</size><hash type="sha-256">` + sha + `</hash><url priority="2">` + server.URL + `/right</url><url priority="1">` + server.URL + `/wrong</url>`)
	p, err := parseMetalink(strings.NewReader(raw), "payload.bin")
	if err != nil {
		t.Fatal(err)
	}
	if err := approvedOrigins(p.URLs, []string{server.URL}); err != nil {
		t.Fatal(err)
	}
	o := testOptions()
	o.AllowHTTP = false
	o.SameOrigin = true
	o.Expected = sha
	o.MaxBytes = 1 << 20
	o.ExactSize = p.Size
	e, err := trustFixture(server)(o)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "out")
	sum, err := downloadMetalink(context.Background(), e, p, out)
	if err != nil || sum != sha || wrong.Load() < 2 || right.Load() < 2 {
		t.Fatal(sum, err)
	}
	b, err := os.ReadFile(out)
	if err != nil || string(b) != "payload" {
		t.Fatal("invalid file")
	}
}

func TestDAVAmbiguousPropertiesRefused(t *testing.T) {
	root, err := davRoot("https://example.org/files/")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"<D:status>HTTP/1.1 200 OK</D:status><D:status>HTTP/1.1 404 Missing</D:status><D:prop><D:resourcetype/></D:prop>",
		"<D:status>HTTP/1.1 200 OK</D:status><D:prop><D:resourcetype><D:collection/><D:collection/></D:resourcetype></D:prop>",
	} {
		xml := "<D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>/files/child</D:href><D:propstat>" + bad + "</D:propstat></D:response></D:multistatus>"
		if _, err := parseDAV(strings.NewReader(xml), root); err == nil {
			t.Fatal("ambiguous DAV properties accepted")
		}
	}
	if _, err := davRoot("https://example.org/%FF/"); err == nil {
		t.Fatal("invalid UTF8 DAV root accepted")
	}
}
