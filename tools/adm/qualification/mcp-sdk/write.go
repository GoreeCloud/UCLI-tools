package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Only private scratch data and a TLS server in the isolated network namespace.
func writeFixture() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("/tmp", "adm-sdk-write-")
	must(err)
	defer os.RemoveAll(dir)
	root := filepath.Join(dir, "downloads")
	must(os.Mkdir(root, 0700))
	state := filepath.Join(dir, "queue")
	payload := []byte("GoreeCloud disposable SDK transfer fixture\n")
	digest := sha256.Sum256(payload)
	expected := hex.EncodeToString(digest[:])
	var blocked, excluded, requests atomic.Int32
	first := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path == "/excluded" {
			excluded.Add(1)
			http.Error(w, "excluded", 403)
			return
		}
		if r.URL.Path == "/approved" && blocked.CompareAndSwap(0, 1) {
			close(first)
			<-r.Context().Done()
			return
		}
		w.Header().Set("ETag", `"fixture-v1"`)
		http.ServeContent(w, r, "fixture.bin", time.Time{}, bytes.NewReader(payload))
	}))
	defer srv.Close()
	cert := filepath.Join(dir, "fixture-root.pem")
	must(os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600))
	for _, name := range []string{"approved", "excluded", "bad-digest", "existing"} {
		want := expected
		if name == "bad-digest" {
			want = hex.EncodeToString(make([]byte, 32))
		}
		cmd := exec.CommandContext(ctx, "/work/gc-adm", "queue", "--state", state, "add", "--out", filepath.Join(root, name), "--sha256", want, srv.URL+"/"+name)
		out, err := cmd.CombinedOutput()
		if err != nil {
			panic(fmt.Sprintf("enrollment: %v %s", err, out))
		}
	}
	sentinel := []byte("existing output must survive")
	must(os.WriteFile(filepath.Join(root, "existing"), sentinel, 0600))
	cmd := exec.CommandContext(ctx, "/work/gc-adm", "mcp", "--state", state, "--root", root, "--allow-id", "1", "--allow-id", "3", "--allow-id", "4", "--allow-start", "--max-mib", "1", "--jobs", "1", "--threads", "2")
	cmd.Env = []string{"HOME=/home/test", "PATH=/usr/bin:/bin", "TMPDIR=/tmp", "SSL_CERT_FILE=" + cert}
	cli := mcp.NewClient(&mcp.Implementation{Name: "gcadm-write-fixture", Version: "1"}, &mcp.ClientOptions{Capabilities: &mcp.ClientCapabilities{}})
	sess, err := cli.Connect(ctx, &mcp.CommandTransport{Command: cmd, TerminateDuration: time.Second, MaxLineLength: 65536}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	must(err)
	defer sess.Close()
	check(sess.InitializeResult().ProtocolVersion == "2025-11-25", "legacy negotiation")
	tools, err := sess.ListTools(ctx, nil)
	must(err)
	check(len(tools.Tools) == 3, "expected three tools")
	call := func(name string, args map[string]any, denied bool) *mcp.CallToolResult {
		v, e := sess.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		must(e)
		check(v.IsError == denied, "unexpected result "+name)
		return v
	}
	rows := func() []struct {
		ID     int
		State  string
		SHA256 string
	} {
		v := call("adm_list", map[string]any{}, false)
		t, ok := v.Content[0].(*mcp.TextContent)
		check(ok, "expected text")
		var r []struct {
			ID     int
			State  string
			SHA256 string
		}
		must(json.Unmarshal([]byte(t.Text), &r))
		check(len(r) == 3, "scope")
		for _, j := range r {
			check(j.ID != 2, "excluded job disclosed")
		}
		return r
	}
	waitState := func(id int, want string) {
		until := time.Now().Add(8 * time.Second)
		for time.Now().Before(until) {
			for _, j := range rows() {
				if j.ID == id && j.State == want {
					return
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		panic("state did not settle: " + want)
	}
	call("adm_start", map[string]any{"id": 2}, true)
	call("adm_start", map[string]any{"id": 4}, true)
	call("adm_start", map[string]any{"id": 1, "url": "https://example.invalid/"}, true)
	check(requests.Load() == 0, "denial reached network")
	call("adm_start", map[string]any{"id": 1}, false)
	select {
	case <-first:
	case <-ctx.Done():
		panic("TLS request not observed")
	}
	call("adm_start", map[string]any{"id": 1}, true)
	call("adm_start", map[string]any{"id": 3}, true)
	call("adm_pause", map[string]any{"id": 1}, false)
	waitState(1, "paused")
	_, err = os.Stat(filepath.Join(root, "approved"))
	check(os.IsNotExist(err), "paused job published")
	call("adm_start", map[string]any{"id": 1}, false)
	waitState(1, "complete")
	got, err := os.ReadFile(filepath.Join(root, "approved"))
	must(err)
	check(bytes.Equal(got, payload), "payload mismatch")
	call("adm_start", map[string]any{"id": 3}, false)
	waitState(3, "failed")
	_, err = os.Stat(filepath.Join(root, "bad-digest"))
	check(os.IsNotExist(err), "bad digest published")
	call("adm_start", map[string]any{"id": 1}, true)
	must(sess.Close())
	got, err = os.ReadFile(filepath.Join(root, "existing"))
	must(err)
	check(bytes.Equal(got, sentinel), "existing file changed")
	check(excluded.Load() == 0, "excluded origin requested")
	data, err := os.ReadFile(filepath.Join(state, "queue.json"))
	must(err)
	var q struct {
		Items []struct {
			ID     int
			State  string
			SHA256 string
		}
	}
	must(json.Unmarshal(data, &q))
	check(len(q.Items) == 4, "queue length")
	check(q.Items[0].State == "complete" && q.Items[0].SHA256 == expected && q.Items[1].State == "pending" && q.Items[2].State == "failed" && q.Items[3].State == "pending", "durable states")
	fmt.Println("PASS legacy SDK write: deny-before-I/O, scope, concurrency, pause, resume, TLS integrity, bad digest refusal, no overwrite, durable state")
	fmt.Println("SDK_WRITE_INTEROP_PASS")
}
