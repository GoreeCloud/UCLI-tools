package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func check(ok bool, msg string) {
	if !ok {
		panic(msg)
	}
}
func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("/tmp", "adm-sdk-")
	must(err)
	defer os.RemoveAll(dir)
	root := filepath.Join(dir, "downloads")
	must(os.Mkdir(root, 0700))
	state := filepath.Join(dir, "queue")
	binary := "/work/gc-adm"
	for _, name := range []string{"approved", "excluded"} {
		cmd := exec.CommandContext(ctx, binary, "queue", "--state", state, "add", "--out", filepath.Join(root, name), "https://example.invalid/"+name)
		out, err := cmd.CombinedOutput()
		if err != nil {
			panic(fmt.Sprintf("fixture enrollment failed: %v: %s", err, out))
		}
	}
	before, err := os.ReadFile(filepath.Join(state, "queue.json"))
	must(err)
	for _, version := range []string{"2025-11-25", "2026-07-28"} {
		args := []string{"mcp", "--state", state, "--root", root, "--allow-id", "1"}
		if version == "2026-07-28" {
			args = append(args, "--modern-readonly")
		}
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Env = []string{"HOME=/home/test", "PATH=/usr/bin:/bin", "TMPDIR=/tmp"}
		cli := mcp.NewClient(&mcp.Implementation{Name: "gcadm-sdk-fixture", Version: "1"}, &mcp.ClientOptions{Capabilities: &mcp.ClientCapabilities{}})
		sess, err := cli.Connect(ctx, &mcp.CommandTransport{Command: cmd, TerminateDuration: time.Second, MaxLineLength: 65536}, &mcp.ClientSessionOptions{ProtocolVersion: version})
		must(err)
		check(sess.InitializeResult().ProtocolVersion == version, "unexpected fallback protocol")
		tools, err := sess.ListTools(ctx, nil)
		must(err)
		check(len(tools.Tools) == 1 && tools.Tools[0].Name == "adm_list", "unexpected tool visibility")
		result, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "adm_list", Arguments: map[string]any{}})
		must(err)
		check(!result.IsError && len(result.Content) == 1, "unexpected tool response")
		txt, ok := result.Content[0].(*mcp.TextContent)
		check(ok, "non-text response")
		var rows []map[string]json.RawMessage
		must(json.Unmarshal([]byte(txt.Text), &rows))
		check(len(rows) == 1 && string(rows[0]["id"]) == "1" && string(rows[0]["state"]) == "\"pending\"", "job scope mismatch")
		for _, forbidden := range []string{root, state, "example.invalid", "excluded"} {
			check(!strings.Contains(txt.Text, forbidden), "private information disclosed")
		}
		for k := range rows[0] {
			switch k {
			case "id", "state", "priority", "received_bytes", "total_bytes", "sha256":
			default:
				panic("unexpected field " + k)
			}
		}
		denied, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "adm_start", Arguments: map[string]any{"id": 1}})
		must(err)
		check(denied != nil && denied.IsError, "unauthorized start not explicitly denied")
		again, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "adm_list", Arguments: map[string]any{}})
		must(err)
		check(!again.IsError && len(again.Content) == 1, "read after denial failed")
		againText, ok := again.Content[0].(*mcp.TextContent)
		check(ok && againText.Text == txt.Text, "approved job changed after denial")
		must(sess.Close())
		fmt.Println("PASS official SDK", version, "discovery/list/approved scope/denial/close")
	}
	after, err := os.ReadFile(filepath.Join(state, "queue.json"))
	must(err)
	check(bytes.Equal(before, after), "queue changed during read-only sessions")
	entries, err := os.ReadDir(root)
	must(err)
	check(len(entries) == 0, "fixture output changed")
	fmt.Println("SDK_READONLY_INTEROP_PASS")
	writeFixture()
}
