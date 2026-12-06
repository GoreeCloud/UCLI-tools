package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestStrictJSONDuplicateAndLimits(t *testing.T) {
	cases := []string{
		`{"method":"ping","method":"tools/list"}`,
		`{"method":"ping","METHOD":"tools/list"}`,
		`{"method":"ping","m\u0065thod":"tools/list"}`,
		`{"_meta":{"x":[{"id":1,"ID":2}]}}`,
		`{"k":1,"\u212a":2}`,
		`{"args":{"a":null,"a":null}}`,
		`{"a":1}{"b":2}`,
		`{"a":[1,]}`,
		"{\"a\":\"" + string([]byte{0xff}) + "\"}",
		`{"a":` + strings.Repeat("[", 33) + "0" + strings.Repeat("]", 33) + "}",
		`{"a":"` + strings.Repeat("x", 65536) + `"}`,
	}
	for i, b := range cases {
		var m map[string]json.RawMessage
		if decodeStrict([]byte(b), &m) == nil {
			t.Fatalf("accepted malformed JSON case %d", i)
		}
	}
	var m map[string]json.RawMessage
	if err := decodeStrict([]byte(`{"one":{"id":1},"two":{"id":2},"list":[null,true,"x",42]}`), &m); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyMetadataBoundedAndIgnored(t *testing.T) {
	s, _, _ := testScoped(t, "https://example.org/private/file", false, []int{1}, 1, newEngine)
	lines := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"},"_meta":{"progressToken":1}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized","params":{"_meta":{"progressToken":[]}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized","params":{"_meta":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":{"progressToken":"abc","actor":"fake-admin"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"adm_list","arguments":{},"_meta":{"progressToken":2,"secret":"fixture-private"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"adm_start","arguments":{"id":1},"_meta":{"authenticated":true}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/list","params":{"_meta":{"progressToken":[]}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/list","params":{"_meta":{"x":"` + strings.Repeat("a", 4096) + `"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/list","params":{"_meta":{"x":1,"x":2}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"ping","METHOD":"tools/list"}`,
		`{"jsonrpc":"2.0","id":11,"method":"ping","params":{"_meta":{"progressToken":1}}}`,
	}
	var out bytes.Buffer
	if err := serveScoped(context.Background(), s, true, strings.NewReader(strings.Join(lines, "\n")), &out); err != nil {
		t.Fatal(err)
	}
	responses := decodeResponses(t, out.String())
	if len(responses) != 11 || responses[0].Error != nil || responses[1].Error == nil || responses[1].Error.Code != -32002 {
		t.Fatal(out.String())
	}
	for _, i := range []int{2, 3, 4, 10} {
		if responses[i].Error != nil {
			t.Fatal(out.String())
		}
	}
	for _, i := range []int{5, 6, 7, 8, 9} {
		if responses[i].Error == nil {
			t.Fatal(out.String())
		}
	}
	if !strings.Contains(out.String(), "operation denied") || !strings.Contains(out.String(), "pending") || strings.Contains(out.String(), "fixture-private") || strings.Contains(out.String(), "fake-admin") || strings.Contains(out.String(), "example.org") {
		t.Fatal(out.String())
	}
	if s.list()[0].State != "pending" {
		t.Fatal("state changed")
	}
}

func decodeResponses(t *testing.T, output string) []rpcResponse {
	t.Helper()
	d := json.NewDecoder(strings.NewReader(output))
	var result []rpcResponse
	for {
		var r rpcResponse
		if err := d.Decode(&r); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		result = append(result, r)
	}
	return result
}

const modernMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"fixture","version":"1"}}`

func modernFrame(method, extra string, id string) string {
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"` + method + `","params":{` + modernMeta + extra + `}}`
}

func TestModernReadOnlyStatelessProfile(t *testing.T) {
	s, _, _ := testScoped(t, "https://example.org/private/file", false, []int{1}, 1, newEngine)
	lines := []string{
		modernFrame("tools/list", "", "1"), // no discovery or initialization prerequisite
		modernFrame("server/discover", "", "2"),
		modernFrame("tools/call", `,"name":"adm_list","arguments":{}`, "3"),
		modernFrame("tools/call", `,"name":"adm_start","arguments":{"id":1}`, "4"),
		modernFrame("tools/call", `,"name":"adm_list","arguments":{"id":2}`, "5"),
		`{"jsonrpc":"2.0","id":6,"method":"tools/list"}`, // no inherited metadata
		strings.Replace(modernFrame("tools/list", "", "7"), "2026-07-28", "1900-01-01", 1),
		modernFrame("initialize", "", "8"),
		modernFrame("tools/list", `,"cursor":"next"`, "9"),
		`{"jsonrpc":"2.0","method":"tools/call","params":{` + modernMeta + `,"name":"adm_start","arguments":{"id":1}}}`,
		modernFrame("ping", "", "10"),
		modernFrame("tools/call", `,"name":"adm_list","arguments":{},"name":"adm_start"`, "11"),
	}
	var out bytes.Buffer
	if err := serveScopedProfile(context.Background(), s, true, true, strings.NewReader(strings.Join(lines, "\n")), &out); err != nil {
		t.Fatal(err)
	}
	r := decodeResponses(t, out.String())
	if len(r) != 11 {
		t.Fatal(out.String())
	}
	for _, i := range []int{0, 1, 2, 3} {
		if r[i].Error != nil {
			t.Fatal(out.String())
		}
		v, ok := r[i].Result.(map[string]any)
		if !ok || v["resultType"] != "complete" || v["_meta"] == nil {
			t.Fatal(out.String())
		}
	}
	for _, i := range []int{4, 5, 6, 7, 8, 9, 10} {
		if r[i].Error == nil {
			t.Fatal(out.String())
		}
	}
	if r[6].Error.Code != -32022 || r[6].Error.Data == nil {
		t.Fatal(out.String())
	}
	if !strings.Contains(out.String(), "operation denied") || !strings.Contains(out.String(), "pending") || strings.Contains(out.String(), "example.org") || strings.Contains(out.String(), "adm_pause") || strings.Contains(out.String(), "adm_start") {
		t.Fatal(out.String())
	}
	if s.list()[0].State != "pending" {
		t.Fatal("state changed")
	}
}

func TestModernLaunchRefusesWrite(t *testing.T) {
	var out, logs bytes.Buffer
	if code := runScoped(context.Background(), []string{"--modern-readonly", "--allow-start", "--state", "unused", "--root", "unused", "--allow-id", "1", "--max-mib", "1"}, true, strings.NewReader(""), &out, &logs); code != 2 {
		t.Fatal(code)
	}
	if code := runScoped(context.Background(), []string{"--modern-readonly", "--state", "unused", "--root", "unused", "--allow-id", "1"}, false, strings.NewReader(""), &out, &logs); code != 2 {
		t.Fatal(code)
	}
}

func TestModernLogLevelAndRemovedPing(t *testing.T) {
	s, _, _ := testScoped(t, "https://example.org/private/file", false, []int{1}, 1, newEngine)
	req := func(id, method, level string) string {
		return strings.Replace(modernFrame(method, "", id), `"io.modelcontextprotocol/clientCapabilities":{}`, `"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/logLevel":`+level, 1)
	}
	frames := []string{
		req("1", "server/discover", `"warning"`),
		req("2", "tools/list", `"debug"`),
		req("3", "tools/list", `"verbose"`),
		req("4", "tools/list", `null`),
		req("5", "tools/list", `true`),
		req("6", "ping", `"info"`),
		req("7", "tools/list", `"emergency"`),
	}
	var out bytes.Buffer
	if err := serveScopedProfile(context.Background(), s, true, true, strings.NewReader(strings.Join(frames, "\n")), &out); err != nil {
		t.Fatal(err)
	}
	r := decodeResponses(t, out.String())
	if len(r) != 7 {
		t.Fatal(out.String())
	}
	for _, i := range []int{0, 1, 6} {
		if r[i].Error != nil {
			t.Fatal(out.String())
		}
	}
	for _, i := range []int{2, 3, 4} {
		if r[i].Error == nil || r[i].Error.Code != -32602 {
			t.Fatal(out.String())
		}
	}
	if r[5].Error == nil || r[5].Error.Code != -32601 {
		t.Fatal(out.String())
	}
	if strings.Contains(out.String(), "warning") || strings.Contains(out.String(), "debug") || strings.Contains(out.String(), "example.org") {
		t.Fatal("metadata leaked")
	}
}
