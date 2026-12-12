package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQueueStrictJSONAdmission(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(t.TempDir(), "file")
	item := fmt.Sprintf(`{"id":1,"url":"https://example.org/file","output":%q,"priority":5,"state":"pending"}`, out)
	valid := fmt.Sprintf(`{"schema":1,"next":2,"items":[%s]}`, item)
	cases := map[string]string{
		"root duplicate":    strings.Replace(valid, `"schema":1`, `"schema":2,"schema":1`, 1),
		"case alias":        strings.Replace(valid, `"next":2`, `"NEXT":3,"next":2`, 1),
		"escaped alias":     strings.Replace(valid, `"next":2`, `"n\u0065xt":3,"next":2`, 1),
		"nested duplicate":  strings.Replace(valid, `"state":"pending"`, `"state":"complete","state":"pending"`, 1),
		"nested case alias": strings.Replace(valid, `"priority":5`, `"PRIORITY":9,"priority":5`, 1),
		"unknown":           strings.Replace(valid, `"schema":1`, `"schema":1,"other":1`, 1),
		"trailing":          valid + " {}",
		"null":              "null",
		"invalid UTF8":      strings.Replace(valid, "file", "fi"+string([]byte{0xff})+"le", 1),
		"oversize":          strings.Repeat(" ", queueMaxBytes+1),
	}
	path := filepath.Join(dir, "queue.json")
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := queueRead(dir); err == nil {
				t.Fatal("invalid queue accepted")
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != body {
				t.Fatal("invalid queue modified")
			}
		})
	}
	if err := os.WriteFile(path, []byte(valid), 0600); err != nil {
		t.Fatal(err)
	}
	q, err := queueRead(dir)
	if err != nil || len(q.Items) != 1 || q.Items[0].State != "pending" {
		t.Fatal(q, err)
	}
}

func TestQueueStrictFullCapacity(t *testing.T) {
	dir := t.TempDir()
	output := t.TempDir()
	q := queueData{Schema: 1, Next: 10001, Items: make([]queueItem, 10000)}
	for i := range q.Items {
		q.Items[i] = queueItem{ID: i + 1, URL: "https://example.org/file", Output: filepath.Join(output, fmt.Sprint(i)), Expected: strings.Repeat("a", 64), Priority: 5, State: "complete", SHA256: strings.Repeat("b", 64)}
	}
	if err := queueSave(dir, q); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "queue.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(b) <= 64<<10 {
		t.Fatal("fixture did not exceed RPC byte bound")
	}
	if err := validateJSONTree(b); err == nil {
		t.Fatal("RPC byte limit weakened")
	}
	got, err := queueRead(dir)
	if err != nil || len(got.Items) != len(q.Items) {
		t.Fatal("full queue rejected", err)
	}
	a, _ := json.Marshal(q)
	c, _ := json.Marshal(got)
	if string(a) != string(c) {
		t.Fatal("queue roundtrip mismatch")
	}
}

func TestQueueJSONTokenLimit(t *testing.T) {
	// A small file with too many JSON tokens must fail before typed decode.
	b := []byte("[" + strings.Repeat("0,", queueMaxTokens) + "0]")
	if err := validateJSONTreeLimits(b, queueMaxBytes, queueMaxTokens); err == nil {
		t.Fatal("token limit not enforced")
	}
}
