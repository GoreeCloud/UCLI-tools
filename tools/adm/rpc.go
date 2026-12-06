package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
)

type idFlags []int

func (i *idFlags) String() string { return fmt.Sprint([]int(*i)) }
func (i *idFlags) Set(v string) error {
	n, e := strconv.Atoi(v)
	if e != nil || n < 1 {
		return errors.New("positive job ID required")
	}
	*i = append(*i, n)
	return nil
}

type rpcRequest struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}
type rpcResponse struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func decodeStrict(b []byte, v any) error {
	if len(b) == 0 {
		b = []byte("{}")
	}
	if len(bytes.TrimSpace(b)) == 0 || bytes.TrimSpace(b)[0] != '{' {
		return errors.New("object required")
	}
	if err := validateJSONTree(b); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing input")
	}
	return nil
}

// MCP handshake-era request metadata is opaque and never a source of
// authorization. The progress token is syntax-checked; no notifications are
// emitted because these RPC calls return admission/status, not long transfers.
func validLegacyMeta(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return true
	}
	if len(raw) > 4096 {
		return false
	}
	var meta map[string]json.RawMessage
	if decodeStrict(raw, &meta) != nil {
		return false
	}
	if token, ok := meta["progressToken"]; ok && !validID(token) {
		return false
	}
	// Modern reserved metadata must not be silently interpreted as legacy.
	for key := range meta {
		if strings.HasPrefix(strings.ToLower(key), "io.modelcontextprotocol/") {
			return false
		}
	}
	return true
}

func validClientInfo(raw json.RawMessage) bool {
	if len(raw) == 0 || len(raw) > 4096 {
		return false
	}
	var info struct {
		Name        string          `json:"name"`
		Version     string          `json:"version"`
		Title       string          `json:"title,omitempty"`
		WebsiteURL  string          `json:"websiteUrl,omitempty"`
		Icons       json.RawMessage `json:"icons,omitempty"`
		Description string          `json:"description,omitempty"`
	}
	return decodeStrict(raw, &info) == nil && len(info.Name) > 0 && len(info.Name) <= 256 && len(info.Version) > 0 && len(info.Version) <= 128
}

func validCapabilities(raw json.RawMessage) bool {
	if len(raw) == 0 || len(raw) > 4096 {
		return false
	}
	var caps map[string]json.RawMessage
	return decodeStrict(raw, &caps) == nil
}

func validID(id json.RawMessage) bool {
	if len(id) == 0 {
		return false
	}
	var v any
	d := json.NewDecoder(bytes.NewReader(id))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return false
	}
	switch x := v.(type) {
	case string:
		return len(x) > 0 && len(x) <= 128
	case json.Number:
		_, err := x.Int64()
		return err == nil
	}
	return false
}
func toolList(write bool) []map[string]any {
	none := map[string]any{"type": "object", "additionalProperties": false}
	id := map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "integer", "minimum": 1}}, "required": []string{"id"}, "additionalProperties": false}
	tools := []map[string]any{{"name": "adm_list", "description": "List launch-authorized job IDs and redacted state.", "inputSchema": none, "annotations": map[string]bool{"readOnlyHint": true}}}
	if write {
		tools = append(tools,
			map[string]any{"name": "adm_start", "description": "Start or resume a pre-enrolled checksum-bound job explicitly approved at launch. Returns admission, not completion.", "inputSchema": id},
			map[string]any{"name": "adm_pause", "description": "Request cancellation of an active approved job; poll until settled.", "inputSchema": id})
	}
	return tools
}
func invoke(s *scopedSession, method string, args json.RawMessage) (any, error) {
	switch method {
	case "adm_list":
		if err := decodeStrict(args, &struct{}{}); err != nil {
			return nil, errors.New("invalid arguments")
		}
		return s.list(), nil
	case "adm_start", "adm_pause":
		var a struct {
			ID int `json:"id"`
		}
		if err := decodeStrict(args, &a); err != nil || a.ID < 1 {
			return nil, errors.New("invalid job ID")
		}
		if method == "adm_start" {
			return s.start(a.ID)
		}
		return s.pause(a.ID)
	default:
		return nil, errors.New("unknown or denied operation")
	}
}
func serveScoped(ctx context.Context, s *scopedSession, mcp bool, in io.Reader, out io.Writer) error {
	return serveScopedProfile(ctx, s, mcp, false, in, out)
}

func serveScopedProfile(ctx context.Context, s *scopedSession, mcp, modern bool, in io.Reader, out io.Writer) error {
	// Scanner is the sole input reader. The caller is a foreground process;
	// cancellation can stop dispatch even while the transport is blocked.
	type frame struct {
		line []byte
		err  error
	}
	frames := make(chan frame)
	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		defer close(frames)
		scanner := bufio.NewScanner(in)
		scanner.Buffer(make([]byte, 4096), 64<<10)
		for scanner.Scan() {
			f := frame{line: append([]byte(nil), scanner.Bytes()...)}
			select {
			case frames <- f:
			case <-scanCtx.Done():
				return
			}
		}
		if err := scanner.Err(); err != nil {
			select {
			case frames <- frame{err: err}:
			case <-scanCtx.Done():
			}
		}
	}()
	enc := json.NewEncoder(out)
	initialized, ready := false, !mcp
	respond := func(id json.RawMessage, result any, err *rpcError) error {
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		return enc.Encode(rpcResponse{Version: "2.0", ID: id, Result: result, Error: err})
	}
	failure := func(id json.RawMessage, code int, msg string) error {
		return respond(id, nil, &rpcError{Code: code, Message: msg})
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case f, ok := <-frames:
			if !ok {
				return nil
			}
			if f.err != nil {
				return errors.New("input exceeds limit or transport failed")
			}
			var r rpcRequest
			if err := decodeStrict(f.line, &r); err != nil || r.Version != "2.0" || r.Method == "" {
				if err := failure(nil, -32600, "invalid request"); err != nil {
					return err
				}
				continue
			}
			if len(r.ID) == 0 {
				if mcp && !modern && initialized && !ready && r.Method == "notifications/initialized" {
					var p struct {
						Meta json.RawMessage `json:"_meta,omitempty"`
					}
					if decodeStrict(r.Params, &p) == nil && validLegacyMeta(p.Meta) {
						ready = true
					}
				}
				// No notifications can start or cancel a transfer.
				continue
			}
			if !validID(r.ID) {
				if err := failure(nil, -32600, "invalid ID"); err != nil {
					return err
				}
				continue
			}
			if modern {
				result, re := modernDispatch(s, r)
				if err := respond(r.ID, result, re); err != nil {
					return err
				}
				continue
			}
			var result any
			var re *rpcError
			switch {
			case r.Method == "ping":
				var p struct {
					Meta json.RawMessage `json:"_meta,omitempty"`
				}
				if decodeStrict(r.Params, &p) != nil || (!mcp && len(p.Meta) > 0) || !validLegacyMeta(p.Meta) {
					re = &rpcError{Code: -32602, Message: "invalid ping parameters"}
				} else {
					result = map[string]any{}
				}
			case mcp && r.Method == "initialize" && !initialized:
				var p struct {
					Meta         json.RawMessage `json:"_meta,omitempty"`
					Protocol     string          `json:"protocolVersion"`
					Capabilities json.RawMessage `json:"capabilities"`
					ClientInfo   json.RawMessage `json:"clientInfo"`
				}
				if err := decodeStrict(r.Params, &p); err != nil || p.Protocol == "" || len(p.Protocol) > 64 || !validCapabilities(p.Capabilities) || !validClientInfo(p.ClientInfo) || !validLegacyMeta(p.Meta) {
					re = &rpcError{Code: -32602, Message: "invalid initialize parameters"}
				} else {
					proto := p.Protocol
					if proto != "2025-06-18" && proto != "2025-11-25" {
						proto = "2025-11-25"
					}
					result = map[string]any{"protocolVersion": proto, "capabilities": map[string]any{"tools": map[string]bool{"listChanged": false}}, "serverInfo": map[string]string{"name": "goreecloud-cli-adm", "version": version}}
					initialized = true
				}
			case !ready:
				re = &rpcError{Code: -32002, Message: "initialize first"}
			case mcp && r.Method == "tools/list":
				var p struct {
					Cursor string          `json:"cursor,omitempty"`
					Meta   json.RawMessage `json:"_meta,omitempty"`
				}
				if err := decodeStrict(r.Params, &p); err != nil || p.Cursor != "" || !validLegacyMeta(p.Meta) {
					re = &rpcError{Code: -32602, Message: "invalid cursor"}
				} else {
					result = map[string]any{"tools": toolList(s.writable)}
				}
			case mcp && r.Method == "tools/call":
				var p struct {
					Meta      json.RawMessage `json:"_meta,omitempty"`
					Name      string          `json:"name"`
					Arguments json.RawMessage `json:"arguments"`
				}
				if err := decodeStrict(r.Params, &p); err != nil || p.Name == "" || !validLegacyMeta(p.Meta) {
					re = &rpcError{Code: -32602, Message: "invalid tool call"}
					break
				}
				val, err := invoke(s, p.Name, p.Arguments)
				var content string
				if err != nil {
					content = err.Error()
				} else {
					b, _ := json.Marshal(val)
					content = string(b)
				}
				result = map[string]any{"content": []map[string]string{{"type": "text", "text": content}}, "isError": err != nil}
			case !mcp && (r.Method == "adm/list" || r.Method == "adm/start" || r.Method == "adm/pause"):
				name := map[string]string{"adm/list": "adm_list", "adm/start": "adm_start", "adm/pause": "adm_pause"}[r.Method]
				val, err := invoke(s, name, r.Params)
				if err != nil {
					re = &rpcError{Code: -32001, Message: err.Error()}
				} else {
					result = val
				}
			default:
				re = &rpcError{Code: -32601, Message: "method unavailable"}
			}
			if err := respond(r.ID, result, re); err != nil {
				return err
			}
		}
	}
}
func runScoped(ctx context.Context, args []string, mcp bool, in io.Reader, out, logs io.Writer) int {
	name := "api"
	if mcp {
		name = "mcp"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(logs)
	state := fs.String("state", "", "existing private queue directory")
	root := fs.String("root", "", "explicit existing destination root")
	modern := fs.Bool("modern-readonly", false, "opt in to restricted stateless MCP 2026-07-28 read-only profile")
	write := fs.Bool("allow-start", false, "permit starting and pausing explicitly approved checksum-bound jobs")
	jobs := fs.Int("jobs", 2, "maximum active jobs (1-8)")
	threads := fs.Int("threads", 4, "range workers per job (1-32)")
	budget := fs.String("budget-dir", "", "existing private shared disk budget directory")
	capMiB := fs.Int64("max-mib", 0, "explicit maximum per file; required for write access (1-65536)")
	var ids idFlags
	fs.Var(&ids, "allow-id", "pre-enrolled queue job ID; repeat for each approval")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if (*modern && (!mcp || *write)) || fs.NArg() != 0 || *state == "" || *root == "" || len(ids) == 0 || *capMiB < 0 || *capMiB > 65536 || (*write && *capMiB == 0) {
		fmt.Fprintln(logs, "Explicit state, root, IDs and write limit required")
		return 2
	}
	if *capMiB == 0 {
		*capMiB = 1
	}
	dir, err := filepath.Abs(*state)
	if err != nil {
		return 2
	}
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil || canonical != dir {
		fmt.Fprintln(logs, "Queue directory must exist and be canonical")
		return 2
	}
	rootPath, err := filepath.Abs(*root)
	if err != nil {
		return 2
	}
	lock, err := safeWork(dir)
	if err != nil {
		fmt.Fprintln(logs, "Queue unavailable or locked")
		return 1
	}
	defer lock.Close()
	q, err := queueRead(dir)
	if err != nil {
		fmt.Fprintln(logs, "Queue read failed")
		return 1
	}
	budgetPath := ""
	if *budget != "" {
		budgetPath, err = filepath.Abs(*budget)
		if err != nil {
			return 2
		}
	}
	if budgetPath != "" && (budgetPath == dir || withinRoot(dir, budgetPath) || withinRoot(budgetPath, dir)) {
		fmt.Fprintln(logs, "Budget directory overlaps queue state")
		return 2
	}
	factory := func(o options) (*engine, error) { o.BudgetDir = budgetPath; return newEngine(o) }
	s, err := newScoped(ctx, dir, rootPath, q, ids, *write, *jobs, *threads, *capMiB<<20, factory)
	if err != nil {
		fmt.Fprintln(logs, err)
		return 2
	}
	err = serveScopedProfile(ctx, s, mcp, *modern, in, out)
	closeErr := s.close()
	if closeErr != nil {
		fmt.Fprintln(logs, closeErr)
		return 1
	}
	if ctx.Err() != nil {
		return 130
	}
	if err != nil {
		fmt.Fprintln(logs, "Scoped transport ended with an error")
		return 1
	}
	return 0
}
