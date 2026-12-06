package main

import (
	"encoding/json"
	"strings"
)

const modernMCPVersion = "2026-07-28"

// This profile is deliberately owner-local and read-only. Per-request
// client metadata is not identity, consent, job scope, or authorization.
func modernDispatch(s *scopedSession, r rpcRequest) (any, *rpcError) {
	bad := func() (any, *rpcError) {
		return nil, &rpcError{Code: -32602, Message: "invalid modern request parameters"}
	}
	if s.writable {
		return nil, &rpcError{Code: -32603, Message: "modern profile requires read-only scope"}
	}
	if r.Method == "initialize" {
		return nil, &rpcError{Code: -32601, Message: "use stateless protocol 2026-07-28"}
	}
	var p struct {
		Meta      json.RawMessage `json:"_meta"`
		Name      string          `json:"name,omitempty"`
		Arguments json.RawMessage `json:"arguments,omitempty"`
		Cursor    string          `json:"cursor,omitempty"`
	}
	if decodeStrict(r.Params, &p) != nil || len(p.Meta) == 0 || len(p.Meta) > 4096 {
		return bad()
	}
	var meta map[string]json.RawMessage
	if decodeStrict(p.Meta, &meta) != nil {
		return bad()
	}
	var pv string
	if json.Unmarshal(meta["io.modelcontextprotocol/protocolVersion"], &pv) != nil || pv == "" || len(pv) > 64 {
		return bad()
	}
	if !validCapabilities(meta["io.modelcontextprotocol/clientCapabilities"]) {
		return bad()
	}
	if ci, ok := meta["io.modelcontextprotocol/clientInfo"]; ok && !validClientInfo(ci) {
		return bad()
	}
	if token, ok := meta["progressToken"]; ok && !validID(token) {
		return bad()
	}
	if raw, ok := meta["io.modelcontextprotocol/logLevel"]; ok {
		var level string
		if json.Unmarshal(raw, &level) != nil {
			return bad()
		}
		switch level {
		case "debug", "info", "notice", "warning", "error", "critical", "alert", "emergency":
			// Validate the deprecated logging preference without enabling logging.
		default:
			return bad()
		}
	}
	for k := range meta {
		if strings.HasPrefix(strings.ToLower(k), "io.modelcontextprotocol/") && k != "io.modelcontextprotocol/protocolVersion" && k != "io.modelcontextprotocol/clientCapabilities" && k != "io.modelcontextprotocol/clientInfo" && k != "io.modelcontextprotocol/logLevel" {
			return bad()
		}
	}
	if pv != modernMCPVersion {
		// Bound and restrict the echoed version to a date-like token.
		if len(pv) != 10 {
			return bad()
		}
		for i, c := range pv {
			if i == 4 || i == 7 {
				if c != '-' {
					return bad()
				}
			} else if c < '0' || c > '9' {
				return bad()
			}
		}
		return nil, &rpcError{Code: -32022, Message: "Unsupported protocol version", Data: map[string]any{"supported": []string{modernMCPVersion}, "requested": pv}}
	}
	result := map[string]any{
		"resultType": "complete",
		"_meta":      map[string]any{"io.modelcontextprotocol/serverInfo": map[string]string{"name": "goreecloud-cli-adm", "version": version}},
	}
	switch r.Method {
	case "server/discover":
		if p.Name != "" || len(p.Arguments) > 0 || p.Cursor != "" {
			return bad()
		}
		result["supportedVersions"] = []string{modernMCPVersion}
		result["capabilities"] = map[string]any{"tools": map[string]any{}}
		result["instructions"] = "Read-only status of explicitly launch-approved queue jobs."
	case "tools/list":
		if p.Name != "" || len(p.Arguments) > 0 || p.Cursor != "" {
			return bad()
		}
		result["tools"] = toolList(false)
	case "tools/call":
		if p.Name == "" || p.Cursor != "" {
			return bad()
		}
		if p.Name != "adm_list" {
			result["content"] = []map[string]string{{"type": "text", "text": "operation denied"}}
			result["isError"] = true
			break
		}
		if decodeStrict(p.Arguments, &struct{}{}) != nil {
			return bad()
		}
		b, err := json.Marshal(s.list())
		if err != nil || len(b) > 32768 {
			return nil, &rpcError{Code: -32603, Message: "status unavailable"}
		}
		result["content"] = []map[string]string{{"type": "text", "text": string(b)}}
		result["isError"] = false
	default:
		return nil, &rpcError{Code: -32601, Message: "method unavailable"}
	}
	return result, nil
}
