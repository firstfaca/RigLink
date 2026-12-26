package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"riglink/internal/protocol"
	"riglink/internal/version"
)

const (
	ServerName        = "riglink"
	maxConcurrentTool = 8
)

// ToolBackend abstracts one remote desktop client so the MCP server can be
// driven by a real pinned-TLS *client.Client or a mock in unit tests.
type ToolBackend interface {
	HostInfo(ctx context.Context, refreshEnvs bool) (protocol.HostInfoResponse, error)
	FSList(ctx context.Context, req protocol.FSListRequest) (protocol.FSListResponse, error)
	FSRead(ctx context.Context, req protocol.FSReadRequest) (protocol.FSReadResponse, error)
	FSWrite(ctx context.Context, req protocol.FSWriteRequest) (protocol.FSWriteResponse, error)
	FSEdit(ctx context.Context, req protocol.FSEditRequest) (protocol.FSEditResponse, error)
	FSSearch(ctx context.Context, req protocol.FSSearchRequest) (protocol.FSSearchResponse, error)
	FSManage(ctx context.Context, req protocol.FSManageRequest) (protocol.FSManageResponse, error)
	FSTransfer(ctx context.Context, req protocol.FSTransferRequest) (protocol.FSTransferResponse, error)
	ExecCmd(ctx context.Context, req protocol.ExecCmdRequest) (protocol.ExecCmdResponse, error)
	JobStart(ctx context.Context, req protocol.JobStartRequest) (protocol.JobMeta, error)
	JobStatus(ctx context.Context, jobID string) (protocol.JobStatusResponse, error)
	JobLogs(ctx context.Context, req protocol.JobLogsRequest) (protocol.JobLogsResponse, error)
	JobKill(ctx context.Context, jobID string) (protocol.JobKillResponse, error)
}

// TargetInfo identifies the resolved workstation that handled a tool call.
type TargetInfo struct {
	ID          string
	DeviceID    string
	HostName    string
	Alias       string
	DisplayName string
}

// PeerListItem represents one paired workstation returned by peers_list.
type PeerListItem struct {
	ID          string   `json:"id"`
	DeviceID    string   `json:"device_id"`
	HostName    string   `json:"host_name"`
	Alias       string   `json:"alias,omitempty"`
	DisplayName string   `json:"display_name"`
	Enabled     bool     `json:"enabled"`
	Active      bool     `json:"active"`
	CertShort   string   `json:"cert_short"`
	Endpoints   []string `json:"endpoints,omitempty"`
	Online      *bool    `json:"online,omitempty"`
	RTTMS       float64  `json:"rtt_ms,omitempty"`
	Endpoint    string   `json:"endpoint,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// MultiTargetBackend routes tool calls to any paired workstation by optional
// target (device_id, alias, or host_name) and lists available workstations.
type MultiTargetBackend interface {
	ResolveBackend(target string) (ToolBackend, TargetInfo, int, error)
	ListPeers(ctx context.Context, probe bool) ([]PeerListItem, string, error)
}

type singleTargetAdapter struct {
	backend ToolBackend
}

func (a singleTargetAdapter) ResolveBackend(target string) (ToolBackend, TargetInfo, int, error) {
	q := strings.TrimSpace(target)
	if q == "*" || strings.EqualFold(q, "all") {
		return nil, TargetInfo{}, 1, errors.New("wildcard broadcast target ('*' / 'all') is forbidden for safety; specify each target workstation explicitly")
	}
	if a.backend == nil {
		return nil, TargetInfo{}, 0, errors.New("no remote workstation backend configured")
	}
	return a.backend, TargetInfo{ID: "default", DeviceID: "default", DisplayName: "default"}, 1, nil
}

func (a singleTargetAdapter) ListPeers(_ context.Context, _ bool) ([]PeerListItem, string, error) {
	if a.backend == nil {
		return []PeerListItem{}, "", nil
	}
	return []PeerListItem{{
		ID:          "default",
		DeviceID:    "default",
		HostName:    "default",
		DisplayName: "default",
		Enabled:     true,
		Active:      true,
	}}, "default", nil
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolCallResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

// Server implements newline-delimited JSON-RPC 2.0 MCP over stdio with
// concurrent multi-target tool execution and mutex-protected stdout framing.
// Strictly ONLY valid JSON-RPC messages are written to out; all diagnostics go to errOut.
type Server struct {
	router  MultiTargetBackend
	in      io.Reader
	out     io.Writer
	errOut  io.Writer
	writeMu sync.Mutex
}

// NewServer creates a stdio MCP server backed by a single ToolBackend.
func NewServer(backend ToolBackend, in io.Reader, out io.Writer, errOut io.Writer) *Server {
	return NewMultiServer(singleTargetAdapter{backend: backend}, in, out, errOut)
}

// NewMultiServer creates a multi-workstation stdio MCP server backed by a MultiTargetBackend.
func NewMultiServer(router MultiTargetBackend, in io.Reader, out io.Writer, errOut io.Writer) *Server {
	return &Server{
		router: router,
		in:     in,
		out:    out,
		errOut: errOut,
	}
}

// Serve reads line-delimited JSON-RPC 2.0 messages until EOF or ctx cancellation.
// Tool calls execute concurrently across isolated target workstation clients (up to
// maxConcurrentTool in flight) and wait to flush cleanly before Serve returns.
func (s *Server) Serve(ctx context.Context) error {
	scanner := bufio.NewScanner(s.in)
	// Allow up to 16 MB JSON-RPC messages (e.g. fs_write payloads).
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)

	sem := make(chan struct{}, maxConcurrentTool)
	var wg sync.WaitGroup
	defer wg.Wait()

	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if line == "" {
			continue
		}
		s.handleLine(ctx, []byte(line), sem, &wg)
	}
	if err := scanner.Err(); err != nil {
		s.logErr("stdin read error: %v", err)
		return err
	}
	return nil
}

func (s *Server) handleLine(ctx context.Context, raw []byte, sem chan struct{}, wg *sync.WaitGroup) {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		s.writeResponse(rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
		})
		return
	}

	isNotification := len(req.ID) == 0 || string(req.ID) == "null"

	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		protoVer := negotiateProtocolVersion(params.ProtocolVersion)
		s.writeResponse(rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protoVer,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    ServerName,
					"version": version.Version,
				},
				"instructions": "RigLink connects you directly to one or more paired remote Windows GPU workstations over pinned TLS. " +
					"Best practices: (1) Call peers_list (optionally with probe=true) when working with multiple workstations, then pass target=<alias|host_name|device_id> to any tool to operate different machines in parallel (omit target to use the active default workstation; wildcard '*' is forbidden); " +
					"(2) Call host_info first to inspect live CPU%, RAM, disks, user_home/desktop_dir, per-GPU VRAM/indices, and discovered Conda/Python/uv environments; " +
					"(3) Pass conda_env (e.g. 'pytorch' or 'base') directly to exec_cmd or job_start instead of running interactive 'conda activate', and always pass non-interactive CLI flags (e.g. -y, --yes, git --no-pager) so commands never stall waiting for keyboard input; " +
					"(4) Prefer fs_edit (supporting edits[] for multi-hunk atomic changes in one call) over rewriting whole files with fs_write; fs_manage(op='delete') safely moves items to the remote Windows Recycle Bin; " +
					"(5) Use exec_cmd only for short commands (<=120s), and use job_start with an idempotency_key (optional gpu_index on multi-GPU hosts—automatically sets CUDA_VISIBLE_DEVICES—and optional wait_s 0-10s for quick feedback) for GPU training or long compute; use job_logs mode='tail'|'head'|'range' for large logs; " +
					"(6) Use fs_transfer(direction='download') to pull remote images, plots, or PDFs to a local temp path before inspecting them with local read_file (never base64-encode binaries in MCP context).",
			},
		})

	case "notifications/initialized", "initialized":
		return

	case "ping":
		if !isNotification {
			s.writeResponse(rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  map[string]any{},
			})
		}

	case "tools/list":
		s.writeResponse(rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": ToolDefinitions(),
			},
		})

	case "tools/call":
		var params toolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			s.writeResponse(rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tools/call params: " + err.Error()},
			})
			return
		}
		reqID := append(json.RawMessage(nil), req.ID...)
		callParams := params
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			res := s.executeTool(ctx, callParams.Name, callParams.Arguments)
			s.writeResponse(rpcResponse{
				JSONRPC: "2.0",
				ID:      reqID,
				Result:  res,
			})
		}()

	default:
		if isNotification {
			return
		}
		s.writeResponse(rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		})
	}
}

func (s *Server) executeTool(ctx context.Context, name string, rawArgs json.RawMessage) toolCallResult {
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage("{}")
	}

	if name == "peers_list" {
		var args struct {
			Probe bool `json:"probe"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return errorToolResult(err.Error())
		}
		peers, activeID, err := s.router.ListPeers(ctx, args.Probe)
		if err != nil {
			return errorToolResult(err.Error())
		}
		data, mErr := json.Marshal(map[string]any{
			"active_id": activeID,
			"count":     len(peers),
			"peers":     peers,
		})
		if mErr != nil {
			return errorToolResult("marshal peers_list error: " + mErr.Error())
		}
		return toolCallResult{
			Content: []toolContent{{Type: "text", Text: string(data)}},
		}
	}

	var targetWrap struct {
		Target string `json:"target"`
	}
	_ = json.Unmarshal(rawArgs, &targetWrap)
	explicitTarget := strings.TrimSpace(targetWrap.Target)

	backend, targetInfo, totalPeers, err := s.router.ResolveBackend(explicitTarget)
	if err != nil {
		return errorToolResult(err.Error())
	}

	var res any

	switch name {
	case "host_info":
		var args struct {
			RefreshEnvs bool `json:"refresh_envs"`
		}
		if err = json.Unmarshal(rawArgs, &args); err == nil {
			res, err = backend.HostInfo(ctx, args.RefreshEnvs)
		}

	case "fs_list":
		var args protocol.FSListRequest
		if err = json.Unmarshal(rawArgs, &args); err == nil {
			res, err = backend.FSList(ctx, args)
		}

	case "fs_read":
		var args protocol.FSReadRequest
		if err = json.Unmarshal(rawArgs, &args); err == nil {
			res, err = backend.FSRead(ctx, args)
		}

	case "fs_write":
		var args protocol.FSWriteRequest
		if err = json.Unmarshal(rawArgs, &args); err == nil {
			res, err = backend.FSWrite(ctx, args)
		}

	case "fs_edit":
		var args protocol.FSEditRequest
		if err = json.Unmarshal(rawArgs, &args); err == nil {
			res, err = backend.FSEdit(ctx, args)
		}

	case "fs_search":
		var args protocol.FSSearchRequest
		if err = json.Unmarshal(rawArgs, &args); err == nil {
			res, err = backend.FSSearch(ctx, args)
		}

	case "fs_manage":
		var args protocol.FSManageRequest
		if err = json.Unmarshal(rawArgs, &args); err == nil {
			res, err = backend.FSManage(ctx, args)
		}

	case "fs_transfer":
		var args protocol.FSTransferRequest
		if err = json.Unmarshal(rawArgs, &args); err == nil {
			res, err = backend.FSTransfer(ctx, args)
		}

	case "exec_cmd":
		var args protocol.ExecCmdRequest
		if err = json.Unmarshal(rawArgs, &args); err == nil {
			res, err = backend.ExecCmd(ctx, args)
		}

	case "job_start":
		var args protocol.JobStartRequest
		if err = json.Unmarshal(rawArgs, &args); err == nil {
			res, err = backend.JobStart(ctx, args)
		}

	case "job_status":
		var args struct {
			JobID string `json:"job_id"`
		}
		if err = json.Unmarshal(rawArgs, &args); err == nil {
			res, err = backend.JobStatus(ctx, args.JobID)
		}

	case "job_logs":
		var args protocol.JobLogsRequest
		if err = json.Unmarshal(rawArgs, &args); err == nil {
			res, err = backend.JobLogs(ctx, args)
		}

	case "job_kill":
		var args struct {
			JobID string `json:"job_id"`
		}
		if err = json.Unmarshal(rawArgs, &args); err == nil {
			res, err = backend.JobKill(ctx, args.JobID)
		}

	default:
		return errorToolResult(fmt.Sprintf("unknown tool: %s", name))
	}

	if err != nil {
		return errorToolResult(err.Error())
	}

	payload := compactMCPResult(name, res)
	data, mErr := marshalWithOptionalTarget(payload, explicitTarget, totalPeers, targetInfo)
	if mErr != nil {
		return errorToolResult("marshal result error: " + mErr.Error())
	}
	return toolCallResult{
		Content: []toolContent{{Type: "text", Text: string(data)}},
		IsError: false,
	}
}

func errorToolResult(msg string) toolCallResult {
	return toolCallResult{
		Content: []toolContent{{Type: "text", Text: msg}},
		IsError: true,
	}
}

func marshalWithOptionalTarget(payload any, explicitTarget string, totalPeers int, info TargetInfo) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	// Preserve byte-for-byte compact output for single-machine default calls.
	if explicitTarget == "" && totalPeers <= 1 {
		return raw, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return raw, nil
	}
	if info.DisplayName != "" {
		obj["_target"] = info.DisplayName
	}
	if info.DeviceID != "" && info.DeviceID != info.DisplayName {
		obj["_target_id"] = info.DeviceID
	}
	return json.Marshal(obj)
}

type compactFSEntry struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Size int64  `json:"size,omitempty"`
	Mod  string `json:"mod,omitempty"`
}

type compactFSListResponse struct {
	Path      string           `json:"path"`
	Entries   []compactFSEntry `json:"entries"`
	Truncated bool             `json:"truncated,omitempty"`
}

// compactMCPResult trims redundant metadata from large tool responses (e.g.
// repeating the full root directory prefix and nanosecond timestamps on every
// fs_list row) to save LLM context tokens without losing actionable data.
func compactMCPResult(toolName string, res any) any {
	if toolName != "fs_list" {
		return res
	}
	lr, ok := res.(protocol.FSListResponse)
	if !ok {
		return res
	}
	rootClean := filepath.Clean(lr.Path)
	out := compactFSListResponse{
		Path:      lr.Path,
		Entries:   make([]compactFSEntry, 0, len(lr.Entries)),
		Truncated: lr.Truncated,
	}
	for _, e := range lr.Entries {
		display := e.Name
		if e.Path != "" && rootClean != "" && !strings.EqualFold(filepath.Clean(e.Path), rootClean) {
			if rel, err := filepath.Rel(rootClean, e.Path); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
				display = rel
			}
		}
		ce := compactFSEntry{
			Name: display,
			Type: e.Type,
		}
		if e.Type != "dir" && e.Size > 0 {
			ce.Size = e.Size
		}
		if !e.ModTime.IsZero() {
			ce.Mod = e.ModTime.UTC().Format(time.RFC3339)
		}
		out.Entries = append(out.Entries, ce)
	}
	return out
}

func (s *Server) writeResponse(resp rpcResponse) {
	b, err := json.Marshal(resp)
	if err != nil {
		s.logErr("marshal rpc response failed: %v", err)
		return
	}
	b = append(b, '\n')
	s.writeMu.Lock()
	_, _ = s.out.Write(b)
	s.writeMu.Unlock()
}

func (s *Server) logErr(format string, args ...any) {
	if s.errOut != nil {
		fmt.Fprintf(s.errOut, "[riglink-mcp] "+format+"\n", args...)
	}
}

func negotiateProtocolVersion(requested string) string {
	supported := []string{"2025-06-18", "2025-03-26", "2024-11-05"}
	req := strings.TrimSpace(requested)
	for _, v := range supported {
		if req == v {
			return v
		}
	}
	return "2024-11-05"
}

func targetPropSchema() map[string]any {
	return map[string]any{
		"type":        "string",
		"description": "Optional target workstation (alias, host_name, or device_id from peers_list). Omit to use the currently active workstation. Wildcard '*' is forbidden.",
	}
}

// ToolDefinitions returns the 14 RigLink MCP tools with JSON schemas.
func ToolDefinitions() []toolDefinition {
	defs := []toolDefinition{
		{
			Name:        "peers_list",
			Description: "List all paired remote workstations saved in peers.json (with aliases, device_ids, and active flag). Optionally set probe=true to concurrently check live online reachability and RTT across all workstations.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"probe": map[string]any{
						"type":        "boolean",
						"description": "Concurrently probe online reachability and RTT for every paired workstation (default false).",
						"default":     false,
					},
				},
			},
		},
		{
			Name:        "host_info",
			Description: "Inspect remote workstation hardware (CPU, RAM, disks), NVIDIA GPU VRAM & compute processes, active access_mode/allowed_roots, and discovered local toolchains (Python, Conda, venv, uv, Git, Node, Go, FFmpeg, PowerShell).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"refresh_envs": map[string]any{
						"type":        "boolean",
						"description": "Force re-scanning installed toolchains and Conda/venv paths instead of using the cached scan.",
						"default":     false,
					},
				},
			},
		},
		{
			Name:        "fs_list",
			Description: "List files and directories on the remote workstation with entry types, sizes, and modification times. Skips noisy directories (.git, node_modules, __pycache__, .venv) by default.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":           map[string]any{"type": "string", "description": "Remote directory or file path."},
					"depth":          map[string]any{"type": "integer", "description": "Traversal depth (default 1, max 4).", "minimum": 1, "maximum": 4, "default": 1},
					"glob":           map[string]any{"type": "string", "description": "Optional filename glob filter (e.g. '*.py')."},
					"include_hidden": map[string]any{"type": "boolean", "description": "Include noisy/hidden directories like .git, .venv, __pycache__ (default false).", "default": false},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "fs_read",
			Description: "Read a remote text file with line numbers, total line count, and truncation flag. Rejects binary files to protect context.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":       map[string]any{"type": "string", "description": "Remote text file path."},
					"start_line": map[string]any{"type": "integer", "description": "1-based start line (inclusive).", "minimum": 1},
					"end_line":   map[string]any{"type": "integer", "description": "1-based end line (inclusive).", "minimum": 1},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "fs_write",
			Description: "Atomically create or overwrite a text file on the remote workstation.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":        map[string]any{"type": "string", "description": "Remote destination file path."},
					"content":     map[string]any{"type": "string", "description": "Full text content to write."},
					"create_dirs": map[string]any{"type": "boolean", "description": "Create missing parent directories (default true).", "default": true},
				},
				"required": []string{"path", "content"},
			},
		},
		{
			Name:        "fs_edit",
			Description: "Atomically apply one or multiple exact text replacements to a remote file. Pass either old_text/new_text for a single edit OR edits[] for multi-hunk atomic edits in one call (all targets validated against original content before writing, rejecting overlaps). Handles CRLF/LF matching, preserves UTF-8 BOM & line endings, and saves a .riglink_bak/ backup.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":        map[string]any{"type": "string", "description": "Remote file path to edit."},
					"old_text":    map[string]any{"type": "string", "description": "Exact text to replace (for a single edit; omit when using edits[])."},
					"new_text":    map[string]any{"type": "string", "description": "Replacement text (for a single edit; omit when using edits[])."},
					"replace_all": map[string]any{"type": "boolean", "description": "Replace all occurrences instead of requiring a unique match (default false).", "default": false},
					"edits": map[string]any{
						"type":        "array",
						"description": "Multiple non-overlapping edits applied atomically in a single call (mutually exclusive with old_text/new_text).",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"old_text":    map[string]any{"type": "string", "description": "Exact text to replace."},
								"new_text":    map[string]any{"type": "string", "description": "Replacement text."},
								"replace_all": map[string]any{"type": "boolean", "description": "Replace all occurrences for this edit (default false).", "default": false},
							},
							"required": []string{"old_text", "new_text"},
						},
					},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "fs_search",
			Description: "Search text or regular expressions across text files under a remote directory.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"root":        map[string]any{"type": "string", "description": "Root directory to search."},
					"pattern":     map[string]any{"type": "string", "description": "Substring or regex pattern."},
					"is_regex":    map[string]any{"type": "boolean", "description": "Treat pattern as regular expression (default false).", "default": false},
					"file_glob":   map[string]any{"type": "string", "description": "Optional filename glob filter (e.g. '*.py')."},
					"max_results": map[string]any{"type": "integer", "description": "Maximum matches to return (default 100, max 500).", "default": 100},
				},
				"required": []string{"root", "pattern"},
			},
		},
		{
			Name:        "fs_manage",
			Description: "Manage remote files and directories (mkdir, move, copy, delete) within access boundaries. On Windows, delete safely moves targets to the remote Windows Recycle Bin (recoverable).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"op":        map[string]any{"type": "string", "enum": []string{"mkdir", "move", "copy", "delete"}, "description": "Operation to perform."},
					"src":       map[string]any{"type": "string", "description": "Source or target path."},
					"dst":       map[string]any{"type": "string", "description": "Destination path (required for move and copy)."},
					"recursive": map[string]any{"type": "boolean", "description": "Allow recursive directory copy/delete (default false).", "default": false},
				},
				"required": []string{"op", "src"},
			},
		},
		{
			Name:        "fs_transfer",
			Description: "Stream binary/large files or folders directly between the local controller machine and the remote workstation with SHA-256 verification (zero base64 in MCP context).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"direction":   map[string]any{"type": "string", "enum": []string{"upload", "download"}, "description": "upload (local -> remote) or download (remote -> local)."},
					"local_path":  map[string]any{"type": "string", "description": "Absolute file or directory path on the local controller PC."},
					"remote_path": map[string]any{"type": "string", "description": "Absolute file or directory path on the remote workstation."},
					"overwrite":   map[string]any{"type": "boolean", "description": "Overwrite existing destination file(s) (default true).", "default": true},
					"conflict":    map[string]any{"type": "string", "enum": []string{"overwrite", "skip", "rename"}, "description": "Conflict policy when destination exists (overwrite, skip, or rename)."},
				},
				"required": []string{"direction", "local_path", "remote_path"},
			},
		},
		{
			Name:        "exec_cmd",
			Description: "Run a short stateless shell command on the remote workstation with UTF-8 output, optional conda_env activation, timeout enforcement, and zero-race Windows Job Object cleanup. Use job_start for long compute or GPU tasks.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"command":   map[string]any{"type": "string", "description": "Shell command to execute."},
					"cwd":       map[string]any{"type": "string", "description": "Working directory on the remote host."},
					"shell":     map[string]any{"type": "string", "enum": []string{"powershell", "cmd"}, "description": "Shell to use (defaults to host default_shell)."},
					"conda_env": map[string]any{"type": "string", "description": "Optional Conda env name (e.g. 'base', 'pytorch') or env directory path to prepend onto PATH."},
					"timeout_s": map[string]any{"type": "integer", "description": "Timeout in seconds (default 30, max 120).", "minimum": 1, "maximum": 120, "default": 30},
				},
				"required": []string{"command"},
			},
		},
		{
			Name:        "job_start",
			Description: "Start an asynchronous long-running CPU or GPU job on the remote workstation governed by the 3-tier VRAM lock (exclusive, shared, cpu_only). Returns immediately with job_id (or waits up to wait_s seconds for quick jobs and returns initial_log). Pass idempotency_key to prevent duplicate submissions on retries.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"command":          map[string]any{"type": "string", "description": "Command to execute asynchronously."},
					"cwd":              map[string]any{"type": "string", "description": "Working directory on the remote host."},
					"shell":            map[string]any{"type": "string", "enum": []string{"powershell", "cmd"}, "description": "Shell to use (powershell or cmd)."},
					"conda_env":        map[string]any{"type": "string", "description": "Optional Conda env name (e.g. 'base', 'pytorch') or env directory path to activate."},
					"vram_mode":        map[string]any{"type": "string", "enum": []string{"exclusive", "shared", "cpu_only"}, "description": "GPU scheduling mode (default exclusive).", "default": "exclusive"},
					"gpu_index":        map[string]any{"type": "integer", "description": "Optional NVIDIA GPU index (0, 1, ...) on multi-GPU hosts; omit to auto-pick the eligible GPU with the most free VRAM. Automatically sets CUDA_VISIBLE_DEVICES.", "minimum": 0},
					"required_vram_mb": map[string]any{"type": "integer", "description": "Estimated GPU VRAM required in MB.", "minimum": 0},
					"timeout_s":        map[string]any{"type": "integer", "description": "Maximum runtime in seconds (default 3600).", "minimum": 1, "default": 3600},
					"idempotency_key":  map[string]any{"type": "string", "description": "Optional deduplication key; retries with the same key return the existing job instead of launching a duplicate."},
					"wait_s":           map[string]any{"type": "integer", "description": "Optional short wait (0-10 seconds, default 0). If the job finishes within wait_s, returns final state and initial_log in one call.", "minimum": 0, "maximum": 10, "default": 0},
				},
				"required": []string{"command"},
			},
		},
		{
			Name:        "job_status",
			Description: "Check status, exit code, duration, or GPU wait reason of a specific job_id, or omit job_id to list recent jobs.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"job_id": map[string]any{"type": "string", "description": "Optional job_id; omit to list recent jobs."},
				},
			},
		},
		{
			Name:        "job_logs",
			Description: "Fetch cleaned logs of an async job (ANSI stripped, tqdm carriage-returns folded, head+tail truncation keeping 25% head + 75% tail). Supports tail, head, and line-range paging.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"job_id":      map[string]any{"type": "string", "description": "Target job_id."},
					"mode":        map[string]any{"type": "string", "enum": []string{"tail", "head", "range"}, "description": "Window mode: tail (default), head, or range.", "default": "tail"},
					"lines":       map[string]any{"type": "integer", "description": "Line count for tail/head mode (default 80, max 500).", "minimum": 1, "maximum": 500, "default": 80},
					"offset_line": map[string]any{"type": "integer", "description": "1-based starting line for range mode.", "minimum": 1},
					"limit_lines": map[string]any{"type": "integer", "description": "Max lines to read in range mode (default 80, max 500).", "minimum": 1, "maximum": 500},
				},
				"required": []string{"job_id"},
			},
		},
		{
			Name:        "job_kill",
			Description: "Cancel a queued/waiting job or terminate a running job's entire process tree via Windows Job Object, then re-sample GPU free VRAM.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"job_id": map[string]any{"type": "string", "description": "Target job_id to cancel or terminate."},
				},
				"required": []string{"job_id"},
			},
		},
	}

	// Attach optional `target` parameter to every workstation-directed tool (all except peers_list).
	for i := range defs {
		if defs[i].Name == "peers_list" {
			continue
		}
		if props, ok := defs[i].InputSchema["properties"].(map[string]any); ok {
			props["target"] = targetPropSchema()
		}
	}
	return defs
}
