package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"riglink/internal/protocol"
)

type stubBackend struct{}

func (stubBackend) HostInfo(context.Context, bool) (protocol.HostInfoResponse, error) {
	return protocol.HostInfoResponse{HostName: "RTX-4070Ti-RIG", AccessMode: "scoped"}, nil
}
func (stubBackend) FSList(context.Context, protocol.FSListRequest) (protocol.FSListResponse, error) {
	ts := time.Date(2026, 12, 25, 12, 34, 56, 789123400, time.UTC)
	return protocol.FSListResponse{
		Path: `C:\Work`,
		Entries: []protocol.FSEntry{
			{Path: `C:\Work\src`, Name: "src", Type: "dir", Size: 0, ModTime: ts},
			{Path: `C:\Work\src\main.py`, Name: "main.py", Type: "file", Size: 1234, ModTime: ts},
		},
	}, nil
}
func (stubBackend) FSRead(_ context.Context, req protocol.FSReadRequest) (protocol.FSReadResponse, error) {
	if strings.Contains(req.Path, "secret") {
		return protocol.FSReadResponse{}, errors.New("path access denied by security policy")
	}
	return protocol.FSReadResponse{Path: req.Path, TotalLines: 1, Content: "1: ok\n"}, nil
}
func (stubBackend) FSWrite(context.Context, protocol.FSWriteRequest) (protocol.FSWriteResponse, error) {
	return protocol.FSWriteResponse{}, nil
}
func (stubBackend) FSEdit(context.Context, protocol.FSEditRequest) (protocol.FSEditResponse, error) {
	return protocol.FSEditResponse{}, nil
}
func (stubBackend) FSSearch(context.Context, protocol.FSSearchRequest) (protocol.FSSearchResponse, error) {
	return protocol.FSSearchResponse{}, nil
}
func (stubBackend) FSManage(context.Context, protocol.FSManageRequest) (protocol.FSManageResponse, error) {
	return protocol.FSManageResponse{}, nil
}
func (stubBackend) FSTransfer(context.Context, protocol.FSTransferRequest) (protocol.FSTransferResponse, error) {
	return protocol.FSTransferResponse{Direction: "upload", FilesTransferred: 1, BytesTransferred: 1024}, nil
}
func (stubBackend) ExecCmd(context.Context, protocol.ExecCmdRequest) (protocol.ExecCmdResponse, error) {
	return protocol.ExecCmdResponse{ExitCode: 0, Output: "ok"}, nil
}
func (stubBackend) JobStart(context.Context, protocol.JobStartRequest) (protocol.JobMeta, error) {
	return protocol.JobMeta{JobID: "job-1", State: protocol.JobQueued}, nil
}
func (stubBackend) JobStatus(context.Context, string) (protocol.JobStatusResponse, error) {
	return protocol.JobStatusResponse{}, nil
}
func (stubBackend) JobLogs(context.Context, protocol.JobLogsRequest) (protocol.JobLogsResponse, error) {
	return protocol.JobLogsResponse{}, nil
}
func (stubBackend) JobKill(context.Context, string) (protocol.JobKillResponse, error) {
	return protocol.JobKillResponse{}, nil
}

func TestMCPStdioProtocolAndErrorForwarding(t *testing.T) {
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"host_info","arguments":{"refresh_envs":false}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"C:\\secret\\a.txt"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"C:\\Work\\ok.txt"}}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	srv := NewServer(stubBackend{}, strings.NewReader(input), &stdout, &stderr)
	if err := srv.Serve(context.Background()); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	// Expect exactly 6 responses (notifications/initialized produces NO response).
	if len(lines) != 6 {
		t.Fatalf("expected 6 JSON-RPC responses on stdout, got %d:\n%s", len(lines), stdout.String())
	}

	// Verify EVERY stdout line is valid JSON-RPC 2.0
	var resps []map[string]any
	for i, l := range lines {
		var obj map[string]any
		if err := json.Unmarshal([]byte(l), &obj); err != nil {
			t.Fatalf("stdout line %d is not valid JSON: %v (%q)", i+1, err, l)
		}
		if obj["jsonrpc"] != "2.0" {
			t.Fatalf("line %d missing jsonrpc=2.0", i+1)
		}
		resps = append(resps, obj)
	}

	// 1. initialize negotiated version + instructions present
	initRes := resps[0]["result"].(map[string]any)
	if initRes["protocolVersion"] != "2025-03-26" {
		t.Fatalf("expected protocolVersion 2025-03-26, got %v", initRes["protocolVersion"])
	}
	if instr, _ := initRes["instructions"].(string); !strings.Contains(instr, "conda_env") || !strings.Contains(instr, "fs_transfer") {
		t.Fatalf("expected initialize instructions mentioning conda_env and fs_transfer, got %q", instr)
	}

	// 2. tools/list contains exact 13 expected tools (12 original + streaming fs_transfer)
	listRes := resps[2]["result"].(map[string]any)
	tools := listRes["tools"].([]any)
	if len(tools) != 13 {
		t.Fatalf("expected 13 MCP tools, got %d", len(tools))
	}
	expectedNames := map[string]bool{
		"host_info": true, "fs_list": true, "fs_read": true, "fs_write": true,
		"fs_edit": true, "fs_search": true, "fs_manage": true, "fs_transfer": true,
		"exec_cmd": true, "job_start": true, "job_status": true, "job_logs": true, "job_kill": true,
	}
	for _, item := range tools {
		toolMap := item.(map[string]any)
		name := toolMap["name"].(string)
		delete(expectedNames, name)
		schema := toolMap["inputSchema"].(map[string]any)
		props := schema["properties"].(map[string]any)
		if name == "exec_cmd" {
			if _, ok := props["conda_env"]; !ok {
				t.Fatal("exec_cmd schema missing conda_env")
			}
		}
		if name == "fs_list" {
			if _, ok := props["include_hidden"]; !ok {
				t.Fatal("fs_list schema missing include_hidden")
			}
		}
		if name == "job_start" {
			if _, ok := props["idempotency_key"]; !ok {
				t.Fatal("job_start schema missing idempotency_key")
			}
			if _, ok := props["conda_env"]; !ok {
				t.Fatal("job_start schema missing conda_env")
			}
			if _, ok := props["wait_s"]; !ok {
				t.Fatal("job_start schema missing wait_s")
			}
		}
		if name == "job_logs" {
			for _, k := range []string{"mode", "offset_line", "limit_lines", "lines"} {
				if _, ok := props[k]; !ok {
					t.Fatalf("job_logs schema missing %q", k)
				}
			}
		}
	}
	if len(expectedNames) != 0 {
		t.Fatalf("missing expected MCP tools: %v", expectedNames)
	}

	// 3. tools/call success (id=4)
	callOK := resps[3]["result"].(map[string]any)
	if isErr, _ := callOK["isError"].(bool); isErr {
		t.Fatalf("expected host_info isError=false, got true")
	}

	// 4. tools/call business error (id=5) must return isError: true WITHOUT killing session
	callErr := resps[4]["result"].(map[string]any)
	if isErr, _ := callErr["isError"].(bool); !isErr {
		t.Fatalf("expected business error to return isError=true, got %+v", callErr)
	}

	// 5. Subsequent call (id=6) succeeds in the same session
	callAfter := resps[5]["result"].(map[string]any)
	if isErr, _ := callAfter["isError"].(bool); isErr {
		t.Fatalf("expected session to stay healthy after isError=true")
	}

	// 6. Verify compact MCP fs_list formatting & generic conda_env example
	if !strings.Contains(stdout.String(), "pytorch") {
		t.Fatal("expected generic 'pytorch' conda_env example in MCP metadata")
	}
	var listOut bytes.Buffer
	srv2 := NewServer(stubBackend{}, strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"fs_list","arguments":{"path":"C:\\Work","depth":2}}}`+"\n"), &listOut, &stderr)
	if err := srv2.Serve(context.Background()); err != nil {
		t.Fatal(err)
	}
	var rpcResp struct {
		Result toolCallResult `json:"result"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(listOut.Bytes()), &rpcResp); err != nil {
		t.Fatal(err)
	}
	txt := rpcResp.Result.Content[0].Text
	if strings.Contains(txt, "\n  ") {
		t.Fatalf("expected compact non-indented JSON in MCP tool output, got:\n%s", txt)
	}
	if strings.Contains(txt, "789123400") || strings.Contains(txt, `"size":0`) {
		t.Fatalf("expected second-precision timestamp and omitted dir size:0, got: %s", txt)
	}
	if !strings.Contains(txt, `"name":"src"`) || !strings.Contains(txt, `main.py`) {
		t.Fatalf("expected relative names preserved in compact fs_list, got: %s", txt)
	}
}
