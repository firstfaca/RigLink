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

	// Verify EVERY stdout line is valid JSON-RPC 2.0 and index by ID (tools/call runs concurrently).
	byID := make(map[int]map[string]any, len(lines))
	for i, l := range lines {
		var obj map[string]any
		if err := json.Unmarshal([]byte(l), &obj); err != nil {
			t.Fatalf("stdout line %d is not valid JSON: %v (%q)", i+1, err, l)
		}
		if obj["jsonrpc"] != "2.0" {
			t.Fatalf("line %d missing jsonrpc=2.0", i+1)
		}
		idNum, ok := obj["id"].(float64)
		if !ok {
			t.Fatalf("line %d missing numeric id: %+v", i+1, obj)
		}
		byID[int(idNum)] = obj
	}

	// 1. initialize negotiated version + instructions present
	initRes := byID[1]["result"].(map[string]any)
	if initRes["protocolVersion"] != "2025-03-26" {
		t.Fatalf("expected protocolVersion 2025-03-26, got %v", initRes["protocolVersion"])
	}
	if instr, _ := initRes["instructions"].(string); !strings.Contains(instr, "conda_env") || !strings.Contains(instr, "fs_transfer") || !strings.Contains(instr, "peers_list") || !strings.Contains(instr, "target=") {
		t.Fatalf("expected initialize instructions mentioning conda_env, fs_transfer, peers_list, and target, got %q", instr)
	}

	// 2. tools/list contains exact 14 expected tools (peers_list + 13 target-capable tools)
	listRes := byID[3]["result"].(map[string]any)
	tools := listRes["tools"].([]any)
	if len(tools) != 14 {
		t.Fatalf("expected 14 MCP tools, got %d", len(tools))
	}
	expectedNames := map[string]bool{
		"peers_list": true,
		"host_info":  true, "fs_list": true, "fs_read": true, "fs_write": true,
		"fs_edit": true, "fs_search": true, "fs_manage": true, "fs_transfer": true,
		"exec_cmd": true, "job_start": true, "job_status": true, "job_logs": true, "job_kill": true,
	}
	for _, item := range tools {
		toolMap := item.(map[string]any)
		name := toolMap["name"].(string)
		delete(expectedNames, name)
		schema := toolMap["inputSchema"].(map[string]any)
		props := schema["properties"].(map[string]any)
		if name == "peers_list" {
			if _, ok := props["probe"]; !ok {
				t.Fatal("peers_list schema missing probe")
			}
		} else {
			if _, ok := props["target"]; !ok {
				t.Fatalf("tool %q schema missing optional target property", name)
			}
		}
		if name == "fs_edit" {
			if _, ok := props["edits"]; !ok {
				t.Fatal("fs_edit schema missing edits[] batch property")
			}
		}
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
			if _, ok := props["gpu_index"]; !ok {
				t.Fatal("job_start schema missing gpu_index")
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

	// 3. tools/call success (id=4) - single-peer default call preserves compact payload without _target
	callOK := byID[4]["result"].(map[string]any)
	if isErr, _ := callOK["isError"].(bool); isErr {
		t.Fatalf("expected host_info isError=false, got true")
	}
	callOKText := callOK["content"].([]any)[0].(map[string]any)["text"].(string)
	if strings.Contains(callOKText, `"_target"`) {
		t.Fatalf("expected single-peer default call to omit _target for compactness, got: %s", callOKText)
	}

	// 4. tools/call business error (id=5) must return isError: true WITHOUT killing session
	callErr := byID[5]["result"].(map[string]any)
	if isErr, _ := callErr["isError"].(bool); !isErr {
		t.Fatalf("expected business error to return isError=true, got %+v", callErr)
	}

	// 5. Subsequent call (id=6) succeeds in the same session
	callAfter := byID[6]["result"].(map[string]any)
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

type barrierBackend struct {
	stubBackend
	hostName string
	entered  chan struct{}
	release  chan struct{}
}

func (b *barrierBackend) HostInfo(ctx context.Context, _ bool) (protocol.HostInfoResponse, error) {
	b.entered <- struct{}{}
	select {
	case <-b.release:
		return protocol.HostInfoResponse{HostName: b.hostName, AccessMode: "scoped"}, nil
	case <-ctx.Done():
		return protocol.HostInfoResponse{}, ctx.Err()
	case <-time.After(3 * time.Second):
		return protocol.HostInfoResponse{}, errors.New("timed out waiting for concurrent peer execution")
	}
}

type mockMultiRouter struct {
	lab  *barrierBackend
	home *barrierBackend
}

func (m *mockMultiRouter) ResolveBackend(target string) (ToolBackend, TargetInfo, int, error) {
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "", "lab", "rig-lab":
		return m.lab, TargetInfo{ID: "rig-lab", DeviceID: "rig-lab", HostName: "LAB-4070TI", Alias: "lab", DisplayName: "lab"}, 2, nil
	case "home", "rig-home":
		return m.home, TargetInfo{ID: "rig-home", DeviceID: "rig-home", HostName: "HOME-4090", Alias: "home", DisplayName: "home"}, 2, nil
	case "*", "all":
		return nil, TargetInfo{}, 2, errors.New("wildcard broadcast target ('*' / 'all') is forbidden for safety")
	case "dup":
		return nil, TargetInfo{}, 2, errors.New("ambiguous target \"dup\" matches 2 workstations")
	default:
		return nil, TargetInfo{}, 2, errors.New("target workstation not found")
	}
}

func (m *mockMultiRouter) ListPeers(_ context.Context, probe bool) ([]PeerListItem, string, error) {
	online := true
	items := []PeerListItem{
		{ID: "rig-lab", DeviceID: "rig-lab", HostName: "LAB-4070TI", Alias: "lab", DisplayName: "lab", Active: true, CertShort: "AAAA-1111"},
		{ID: "rig-home", DeviceID: "rig-home", HostName: "HOME-4090", Alias: "home", DisplayName: "home", Active: false, CertShort: "BBBB-2222"},
	}
	if probe {
		for i := range items {
			items[i].Online = &online
			items[i].RTTMS = 2.5
		}
	}
	return items, "rig-lab", nil
}

func TestMCPConcurrentMultiTargetDispatchAndAmbiguityGuard(t *testing.T) {
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	// Release both backends ONLY once BOTH have entered HostInfo concurrently —
	// deterministically proves true parallel tools/call dispatch without timing flakiness.
	go func() {
		<-entered
		<-entered
		close(release)
	}()

	router := &mockMultiRouter{
		lab:  &barrierBackend{hostName: "LAB-4070TI", entered: entered, release: release},
		home: &barrierBackend{hostName: "HOME-4090", entered: entered, release: release},
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"peers_list","arguments":{"probe":true}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"host_info","arguments":{"target":"lab"}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"host_info","arguments":{"target":"home"}}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"host_info","arguments":{"target":"*"}}}`,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"host_info","arguments":{"target":"dup"}}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	srv := NewMultiServer(router, strings.NewReader(input), &stdout, &stderr)
	if err := srv.Serve(context.Background()); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 JSON-RPC responses, got %d:\n%s", len(lines), stdout.String())
	}

	byID := make(map[int]toolCallResult, 5)
	for _, l := range lines {
		var resp struct {
			ID     int            `json:"id"`
			Result toolCallResult `json:"result"`
		}
		if err := json.Unmarshal([]byte(l), &resp); err != nil {
			t.Fatalf("invalid JSON-RPC line: %v (%s)", err, l)
		}
		byID[resp.ID] = resp.Result
	}

	// peers_list
	if byID[10].IsError {
		t.Fatalf("peers_list failed: %+v", byID[10])
	}
	var pl struct {
		ActiveID string         `json:"active_id"`
		Count    int            `json:"count"`
		Peers    []PeerListItem `json:"peers"`
	}
	if err := json.Unmarshal([]byte(byID[10].Content[0].Text), &pl); err != nil {
		t.Fatal(err)
	}
	if pl.Count != 2 || pl.ActiveID != "rig-lab" || pl.Peers[0].Online == nil || !*pl.Peers[0].Online {
		t.Fatalf("unexpected peers_list result: %+v", pl)
	}

	// Concurrent lab & home host_info calls with _target and _target_id tags
	for id, want := range map[int][3]string{
		11: {"LAB-4070TI", "lab", "rig-lab"},
		12: {"HOME-4090", "home", "rig-home"},
	} {
		res := byID[id]
		if res.IsError {
			t.Fatalf("id=%d returned error: %+v", id, res)
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(res.Content[0].Text), &obj); err != nil {
			t.Fatal(err)
		}
		if obj["host_name"] != want[0] || obj["_target"] != want[1] || obj["_target_id"] != want[2] {
			t.Fatalf("id=%d unexpected payload: %+v", id, obj)
		}
	}

	// Wildcard and ambiguous targets return clean isError=true
	if !byID[13].IsError || !strings.Contains(byID[13].Content[0].Text, "wildcard") {
		t.Fatalf("expected wildcard rejection on id=13, got %+v", byID[13])
	}
	if !byID[14].IsError || !strings.Contains(byID[14].Content[0].Text, "ambiguous") {
		t.Fatalf("expected ambiguity rejection on id=14, got %+v", byID[14])
	}
}
