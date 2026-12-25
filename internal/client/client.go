package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"riglink/internal/config"
	"riglink/internal/protocol"
	"riglink/internal/security"
	"riglink/internal/transport"
)

// Client talks to a paired desktop HostServer using strictly pinned TLS and Bearer auth.
type Client struct {
	peer      config.PeerConfig
	connector *transport.Connector

	mu          sync.Mutex
	route       transport.RouteResult
	httpClient  *http.Client
	onEndpoints func(endpoints []string)
}

// New constructs a Client for peer without immediately dialing.
func New(peer config.PeerConfig) (*Client, error) {
	if _, err := security.PinnedClientTLSConfig(peer.CertSHA256); err != nil {
		return nil, err
	}
	return &Client{
		peer:      peer,
		connector: transport.NewConnector(peer),
	}, nil
}

// SetOnEndpointsUpdated registers a callback invoked whenever multi-path racing
// or Coord lookup promotes a faster/fresher reachable endpoint list.
func (c *Client) SetOnEndpointsUpdated(fn func(endpoints []string)) {
	c.mu.Lock()
	c.onEndpoints = fn
	c.mu.Unlock()
}

// Connect resolves the staged route (lan_direct -> p2p_direct -> self-hosted relay)
// and builds a pinned-TLS HTTP client over that route.
func (c *Client) Connect(ctx context.Context, probeRounds int) (transport.RouteResult, error) {
	route, err := c.connector.Resolve(ctx, probeRounds)
	if err != nil {
		return route, err
	}
	tlsCfg, err := security.PinnedClientTLSConfig(c.peer.CertSHA256)
	if err != nil {
		return route, err
	}
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		DialContext:         route.DialContext,
		MaxIdleConns:        8,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 8 * time.Second,
		// Do not hijack direct LAN/campus traffic via HTTP_PROXY env vars!
		Proxy: nil,
	}
	hc := &http.Client{
		Transport: tr,
		Timeout:   150 * time.Second, // covers max 120s exec_cmd plus overhead
	}

	var updatedEndpoints []string
	var cb func([]string)

	c.mu.Lock()
	c.route = route
	c.httpClient = hc
	// Promote the winning direct endpoint and any fresh Coord endpoints for faster future reconnects.
	if route.PathType == transport.PathLANDirect && route.Endpoint != "" {
		next := promoteEndpoint(route.Endpoint, route.FreshEndpoints, c.peer.Endpoints)
		if !stringSlicesEqual(next, c.peer.Endpoints) {
			c.peer.Endpoints = next
			c.connector.Peer.Endpoints = next
			updatedEndpoints = append([]string(nil), next...)
			cb = c.onEndpoints
		}
	}
	c.mu.Unlock()

	if cb != nil && len(updatedEndpoints) > 0 {
		cb(updatedEndpoints)
	}
	return route, nil
}

// Route returns the most recently resolved transport RouteResult.
func (c *Client) Route() transport.RouteResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.route
}

func (c *Client) ensureClient(ctx context.Context) (*http.Client, error) {
	c.mu.Lock()
	hc := c.httpClient
	c.mu.Unlock()
	if hc != nil {
		return hc, nil
	}
	if _, err := c.Connect(ctx, 1); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.httpClient, nil
}

func (c *Client) doJSON(ctx context.Context, method, apiPath string, reqBody any, respOut any) error {
	err := c.doJSONOnce(ctx, method, apiPath, reqBody, respOut)
	if err == nil {
		return nil
	}
	// Never retry remote HTTP 4xx/5xx API errors or TLS certificate fingerprint mismatches.
	var apiErr *RemoteAPIError
	if errors.As(err, &apiErr) || errors.Is(err, security.ErrCertFingerprintMismatch) {
		return err
	}
	// On transient transport errors (e.g. campus DHCP IP renewal), re-resolve with
	// exponential backoff + jitter (up to 2 reconnect attempts).
	backoff := 200 * time.Millisecond
	for attempt := 0; attempt < 2; attempt++ {
		if ctx.Err() != nil {
			return err
		}
		wait := backoff + time.Duration(rand.Int63n(int64(backoff/2+1)))
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
		backoff *= 2

		if _, reErr := c.Connect(ctx, 1); reErr != nil {
			continue
		}
		retryErr := c.doJSONOnce(ctx, method, apiPath, reqBody, respOut)
		if retryErr == nil {
			return nil
		}
		if errors.As(retryErr, &apiErr) || errors.Is(retryErr, security.ErrCertFingerprintMismatch) {
			return retryErr
		}
		err = retryErr
	}
	return err
}

func (c *Client) doJSONOnce(ctx context.Context, method, apiPath string, reqBody any, respOut any) error {
	hc, err := c.ensureClient(ctx)
	if err != nil {
		return err
	}
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}

	// Hostname in URL is logical only; DialContext targets the selected route endpoint
	// and TLS verification strictly checks leaf cert SHA-256 via VerifyPeerCertificate.
	req, err := http.NewRequestWithContext(ctx, method, "https://riglink.peer"+apiPath, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.peer.Token)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 20<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var ae protocol.APIError
		if json.Unmarshal(raw, &ae) == nil && ae.Error != "" {
			return &RemoteAPIError{Status: resp.StatusCode, Code: ae.Code, Message: ae.Error}
		}
		return &RemoteAPIError{Status: resp.StatusCode, Message: strings.TrimSpace(string(raw))}
	}
	if respOut != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, respOut); err != nil {
			return fmt.Errorf("decode response for %s: %w", apiPath, err)
		}
	}
	return nil
}

// RemoteAPIError represents an application-level HTTP error returned by the host.
type RemoteAPIError struct {
	Status  int
	Code    string
	Message string
}

func (e *RemoteAPIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("[%s] %s", e.Code, e.Message)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message)
}

// SubmitPair performs POST /api/v1/pair against endpoint using a TLS connection
// strictly pinned to confirmedCertSHA256.
func SubmitPair(ctx context.Context, endpoint, confirmedCertSHA256, deviceName, code string) (protocol.PairResponse, error) {
	tlsCfg, err := security.PinnedClientTLSConfig(confirmedCertSHA256)
	if err != nil {
		return protocol.PairResponse{}, err
	}
	tr := &http.Transport{
		TLSClientConfig: tlsCfg,
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(dialCtx, "tcp", endpoint)
		},
		Proxy: nil,
	}
	hc := &http.Client{Transport: tr, Timeout: 15 * time.Second}

	payload, _ := json.Marshal(protocol.PairRequest{
		DeviceName: deviceName,
		Code:       code,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://riglink.pair/api/v1/pair", bytes.NewReader(payload))
	if err != nil {
		return protocol.PairResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := hc.Do(req)
	if err != nil {
		return protocol.PairResponse{}, err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var ae protocol.APIError
		if json.Unmarshal(raw, &ae) == nil && ae.Error != "" {
			return protocol.PairResponse{}, &RemoteAPIError{Status: resp.StatusCode, Code: ae.Code, Message: ae.Error}
		}
		return protocol.PairResponse{}, fmt.Errorf("pair failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out protocol.PairResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return protocol.PairResponse{}, fmt.Errorf("decode pair response: %w", err)
	}
	return out, nil
}

// --- Typed API methods backing CLI and all 12 MCP tools ---

func (c *Client) Ping(ctx context.Context) (protocol.PingResponse, error) {
	var out protocol.PingResponse
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/ping", nil, &out)
	return out, err
}

func (c *Client) HostInfo(ctx context.Context, refreshEnvs bool) (protocol.HostInfoResponse, error) {
	var out protocol.HostInfoResponse
	q := ""
	if refreshEnvs {
		q = "?refresh_envs=true"
	}
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/host_info"+q, nil, &out)
	return out, err
}

func (c *Client) FSList(ctx context.Context, req protocol.FSListRequest) (protocol.FSListResponse, error) {
	var out protocol.FSListResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/fs/list", req, &out)
	return out, err
}

func (c *Client) FSRead(ctx context.Context, req protocol.FSReadRequest) (protocol.FSReadResponse, error) {
	var out protocol.FSReadResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/fs/read", req, &out)
	return out, err
}

func (c *Client) FSWrite(ctx context.Context, req protocol.FSWriteRequest) (protocol.FSWriteResponse, error) {
	var out protocol.FSWriteResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/fs/write", req, &out)
	return out, err
}

func (c *Client) FSEdit(ctx context.Context, req protocol.FSEditRequest) (protocol.FSEditResponse, error) {
	var out protocol.FSEditResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/fs/edit", req, &out)
	return out, err
}

func (c *Client) FSSearch(ctx context.Context, req protocol.FSSearchRequest) (protocol.FSSearchResponse, error) {
	var out protocol.FSSearchResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/fs/search", req, &out)
	return out, err
}

func (c *Client) FSManage(ctx context.Context, req protocol.FSManageRequest) (protocol.FSManageResponse, error) {
	var out protocol.FSManageResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/fs/manage", req, &out)
	return out, err
}

func (c *Client) ExecCmd(ctx context.Context, req protocol.ExecCmdRequest) (protocol.ExecCmdResponse, error) {
	var out protocol.ExecCmdResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/exec", req, &out)
	return out, err
}

func (c *Client) JobStart(ctx context.Context, req protocol.JobStartRequest) (protocol.JobMeta, error) {
	var out protocol.JobMeta
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/jobs/start", req, &out)
	return out, err
}

func (c *Client) JobStatus(ctx context.Context, jobID string) (protocol.JobStatusResponse, error) {
	var out protocol.JobStatusResponse
	q := ""
	if jobID != "" {
		q = "?job_id=" + url.QueryEscape(jobID)
	}
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/jobs/status"+q, nil, &out)
	return out, err
}

func (c *Client) JobLogs(ctx context.Context, req protocol.JobLogsRequest) (protocol.JobLogsResponse, error) {
	var out protocol.JobLogsResponse
	vals := url.Values{}
	vals.Set("job_id", req.JobID)
	if req.Lines > 0 {
		vals.Set("lines", strconv.Itoa(req.Lines))
	}
	if req.Mode != "" {
		vals.Set("mode", req.Mode)
	}
	if req.OffsetLine > 0 {
		vals.Set("offset_line", strconv.Itoa(req.OffsetLine))
	}
	if req.LimitLines > 0 {
		vals.Set("limit_lines", strconv.Itoa(req.LimitLines))
	}
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/jobs/logs?"+vals.Encode(), nil, &out)
	return out, err
}

func (c *Client) JobKill(ctx context.Context, jobID string) (protocol.JobKillResponse, error) {
	var out protocol.JobKillResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/jobs/kill", map[string]string{"job_id": jobID}, &out)
	return out, err
}

// SpeedTest measures RTT/Jitter and bidirectional in-memory throughput (download & upload)
// over the pinned-TLS channel without touching disk on either side.
func (c *Client) SpeedTest(ctx context.Context) (protocol.SpeedTestResult, error) {
	started := time.Now()
	route, err := c.Connect(ctx, 5)
	if err != nil {
		return protocol.SpeedTestResult{}, err
	}
	hc, err := c.streamHTTPClient(ctx)
	if err != nil {
		return protocol.SpeedTestResult{}, err
	}

	const (
		phaseDuration = 3 * time.Second
		phaseMaxBytes = 64 * 1024 * 1024 // 64 MiB cap per direction
	)

	// 1. Download speedtest (host -> controller, in-memory stream).
	dlCtx, cancelDL := context.WithTimeout(ctx, phaseDuration)
	dlReq, err := http.NewRequestWithContext(dlCtx, http.MethodGet, fmt.Sprintf("https://riglink.peer/api/v1/net/speedtest/download?bytes=%d", phaseMaxBytes), nil)
	if err != nil {
		cancelDL()
		return protocol.SpeedTestResult{}, err
	}
	dlReq.Header.Set("Authorization", "Bearer "+c.peer.Token)

	dlStart := time.Now()
	dlResp, dlErr := hc.Do(dlReq)
	if dlErr != nil {
		cancelDL()
		return protocol.SpeedTestResult{}, fmt.Errorf("download speedtest failed: %w", dlErr)
	}
	if dlResp.StatusCode == http.StatusNotFound {
		_ = dlResp.Body.Close()
		cancelDL()
		return protocol.SpeedTestResult{}, errors.New("remote host does not support speedtest yet (please upgrade remote riglink.exe to v0.2.0+)")
	}
	if dlResp.StatusCode < 200 || dlResp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(dlResp.Body, 4096))
		_ = dlResp.Body.Close()
		cancelDL()
		return protocol.SpeedTestResult{}, fmt.Errorf("download speedtest HTTP %d: %s", dlResp.StatusCode, strings.TrimSpace(string(raw)))
	}
	dlBytes, _ := io.Copy(io.Discard, dlResp.Body)
	_ = dlResp.Body.Close()
	dlElapsed := time.Since(dlStart)
	cancelDL()

	dlBPS := 0.0
	if secs := dlElapsed.Seconds(); secs > 0.001 && dlBytes > 0 {
		dlBPS = float64(dlBytes) / secs
	}

	// 2. Upload speedtest (controller -> host, in-memory timed reader).
	ulDeadline := time.Now().Add(phaseDuration)
	ulReader := &timedPatternReader{
		remaining: phaseMaxBytes,
		deadline:  ulDeadline,
		ctx:       ctx,
	}
	ulReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://riglink.peer/api/v1/net/speedtest/upload", ulReader)
	if err != nil {
		return protocol.SpeedTestResult{}, err
	}
	ulReq.Header.Set("Authorization", "Bearer "+c.peer.Token)
	ulReq.Header.Set("Content-Type", "application/octet-stream")

	ulStart := time.Now()
	ulResp, ulErr := hc.Do(ulReq)
	if ulErr != nil {
		return protocol.SpeedTestResult{}, fmt.Errorf("upload speedtest failed: %w", ulErr)
	}
	rawUL, _ := io.ReadAll(io.LimitReader(ulResp.Body, 64<<10))
	_ = ulResp.Body.Close()
	ulElapsed := time.Since(ulStart)
	if ulResp.StatusCode < 200 || ulResp.StatusCode >= 300 {
		return protocol.SpeedTestResult{}, fmt.Errorf("upload speedtest HTTP %d: %s", ulResp.StatusCode, strings.TrimSpace(string(rawUL)))
	}

	var ulOut struct {
		Bytes       int64   `json:"bytes"`
		DurationMS  int64   `json:"duration_ms"`
		BytesPerSec float64 `json:"bytes_per_sec"`
	}
	_ = json.Unmarshal(rawUL, &ulOut)
	ulBytes := ulOut.Bytes
	if ulBytes <= 0 {
		ulBytes = ulReader.sent
	}
	ulBPS := ulOut.BytesPerSec
	if ulBPS <= 0 && ulElapsed.Seconds() > 0.001 && ulBytes > 0 {
		ulBPS = float64(ulBytes) / ulElapsed.Seconds()
	}

	return protocol.SpeedTestResult{
		DownloadBytesPerSec: dlBPS,
		UploadBytesPerSec:   ulBPS,
		DownloadBytes:       dlBytes,
		UploadBytes:         ulBytes,
		DownloadMS:          dlElapsed.Milliseconds(),
		UploadMS:            ulElapsed.Milliseconds(),
		RTTMinMS:            route.MinRTTMS,
		RTTAvgMS:            route.AvgRTTMS,
		RTTP95MS:            route.P95RTTMS,
		JitterMS:            route.JitterMS,
		LossPct:             route.LossPct,
		PathType:            route.PathType,
		Endpoint:            route.Endpoint,
		DurationMS:          time.Since(started).Milliseconds(),
	}, nil
}

var clientSpeedChunk = func() []byte {
	buf := make([]byte, 64*1024)
	var x uint32 = 0x7F4A7C15
	for i := range buf {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		buf[i] = byte(x)
	}
	return buf
}()

type timedPatternReader struct {
	remaining int64
	sent      int64
	deadline  time.Time
	ctx       context.Context
}

func (r *timedPatternReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 || time.Now().After(r.deadline) {
		return 0, io.EOF
	}
	if r.ctx != nil && r.ctx.Err() != nil {
		return 0, r.ctx.Err()
	}
	n := len(p)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	copied := 0
	for copied < n {
		c := copy(p[copied:n], clientSpeedChunk)
		copied += c
	}
	r.remaining -= int64(copied)
	r.sent += int64(copied)
	return copied, nil
}

func promoteEndpoint(winner string, groups ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(ep string) {
		ep = strings.TrimSpace(ep)
		if ep == "" || seen[ep] {
			return
		}
		seen[ep] = true
		out = append(out, ep)
	}
	add(winner)
	for _, g := range groups {
		for _, ep := range g {
			add(ep)
		}
	}
	return out
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// SmokeStep reports the result of one step in the read-only end-to-end smoke test.
type SmokeStep struct {
	Name   string
	OK     bool
	Detail string
}

// RunSmokeTest executes a read-only end-to-end verification covering pinned TLS auth,
// host_info, sync exec_cmd, and async cpu_only job lifecycle (start -> status -> logs).
func (c *Client) RunSmokeTest(ctx context.Context) ([]SmokeStep, bool) {
	var steps []SmokeStep
	allOK := true
	record := func(name string, ok bool, detail string) {
		steps = append(steps, SmokeStep{Name: name, OK: ok, Detail: detail})
		if !ok {
			allOK = false
		}
	}

	// 1. Authenticated ping
	pingResp, err := c.Ping(ctx)
	if err != nil {
		record("TLS Pin + Auth Ping", false, err.Error())
		return steps, false
	}
	record("TLS Pin + Auth Ping", true, fmt.Sprintf("host=%s mode=%s", pingResp.HostName, pingResp.AccessMode))

	// 2. Host info & GPU probe
	info, err := c.HostInfo(ctx, false)
	if err != nil {
		record("host_info", false, err.Error())
	} else {
		gpuDesc := "no NVIDIA GPU"
		if info.GPU.Available && len(info.GPU.GPUs) > 0 {
			g := info.GPU.GPUs[0]
			gpuDesc = fmt.Sprintf("%s (%d/%d MB free)", g.Name, g.MemoryFreeMB, g.MemoryTotalMB)
		}
		record("host_info", true, fmt.Sprintf("CPU=%d RAM=%dMB GPU=%s Envs=%d", info.NumCPU, info.MemoryAvailMB, gpuDesc, len(info.Envs)))
	}

	if info.EnableShell {
		// 3. Read-only exec_cmd
		execResp, err := c.ExecCmd(ctx, protocol.ExecCmdRequest{
			Command:  "echo RIGLINK_SMOKE_OK",
			TimeoutS: 15,
		})
		if err != nil || execResp.ExitCode != 0 || !strings.Contains(execResp.Output, "RIGLINK_SMOKE_OK") {
			detail := ""
			if err != nil {
				detail = err.Error()
			} else {
				detail = fmt.Sprintf("exit=%d output=%q", execResp.ExitCode, strings.TrimSpace(execResp.Output))
			}
			record("exec_cmd (read-only)", false, detail)
		} else {
			record("exec_cmd (read-only)", true, fmt.Sprintf("exit=0 in %dms", execResp.DurationMS))
		}

		// 4. Async cpu_only job round-trip
		jobMeta, err := c.JobStart(ctx, protocol.JobStartRequest{
			Command:  "echo RIGLINK_JOB_SMOKE_OK",
			VRAMMode: protocol.VRAMCPUOnly,
			TimeoutS: 30,
		})
		if err != nil {
			record("job_start -> status -> logs", false, err.Error())
		} else {
			deadline := time.Now().Add(12 * time.Second)
			var finalState protocol.JobState
			for time.Now().Before(deadline) {
				st, stErr := c.JobStatus(ctx, jobMeta.JobID)
				if stErr == nil && st.Job != nil {
					finalState = st.Job.State
					if finalState == protocol.JobSucceeded || finalState == protocol.JobFailed || finalState == protocol.JobTimedOut || finalState == protocol.JobCancelled {
						break
					}
				}
				time.Sleep(250 * time.Millisecond)
			}
			logs, logErr := c.JobLogs(ctx, protocol.JobLogsRequest{JobID: jobMeta.JobID, Lines: 20})
			if finalState == protocol.JobSucceeded && logErr == nil && strings.Contains(logs.Log, "RIGLINK_JOB_SMOKE_OK") {
				record("job_start -> status -> logs", true, fmt.Sprintf("job=%s state=%s", jobMeta.JobID, finalState))
			} else {
				record("job_start -> status -> logs", false, fmt.Sprintf("job=%s state=%s logErr=%v", jobMeta.JobID, finalState, logErr))
			}
		}
	} else {
		record("shell smoke", true, "skipped (enable_shell=false on host)")
	}

	return steps, allOK
}
