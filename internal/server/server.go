package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"riglink/internal/config"
	"riglink/internal/discovery"
	"riglink/internal/execengine"
	"riglink/internal/fsops"
	"riglink/internal/protocol"
	"riglink/internal/scheduler"
	"riglink/internal/security"
	"riglink/internal/sysinfo"
)

// HostServer exposes the authenticated RigLink REST API over pinned-identity HTTPS.
type HostServer struct {
	Cfg        config.ServerConfig
	Cert       tls.Certificate
	CertSHA256 string
	Pairing    *security.PairingManager
	Tokens     *security.TokenStore
	FS         *fsops.Service
	Engine     *execengine.Engine
	Scheduler  *scheduler.Scheduler
	SysInfo    *sysinfo.Collector
	ListenPort int
}

// Handler returns the complete /api/v1/* HTTP router.
func (s *HostServer) Handler() http.Handler {
	mux := http.NewServeMux()

	// Unauthenticated pairing endpoint (protected by TLS identity verification + 6-digit single-use code + lockout).
	mux.HandleFunc("/api/v1/pair", s.handlePair)

	// Authenticated API endpoints.
	mux.HandleFunc("/api/v1/ping", s.requireAuth(s.handlePing))
	mux.HandleFunc("/api/v1/host_info", s.requireAuth(s.handleHostInfo))

	mux.HandleFunc("/api/v1/fs/list", s.requireAuth(s.handleFSList))
	mux.HandleFunc("/api/v1/fs/read", s.requireAuth(s.handleFSRead))
	mux.HandleFunc("/api/v1/fs/write", s.requireAuth(s.handleFSWrite))
	mux.HandleFunc("/api/v1/fs/edit", s.requireAuth(s.handleFSEdit))
	mux.HandleFunc("/api/v1/fs/search", s.requireAuth(s.handleFSSearch))
	mux.HandleFunc("/api/v1/fs/manage", s.requireAuth(s.handleFSManage))
	mux.HandleFunc("/api/v1/fs/upload", s.requireAuth(s.handleFSUpload))
	mux.HandleFunc("/api/v1/fs/download", s.requireAuth(s.handleFSDownload))

	mux.HandleFunc("/api/v1/exec", s.requireAuth(s.handleExec))

	mux.HandleFunc("/api/v1/jobs/start", s.requireAuth(s.handleJobStart))
	mux.HandleFunc("/api/v1/jobs/status", s.requireAuth(s.handleJobStatus))
	mux.HandleFunc("/api/v1/jobs/logs", s.requireAuth(s.handleJobLogs))
	mux.HandleFunc("/api/v1/jobs/kill", s.requireAuth(s.handleJobKill))

	return mux
}

// NewHTTPServer builds an *http.Server configured with the host's ECDSA P-256 TLS certificate.
// Timeouts are chosen deliberately: ReadTimeout guards slow-loris uploads while WriteTimeout
// (180s) comfortably exceeds exec_cmd's maximum 120s runtime so valid long commands are never
// prematurely aborted by the HTTP layer.
func (s *HostServer) NewHTTPServer() *http.Server {
	return &http.Server{
		Addr:              s.Cfg.ListenAddr,
		Handler:           s.Handler(),
		TLSConfig:         security.ServerTLSConfig(s.Cert),
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      180 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

func (s *HostServer) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			writeErr(w, http.StatusUnauthorized, "missing Bearer token", "unauthorized")
			return
		}
		rawToken := strings.TrimSpace(auth[len("bearer "):])
		if _, ok := s.Tokens.VerifyBearer(rawToken); !ok {
			writeErr(w, http.StatusUnauthorized, "invalid Bearer token", "unauthorized")
			return
		}
		next(w, r)
	}
}

func (s *HostServer) handlePair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required", "method_not_allowed")
		return
	}
	var req protocol.PairRequest
	if err := decodeJSON(w, r, &req, 16<<10); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error(), "bad_request")
		return
	}
	if err := s.Pairing.ValidateAndConsume(req.Code); err != nil {
		status := http.StatusUnauthorized
		code := "pairing_invalid"
		switch {
		case errors.Is(err, security.ErrPairingLocked):
			status = http.StatusTooManyRequests
			code = "pairing_locked"
		case errors.Is(err, security.ErrPairingExpired):
			status = http.StatusGone
			code = "pairing_expired"
		case errors.Is(err, security.ErrPairingUsed):
			status = http.StatusGone
			code = "pairing_used"
		}
		writeErr(w, status, err.Error(), code)
		return
	}

	clientID, rawToken, err := s.Tokens.AddDevice(req.DeviceName)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, fmt.Sprintf("persist paired device: %v", err), "internal_error")
		return
	}

	endpoints := discovery.LocalHostEndpoints(s.ListenPort)
	writeJSON(w, http.StatusOK, protocol.PairResponse{
		DeviceID:   s.Cfg.DeviceID,
		HostName:   s.Cfg.HostName,
		ClientID:   clientID,
		Token:      rawToken,
		Endpoints:  endpoints,
		CertSHA256: s.CertSHA256,
	})
}

func (s *HostServer) handlePing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET required", "method_not_allowed")
		return
	}
	writeJSON(w, http.StatusOK, protocol.PingResponse{
		OK:          true,
		DeviceID:    s.Cfg.DeviceID,
		HostName:    s.Cfg.HostName,
		Time:        time.Now().UTC(),
		AccessMode:  s.Cfg.AccessMode,
		AuthChecked: true,
	})
}

func (s *HostServer) handleHostInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST required", "method_not_allowed")
		return
	}
	refresh := strings.EqualFold(r.URL.Query().Get("refresh_envs"), "true") || r.URL.Query().Get("refresh_envs") == "1"
	if r.Method == http.MethodPost && r.ContentLength > 0 {
		var body struct {
			RefreshEnvs bool `json:"refresh_envs"`
		}
		if err := decodeJSON(w, r, &body, 8<<10); err == nil {
			refresh = body.RefreshEnvs
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	info := s.SysInfo.HostInfo(ctx, refresh, s.Scheduler.Summary())
	writeJSON(w, http.StatusOK, info)
}

func (s *HostServer) handleFSList(w http.ResponseWriter, r *http.Request) {
	var req protocol.FSListRequest
	if !requirePostJSON(w, r, &req, 64<<10) {
		return
	}
	resp, err := s.FS.List(req)
	writeResultOrErr(w, resp, err)
}

func (s *HostServer) handleFSRead(w http.ResponseWriter, r *http.Request) {
	var req protocol.FSReadRequest
	if !requirePostJSON(w, r, &req, 64<<10) {
		return
	}
	resp, err := s.FS.Read(req)
	writeResultOrErr(w, resp, err)
}

func (s *HostServer) handleFSWrite(w http.ResponseWriter, r *http.Request) {
	var req protocol.FSWriteRequest
	if !requirePostJSON(w, r, &req, 10<<20) { // matches 8 MB write limit + JSON overhead
		return
	}
	resp, err := s.FS.Write(req)
	writeResultOrErr(w, resp, err)
}

func (s *HostServer) handleFSEdit(w http.ResponseWriter, r *http.Request) {
	var req protocol.FSEditRequest
	if !requirePostJSON(w, r, &req, 8<<20) {
		return
	}
	resp, err := s.FS.Edit(req)
	writeResultOrErr(w, resp, err)
}

func (s *HostServer) handleFSSearch(w http.ResponseWriter, r *http.Request) {
	var req protocol.FSSearchRequest
	if !requirePostJSON(w, r, &req, 64<<10) {
		return
	}
	resp, err := s.FS.Search(req)
	writeResultOrErr(w, resp, err)
}

func (s *HostServer) handleFSManage(w http.ResponseWriter, r *http.Request) {
	var req protocol.FSManageRequest
	if !requirePostJSON(w, r, &req, 64<<10) {
		return
	}
	resp, err := s.FS.Manage(req)
	writeResultOrErr(w, resp, err)
}

// handleFSUpload streams raw binary bytes directly into a temp file inside the
// resolved target directory, checks optional X-Expected-SHA256, syncs, and
// atomically renames to the destination path (zero base64 overhead).
func (s *HostServer) handleFSUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeErr(w, http.StatusMethodNotAllowed, "POST or PUT required", "method_not_allowed")
		return
	}
	// Extend deadlines for large streaming file transfers (e.g. multi-GB datasets/weights).
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})

	rawPath := strings.TrimSpace(r.URL.Query().Get("path"))
	overwrite := !strings.EqualFold(r.URL.Query().Get("overwrite"), "false")

	resolved, err := s.FS.Policy.ResolvePath(rawPath, false)
	if err != nil {
		writeResultOrErr(w, nil, err)
		return
	}
	if info, statErr := os.Stat(resolved); statErr == nil {
		if info.IsDir() {
			writeErr(w, http.StatusBadRequest, "target path is a directory: "+resolved, "bad_request")
			return
		}
		if !overwrite {
			writeErr(w, http.StatusConflict, "file already exists and overwrite=false: "+resolved, "conflict")
			return
		}
	}

	parentDir := filepath.Dir(resolved)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		writeErr(w, http.StatusInternalServerError, "create parent dir: "+err.Error(), "internal_error")
		return
	}
	// Re-verify path boundary after creating parents.
	if _, err := s.FS.Policy.ResolvePath(rawPath, false); err != nil {
		writeResultOrErr(w, nil, err)
		return
	}

	start := time.Now()
	tmp, err := os.CreateTemp(parentDir, ".riglink-upload-*")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "create temp upload file: "+err.Error(), "internal_error")
		return
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(tmp, hasher), r.Body)
	if copyErr != nil {
		_ = tmp.Close()
		writeErr(w, http.StatusBadRequest, "upload stream interrupted: "+copyErr.Error(), "upload_error")
		return
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		writeErr(w, http.StatusInternalServerError, "sync uploaded file: "+err.Error(), "internal_error")
		return
	}
	if err := tmp.Close(); err != nil {
		writeErr(w, http.StatusInternalServerError, "close uploaded file: "+err.Error(), "internal_error")
		return
	}

	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if wantSHA := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Expected-SHA256"))); wantSHA != "" && wantSHA != gotSHA {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("sha256 mismatch: got %s, expected %s", gotSHA, wantSHA), "checksum_mismatch")
		return
	}

	if err := os.Rename(tmpPath, resolved); err != nil {
		writeErr(w, http.StatusInternalServerError, "commit uploaded file: "+err.Error(), "internal_error")
		return
	}
	cleanup = false

	writeJSON(w, http.StatusOK, map[string]any{
		"path":        resolved,
		"bytes":       written,
		"sha256":      gotSHA,
		"duration_ms": time.Since(start).Milliseconds(),
	})
}

// handleFSDownload streams a single remote file as application/octet-stream.
func (s *HostServer) handleFSDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET required", "method_not_allowed")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	rawPath := strings.TrimSpace(r.URL.Query().Get("path"))
	resolved, err := s.FS.Policy.ResolvePath(rawPath, true)
	if err != nil {
		writeResultOrErr(w, nil, err)
		return
	}
	info, err := os.Stat(resolved)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error(), "not_found")
		return
	}
	if info.IsDir() {
		writeErr(w, http.StatusBadRequest, "cannot stream-download a directory directly: "+resolved, "is_dir")
		return
	}

	f, err := os.Open(resolved)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error(), "open_error")
		return
	}
	defer f.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	// Use X-File-Size + HTTP Trailer (chunked) so large files stream in a single
	// pass while still providing end-to-end SHA-256 verification to the client.
	w.Header().Set("X-File-Size", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("Trailer", "X-Content-SHA256")
	w.WriteHeader(http.StatusOK)

	hasher := sha256.New()
	if _, copyErr := io.Copy(io.MultiWriter(w, hasher), f); copyErr == nil {
		w.Header().Set("X-Content-SHA256", hex.EncodeToString(hasher.Sum(nil)))
	}
}

func (s *HostServer) handleExec(w http.ResponseWriter, r *http.Request) {
	var req protocol.ExecCmdRequest
	if !requirePostJSON(w, r, &req, 256<<10) {
		return
	}
	resp, err := s.Engine.ExecSync(r.Context(), req)
	writeResultOrErr(w, resp, err)
}

func (s *HostServer) handleJobStart(w http.ResponseWriter, r *http.Request) {
	var req protocol.JobStartRequest
	if !requirePostJSON(w, r, &req, 256<<10) {
		return
	}
	resp, err := s.Scheduler.StartJobWithContext(r.Context(), req)
	writeResultOrErr(w, resp, err)
}

func (s *HostServer) handleJobStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST required", "method_not_allowed")
		return
	}
	jobID := strings.TrimSpace(r.URL.Query().Get("job_id"))
	if r.Method == http.MethodPost && r.ContentLength > 0 {
		var body struct {
			JobID string `json:"job_id"`
		}
		if err := decodeJSON(w, r, &body, 16<<10); err == nil && body.JobID != "" {
			jobID = body.JobID
		}
	}
	resp, err := s.Scheduler.Status(jobID)
	writeResultOrErr(w, resp, err)
}

func (s *HostServer) handleJobLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST required", "method_not_allowed")
		return
	}
	q := r.URL.Query()
	req := protocol.JobLogsRequest{
		JobID: strings.TrimSpace(q.Get("job_id")),
		Mode:  strings.TrimSpace(q.Get("mode")),
	}
	if v, err := strconv.Atoi(strings.TrimSpace(q.Get("lines"))); err == nil && v > 0 {
		req.Lines = v
	}
	if v, err := strconv.Atoi(strings.TrimSpace(q.Get("offset_line"))); err == nil && v > 0 {
		req.OffsetLine = v
	}
	if v, err := strconv.Atoi(strings.TrimSpace(q.Get("limit_lines"))); err == nil && v > 0 {
		req.LimitLines = v
	}
	if r.Method == http.MethodPost && r.ContentLength > 0 {
		var body protocol.JobLogsRequest
		if err := decodeJSON(w, r, &body, 16<<10); err == nil {
			if body.JobID != "" {
				req.JobID = body.JobID
			}
			if body.Lines > 0 {
				req.Lines = body.Lines
			}
			if body.Mode != "" {
				req.Mode = body.Mode
			}
			if body.OffsetLine > 0 {
				req.OffsetLine = body.OffsetLine
			}
			if body.LimitLines > 0 {
				req.LimitLines = body.LimitLines
			}
		}
	}
	resp, err := s.Scheduler.Logs(req)
	writeResultOrErr(w, resp, err)
}

func (s *HostServer) handleJobKill(w http.ResponseWriter, r *http.Request) {
	var body struct {
		JobID string `json:"job_id"`
	}
	if !requirePostJSON(w, r, &body, 16<<10) {
		return
	}
	resp, err := s.Scheduler.Kill(body.JobID)
	writeResultOrErr(w, resp, err)
}

func requirePostJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) bool {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required", "method_not_allowed")
		return false
	}
	if err := decodeJSON(w, r, dst, maxBytes); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error(), "bad_request")
		return false
	}
	return true
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON request body: %w", err)
	}
	return nil
}

func writeResultOrErr(w http.ResponseWriter, resp any, err error) {
	if err != nil {
		status := http.StatusBadRequest
		code := "tool_error"
		if errors.Is(err, fsops.ErrPathDenied) {
			status = http.StatusForbidden
			code = "path_denied"
		}
		writeErr(w, status, err.Error(), code)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func writeErr(w http.ResponseWriter, status int, msg, code string) {
	writeJSON(w, status, protocol.APIError{Error: msg, Code: code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
