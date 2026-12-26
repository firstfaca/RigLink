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
	"sync"
	"time"

	"riglink/internal/audit"
	"riglink/internal/config"
	"riglink/internal/discovery"
	"riglink/internal/execengine"
	"riglink/internal/fsops"
	"riglink/internal/protocol"
	"riglink/internal/scheduler"
	"riglink/internal/security"
	"riglink/internal/sysinfo"
	"riglink/internal/version"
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
	Audit      *audit.Logger
	ListenPort int

	partMu       sync.Mutex
	trackedParts map[string]time.Time
}

func (s *HostServer) trackUploadPart(partPath string) {
	if partPath == "" {
		return
	}
	s.partMu.Lock()
	if s.trackedParts == nil {
		s.trackedParts = make(map[string]time.Time)
	}
	s.trackedParts[partPath] = time.Now().UTC()
	s.partMu.Unlock()
}

func (s *HostServer) untrackUploadPart(partPath string) {
	if partPath == "" {
		return
	}
	s.partMu.Lock()
	delete(s.trackedParts, partPath)
	s.partMu.Unlock()
}

// CleanupStaleUploadParts removes abandoned .riglink-up-*.part files tracked by
// this host whose last modification time exceeds maxAge.
func (s *HostServer) CleanupStaleUploadParts(maxAge time.Duration) int {
	if maxAge <= 0 {
		maxAge = 24 * time.Hour
	}
	cutoff := time.Now().Add(-maxAge)

	s.partMu.Lock()
	snapshot := make([]string, 0, len(s.trackedParts))
	for p := range s.trackedParts {
		snapshot = append(snapshot, p)
	}
	s.partMu.Unlock()

	removed := 0
	for _, p := range snapshot {
		fi, err := os.Stat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				s.untrackUploadPart(p)
			}
			continue
		}
		if fi.ModTime().Before(cutoff) {
			if os.Remove(p) == nil {
				s.untrackUploadPart(p)
				removed++
			}
		}
	}
	return removed
}

func removeFileWithRetry(path string) (bool, error) {
	var lastErr error
	for i := 0; i < 8; i++ {
		err := os.Remove(path)
		if err == nil {
			return true, nil
		}
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		lastErr = err
		time.Sleep(80 * time.Millisecond)
	}
	return false, lastErr
}

type authClientCtxKey struct{}

func authClientFromReq(r *http.Request) config.PairedDevice {
	if v, ok := r.Context().Value(authClientCtxKey{}).(config.PairedDevice); ok {
		return v
	}
	return config.PairedDevice{}
}

func (s *HostServer) recordAudit(r *http.Request, action, target string, ok bool, detail string) {
	if s.Audit == nil {
		return
	}
	dev := authClientFromReq(r)
	s.Audit.Record(audit.Entry{
		ClientID:   dev.ClientID,
		ClientName: dev.DeviceName,
		RemoteAddr: r.RemoteAddr,
		Action:     action,
		Target:     target,
		OK:         ok,
		Detail:     detail,
	})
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

	// Bidirectional in-memory link speedtest endpoints (zero disk I/O).
	mux.HandleFunc("/api/v1/net/speedtest/download", s.requireAuth(s.handleSpeedTestDownload))
	mux.HandleFunc("/api/v1/net/speedtest/upload", s.requireAuth(s.handleSpeedTestUpload))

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
		dev, err := s.Tokens.VerifyBearerStatus(rawToken)
		if err != nil {
			if errors.Is(err, security.ErrDeviceSuspended) {
				if s.Audit != nil {
					s.Audit.Record(audit.Entry{
						ClientID:   dev.ClientID,
						ClientName: dev.DeviceName,
						RemoteAddr: r.RemoteAddr,
						Action:     "auth_blocked",
						Target:     r.URL.Path,
						OK:         false,
						Detail:     "device temporarily suspended by host",
					})
				}
				writeErr(w, http.StatusForbidden, "this device is temporarily suspended by the host", "device_suspended")
				return
			}
			writeErr(w, http.StatusUnauthorized, "invalid Bearer token", "unauthorized")
			return
		}
		ctx := context.WithValue(r.Context(), authClientCtxKey{}, dev)
		next(w, r.WithContext(ctx))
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
	if s.Audit != nil {
		s.Audit.Record(audit.Entry{
			ClientID:   clientID,
			ClientName: req.DeviceName,
			RemoteAddr: r.RemoteAddr,
			Action:     "pair",
			Target:     clientID,
			OK:         true,
			Detail:     "device paired successfully",
		})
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
		Version:     version.Version,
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
	s.recordAudit(r, "fs_write", req.Path, err == nil, errDetail(err, fmt.Sprintf("%d bytes", resp.BytesWritten)))
	writeResultOrErr(w, resp, err)
}

func (s *HostServer) handleFSEdit(w http.ResponseWriter, r *http.Request) {
	var req protocol.FSEditRequest
	if !requirePostJSON(w, r, &req, 8<<20) {
		return
	}
	resp, err := s.FS.Edit(req)
	s.recordAudit(r, "fs_edit", req.Path, err == nil, errDetail(err, fmt.Sprintf("%d replacements", resp.Replacements)))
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
	detail := req.Op
	if req.Dst != "" {
		detail += " -> " + req.Dst
	}
	s.recordAudit(r, "fs_"+strings.ToLower(strings.TrimSpace(req.Op)), req.Src, err == nil, errDetail(err, detail))
	writeResultOrErr(w, resp, err)
}

// handleFSUpload streams raw binary bytes directly into a temp file inside the
// resolved target directory. Supports both single-shot streaming (v0.1.0 compatible)
// and resumable chunk/offset uploads via upload_id + offset + final, plus conflict
// policies (overwrite | skip | rename) and GET offset probing.
func (s *HostServer) handleFSUpload(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rawPath := strings.TrimSpace(q.Get("path"))
	uploadID := sanitizeUploadID(q.Get("upload_id"))

	// GET probes existing partial upload offset for resumable transfers.
	if r.Method == http.MethodGet {
		resolved, err := s.FS.Policy.ResolvePath(rawPath, false)
		if err != nil {
			writeResultOrErr(w, nil, err)
			return
		}
		partPath := ""
		var offset int64
		exists := false
		if uploadID != "" {
			partPath = filepath.Join(filepath.Dir(resolved), ".riglink-up-"+uploadID+".part")
			if fi, statErr := os.Stat(partPath); statErr == nil && !fi.IsDir() {
				offset = fi.Size()
				exists = true
			}
		}
		destExists := false
		var destSize int64
		if fi, statErr := os.Stat(resolved); statErr == nil && !fi.IsDir() {
			destExists = true
			destSize = fi.Size()
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"exists":      exists,
			"offset":      offset,
			"dest_exists": destExists,
			"dest_size":   destSize,
			"resumable":   true,
		})
		return
	}

	// DELETE aborts an interrupted/cancelled resumable upload and removes its .part file.
	if r.Method == http.MethodDelete {
		if uploadID == "" {
			writeErr(w, http.StatusBadRequest, "upload_id is required", "bad_request")
			return
		}
		resolved, err := s.FS.Policy.ResolvePath(rawPath, false)
		if err != nil {
			writeResultOrErr(w, nil, err)
			return
		}
		partPath := filepath.Join(filepath.Dir(resolved), ".riglink-up-"+uploadID+".part")
		deleted, rmErr := removeFileWithRetry(partPath)
		if rmErr != nil {
			writeErr(w, http.StatusInternalServerError, "remove upload part file: "+rmErr.Error(), "internal_error")
			return
		}
		s.untrackUploadPart(partPath)
		s.recordAudit(r, "fs_upload_abort", resolved, true, fmt.Sprintf("deleted=%v", deleted))
		writeJSON(w, http.StatusOK, map[string]any{
			"deleted": deleted,
			"path":    resolved,
		})
		return
	}

	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeErr(w, http.StatusMethodNotAllowed, "GET, POST, PUT or DELETE required", "method_not_allowed")
		return
	}
	// Extend deadlines for large streaming file transfers (e.g. multi-GB datasets/weights).
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})

	overwrite := !strings.EqualFold(q.Get("overwrite"), "false")
	conflict := strings.ToLower(strings.TrimSpace(q.Get("conflict")))
	if conflict == "" {
		if overwrite {
			conflict = config.ConflictOverwrite
		} else {
			conflict = config.ConflictSkip
		}
	}
	offset := int64(0)
	if offStr := strings.TrimSpace(q.Get("offset")); offStr != "" {
		parsed, err := strconv.ParseInt(offStr, 10, 64)
		if err != nil || parsed < 0 {
			writeErr(w, http.StatusBadRequest, "invalid offset", "bad_request")
			return
		}
		offset = parsed
	}
	isFinal := !strings.EqualFold(strings.TrimSpace(q.Get("final")), "false")

	resolved, err := s.FS.Policy.ResolvePath(rawPath, false)
	if err != nil {
		writeResultOrErr(w, nil, err)
		return
	}

	// Conflict handling on initial chunk (offset == 0).
	if offset == 0 {
		if info, statErr := os.Stat(resolved); statErr == nil {
			if info.IsDir() {
				writeErr(w, http.StatusBadRequest, "target path is a directory: "+resolved, "bad_request")
				return
			}
			switch conflict {
			case config.ConflictSkip:
				if strings.EqualFold(q.Get("overwrite"), "false") && q.Get("conflict") == "" {
					writeErr(w, http.StatusConflict, "file already exists and overwrite=false: "+resolved, "conflict")
					return
				}
				_, _ = io.Copy(io.Discard, r.Body)
				writeJSON(w, http.StatusOK, map[string]any{
					"path":    resolved,
					"bytes":   info.Size(),
					"skipped": true,
				})
				return
			case config.ConflictRename:
				resolved = uniquePathCandidate(resolved)
				if _, pErr := s.FS.Policy.ResolvePath(resolved, false); pErr != nil {
					writeResultOrErr(w, nil, pErr)
					return
				}
			}
		}
	}

	parentDir := filepath.Dir(resolved)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		writeErr(w, http.StatusInternalServerError, "create parent dir: "+err.Error(), "internal_error")
		return
	}
	if _, err := s.FS.Policy.ResolvePath(resolved, false); err != nil {
		writeResultOrErr(w, nil, err)
		return
	}

	start := time.Now()
	var (
		tmp     *os.File
		tmpPath string
		cleanup bool
	)

	if uploadID != "" {
		tmpPath = filepath.Join(parentDir, ".riglink-up-"+uploadID+".part")
		if offset == 0 {
			tmp, err = os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "create upload part file: "+err.Error(), "internal_error")
				return
			}
			setFileHidden(tmpPath, true)
		} else {
			fi, statErr := os.Stat(tmpPath)
			if statErr != nil || fi.IsDir() {
				writeJSON(w, http.StatusConflict, map[string]any{
					"error":         "partial upload not found on host",
					"code":          "offset_mismatch",
					"actual_offset": 0,
				})
				return
			}
			if fi.Size() != offset {
				writeJSON(w, http.StatusConflict, map[string]any{
					"error":         fmt.Sprintf("offset mismatch: client=%d host=%d", offset, fi.Size()),
					"code":          "offset_mismatch",
					"actual_offset": fi.Size(),
				})
				return
			}
			tmp, err = os.OpenFile(tmpPath, os.O_WRONLY|os.O_APPEND, 0o644)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "open upload part file: "+err.Error(), "internal_error")
				return
			}
		}
		s.trackUploadPart(tmpPath)
		// Keep .part on interruption so resumable uploads can continue; cancelled
		// transfers explicitly call DELETE /api/v1/fs/upload to remove it.
		cleanup = false
	} else {
		tmp, err = os.CreateTemp(parentDir, ".riglink-upload-*")
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "create temp upload file: "+err.Error(), "internal_error")
			return
		}
		tmpPath = tmp.Name()
		setFileHidden(tmpPath, true)
		cleanup = true
	}
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	chunkHasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(tmp, chunkHasher), r.Body)
	if copyErr != nil {
		_ = tmp.Close()
		s.recordAudit(r, "fs_upload", resolved, false, "upload stream interrupted: "+copyErr.Error())
		writeErr(w, http.StatusBadRequest, "upload stream interrupted: "+copyErr.Error(), "upload_error")
		return
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		s.recordAudit(r, "fs_upload", resolved, false, "sync uploaded file: "+err.Error())
		writeErr(w, http.StatusInternalServerError, "sync uploaded file: "+err.Error(), "internal_error")
		return
	}
	if err := tmp.Close(); err != nil {
		s.recordAudit(r, "fs_upload", resolved, false, "close uploaded file: "+err.Error())
		writeErr(w, http.StatusInternalServerError, "close uploaded file: "+err.Error(), "internal_error")
		return
	}

	totalSize := offset + written
	if !isFinal {
		writeJSON(w, http.StatusOK, map[string]any{
			"path":        resolved,
			"bytes":       totalSize,
			"chunk_bytes": written,
			"partial":     true,
			"duration_ms": time.Since(start).Milliseconds(),
		})
		return
	}

	var gotSHA string
	if offset == 0 {
		gotSHA = hex.EncodeToString(chunkHasher.Sum(nil))
	} else {
		sum, hErr := hashFileSHA256(tmpPath)
		if hErr != nil {
			writeErr(w, http.StatusInternalServerError, "hash uploaded file: "+hErr.Error(), "internal_error")
			return
		}
		gotSHA = sum
	}
	if wantSHA := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Expected-SHA256"))); wantSHA != "" && wantSHA != gotSHA {
		_ = os.Remove(tmpPath)
		s.untrackUploadPart(tmpPath)
		msg := fmt.Sprintf("sha256 mismatch: got %s, expected %s", gotSHA, wantSHA)
		s.recordAudit(r, "fs_upload", resolved, false, msg)
		writeErr(w, http.StatusBadRequest, msg, "checksum_mismatch")
		return
	}

	// Restore normal visibility before atomic rename so the final file is never hidden.
	setFileHidden(tmpPath, false)
	if err := config.RenameOverwrite(tmpPath, resolved); err != nil {
		s.recordAudit(r, "fs_upload", resolved, false, "commit uploaded file: "+err.Error())
		writeErr(w, http.StatusInternalServerError, "commit uploaded file: "+err.Error(), "internal_error")
		return
	}
	cleanup = false
	s.untrackUploadPart(tmpPath)

	s.recordAudit(r, "fs_upload", resolved, true, fmt.Sprintf("%d bytes", totalSize))
	writeJSON(w, http.StatusOK, map[string]any{
		"path":        resolved,
		"bytes":       totalSize,
		"sha256":      gotSHA,
		"duration_ms": time.Since(start).Milliseconds(),
	})
}

// handleFSDownload streams a single remote file as application/octet-stream,
// supporting optional `offset=<bytes>` for resumable downloads.
func (s *HostServer) handleFSDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET required", "method_not_allowed")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	q := r.URL.Query()
	rawPath := strings.TrimSpace(q.Get("path"))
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

	offset := int64(0)
	if offStr := strings.TrimSpace(q.Get("offset")); offStr != "" {
		parsed, pErr := strconv.ParseInt(offStr, 10, 64)
		if pErr != nil || parsed < 0 {
			writeErr(w, http.StatusBadRequest, "invalid offset", "bad_request")
			return
		}
		if parsed > info.Size() {
			writeErr(w, http.StatusRequestedRangeNotSatisfiable, "offset exceeds file size", "range_invalid")
			return
		}
		offset = parsed
	}

	f, err := os.Open(resolved)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error(), "open_error")
		return
	}
	defer f.Close()

	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error(), "seek_error")
			return
		}
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	// Use X-File-Size + HTTP Trailer (chunked) so large files stream in a single
	// pass while still providing end-to-end SHA-256 verification to the client.
	w.Header().Set("X-File-Size", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("X-File-Mtime", strconv.FormatInt(info.ModTime().UTC().UnixNano(), 10))
	w.Header().Set("X-File-Offset", strconv.FormatInt(offset, 10))
	if offset == 0 {
		w.Header().Set("Trailer", "X-Content-SHA256")
	} else {
		w.Header().Set("Trailer", "X-Range-SHA256")
	}
	w.WriteHeader(http.StatusOK)

	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(w, hasher), f)
	if copyErr == nil {
		sumHex := hex.EncodeToString(hasher.Sum(nil))
		if offset == 0 {
			w.Header().Set("X-Content-SHA256", sumHex)
		} else {
			w.Header().Set("X-Range-SHA256", sumHex)
		}
		s.recordAudit(r, "fs_download", resolved, true, fmt.Sprintf("%d bytes (offset=%d)", written, offset))
	}
}

func (s *HostServer) handleExec(w http.ResponseWriter, r *http.Request) {
	var req protocol.ExecCmdRequest
	if !requirePostJSON(w, r, &req, 256<<10) {
		return
	}
	resp, err := s.Engine.ExecSync(r.Context(), req)
	s.recordAudit(r, "exec_cmd", req.Command, err == nil && resp.ExitCode == 0, errDetail(err, fmt.Sprintf("exit=%d (%dms)", resp.ExitCode, resp.DurationMS)))
	writeResultOrErr(w, resp, err)
}

func (s *HostServer) handleJobStart(w http.ResponseWriter, r *http.Request) {
	var req protocol.JobStartRequest
	if !requirePostJSON(w, r, &req, 256<<10) {
		return
	}
	resp, err := s.Scheduler.StartJobWithContext(r.Context(), req)
	s.recordAudit(r, "job_start", req.Command, err == nil, errDetail(err, fmt.Sprintf("job=%s mode=%s", resp.JobID, resp.VRAMMode)))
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
	s.recordAudit(r, "job_kill", body.JobID, err == nil, errDetail(err, string(resp.State)))
	writeResultOrErr(w, resp, err)
}

// speedTestChunk is a shared 64 KiB pseudo-random-like buffer reused by in-memory
// link speedtests to prevent TLS/NIC compression bias with zero disk I/O.
var speedTestChunk = func() []byte {
	buf := make([]byte, 64*1024)
	var x uint32 = 0x9E3779B9
	for i := range buf {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		buf[i] = byte(x)
	}
	return buf
}()

func (s *HostServer) handleSpeedTestDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET required", "method_not_allowed")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	total := int64(32 * 1024 * 1024)
	if v, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("bytes")), 10, 64); err == nil && v > 0 {
		total = v
	}
	const maxSpeedBytes = 256 * 1024 * 1024
	if total > maxSpeedBytes {
		total = maxSpeedBytes
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Speedtest-Bytes", strconv.FormatInt(total, 10))
	w.WriteHeader(http.StatusOK)

	rem := total
	for rem > 0 {
		if r.Context().Err() != nil {
			break
		}
		n := int64(len(speedTestChunk))
		if rem < n {
			n = rem
		}
		written, err := w.Write(speedTestChunk[:n])
		if err != nil {
			break
		}
		rem -= int64(written)
	}
	s.recordAudit(r, "speedtest_dl", "", true, fmt.Sprintf("%d bytes streamed", total-rem))
}

func (s *HostServer) handleSpeedTestUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeErr(w, http.StatusMethodNotAllowed, "POST or PUT required", "method_not_allowed")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})

	const maxSpeedBytes = 256 * 1024 * 1024
	start := time.Now()
	n, err := io.Copy(io.Discard, io.LimitReader(r.Body, maxSpeedBytes))
	elapsed := time.Since(start)
	if err != nil && n == 0 {
		writeErr(w, http.StatusBadRequest, "upload speedtest interrupted: "+err.Error(), "speedtest_error")
		return
	}
	bps := 0.0
	if secs := elapsed.Seconds(); secs > 0.0001 {
		bps = float64(n) / secs
	}
	s.recordAudit(r, "speedtest_ul", "", true, fmt.Sprintf("%d bytes in %dms", n, elapsed.Milliseconds()))
	writeJSON(w, http.StatusOK, map[string]any{
		"bytes":         n,
		"duration_ms":   elapsed.Milliseconds(),
		"bytes_per_sec": bps,
	})
}

func sanitizeUploadID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(raw) && b.Len() < 48; i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func uniquePathCandidate(path string) string {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	for i := 1; i < 1000; i++ {
		cand := filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
		if _, err := os.Stat(cand); os.IsNotExist(err) {
			return cand
		}
	}
	return filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, time.Now().Unix(), ext))
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func errDetail(err error, okDetail string) string {
	if err != nil {
		return err.Error()
	}
	return okDetail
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
