package webui

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"riglink/internal/client"
	"riglink/internal/config"
	"riglink/internal/protocol"
	"riglink/internal/sysinfo"
)

// BrowserEntry is a unified file/folder row for both Local and Remote panes.
type BrowserEntry struct {
	Path    string    `json:"path"`
	Name    string    `json:"name"`
	Type    string    `json:"type"` // dir | file
	Ext     string    `json:"ext"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
	Hidden  bool      `json:"hidden,omitempty"`
}

// RootPreset is a quick-jump folder option in the address bar dropdown.
type RootPreset struct {
	Label string `json:"label"`
	Path  string `json:"path"`
}

type remoteUploadPart struct {
	targetID   string
	remotePath string
	uploadID   string
}

	// TransferTask tracks one user-initiated upload or download with pause/resume
// and per-workstation parallel execution support.
type TransferTask struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	TargetID         string     `json:"target_id,omitempty"`
	TargetName       string     `json:"target_name,omitempty"`
	Direction        string     `json:"direction"` // upload | download
	Conflict         string     `json:"conflict"`  // overwrite | skip | rename
	LocalPath        string     `json:"local_path"`
	RemotePath       string     `json:"remote_path"`
	SrcPath          string     `json:"src_path"`
	DstPath          string     `json:"dst_path"`
	State            string     `json:"state"` // queued | running | paused | done | failed | cancelled
	BytesDone        int64      `json:"bytes_done"`
	BytesTotal       int64      `json:"bytes_total"`
	FilesCount       int        `json:"files_count"`
	FilesSkipped     int        `json:"files_skipped,omitempty"`
	SpeedMBPS        float64    `json:"speed_mbps"`
	SpeedBytesPerSec float64    `json:"speed_bytes_per_sec"`
	Error            string     `json:"error,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	FinishedAt       *time.Time `json:"finished_at,omitempty"`

	completedFiles map[string]bool
	partFiles      map[string]bool
	remoteParts    map[string]remoteUploadPart
	pauseRequested bool
}

type transferManager struct {
	srv *Server

	mu        sync.Mutex
	tasks     map[string]*TransferTask
	order     []string
	cancels   map[string]context.CancelFunc
	targetChs map[string]chan string // one worker channel per target workstation for true multi-host parallelism
	stopCh    chan struct{}
	totalDone int
}

func newTransferManager(srv *Server) *transferManager {
	return &transferManager{
		srv:       srv,
		tasks:     make(map[string]*TransferTask),
		cancels:   make(map[string]context.CancelFunc),
		targetChs: make(map[string]chan string),
		stopCh:    make(chan struct{}),
	}
}

func (tm *transferManager) dispatchLocked(targetID, taskID string) chan string {
	key := strings.TrimSpace(targetID)
	if key == "" {
		key = "_default"
	}
	ch, ok := tm.targetChs[key]
	if !ok {
		ch = make(chan string, 256)
		tm.targetChs[key] = ch
		go tm.targetWorker(ch)
	}
	return ch
}

func (tm *transferManager) Stop() {
	select {
	case <-tm.stopCh:
		return
	default:
		close(tm.stopCh)
	}
	tm.CancelAll()
}

func (tm *transferManager) Enqueue(direction, name, localPath, remotePath, conflict string) TransferTask {
	return tm.EnqueueForTarget("", "", direction, name, localPath, remotePath, conflict)
}

func (tm *transferManager) EnqueueForTarget(targetID, targetName, direction, name, localPath, remotePath, conflict string) TransferTask {
	var b [4]byte
	_, _ = rand.Read(b[:])
	id := "tx-" + hex.EncodeToString(b[:])

	srcPath := localPath
	dstPath := remotePath
	if direction == "download" {
		srcPath = remotePath
		dstPath = localPath
	}

	var initTotal int64
	if direction == "upload" {
		if fi, err := os.Stat(localPath); err == nil && !fi.IsDir() {
			initTotal = fi.Size()
		}
	}

	task := &TransferTask{
		ID:             id,
		Name:           name,
		TargetID:       strings.TrimSpace(targetID),
		TargetName:     strings.TrimSpace(targetName),
		Direction:      direction,
		Conflict:       config.NormalizeConflictPolicy(conflict),
		LocalPath:      localPath,
		RemotePath:     remotePath,
		SrcPath:        srcPath,
		DstPath:        dstPath,
		State:          "queued",
		BytesTotal:     initTotal,
		CreatedAt:      time.Now().UTC(),
		completedFiles: make(map[string]bool),
		partFiles:      make(map[string]bool),
		remoteParts:    make(map[string]remoteUploadPart),
	}

	tm.mu.Lock()
	tm.tasks[id] = task
	tm.order = append(tm.order, id)
	ch := tm.dispatchLocked(task.TargetID, id)
	cp := snapshotTask(task)
	tm.mu.Unlock()

	select {
	case ch <- id:
	default:
	}
	return cp
}

func snapshotTask(t *TransferTask) TransferTask {
	cp := *t
	cp.completedFiles = nil
	cp.partFiles = nil
	cp.remoteParts = nil
	cp.pauseRequested = false
	return cp
}

func (tm *transferManager) List() ([]TransferTask, int, int, int) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	out := make([]TransferTask, 0, len(tm.order))
	active := 0
	paused := 0
	for i := len(tm.order) - 1; i >= 0; i-- {
		t, ok := tm.tasks[tm.order[i]]
		if !ok {
			continue
		}
		if t.State == "queued" || t.State == "running" {
			active++
		} else if t.State == "paused" {
			paused++
		}
		out = append(out, snapshotTask(t))
	}
	return out, tm.totalDone, active, paused
}

func (tm *transferManager) Pause(id string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	pauseOne := func(tid string, t *TransferTask) {
		switch t.State {
		case "queued":
			t.State = "paused"
			t.pauseRequested = true
			t.SpeedBytesPerSec = 0
			t.SpeedMBPS = 0
		case "running":
			t.pauseRequested = true
			t.State = "paused"
			t.SpeedBytesPerSec = 0
			t.SpeedMBPS = 0
			if c, ok := tm.cancels[tid]; ok {
				c()
			}
		}
	}
	if id == "" || id == "all" {
		for tid, t := range tm.tasks {
			pauseOne(tid, t)
		}
		return
	}
	if t, ok := tm.tasks[id]; ok {
		pauseOne(id, t)
	}
}

func (tm *transferManager) Resume(id string) {
	type item struct {
		ch chan string
		id string
	}
	var toEnqueue []item
	tm.mu.Lock()
	resumeOne := func(tid string, t *TransferTask, allowRetry bool) {
		if t.State == "paused" || (allowRetry && (t.State == "failed" || t.State == "cancelled")) {
			t.State = "queued"
			t.pauseRequested = false
			t.Error = ""
			t.FinishedAt = nil
			t.SpeedBytesPerSec = 0
			t.SpeedMBPS = 0
			ch := tm.dispatchLocked(t.TargetID, tid)
			toEnqueue = append(toEnqueue, item{ch: ch, id: tid})
		}
	}
	if id == "" || id == "all" {
		for _, tid := range tm.order {
			if t, ok := tm.tasks[tid]; ok {
				resumeOne(tid, t, false)
			}
		}
	} else if t, ok := tm.tasks[id]; ok {
		resumeOne(id, t, true)
	}
	tm.mu.Unlock()

	for _, it := range toEnqueue {
		select {
		case it.ch <- it.id:
		default:
		}
	}
}

func (tm *transferManager) Cancel(id string) {
	var partsToRemove []string
	var remotePartsToAbort []remoteUploadPart
	tm.mu.Lock()
	cancelOne := func(tid string, t *TransferTask) {
		if t.State == "queued" || t.State == "running" || t.State == "paused" {
			t.pauseRequested = false
			t.State = "cancelled"
			t.SpeedBytesPerSec = 0
			t.SpeedMBPS = 0
			now := time.Now().UTC()
			t.FinishedAt = &now
			if c, ok := tm.cancels[tid]; ok {
				c()
			}
			for p := range t.partFiles {
				partsToRemove = append(partsToRemove, p)
			}
			t.partFiles = make(map[string]bool)
			for _, rp := range t.remoteParts {
				remotePartsToAbort = append(remotePartsToAbort, rp)
			}
			t.remoteParts = make(map[string]remoteUploadPart)
		}
	}
	if id == "" || id == "all" {
		for tid, t := range tm.tasks {
			cancelOne(tid, t)
		}
	} else if t, ok := tm.tasks[id]; ok {
		cancelOne(id, t)
	}
	tm.mu.Unlock()

	if len(partsToRemove) > 0 {
		go func(paths []string) {
			for _, p := range paths {
				for attempt := 0; attempt < 6; attempt++ {
					if err := os.Remove(p); err == nil || os.IsNotExist(err) {
						break
					}
					time.Sleep(80 * time.Millisecond)
				}
			}
		}(partsToRemove)
	}
	if len(remotePartsToAbort) > 0 && tm.srv != nil {
		go func(items []remoteUploadPart) {
			// Give any in-flight cancelled upload stream a brief moment to close its
			// Windows file handle before requesting remote .part deletion.
			time.Sleep(150 * time.Millisecond)
			abortCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			for _, it := range items {
				cli, _, err := tm.srv.getRemoteClientFor(it.targetID)
				if err != nil || cli == nil {
					continue
				}
				_ = cli.AbortRemoteUpload(abortCtx, it.remotePath, it.uploadID)
			}
		}(remotePartsToAbort)
	}
}

func (tm *transferManager) CancelAll() { tm.Cancel("all") }

func (tm *transferManager) Clear(id string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if id != "" {
		if t, ok := tm.tasks[id]; ok && t.State != "running" && t.State != "queued" && t.State != "paused" {
			delete(tm.tasks, id)
		}
	} else {
		for tid, t := range tm.tasks {
			if t.State != "running" && t.State != "queued" && t.State != "paused" {
				delete(tm.tasks, tid)
			}
		}
	}
	var kept []string
	for _, tid := range tm.order {
		if _, ok := tm.tasks[tid]; ok {
			kept = append(kept, tid)
		}
	}
	tm.order = kept
}

func (tm *transferManager) targetWorker(ch <-chan string) {
	for {
		select {
		case <-tm.stopCh:
			return
		case id := <-ch:
			tm.runOne(id)
		}
	}
}

type speedSample struct {
	at    time.Time
	bytes int64
}

type slidingSpeed struct {
	samples []speedSample
}

func (s *slidingSpeed) record(now time.Time, totalBytes int64) float64 {
	// Reset window on rollback (e.g. retry) or first observation.
	if len(s.samples) > 0 && totalBytes < s.samples[len(s.samples)-1].bytes {
		s.samples = s.samples[:0]
	}
	s.samples = append(s.samples, speedSample{at: now, bytes: totalBytes})
	cutoff := now.Add(-1600 * time.Millisecond)
	drop := 0
	for drop < len(s.samples)-1 && s.samples[drop].at.Before(cutoff) {
		drop++
	}
	if drop > 0 {
		s.samples = append(s.samples[:0], s.samples[drop:]...)
	}
	if len(s.samples) < 2 {
		return 0
	}
	first := s.samples[0]
	last := s.samples[len(s.samples)-1]
	secs := last.at.Sub(first.at).Seconds()
	if secs < 0.05 {
		return 0
	}
	delta := last.bytes - first.bytes
	if delta < 0 {
		return 0
	}
	return math.Round((float64(delta)/secs)*100) / 100
}

func (tm *transferManager) runOne(id string) {
	tm.mu.Lock()
	task, ok := tm.tasks[id]
	if !ok || task.State != "queued" {
		tm.mu.Unlock()
		return
	}
	task.State = "running"
	task.pauseRequested = false
	targetID := task.TargetID
	dir := task.Direction
	localPath := task.LocalPath
	remotePath := task.RemotePath
	conflict := task.Conflict
	completedSnap := make(map[string]bool, len(task.completedFiles))
	for k, v := range task.completedFiles {
		completedSnap[k] = v
	}
	ctx, cancel := context.WithCancel(context.Background())
	tm.cancels[id] = cancel
	tm.mu.Unlock()

	defer func() {
		cancel()
		tm.mu.Lock()
		delete(tm.cancels, id)
		tm.mu.Unlock()
	}()

	cli, _, err := tm.srv.getRemoteClientFor(targetID)
	if err != nil {
		tm.finishTask(id, "failed", 0, 0, 0, 0, 0, err.Error())
		return
	}

	var progressMu sync.Mutex
	var win slidingSpeed
	lastUpdate := time.Time{}

	onProgress := func(done, total int64, _ string) {
		now := time.Now()
		progressMu.Lock()
		bps := win.record(now, done)
		if !lastUpdate.IsZero() && now.Sub(lastUpdate) < 120*time.Millisecond && done < total {
			progressMu.Unlock()
			return
		}
		lastUpdate = now
		progressMu.Unlock()

		mbps := math.Round((bps/(1024.0*1024.0))*100) / 100
		tm.mu.Lock()
		if t, ok := tm.tasks[id]; ok && t.State == "running" {
			t.BytesDone = done
			if total > 0 {
				t.BytesTotal = total
			}
			t.SpeedBytesPerSec = bps
			t.SpeedMBPS = mbps
		}
		tm.mu.Unlock()
	}

	opts := client.TransferOptions{
		Conflict:       conflict,
		TaskID:         id,
		CompletedFiles: completedSnap,
		OnFileCompleted: func(key string) {
			tm.mu.Lock()
			if t, ok := tm.tasks[id]; ok {
				if t.completedFiles == nil {
					t.completedFiles = make(map[string]bool)
				}
				t.completedFiles[key] = true
			}
			tm.mu.Unlock()
		},
		OnPartFile: func(localPartPath string) {
			tm.mu.Lock()
			if t, ok := tm.tasks[id]; ok {
				if t.partFiles == nil {
					t.partFiles = make(map[string]bool)
				}
				t.partFiles[localPartPath] = true
			}
			tm.mu.Unlock()
		},
		OnRemotePartFile: func(remoteFile, uploadID string) {
			tm.mu.Lock()
			if t, ok := tm.tasks[id]; ok {
				if t.remoteParts == nil {
					t.remoteParts = make(map[string]remoteUploadPart)
				}
				t.remoteParts[uploadID] = remoteUploadPart{
					targetID:   targetID,
					remotePath: remoteFile,
					uploadID:   uploadID,
				}
			}
			tm.mu.Unlock()
		},
		OnProgress: onProgress,
	}

	var res protocol.FSTransferResponse
	if dir == "upload" {
		res, err = cli.UploadPathWithOptions(ctx, localPath, remotePath, opts)
	} else {
		res, err = cli.DownloadPathWithOptions(ctx, remotePath, localPath, opts)
	}

	if err != nil {
		tm.mu.Lock()
		t, exists := tm.tasks[id]
		isPaused := exists && t.pauseRequested
		isCancelled := exists && t.State == "cancelled"
		tm.mu.Unlock()

		if isPaused {
			tm.mu.Lock()
			if t, ok := tm.tasks[id]; ok {
				t.State = "paused"
				t.SpeedBytesPerSec = 0
				t.SpeedMBPS = 0
			}
			tm.mu.Unlock()
			return
		}
		if isCancelled || ctx.Err() != nil {
			tm.finishTask(id, "cancelled", 0, 0, 0, 0, 0, "已取消")
		} else {
			tm.finishTask(id, "failed", 0, 0, 0, 0, 0, err.Error())
		}
		return
	}

	tm.mu.Lock()
	if t, ok := tm.tasks[id]; ok {
		t.partFiles = make(map[string]bool)
		t.remoteParts = make(map[string]remoteUploadPart)
	}
	tm.mu.Unlock()
	tm.finishTask(id, "done", res.BytesTransferred, res.BytesTransferred, res.FilesTransferred, res.FilesSkipped, res.SpeedBytesPerSec, "")
}

func (tm *transferManager) finishTask(id, state string, done, total int64, files, skipped int, bps float64, errMsg string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	t, ok := tm.tasks[id]
	if !ok {
		return
	}
	if t.State == "cancelled" && state != "done" {
		return
	}
	t.State = state
	t.pauseRequested = false
	if done > 0 || state == "done" {
		t.BytesDone = done
	}
	if total > 0 || state == "done" {
		t.BytesTotal = total
	}
	if files > 0 {
		t.FilesCount = files
	}
	t.FilesSkipped = skipped
	t.SpeedBytesPerSec = bps
	t.SpeedMBPS = math.Round((bps/(1024.0*1024.0))*100) / 100
	t.Error = errMsg
	now := time.Now().UTC()
	t.FinishedAt = &now
	if state == "done" {
		tm.totalDone++
	}
}

// --- Local & Remote File Browser HTTP Handlers ---

func (s *Server) handleLocalRoots(w http.ResponseWriter, r *http.Request) {
	var presets []RootPreset
	var drives []RootPreset
	seen := map[string]bool{}
	add := func(label, p string) {
		p = filepath.Clean(p)
		key := strings.ToLower(p)
		if p == "" || seen[key] {
			return
		}
		if _, err := os.Stat(p); err == nil {
			seen[key] = true
			presets = append(presets, RootPreset{Label: label, Path: p})
		}
	}

	homeDir := ""
	desktopDir := ""
	add("RigLink 目录", s.layout.BaseDir)
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		homeDir = filepath.Clean(home)
		desk := filepath.Join(homeDir, "Desktop")
		if st, sErr := os.Stat(desk); sErr == nil && st.IsDir() {
			desktopDir = desk
		}
		add("桌面", desk)
		add("下载", filepath.Join(homeDir, "Downloads"))
		add("用户目录", homeDir)
	}
	for _, d := range sysinfo.LocalDisks() {
		lbl := strings.TrimRight(d.Path, `\`)
		add(fmt.Sprintf("本地磁盘 (%s)", lbl), d.Path)
		drives = append(drives, RootPreset{Label: lbl, Path: d.Path})
	}

	defaultPath := s.layout.BaseDir
	if len(presets) > 0 && defaultPath == "" {
		defaultPath = presets[0].Path
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"default_path": defaultPath,
		"home_dir":     homeDir,
		"desktop_dir":  desktopDir,
		"drives":       drives,
		"presets":      presets,
	})
}

func (s *Server) handleLocalList(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("path"))
	if target == "" {
		target = s.layout.BaseDir
	}
	abs, err := filepath.Abs(target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	dirEntries, err := os.ReadDir(abs)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	entries := make([]BrowserEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		// Hide active resumable .part temp files and internal HWND lock files.
		if (strings.HasPrefix(de.Name(), ".riglink-") && strings.HasSuffix(de.Name(), ".part")) ||
			strings.EqualFold(de.Name(), ".riglink-ui.hwnd") {
			continue
		}
		fi, err := de.Info()
		if err != nil {
			continue
		}
		typ := "file"
		ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(de.Name())), ".")
		if de.IsDir() {
			typ = "dir"
			ext = ""
		}
		fullPath := filepath.Join(abs, de.Name())
		entries = append(entries, BrowserEntry{
			Path:    fullPath,
			Name:    de.Name(),
			Type:    typ,
			Ext:     ext,
			Size:    fi.Size(),
			ModTime: fi.ModTime().UTC(),
			Hidden:  IsLocalEntryHidden(fullPath, de.Name()),
		})
	}
	sortBrowserEntries(entries)

	parent := filepath.Dir(abs)
	if parent == abs {
		parent = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":    abs,
		"parent":  parent,
		"entries": entries,
	})
}

func (s *Server) handleLocalMkdir(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	p := strings.TrimSpace(req.Path)
	if p == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "path required"})
		return
	}
	if err := os.MkdirAll(p, 0o755); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"path": p})
}

func (s *Server) handleLocalDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Paths []string `json:"paths"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if len(req.Paths) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "paths required"})
		return
	}
	if err := MoveToRecycleBin(req.Paths); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":     len(req.Paths),
		"recycle_bin": true,
	})
}

func (s *Server) handleLocalRename(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Src     string `json:"src"`
		NewName string `json:"new_name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	src := strings.TrimSpace(req.Src)
	newName := strings.TrimSpace(req.NewName)
	if src == "" || newName == "" || strings.ContainsAny(newName, `/\:*?"<>|`) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid filename"})
		return
	}
	absSrc, err := filepath.Abs(src)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	dst := filepath.Join(filepath.Dir(absSrc), newName)
	if _, err := os.Stat(dst); err == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "target name already exists"})
		return
	}
	if err := os.Rename(absSrc, dst); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"src": absSrc, "dst": dst})
}

func (s *Server) handleLocalReveal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if err := RevealInExplorer(req.Path); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleRemoteFSRoots(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	cli, entry, err := s.getRemoteClientFor(target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	info, err := cli.HostInfo(ctx, false)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}

	var presets []RootPreset
	var drives []RootPreset
	var allowedRoots []RootPreset
	homeDir := strings.TrimSpace(info.UserHome)
	desktopDir := strings.TrimSpace(info.DesktopDir)
	if info.AccessMode == "scoped" && len(info.AllowedRoots) > 0 {
		for _, root := range info.AllowedRoots {
			presets = append(presets, RootPreset{Label: "授权目录: " + root, Path: root})
			allowedRoots = append(allowedRoots, RootPreset{Label: filepath.Base(root), Path: root})
		}
		homeDir = ""
		desktopDir = ""
	} else {
		if desktopDir != "" {
			presets = append(presets, RootPreset{Label: "远端桌面", Path: desktopDir})
		}
		if homeDir != "" {
			presets = append(presets, RootPreset{Label: "远端用户目录", Path: homeDir})
		}
		if strings.TrimSpace(info.BaseDir) != "" {
			presets = append(presets, RootPreset{Label: "远端 RigLink", Path: info.BaseDir})
		}
		for _, d := range info.Disks {
			lbl := strings.TrimRight(d.Path, `\`)
			presets = append(presets, RootPreset{Label: fmt.Sprintf("远端磁盘 (%s)", lbl), Path: d.Path})
			drives = append(drives, RootPreset{Label: lbl, Path: d.Path})
		}
	}

	defaultPath := ""
	if len(presets) > 0 {
		defaultPath = presets[0].Path
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"target_id":     entry.ID,
		"target_name":   entry.DisplayName(),
		"host_name":     info.HostName,
		"access_mode":   info.AccessMode,
		"default_path":  defaultPath,
		"home_dir":      homeDir,
		"desktop_dir":   desktopDir,
		"drives":        drives,
		"allowed_roots": allowedRoots,
		"presets":       presets,
	})
}

func isFallbackRemoteHidden(name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	switch strings.ToLower(name) {
	case "desktop.ini", "thumbs.db", "appdata", "application data", "cookies",
		"local settings", "my documents", "nethood", "printhood", "recent",
		"sendto", "start menu", "templates", "ntuser.dat", "$recycle.bin",
		"system volume information":
		return true
	}
	return false
}

func (s *Server) handleRemoteFSList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cli, _, err := s.getRemoteClientFor(strings.TrimSpace(q.Get("target")))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	target := strings.TrimSpace(q.Get("path"))
	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "path required"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	lr, err := cli.FSList(ctx, protocol.FSListRequest{
		Path:          target,
		Depth:         1,
		IncludeHidden: true,
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}

	entries := make([]BrowserEntry, 0, len(lr.Entries))
	for _, e := range lr.Entries {
		if (strings.HasPrefix(e.Name, ".riglink-") && strings.HasSuffix(e.Name, ".part")) ||
			strings.EqualFold(e.Name, ".riglink-ui.hwnd") {
			continue
		}
		ext := ""
		if e.Type != "dir" {
			ext = strings.TrimPrefix(strings.ToLower(filepath.Ext(e.Name)), ".")
		}
		entries = append(entries, BrowserEntry{
			Path:    e.Path,
			Name:    e.Name,
			Type:    e.Type,
			Ext:     ext,
			Size:    e.Size,
			ModTime: e.ModTime,
			Hidden:  e.Hidden || isFallbackRemoteHidden(e.Name),
		})
	}
	sortBrowserEntries(entries)

	cleanPath := filepath.Clean(lr.Path)
	parent := filepath.Dir(cleanPath)
	if parent == cleanPath {
		parent = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":    cleanPath,
		"parent":  parent,
		"entries": entries,
	})
}

func (s *Server) handleRemoteFSMkdir(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Target string `json:"target"`
		Path   string `json:"path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	cli, _, err := s.getRemoteClientFor(req.Target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	resp, err := cli.FSManage(ctx, protocol.FSManageRequest{Op: "mkdir", Src: strings.TrimSpace(req.Path)})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRemoteFSDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Target string   `json:"target"`
		Paths  []string `json:"paths"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if len(req.Paths) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "paths required"})
		return
	}
	cli, _, err := s.getRemoteClientFor(req.Target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	deleted := 0
	allRecycled := true
	for _, raw := range req.Paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		resp, err := cli.FSManage(ctx, protocol.FSManageRequest{
			Op:        "delete",
			Src:       p,
			Recursive: true,
		})
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if !resp.Recycled {
			allRecycled = false
		}
		deleted++
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":     deleted,
		"recycle_bin": deleted > 0 && allRecycled,
	})
}

func (s *Server) handleRemoteFSRename(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Target  string `json:"target"`
		Src     string `json:"src"`
		NewName string `json:"new_name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	cli, _, err := s.getRemoteClientFor(req.Target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	src := strings.TrimSpace(req.Src)
	newName := strings.TrimSpace(req.NewName)
	if src == "" || newName == "" || strings.ContainsAny(newName, `/\:*?"<>|`) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid filename"})
		return
	}
	parent := filepath.Dir(src)
	dst := strings.TrimRight(parent, `\/`) + `\` + newName
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	resp, err := cli.FSManage(ctx, protocol.FSManageRequest{
		Op:  "move",
		Src: src,
		Dst: dst,
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTransfers(w http.ResponseWriter, r *http.Request) {
	tasks, completedTotal, active, paused := s.transfers.List()
	writeJSON(w, http.StatusOK, map[string]any{
		"tasks":           tasks,
		"completed_total": completedTotal,
		"active_count":    active,
		"paused_count":    paused,
	})
}

func (s *Server) handleTransfersStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Target    string `json:"target"`
		Direction string `json:"direction"` // upload | download
		TargetDir string `json:"target_dir"`
		Conflict  string `json:"conflict"` // overwrite | skip | rename
		Items     []struct {
			Path     string `json:"path"`
			Name     string `json:"name"`
			Conflict string `json:"conflict,omitempty"`
		} `json:"items"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	dir := strings.ToLower(strings.TrimSpace(req.Direction))
	targetDir := strings.TrimSpace(req.TargetDir)
	if (dir != "upload" && dir != "download") || targetDir == "" || len(req.Items) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请先选择要传输的文件/文件夹并确认目标目录"})
		return
	}
	_, entry, err := s.getRemoteClientFor(req.Target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	defaultConflict := strings.TrimSpace(req.Conflict)
	if defaultConflict == "" {
		defaultConflict = config.LoadUIPrefs(s.layout.PrefsFile()).TransferConflict
	}
	defaultConflict = config.NormalizeConflictPolicy(defaultConflict)

	created := make([]TransferTask, 0, len(req.Items))
	for _, it := range req.Items {
		src := strings.TrimSpace(it.Path)
		name := strings.TrimSpace(it.Name)
		if src == "" {
			continue
		}
		if name == "" {
			name = filepath.Base(src)
		}
		itemConflict := defaultConflict
		if c := strings.TrimSpace(it.Conflict); c != "" {
			itemConflict = config.NormalizeConflictPolicy(c)
		}
		if dir == "upload" {
			remoteDst := strings.TrimRight(targetDir, `\/`) + `\` + name
			created = append(created, s.transfers.EnqueueForTarget(entry.ID, entry.DisplayName(), "upload", name, src, remoteDst, itemConflict))
		} else {
			localDst := filepath.Join(targetDir, name)
			created = append(created, s.transfers.EnqueueForTarget(entry.ID, entry.DisplayName(), "download", name, localDst, src, itemConflict))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"enqueued": created})
}

func (s *Server) handleTransfersPause(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req)
	s.transfers.Pause(req.ID)
	s.handleTransfers(w, r)
}

func (s *Server) handleTransfersResume(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req)
	s.transfers.Resume(req.ID)
	s.handleTransfers(w, r)
}

func (s *Server) handleTransfersCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req)
	s.transfers.Cancel(req.ID)
	s.handleTransfers(w, r)
}

func (s *Server) handleTransfersClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req)
	s.transfers.Clear(req.ID)
	s.handleTransfers(w, r)
}

func sortBrowserEntries(entries []BrowserEntry) {
	sort.Slice(entries, func(i, j int) bool {
		if (entries[i].Type == "dir") != (entries[j].Type == "dir") {
			return entries[i].Type == "dir"
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
}
