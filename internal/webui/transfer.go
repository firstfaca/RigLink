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
}

// RootPreset is a quick-jump folder option in the address bar dropdown.
type RootPreset struct {
	Label string `json:"label"`
	Path  string `json:"path"`
}

// TransferTask tracks one user-initiated upload or download in the UU-style queue.
type TransferTask struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Direction  string     `json:"direction"` // upload | download
	LocalPath  string     `json:"local_path"`
	RemotePath string     `json:"remote_path"`
	SrcPath    string     `json:"src_path"`
	DstPath    string     `json:"dst_path"`
	State      string     `json:"state"` // queued | running | done | failed | cancelled
	BytesDone  int64      `json:"bytes_done"`
	BytesTotal int64      `json:"bytes_total"`
	FilesCount int        `json:"files_count"`
	SpeedMBPS  float64    `json:"speed_mbps"`
	Error      string     `json:"error,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

type transferManager struct {
	srv *Server

	mu         sync.Mutex
	tasks      map[string]*TransferTask
	order      []string
	cancels    map[string]context.CancelFunc
	queueCh    chan string
	stopCh     chan struct{}
	totalDone  int
}

func newTransferManager(srv *Server) *transferManager {
	tm := &transferManager{
		srv:     srv,
		tasks:   make(map[string]*TransferTask),
		cancels: make(map[string]context.CancelFunc),
		queueCh: make(chan string, 256),
		stopCh:  make(chan struct{}),
	}
	go tm.worker()
	return tm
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

func (tm *transferManager) Enqueue(direction, name, localPath, remotePath string) TransferTask {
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
		ID:         id,
		Name:       name,
		Direction:  direction,
		LocalPath:  localPath,
		RemotePath: remotePath,
		SrcPath:    srcPath,
		DstPath:    dstPath,
		State:      "queued",
		BytesTotal: initTotal,
		CreatedAt:  time.Now().UTC(),
	}

	tm.mu.Lock()
	tm.tasks[id] = task
	tm.order = append(tm.order, id)
	cp := *task
	tm.mu.Unlock()

	select {
	case tm.queueCh <- id:
	default:
	}
	return cp
}

func (tm *transferManager) List() ([]TransferTask, int, int) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	out := make([]TransferTask, 0, len(tm.order))
	active := 0
	for i := len(tm.order) - 1; i >= 0; i-- {
		t, ok := tm.tasks[tm.order[i]]
		if !ok {
			continue
		}
		if t.State == "queued" || t.State == "running" {
			active++
		}
		out = append(out, *t)
	}
	return out, tm.totalDone, active
}

func (tm *transferManager) Cancel(id string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if id == "" || id == "all" {
		for tid, t := range tm.tasks {
			if t.State == "queued" || t.State == "running" {
				t.State = "cancelled"
				now := time.Now().UTC()
				t.FinishedAt = &now
				if c, ok := tm.cancels[tid]; ok {
					c()
				}
			}
		}
		return
	}
	if t, ok := tm.tasks[id]; ok {
		if t.State == "queued" || t.State == "running" {
			t.State = "cancelled"
			now := time.Now().UTC()
			t.FinishedAt = &now
			if c, ok := tm.cancels[id]; ok {
				c()
			}
		}
	}
}

func (tm *transferManager) CancelAll() { tm.Cancel("all") }

func (tm *transferManager) Clear(id string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if id != "" {
		if t, ok := tm.tasks[id]; ok && t.State != "running" && t.State != "queued" {
			delete(tm.tasks, id)
		}
	} else {
		for tid, t := range tm.tasks {
			if t.State != "running" && t.State != "queued" {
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

func (tm *transferManager) worker() {
	for {
		select {
		case <-tm.stopCh:
			return
		case id := <-tm.queueCh:
			tm.runOne(id)
		}
	}
}

func (tm *transferManager) runOne(id string) {
	tm.mu.Lock()
	task, ok := tm.tasks[id]
	if !ok || task.State != "queued" {
		tm.mu.Unlock()
		return
	}
	task.State = "running"
	dir := task.Direction
	localPath := task.LocalPath
	remotePath := task.RemotePath
	ctx, cancel := context.WithCancel(context.Background())
	tm.cancels[id] = cancel
	tm.mu.Unlock()

	defer func() {
		cancel()
		tm.mu.Lock()
		delete(tm.cancels, id)
		tm.mu.Unlock()
	}()

	cli, err := tm.srv.getRemoteClient()
	if err != nil {
		tm.finishTask(id, "failed", 0, 0, 0, 0, err.Error())
		return
	}

	started := time.Now()
	var progressMu sync.Mutex
	lastUpdate := time.Time{}
	onProgress := func(done, total int64, _ string) {
		now := time.Now()
		progressMu.Lock()
		if !lastUpdate.IsZero() && now.Sub(lastUpdate) < 120*time.Millisecond && done < total {
			progressMu.Unlock()
			return
		}
		lastUpdate = now
		progressMu.Unlock()
		secs := now.Sub(started).Seconds()
		speed := 0.0
		if secs > 0.01 {
			speed = math.Round(((float64(done)/(1024.0*1024.0))/secs)*100) / 100
		}
		tm.mu.Lock()
		if t, ok := tm.tasks[id]; ok && t.State == "running" {
			t.BytesDone = done
			if total > 0 {
				t.BytesTotal = total
			}
			t.SpeedMBPS = speed
		}
		tm.mu.Unlock()
	}

	var res protocol.FSTransferResponse
	if dir == "upload" {
		res, err = cli.UploadPath(ctx, localPath, remotePath, true, onProgress)
	} else {
		res, err = cli.DownloadPath(ctx, remotePath, localPath, true, onProgress)
	}

	if err != nil {
		if ctx.Err() != nil {
			tm.finishTask(id, "cancelled", 0, 0, 0, 0, "已取消")
		} else {
			tm.finishTask(id, "failed", 0, 0, 0, 0, err.Error())
		}
		return
	}
	tm.finishTask(id, "done", res.BytesTransferred, res.BytesTransferred, res.FilesTransferred, res.SpeedMBPS, "")
}

func (tm *transferManager) finishTask(id, state string, done, total int64, files int, speed float64, errMsg string) {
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
	if done > 0 || state == "done" {
		t.BytesDone = done
	}
	if total > 0 || state == "done" {
		t.BytesTotal = total
	}
	if files > 0 {
		t.FilesCount = files
	}
	t.SpeedMBPS = speed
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

	add("RigLink 目录", s.layout.BaseDir)
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		add("桌面", filepath.Join(home, "Desktop"))
		add("下载", filepath.Join(home, "Downloads"))
		add("用户目录", home)
	}
	for _, d := range sysinfo.LocalDisks() {
		add(fmt.Sprintf("本地磁盘 (%s)", strings.TrimRight(d.Path, `\`)), d.Path)
	}

	defaultPath := s.layout.BaseDir
	if len(presets) > 0 && defaultPath == "" {
		defaultPath = presets[0].Path
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"default_path": defaultPath,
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
		entries = append(entries, BrowserEntry{
			Path:    filepath.Join(abs, de.Name()),
			Name:    de.Name(),
			Type:    typ,
			Ext:     ext,
			Size:    fi.Size(),
			ModTime: fi.ModTime().UTC(),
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

func (s *Server) handleRemoteFSRoots(w http.ResponseWriter, r *http.Request) {
	cli, err := s.getRemoteClient()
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
	if info.AccessMode == "scoped" && len(info.AllowedRoots) > 0 {
		for _, root := range info.AllowedRoots {
			presets = append(presets, RootPreset{Label: "授权目录: " + root, Path: root})
		}
	} else {
		// In full_host mode, try discovering remote Desktop quickly via exec_cmd if enabled.
		if info.EnableShell {
			if ex, exErr := cli.ExecCmd(ctx, protocol.ExecCmdRequest{
				Command:  `[Environment]::GetFolderPath('Desktop')`,
				TimeoutS: 6,
			}); exErr == nil && ex.ExitCode == 0 {
				if desk := strings.TrimSpace(ex.Output); desk != "" {
					presets = append(presets, RootPreset{Label: "远端桌面", Path: desk})
				}
			}
		}
		for _, d := range info.Disks {
			presets = append(presets, RootPreset{Label: fmt.Sprintf("远端磁盘 (%s)", strings.TrimRight(d.Path, `\`)), Path: d.Path})
		}
	}

	defaultPath := ""
	if len(presets) > 0 {
		defaultPath = presets[0].Path
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"host_name":    info.HostName,
		"access_mode":  info.AccessMode,
		"default_path": defaultPath,
		"presets":      presets,
	})
}

func (s *Server) handleRemoteFSList(w http.ResponseWriter, r *http.Request) {
	cli, err := s.getRemoteClient()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	target := strings.TrimSpace(r.URL.Query().Get("path"))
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
	cli, err := s.getRemoteClient()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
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

func (s *Server) handleTransfers(w http.ResponseWriter, r *http.Request) {
	tasks, completedTotal, active := s.transfers.List()
	writeJSON(w, http.StatusOK, map[string]any{
		"tasks":           tasks,
		"completed_total": completedTotal,
		"active_count":    active,
	})
}

func (s *Server) handleTransfersStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Direction string `json:"direction"` // upload | download
		TargetDir string `json:"target_dir"`
		Items     []struct {
			Path string `json:"path"`
			Name string `json:"name"`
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
		if dir == "upload" {
			remoteDst := strings.TrimRight(targetDir, `\/`) + `\` + name
			created = append(created, s.transfers.Enqueue("upload", name, src, remoteDst))
		} else {
			localDst := filepath.Join(targetDir, name)
			created = append(created, s.transfers.Enqueue("download", name, localDst, src))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"enqueued": created})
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
