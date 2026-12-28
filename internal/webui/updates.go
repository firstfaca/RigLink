package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"riglink/internal/config"
	"riglink/internal/updater"
	"riglink/internal/version"
)

type updateStateSnapshot struct {
	CurrentVersion   string               `json:"current_version"`
	InstallKind      string               `json:"install_kind"`
	Repo             string               `json:"repo"`
	ReleasesURL      string               `json:"releases_url"`
	AutoCheckUpdates bool                 `json:"auto_check_updates"`
	Status           string               `json:"status"` // idle | checking | available | up_to_date | downloading | ready | error
	ProgressPct      int                  `json:"progress_pct"`
	BytesDone        int64                `json:"bytes_done,omitempty"`
	BytesTotal       int64                `json:"bytes_total,omitempty"`
	Check            *updater.CheckResult `json:"check,omitempty"`
	Apply            *updater.ApplyResult `json:"apply,omitempty"`
	Error            string               `json:"error,omitempty"`
}

type updateManager struct {
	srv     *Server
	updater *updater.Updater

	mu         sync.Mutex
	status     string
	bytesDone  int64
	bytesTotal int64
	lastCheck  *updater.CheckResult
	lastApply  *updater.ApplyResult
	lastErr    string
	applying   bool
}

func newUpdateManager(srv *Server) *updateManager {
	return &updateManager{
		srv:     srv,
		updater: updater.New(),
		status:  "idle",
	}
}

func (um *updateManager) snapshot() updateStateSnapshot {
	prefs := config.LoadUIPrefs(um.srv.layout.PrefsFile())
	um.mu.Lock()
	defer um.mu.Unlock()

	pct := 0
	if um.bytesTotal > 0 && um.bytesDone > 0 {
		pct = int((um.bytesDone * 100) / um.bytesTotal)
		if pct > 100 {
			pct = 100
		}
	} else if um.status == "ready" {
		pct = 100
	}

	snap := updateStateSnapshot{
		CurrentVersion:   version.Version,
		InstallKind:      updater.DetectInstallKind(um.srv.layout.BaseDir),
		Repo:             version.Repo,
		ReleasesURL:      version.ReleasesURL(),
		AutoCheckUpdates: prefs.AutoCheckUpdates,
		Status:           um.status,
		ProgressPct:      pct,
		BytesDone:        um.bytesDone,
		BytesTotal:       um.bytesTotal,
		Error:            um.lastErr,
	}
	if um.lastCheck != nil {
		cp := *um.lastCheck
		if cp.Asset != nil {
			a := *cp.Asset
			cp.Asset = &a
		}
		snap.Check = &cp
	}
	if um.lastApply != nil {
		cp := *um.lastApply
		snap.Apply = &cp
	}
	return snap
}

func (um *updateManager) checkNow(ctx context.Context) updateStateSnapshot {
	um.mu.Lock()
	if um.applying {
		um.mu.Unlock()
		return um.snapshot()
	}
	um.status = "checking"
	um.lastErr = ""
	u := um.updater
	um.mu.Unlock()

	chk, err := u.Check(ctx, version.Version, um.srv.layout.BaseDir)

	prefs := config.LoadUIPrefs(um.srv.layout.PrefsFile())
	prefs.LastUpdateCheck = time.Now().UTC()
	_ = config.SaveUIPrefs(um.srv.layout.PrefsFile(), prefs)

	um.mu.Lock()
	if err != nil {
		um.status = "error"
		um.lastErr = err.Error()
	} else {
		cp := chk
		um.lastCheck = &cp
		um.lastErr = ""
		if chk.HasUpdate {
			um.status = "available"
		} else {
			um.status = "up_to_date"
		}
	}
	um.mu.Unlock()
	return um.snapshot()
}

func (um *updateManager) startApply() (updateStateSnapshot, error) {
	um.mu.Lock()
	if um.applying {
		um.mu.Unlock()
		return um.snapshot(), nil
	}
	chk := um.lastCheck
	u := um.updater
	if chk == nil || !chk.HasUpdate {
		um.mu.Unlock()
		return um.snapshot(), nil
	}
	chkCopy := *chk
	if chk.Asset != nil {
		a := *chk.Asset
		chkCopy.Asset = &a
	}
	um.applying = true
	um.status = "downloading"
	um.bytesDone = 0
	if chkCopy.Asset != nil {
		um.bytesTotal = chkCopy.Asset.SizeBytes
	} else {
		um.bytesTotal = 0
	}
	um.lastErr = ""
	um.lastApply = nil
	um.mu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		res, err := u.Apply(ctx, chkCopy, um.srv.exePath, um.srv.layout.BaseDir, func(done, total int64) {
			um.mu.Lock()
			um.bytesDone = done
			if total > 0 {
				um.bytesTotal = total
			}
			um.mu.Unlock()
		})

		um.mu.Lock()
		um.applying = false
		if err != nil {
			um.status = "error"
			um.lastErr = err.Error()
		} else {
			cp := res
			um.lastApply = &cp
			um.status = "ready"
			um.lastErr = ""
		}
		um.mu.Unlock()
	}()

	return um.snapshot(), nil
}

// SetUpdater overrides the updater instance (for deterministic unit tests).
func (s *Server) SetUpdater(u *updater.Updater) {
	if s.updates != nil && u != nil {
		s.updates.mu.Lock()
		s.updates.updater = u
		s.updates.mu.Unlock()
	}
}

func (s *Server) handlePrefs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		prefs := config.LoadUIPrefs(s.layout.PrefsFile())
		writeJSON(w, http.StatusOK, prefs)
	case http.MethodPost:
		var req struct {
			Language         *string `json:"language"`
			AutoCheckUpdates *bool   `json:"auto_check_updates"`
			CloseAction      *string `json:"close_action"`
			LaunchAtLogin    *bool   `json:"launch_at_login"`
			AutoStartHost    *bool   `json:"autostart_host"`
			TransferConflict *string `json:"transfer_conflict"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		prefs := config.LoadUIPrefs(s.layout.PrefsFile())
		if req.Language != nil {
			prefs.Language = config.NormalizeLanguage(*req.Language)
		}
		if req.AutoCheckUpdates != nil {
			prefs.AutoCheckUpdates = *req.AutoCheckUpdates
		}
		if req.CloseAction != nil {
			prefs.CloseAction = config.NormalizeCloseAction(*req.CloseAction)
		}
		if req.TransferConflict != nil {
			prefs.TransferConflict = config.NormalizeConflictPolicy(*req.TransferConflict)
		}
		if req.AutoStartHost != nil {
			prefs.AutoStartHost = *req.AutoStartHost
		}
		if req.LaunchAtLogin != nil {
			prefs.LaunchAtLogin = *req.LaunchAtLogin
		}
		if req.LaunchAtLogin != nil || (req.AutoStartHost != nil && prefs.LaunchAtLogin) {
			// Only modify HKCU Run registry when running from a real executable file on disk
			// (avoids mutating host registry during unit tests with dummy exePath).
			if filepath.IsAbs(s.exePath) {
				if _, statErr := os.Stat(s.exePath); statErr == nil {
					if err := SetLaunchAtLogin(s.exePath, prefs.LaunchAtLogin, prefs.AutoStartHost); err != nil {
						writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
						return
					}
				}
			}
		}
		if err := config.SaveUIPrefs(s.layout.PrefsFile(), prefs); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, prefs)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET or POST required"})
	}
}

func (s *Server) handleUpdateState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.updates.snapshot())
}

func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Auto bool `json:"auto"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req)

	// For automatic startup checks, skip if user disabled auto-check or already checked recently.
	if req.Auto {
		prefs := config.LoadUIPrefs(s.layout.PrefsFile())
		if !prefs.AutoCheckUpdates {
			writeJSON(w, http.StatusOK, s.updates.snapshot())
			return
		}
		if !prefs.LastUpdateCheck.IsZero() && time.Since(prefs.LastUpdateCheck) < updater.AutoCheckInterval {
			writeJSON(w, http.StatusOK, s.updates.snapshot())
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, s.updates.checkNow(ctx))
}

func (s *Server) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	snap, err := s.updates.startApply()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleUpdateRelaunch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if s.exePath == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "executable path unknown"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"relaunching": true})
	go func() {
		time.Sleep(250 * time.Millisecond)
		s.Shutdown()
		s.mu.Lock()
		hook := s.beforeRelaunch
		s.mu.Unlock()
		if hook != nil {
			hook()
		}
		_ = updater.Relaunch(s.exePath)
		os.Exit(0)
	}()
}
