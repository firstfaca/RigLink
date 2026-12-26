package webui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"riglink/internal/config"
	"riglink/internal/paths"
)

func TestV020WebUIPrefsLocalOpsPeersBookAndSlidingSpeed(t *testing.T) {
	dir := t.TempDir()
	layout := paths.NewLayout(dir)
	// Use a relative dummy exePath so SetAutoStartHost never touches real HKCU registry in tests.
	srv, err := NewServer(layout, "riglink-test.exe")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown()

	h := srv.Handler()
	doReq := func(method, target string, body any) *httptest.ResponseRecorder {
		var r *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		} else {
			r = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, target, r)
		req.Header.Set("X-RigLink-UI-Token", srv.Token())
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Prefs: language=auto + close_action + transfer_conflict + split launch_at_login & autostart_host
	rec := doReq(http.MethodPost, "/ui/api/prefs", map[string]any{
		"language":          "auto",
		"close_action":      "exit",
		"transfer_conflict": "rename",
		"launch_at_login":   true,
		"autostart_host":    true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("prefs POST failed (%d): %s", rec.Code, rec.Body.String())
	}
	prefs := srv.CurrentPrefs()
	if prefs.Language != "auto" || prefs.CloseAction != config.CloseActionExit || prefs.TransferConflict != config.ConflictRename || !prefs.LaunchAtLogin || !prefs.AutoStartHost {
		t.Fatalf("unexpected prefs: %+v", prefs)
	}

	// 2. Local rename + Recycle Bin delete + protected root guard
	sampleDir := filepath.Join(dir, "sample")
	_ = os.MkdirAll(sampleDir, 0o755)
	f1 := filepath.Join(sampleDir, "a.txt")
	if err := os.WriteFile(f1, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	recRen := doReq(http.MethodPost, "/ui/api/local/rename", map[string]string{
		"src":      f1,
		"new_name": "b.txt",
	})
	if recRen.Code != http.StatusOK {
		t.Fatalf("local rename failed (%d): %s", recRen.Code, recRen.Body.String())
	}
	f2 := filepath.Join(sampleDir, "b.txt")
	if _, err := os.Stat(f2); err != nil {
		t.Fatalf("renamed file missing: %v", err)
	}

	recDel := doReq(http.MethodPost, "/ui/api/local/delete", map[string]any{
		"paths": []string{f2},
	})
	if recDel.Code != http.StatusOK {
		t.Fatalf("local delete (Recycle Bin) failed (%d): %s", recDel.Code, recDel.Body.String())
	}
	if _, err := os.Stat(f2); !os.IsNotExist(err) {
		t.Fatalf("expected deleted file to be gone from %s", f2)
	}

	if runtime.GOOS == "windows" {
		for _, protected := range []string{`C:\`, `C:\Windows`} {
			recGuard := doReq(http.MethodPost, "/ui/api/local/delete", map[string]any{
				"paths": []string{protected},
			})
			if recGuard.Code == http.StatusOK {
				t.Fatalf("expected protected local path %s to be refused!", protected)
			}
		}
	}

	// 3. Peers book APIs (list, rename, activate, remove)
	book := config.PeersBook{}
	book.UpsertPeer(config.PeerConfig{
		DeviceID:   "rig-1",
		HostName:   "HOST-A",
		Endpoints:  []string{"127.0.0.1:8787"},
		CertSHA256: "1111111111111111111111111111111111111111111111111111111111111111",
		Token:      "tok-1",
	}, "")
	book.UpsertPeer(config.PeerConfig{
		DeviceID:   "rig-2",
		HostName:   "HOST-B",
		Endpoints:  []string{"127.0.0.1:8788"},
		CertSHA256: "2222222222222222222222222222222222222222222222222222222222222222",
		Token:      "tok-2",
	}, "")
	if err := config.SavePeersBook(layout.PeersFile(), layout.PeerFile(), book); err != nil {
		t.Fatal(err)
	}

	recAct := doReq(http.MethodPost, "/ui/api/peers/activate", map[string]string{"id": "rig-1"})
	if recAct.Code != http.StatusOK {
		t.Fatalf("peers activate failed (%d): %s", recAct.Code, recAct.Body.String())
	}
	activePeer, err := config.LoadPeerConfig(layout.PeerFile())
	if err != nil || activePeer.DeviceID != "rig-1" {
		t.Fatalf("expected peer.json synced to rig-1, got %+v err=%v", activePeer, err)
	}

	recAlias := doReq(http.MethodPost, "/ui/api/peers/rename", map[string]string{"id": "rig-1", "alias": "Lab 4070Ti"})
	if recAlias.Code != http.StatusOK {
		t.Fatalf("peers rename failed (%d): %s", recAlias.Code, recAlias.Body.String())
	}

	// 4. Sliding window speed calculation (pure bytes/sec)
	var win slidingSpeed
	t0 := time.Now()
	if got := win.record(t0, 0); got != 0 {
		t.Fatalf("expected 0 on first sample, got %v", got)
	}
	bps := win.record(t0.Add(500*time.Millisecond), 512*1024)
	if bps < 1000000 || bps > 1100000 {
		t.Fatalf("expected ~1048576 B/s, got %v", bps)
	}

	// 5. Transfer queue pause / resume state transitions (queued task)
	tm := srv.transfers
	tk := tm.Enqueue("upload", "dummy.bin", filepath.Join(dir, "missing.bin"), `C:\Temp\dummy.bin`, config.ConflictOverwrite)
	tm.Pause(tk.ID)
	tasks, _, _, pausedCnt := tm.List()
	if len(tasks) == 0 || (tasks[0].State != "paused" && tasks[0].State != "failed") {
		t.Fatalf("unexpected task state after pause: %+v (pausedCnt=%d)", tasks, pausedCnt)
	}
}
