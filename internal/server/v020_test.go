package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"riglink/internal/audit"
	"riglink/internal/client"
	"riglink/internal/config"
	"riglink/internal/execengine"
	"riglink/internal/fsops"
	"riglink/internal/paths"
	"riglink/internal/scheduler"
	"riglink/internal/security"
	"riglink/internal/sysinfo"
)

func TestV020ResumableTransferConflictSpeedtestSuspendAndAudit(t *testing.T) {
	baseDir := t.TempDir()
	workDir := filepath.Join(baseDir, "remote_work")
	localDir := filepath.Join(baseDir, "local_work")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(localDir, 0o755); err != nil {
		t.Fatal(err)
	}

	layout := paths.NewLayout(baseDir)
	cfg := config.DefaultServerConfig()
	cfg.AccessMode = config.AccessModeScoped
	cfg.AllowedRoots = []string{workDir}

	cert, certFP, _, err := security.LoadOrGenerateIdentity(layout.IdentityFile(), cfg.HostName)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := security.NewTokenStore(layout.DevicesFile())
	if err != nil {
		t.Fatal(err)
	}
	pairing := security.NewPairingManager(5*time.Minute, 5, time.Minute)
	code, _, _ := pairing.Current()

	engine, err := execengine.NewEngine(cfg, baseDir)
	if err != nil {
		t.Fatal(err)
	}
	collector := sysinfo.NewCollector(cfg)
	sched, err := scheduler.NewScheduler(layout, cfg, engine, collector, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer sched.Shutdown()

	auditLog := audit.NewLogger(layout.AuditFile())
	hostSrv := &HostServer{
		Cfg:        cfg,
		Cert:       cert,
		CertSHA256: certFP,
		Pairing:    pairing,
		Tokens:     tokens,
		FS:         fsops.NewService(fsops.NewPolicy(cfg)),
		Engine:     engine,
		Scheduler:  sched,
		SysInfo:    collector,
		Audit:      auditLog,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := ln.Addr().String()
	httpSrv := hostSrv.NewHTTPServer()
	tlsLn := tls.NewListener(ln, httpSrv.TLSConfig)
	go func() { _ = httpSrv.Serve(tlsLn) }()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pairResp, err := client.SubmitPair(ctx, endpoint, certFP, "v020-test-laptop", code)
	if err != nil {
		t.Fatalf("pair failed: %v", err)
	}
	peer := config.PeerConfig{
		DeviceID:   pairResp.DeviceID,
		HostName:   pairResp.HostName,
		Endpoints:  []string{endpoint},
		CertSHA256: certFP,
		Token:      pairResp.Token,
	}
	cli, err := client.New(peer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Connect(ctx, 2); err != nil {
		t.Fatalf("connect failed: %v", err)
	}

	// 1. Multi-chunk (>4 MiB) resumable upload: seed first 4 MiB chunk on host, then resume via UploadPathWithOptions.
	bigData := make([]byte, 5*1024*1024+12345)
	if _, err := rand.Read(bigData); err != nil {
		t.Fatal(err)
	}
	bigLocal := filepath.Join(localDir, "weights.bin")
	bigRemote := filepath.Join(workDir, "weights.bin")
	if err := os.WriteFile(bigLocal, bigData, 0o644); err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256(bigData)
	wantHex := hex.EncodeToString(wantSum[:])

	// Pre-create partial upload file matching stableTransferID("tx-up-resume", bigRemote).
	taskID := "tx-up-resume"
	idSum := sha256.Sum256([]byte(taskID + "|" + strings.ToLower(bigRemote)))
	uploadID := hex.EncodeToString(idSum[:12])
	partFile := filepath.Join(workDir, ".riglink-up-"+uploadID+".part")
	if err := os.WriteFile(partFile, bigData[:4*1024*1024], 0o644); err != nil {
		t.Fatal(err)
	}

	upRes, err := cli.UploadPathWithOptions(ctx, bigLocal, bigRemote, client.TransferOptions{
		Conflict: config.ConflictOverwrite,
		TaskID:   taskID,
	})
	if err != nil {
		t.Fatalf("resumable upload failed: %v", err)
	}
	if !strings.EqualFold(upRes.SHA256, wantHex) {
		t.Fatalf("resumable upload sha mismatch: got=%s want=%s", upRes.SHA256, wantHex)
	}
	gotRemoteBytes, err := os.ReadFile(bigRemote)
	if err != nil || !bytes.Equal(gotRemoteBytes, bigData) {
		t.Fatalf("uploaded file bytes differ from source (err=%v len=%d)", err, len(gotRemoteBytes))
	}

	// 2. Upload conflict policies: skip & rename.
	skipRes, err := cli.UploadPathWithOptions(ctx, bigLocal, bigRemote, client.TransferOptions{
		Conflict: config.ConflictSkip,
	})
	if err != nil || skipRes.FilesSkipped != 1 {
		t.Fatalf("expected upload skip=1, got %+v err=%v", skipRes, err)
	}

	smallLocal := filepath.Join(localDir, "note.txt")
	smallRemote := filepath.Join(workDir, "note.txt")
	_ = os.WriteFile(smallLocal, []byte("v1"), 0o644)
	if _, err := cli.UploadPathWithOptions(ctx, smallLocal, smallRemote, client.TransferOptions{Conflict: config.ConflictOverwrite}); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(smallLocal, []byte("v2"), 0o644)
	if _, err := cli.UploadPathWithOptions(ctx, smallLocal, smallRemote, client.TransferOptions{Conflict: config.ConflictRename}); err != nil {
		t.Fatalf("upload rename failed: %v", err)
	}
	renamedRemote := filepath.Join(workDir, "note (1).txt")
	if b, err := os.ReadFile(renamedRemote); err != nil || string(b) != "v2" {
		t.Fatalf("expected auto-renamed remote file %s='v2', got %q err=%v", renamedRemote, string(b), err)
	}

	// 2b. Overwriting an existing ReadOnly destination file (e.g. Windows .git/objects/*)
	// must succeed cleanly for BOTH upload and download without "Access is denied".
	roRemote := filepath.Join(workDir, ".git", "objects", "40", "b544936a00fd991d60ecf1de49a7d47b1ea29e")
	if err := os.MkdirAll(filepath.Dir(roRemote), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(roRemote, []byte("old-ro-git-object"), 0o444); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(roRemote, 0o444)
	roLocalSrc := filepath.Join(localDir, "ro_new_obj")
	if err := os.WriteFile(roLocalSrc, []byte("new-git-object-v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.UploadPathWithOptions(ctx, roLocalSrc, roRemote, client.TransferOptions{Conflict: config.ConflictOverwrite}); err != nil {
		t.Fatalf("upload overwrite onto ReadOnly destination failed: %v", err)
	}
	if got, err := os.ReadFile(roRemote); err != nil || string(got) != "new-git-object-v2" {
		t.Fatalf("ReadOnly upload overwrite content mismatch: got=%q err=%v", string(got), err)
	}

	roLocalDst := filepath.Join(localDir, "ro_dl_target")
	if err := os.WriteFile(roLocalDst, []byte("old-local-ro"), 0o444); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(roLocalDst, 0o444)
	if _, err := cli.DownloadPathWithOptions(ctx, roRemote, roLocalDst, client.TransferOptions{Conflict: config.ConflictOverwrite}); err != nil {
		t.Fatalf("download overwrite onto ReadOnly local destination failed: %v", err)
	}
	if got, err := os.ReadFile(roLocalDst); err != nil || string(got) != "new-git-object-v2" {
		t.Fatalf("ReadOnly download overwrite content mismatch: got=%q err=%v", string(got), err)
	}

	// 3. Resumable offset download: pre-seed first 256 KiB of .part file locally, then resume.
	dlLocal := filepath.Join(localDir, "weights_dl.bin")
	dlTaskID := "tx-dl-resume"
	dlIDSum := sha256.Sum256([]byte(dlTaskID + "|" + strings.ToLower(bigRemote)))
	dlPart := filepath.Join(localDir, ".riglink-dl-"+hex.EncodeToString(dlIDSum[:12])+".part")
	if err := os.WriteFile(dlPart, bigData[:256*1024], 0o644); err != nil {
		t.Fatal(err)
	}

	dlRes, err := cli.DownloadPathWithOptions(ctx, bigRemote, dlLocal, client.TransferOptions{
		Conflict: config.ConflictOverwrite,
		TaskID:   dlTaskID,
	})
	if err != nil {
		t.Fatalf("resumable download failed: %v", err)
	}
	if !strings.EqualFold(dlRes.SHA256, wantHex) {
		t.Fatalf("resumable download sha mismatch: got=%s want=%s", dlRes.SHA256, wantHex)
	}
	gotDLBytes, err := os.ReadFile(dlLocal)
	if err != nil || !bytes.Equal(gotDLBytes, bigData) {
		t.Fatalf("downloaded file bytes differ from source (err=%v len=%d)", err, len(gotDLBytes))
	}

	// 4. Bidirectional in-memory speedtest.
	stRes, err := cli.SpeedTest(ctx)
	if err != nil {
		t.Fatalf("SpeedTest failed: %v", err)
	}
	if stRes.DownloadBytesPerSec <= 0 || stRes.UploadBytesPerSec <= 0 || stRes.DownloadBytes <= 0 || stRes.UploadBytes <= 0 {
		t.Fatalf("expected positive bidirectional speedtest metrics, got %+v", stRes)
	}

	// 5. Device suspend blocks requests with 403 device_suspended and records audit entry; resume restores access.
	if err := tokens.SetSuspended(pairResp.ClientID, true); err != nil {
		t.Fatalf("suspend failed: %v", err)
	}
	_, pingErr := cli.Ping(ctx)
	var apiErr *client.RemoteAPIError
	if !errors.As(pingErr, &apiErr) || apiErr.Status != http.StatusForbidden || apiErr.Code != "device_suspended" {
		t.Fatalf("expected 403 device_suspended while suspended, got %v", pingErr)
	}

	if err := tokens.SetSuspended(pairResp.ClientID, false); err != nil {
		t.Fatalf("unsuspend failed: %v", err)
	}
	pingResp, err := cli.Ping(ctx)
	if err != nil {
		t.Fatalf("expected ping to succeed after resume, got %v", err)
	}
	if pingResp.Version == "" {
		t.Fatalf("expected ping response to include host version, got %+v", pingResp)
	}

	// 5b. AbortRemoteUpload cleanly deletes remote .riglink-up-<id>.part and records audit entry.
	abortRemote := filepath.Join(workDir, "aborted.bin")
	abortID := "deadbeef1122334455667788"
	abortPart := filepath.Join(workDir, ".riglink-up-"+abortID+".part")
	if err := os.WriteFile(abortPart, []byte("partial-chunk"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cli.AbortRemoteUpload(ctx, abortRemote, abortID); err != nil {
		t.Fatalf("AbortRemoteUpload failed: %v", err)
	}
	if _, statErr := os.Stat(abortPart); !os.IsNotExist(statErr) {
		t.Fatalf("expected aborted upload .part to be removed, statErr=%v", statErr)
	}

	// Stale upload part cleaner removes tracked .part files older than maxAge.
	stalePart := filepath.Join(workDir, ".riglink-up-stale999.part")
	if err := os.WriteFile(stalePart, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(stalePart, oldTime, oldTime)
	hostSrv.trackUploadPart(stalePart)
	if cleaned := hostSrv.CleanupStaleUploadParts(24 * time.Hour); cleaned != 1 {
		t.Fatalf("expected 1 stale upload part cleaned, got %d", cleaned)
	}
	if _, statErr := os.Stat(stalePart); !os.IsNotExist(statErr) {
		t.Fatalf("expected stale part removed, statErr=%v", statErr)
	}

	// 6. Verify audit log captured key actions including auth_blocked, fs_upload, fs_upload_abort, fs_download, speedtest.
	entries := auditLog.List(50)
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Action] = true
	}
	for _, wantAct := range []string{"pair", "fs_upload", "fs_upload_abort", "fs_download", "speedtest_dl", "speedtest_ul", "auth_blocked"} {
		if !seen[wantAct] {
			t.Fatalf("expected audit action %q in %+v", wantAct, seen)
		}
	}
}
