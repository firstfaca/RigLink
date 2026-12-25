package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"riglink/internal/client"
	"riglink/internal/config"
	"riglink/internal/execengine"
	"riglink/internal/fsops"
	"riglink/internal/paths"
	"riglink/internal/protocol"
	"riglink/internal/scheduler"
	"riglink/internal/security"
	"riglink/internal/sysinfo"
)

func TestEndToEndPairPinnedTLSAndAllCoreTools(t *testing.T) {
	baseDir := t.TempDir()
	workDir := filepath.Join(baseDir, "work")
	layout := paths.NewLayout(baseDir)

	cfg := config.DefaultServerConfig()
	cfg.AllowedRoots = []string{workDir}
	cfg.AccessMode = config.AccessModeScoped
	cfg.ListenAddr = "127.0.0.1:0"

	cert, certFP, _, err := security.LoadOrGenerateIdentity(layout.IdentityFile(), cfg.HostName)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := security.NewTokenStore(layout.DevicesFile())
	if err != nil {
		t.Fatal(err)
	}
	pairing := security.NewPairingManager(10*time.Minute, 5, 5*time.Minute)
	fsSvc := fsops.NewService(fsops.NewPolicy(cfg))
	eng, err := execengine.NewEngine(cfg, baseDir)
	if err != nil {
		t.Fatal(err)
	}
	collector := sysinfo.NewCollector(cfg)
	sched, err := scheduler.NewScheduler(layout, cfg, eng, collector, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer sched.Shutdown()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port

	hostSrv := &HostServer{
		Cfg:        cfg,
		Cert:       cert,
		CertSHA256: certFP,
		Pairing:    pairing,
		Tokens:     tokens,
		FS:         fsSvc,
		Engine:     eng,
		Scheduler:  sched,
		SysInfo:    collector,
		ListenPort: port,
	}
	httpSrv := hostSrv.NewHTTPServer()
	tlsLn := tls.NewListener(ln, httpSrv.TLSConfig)
	go httpSrv.Serve(tlsLn)
	defer httpSrv.Close()

	addr := ln.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	// 1. Probe leaf cert fingerprint
	probedFP, err := security.ProbeLeafCertificate(ctx, addr)
	if err != nil || probedFP != certFP {
		t.Fatalf("ProbeLeafCertificate mismatch: got=%q want=%q err=%v", probedFP, certFP, err)
	}

	// 2. Pair using 6-digit code over pinned TLS
	code, _, ok := pairing.Current()
	if !ok {
		t.Fatal("expected active pairing code")
	}
	pairResp, err := client.SubmitPair(ctx, addr, probedFP, "laptop-test", code)
	if err != nil {
		t.Fatalf("SubmitPair failed: %v", err)
	}

	// 3. Reusing the same pairing code must be rejected (HTTP 410)
	if _, err := client.SubmitPair(ctx, addr, probedFP, "laptop-replay", code); err == nil {
		t.Fatal("expected pairing code replay to fail")
	}

	// 4. Construct pinned client & run full smoke test
	peerCfg := config.PeerConfig{
		DeviceID:         pairResp.DeviceID,
		HostName:         pairResp.HostName,
		Endpoints:        []string{addr},
		AllowPublicRelay: false,
		CertSHA256:       probedFP,
		Token:            pairResp.Token,
		PairedAt:         time.Now().UTC(),
	}
	cli, err := client.New(peerCfg)
	if err != nil {
		t.Fatal(err)
	}
	route, err := cli.Connect(ctx, 2)
	if err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	if route.PathType != "lan_direct" {
		t.Fatalf("expected lan_direct, got %s", route.PathType)
	}

	steps, allOK := cli.RunSmokeTest(ctx)
	if !allOK {
		t.Fatalf("smoke test failed: %+v", steps)
	}

	// 5. Exercise remote fs_* tools over pinned HTTPS
	target := filepath.Join(workDir, "hello.py")
	if _, err := cli.FSWrite(ctx, protocol.FSWriteRequest{
		Path:    target,
		Content: "print('hello')\r\nval = 1\r\n",
	}); err != nil {
		t.Fatalf("FSWrite failed: %v", err)
	}
	editResp, err := cli.FSEdit(ctx, protocol.FSEditRequest{
		Path:    target,
		OldText: "val = 1",
		NewText: "val = 2",
	})
	if err != nil {
		t.Fatalf("FSEdit failed: %v", err)
	}
	if editResp.BackupPath == "" {
		t.Fatalf("expected FSEdit to create a lightweight backup in .riglink_bak/")
	}
	readResp, err := cli.FSRead(ctx, protocol.FSReadRequest{Path: target})
	if err != nil || !strings.Contains(readResp.Content, "2: val = 2") {
		t.Fatalf("FSRead mismatch: resp=%+v err=%v", readResp, err)
	}
	searchResp, err := cli.FSSearch(ctx, protocol.FSSearchRequest{Root: workDir, Pattern: "val = 2"})
	if err != nil || len(searchResp.Matches) != 1 {
		t.Fatalf("FSSearch mismatch: resp=%+v err=%v", searchResp, err)
	}
	listResp, err := cli.FSList(ctx, protocol.FSListRequest{Path: workDir, Depth: 2})
	if err != nil || len(listResp.Entries) != 1 {
		t.Fatalf("FSList mismatch: resp=%+v err=%v", listResp, err)
	}
	if _, err := cli.FSManage(ctx, protocol.FSManageRequest{Op: "delete", Src: target}); err != nil {
		t.Fatalf("FSManage delete failed: %v", err)
	}

	// 5b. Exercise streaming binary fs_transfer (upload + download, single binary file & recursive dir)
	localTmp := t.TempDir()
	binPayload := append([]byte{0x89, 'P', 'N', 'G', 0x00, 0x01, 0x02}, bytes.Repeat([]byte("RIGLINK_STREAM_OK"), 4096)...)
	localBin := filepath.Join(localTmp, "plot.png")
	if err := os.WriteFile(localBin, binPayload, 0o644); err != nil {
		t.Fatal(err)
	}
	remoteBin := filepath.Join(workDir, "transferred", "plot.png")
	upRes, err := cli.FSTransfer(ctx, protocol.FSTransferRequest{
		Direction:  "upload",
		LocalPath:  localBin,
		RemotePath: remoteBin,
	})
	if err != nil || upRes.FilesTransferred != 1 || upRes.BytesTransferred != int64(len(binPayload)) || upRes.SHA256 == "" {
		t.Fatalf("FSTransfer upload failed: res=%+v err=%v", upRes, err)
	}
	downloadedBin := filepath.Join(localTmp, "back", "plot.png")
	dlRes, err := cli.FSTransfer(ctx, protocol.FSTransferRequest{
		Direction:  "download",
		LocalPath:  downloadedBin,
		RemotePath: remoteBin,
	})
	if err != nil || dlRes.SHA256 != upRes.SHA256 {
		t.Fatalf("FSTransfer download mismatch: dl=%+v up=%+v err=%v", dlRes, upRes, err)
	}
	gotBack, err := os.ReadFile(downloadedBin)
	if err != nil || !bytes.Equal(gotBack, binPayload) {
		t.Fatalf("downloaded binary content mismatch (err=%v)", err)
	}

	// 5c. Verify concurrent multi-file directory upload & download + trailer SHA-256 verification
	multiSrc := filepath.Join(localTmp, "batch_src")
	for i := 0; i < 8; i++ {
		sub := filepath.Join(multiSrc, "sub")
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(sub, "f"+string(rune('0'+i))+".dat")
		data := bytes.Repeat([]byte{byte(i + 1), 0xAA, 0x55}, 1024)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	remoteMulti := filepath.Join(workDir, "batch_remote")
	upDirRes, err := cli.FSTransfer(ctx, protocol.FSTransferRequest{
		Direction:  "upload",
		LocalPath:  multiSrc,
		RemotePath: remoteMulti,
	})
	if err != nil || upDirRes.FilesTransferred != 8 || upDirRes.BytesTransferred != 8*3072 {
		t.Fatalf("concurrent dir upload failed: res=%+v err=%v", upDirRes, err)
	}
	dlMulti := filepath.Join(localTmp, "batch_dl")
	dlDirRes, err := cli.FSTransfer(ctx, protocol.FSTransferRequest{
		Direction:  "download",
		LocalPath:  dlMulti,
		RemotePath: remoteMulti,
	})
	if err != nil || dlDirRes.FilesTransferred != 8 || dlDirRes.BytesTransferred != 8*3072 {
		t.Fatalf("concurrent dir download failed: res=%+v err=%v", dlDirRes, err)
	}
	gotSample, err := os.ReadFile(filepath.Join(dlMulti, "sub", "f7.dat"))
	if err != nil || len(gotSample) != 3072 || gotSample[0] != 8 {
		t.Fatalf("concurrent downloaded sample mismatch: len=%d err=%v", len(gotSample), err)
	}

	// 6. Verify unauthorized client is rejected with 401
	badPeer := peerCfg
	badPeer.Token = "0000000000000000000000000000000000000000000000000000000000000000"
	badCli, _ := client.New(badPeer)
	_, err = badCli.Ping(ctx)
	var apiErr *client.RemoteAPIError
	if err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("expected unauthorized error for bad token, got %v (%T)", err, apiErr)
	}
	_ = http.StatusOK
}
