package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"riglink/internal/client"
	"riglink/internal/config"
	"riglink/internal/paths"
	"riglink/internal/protocol"
)

func TestV030MultiWorkstationPoolHotReloadAndParallelTransfers(t *testing.T) {
	// Helper to spin up an isolated real pinned-TLS Host via WebUI.
	startHost := func(name string, sentinelName, sentinelBody string) (string, string, func()) {
		dir := t.TempDir()
		workDir := filepath.Join(dir, "work")
		if err := os.MkdirAll(workDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(workDir, sentinelName), []byte(sentinelBody), 0o644); err != nil {
			t.Fatal(err)
		}

		cfg := config.DefaultServerConfig()
		cfg.HostName = name
		cfg.ListenAddr = "127.0.0.1:0"
		cfg.UDPDiscoveryPort = 0
		cfg.AccessMode = config.AccessModeScoped
		cfg.AllowedRoots = []string{workDir}
		if err := config.WriteJSONAtomic(filepath.Join(dir, "config.json"), cfg, 0o600); err != nil {
			t.Fatal(err)
		}

		ui, err := NewServer(paths.NewLayout(dir), "riglink-test.exe")
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(ui.Handler())

		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/ui/api/host/start", nil)
		req.Header.Set("X-RigLink-UI-Token", ui.Token())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("start host %s failed: %v", name, err)
		}
		var state map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&state)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || state["running"] != true {
			t.Fatalf("host %s failed to start: status=%d state=%+v", name, resp.StatusCode, state)
		}

		var ep string
		for _, raw := range state["endpoints"].([]any) {
			if s := raw.(string); strings.HasPrefix(s, "127.0.0.1:") {
				ep = s
				break
			}
		}
		if ep == "" {
			t.Fatalf("host %s missing loopback endpoint: %+v", name, state["endpoints"])
		}
		ticket := BuildTicket([]string{ep}, state["cert_sha256"].(string), state["pairing_code"].(string), name, "")
		cleanup := func() {
			ts.Close()
			ui.Shutdown()
		}
		return ticket, workDir, cleanup
	}

	ticketA, workDirA, cleanupA := startHost("RIG-ALPHA", "alpha.txt", "hello-alpha")
	defer cleanupA()
	ticketB, workDirB, cleanupB := startHost("RIG-BETA", "beta.txt", "hello-beta")
	defer cleanupB()

	clientDir := t.TempDir()
	clientLayout := paths.NewLayout(clientDir)
	clientUI, err := NewServer(clientLayout, "riglink-test.exe")
	if err != nil {
		t.Fatal(err)
	}
	defer clientUI.Shutdown()
	clientTS := httptest.NewServer(clientUI.Handler())
	defer clientTS.Close()

	callUI := func(method, path string, body any) (int, map[string]any) {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, clientTS.URL+path, rdr)
		req.Header.Set("X-RigLink-UI-Token", clientUI.Token())
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// 1. Pair BOTH workstations into one controller peers.json book.
	status, pairA := callUI(http.MethodPost, "/ui/api/pair", map[string]string{"ticket": ticketA})
	if status != http.StatusOK || pairA["paired"] != true {
		t.Fatalf("pair A failed: %d %+v", status, pairA)
	}
	status, pairB := callUI(http.MethodPost, "/ui/api/pair", map[string]string{"ticket": ticketB})
	if status != http.StatusOK || pairB["paired"] != true {
		t.Fatalf("pair B failed: %d %+v", status, pairB)
	}

	book, err := config.LoadPeersBook(clientLayout.PeersFile(), clientLayout.PeerFile())
	if err != nil || len(book.Peers) != 2 {
		t.Fatalf("expected 2 paired workstations in peers.json, got %d (err=%v)", len(book.Peers), err)
	}
	var idA, idB string
	for _, p := range book.Peers {
		if p.HostName == "RIG-ALPHA" {
			idA = p.ID
		} else if p.HostName == "RIG-BETA" {
			idB = p.ID
		}
	}
	if idA == "" || idB == "" {
		t.Fatalf("failed to find both host IDs in book: %+v", book.Peers)
	}

	// Assign friendly aliases via WebUI API.
	if st, out := callUI(http.MethodPost, "/ui/api/peers/rename", map[string]string{"id": idA, "alias": "alpha"}); st != http.StatusOK {
		t.Fatalf("rename A failed: %d %+v", st, out)
	}
	if st, out := callUI(http.MethodPost, "/ui/api/peers/rename", map[string]string{"id": idB, "alias": "beta"}); st != http.StatusOK {
		t.Fatalf("rename B failed: %d %+v", st, out)
	}

	// 2. Verify client.Pool concurrent isolated calls + hot-reload on peers.json changes.
	pool := client.NewPool(clientLayout.PeersFile(), clientLayout.PeerFile())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	var readA, readB string
	var errA, errB error
	wg.Add(2)
	go func() {
		defer wg.Done()
		cli, entry, total, err := pool.ClientFor("alpha")
		if err != nil {
			errA = err
			return
		}
		if total != 2 || entry.HostName != "RIG-ALPHA" {
			errA = os.ErrInvalid
			return
		}
		res, err := cli.FSRead(ctx, protocol.FSReadRequest{Path: filepath.Join(workDirA, "alpha.txt")})
		if err != nil {
			errA = err
			return
		}
		readA = res.Content
	}()
	go func() {
		defer wg.Done()
		cli, entry, total, err := pool.ClientFor("beta")
		if err != nil {
			errB = err
			return
		}
		if total != 2 || entry.HostName != "RIG-BETA" {
			errB = os.ErrInvalid
			return
		}
		res, err := cli.FSRead(ctx, protocol.FSReadRequest{Path: filepath.Join(workDirB, "beta.txt")})
		if err != nil {
			errB = err
			return
		}
		readB = res.Content
	}()
	wg.Wait()
	if errA != nil || !strings.Contains(readA, "hello-alpha") {
		t.Fatalf("concurrent pool read A failed: err=%v content=%q", errA, readA)
	}
	if errB != nil || !strings.Contains(readB, "hello-beta") {
		t.Fatalf("concurrent pool read B failed: err=%v content=%q", errB, readB)
	}

	// Verify pool.ListPeers(ctx, true) probes both hosts online.
	summaries, _, err := pool.ListPeers(ctx, true)
	if err != nil || len(summaries) != 2 {
		t.Fatalf("pool.ListPeers failed: len=%d err=%v", len(summaries), err)
	}
	for _, s := range summaries {
		if s.Online == nil || !*s.Online {
			t.Fatalf("expected peer %s online, got %+v", s.DisplayName, s)
		}
	}

	// Hot-reload test: rename "beta" -> "beta-gpu" on disk via WebUI; existing Pool picks it up without restart!
	// Wait slightly so filesystem mtime advances cleanly on coarse Windows clocks.
	time.Sleep(20 * time.Millisecond)
	if st, out := callUI(http.MethodPost, "/ui/api/peers/rename", map[string]string{"id": idB, "alias": "beta-gpu"}); st != http.StatusOK {
		t.Fatalf("hot-reload rename failed: %d %+v", st, out)
	}
	_, reloadedEntry, _, err := pool.ClientFor("beta-gpu")
	if err != nil || reloadedEntry.HostName != "RIG-BETA" {
		t.Fatalf("expected Pool to hot-reload new alias beta-gpu, got entry=%+v err=%v", reloadedEntry, err)
	}

	// 3. Verify WebUI multi-target endpoints (?target=alpha vs ?target=beta-gpu) while active peer is beta-gpu.
	stInfoA, infoA := callUI(http.MethodGet, "/ui/api/remote/host-info?target=alpha", nil)
	hiA, _ := infoA["host_info"].(map[string]any)
	if stInfoA != http.StatusOK || hiA == nil || hiA["host_name"] != "RIG-ALPHA" || infoA["target_name"] != "alpha" {
		t.Fatalf("remote host-info target=alpha failed: %d %+v", stInfoA, infoA)
	}
	stInfoB, infoB := callUI(http.MethodGet, "/ui/api/remote/host-info?target=beta-gpu", nil)
	hiB, _ := infoB["host_info"].(map[string]any)
	if stInfoB != http.StatusOK || hiB == nil || hiB["host_name"] != "RIG-BETA" || infoB["target_name"] != "beta-gpu" {
		t.Fatalf("remote host-info target=beta-gpu failed: %d %+v", stInfoB, infoB)
	}

	stListA, listA := callUI(http.MethodGet, "/ui/api/remote/fs/list?path="+url.QueryEscape(workDirA)+"&target=alpha", nil)
	if stListA != http.StatusOK {
		t.Fatalf("remote fs list alpha failed: %d %+v", stListA, listA)
	}
	rawListA, _ := json.Marshal(listA)
	if !strings.Contains(string(rawListA), "alpha.txt") {
		t.Fatalf("expected alpha.txt in alpha fs list, got %s", rawListA)
	}

	// Link Check specifically targeting non-active workstation "alpha"
	stLC, lcOut := callUI(http.MethodPost, "/ui/api/link-check", map[string]any{"target": "alpha", "smoke": false})
	if stLC != http.StatusOK || lcOut["tls_verified"] != true || lcOut["auth_ok"] != true {
		t.Fatalf("targeted link-check alpha failed: %d %+v", stLC, lcOut)
	}

	// 4. Simultaneous parallel file uploads to BOTH workstations via /ui/api/transfers/start.
	localStage := filepath.Join(clientDir, "uploads")
	if err := os.MkdirAll(localStage, 0o755); err != nil {
		t.Fatal(err)
	}
	upA := filepath.Join(localStage, "for-alpha.txt")
	upB := filepath.Join(localStage, "for-beta.txt")
	if err := os.WriteFile(upA, []byte("payload-for-alpha-v030"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upB, []byte("payload-for-beta-v030"), 0o644); err != nil {
		t.Fatal(err)
	}

	stTxA, txAOut := callUI(http.MethodPost, "/ui/api/transfers/start", map[string]any{
		"direction":  "upload",
		"target":     "alpha",
		"items":      []map[string]string{{"path": upA, "name": "for-alpha.txt"}},
		"target_dir": workDirA,
		"conflict":   "overwrite",
	})
	if stTxA != http.StatusOK {
		t.Fatalf("start transfer to alpha failed: %d %+v", stTxA, txAOut)
	}
	stTxB, txBOut := callUI(http.MethodPost, "/ui/api/transfers/start", map[string]any{
		"direction":  "upload",
		"target":     "beta-gpu",
		"items":      []map[string]string{{"path": upB, "name": "for-beta.txt"}},
		"target_dir": workDirB,
		"conflict":   "overwrite",
	})
	if stTxB != http.StatusOK {
		t.Fatalf("start transfer to beta-gpu failed: %d %+v", stTxB, txBOut)
	}

	// Poll until both targeted transfers finish.
	deadline := time.Now().Add(10 * time.Second)
	var doneTasks []TransferTask
	for time.Now().Before(deadline) {
		tasks, _, _, _ := clientUI.transfers.List()
		done := 0
		for _, tk := range tasks {
			if tk.State == "done" {
				done++
			} else if tk.State == "failed" {
				t.Fatalf("transfer task failed: %+v", tk)
			}
		}
		if done == 2 {
			doneTasks = tasks
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(doneTasks) != 2 {
		tasks, _, _, _ := clientUI.transfers.List()
		t.Fatalf("timed out waiting for parallel multi-target transfers: %+v", tasks)
	}

	seenTargets := map[string]bool{}
	for _, tk := range doneTasks {
		seenTargets[tk.TargetName] = true
	}
	if !seenTargets["alpha"] || !seenTargets["beta-gpu"] {
		t.Fatalf("expected transfer tasks tagged with alpha and beta-gpu, got %+v", seenTargets)
	}

	gotA, err := os.ReadFile(filepath.Join(workDirA, "for-alpha.txt"))
	if err != nil || string(gotA) != "payload-for-alpha-v030" {
		t.Fatalf("uploaded alpha file mismatch: %q err=%v", string(gotA), err)
	}
	gotB, err := os.ReadFile(filepath.Join(workDirB, "for-beta.txt"))
	if err != nil || string(gotB) != "payload-for-beta-v030" {
		t.Fatalf("uploaded beta file mismatch: %q err=%v", string(gotB), err)
	}

	// 5. Toggle workstation "alpha" OFF via /ui/api/peers/toggle -> Pool & WebUI immediately block access while keeping credentials!
	time.Sleep(20 * time.Millisecond)
	if st, out := callUI(http.MethodPost, "/ui/api/peers/toggle", map[string]any{"id": idA, "enabled": false}); st != http.StatusOK {
		t.Fatalf("disable alpha failed: %d %+v", st, out)
	}
	if _, _, _, err := pool.ClientFor("alpha"); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("expected Pool to reject disabled workstation alpha, got err=%v", err)
	}
	if stDis, _ := callUI(http.MethodGet, "/ui/api/remote/host-info?target=alpha", nil); stDis == http.StatusOK {
		t.Fatalf("expected WebUI host-info to reject disabled workstation alpha, got 200")
	}
	// Beta stays unaffected while Alpha is disabled.
	if stBetaOK, _ := callUI(http.MethodGet, "/ui/api/remote/host-info?target=beta-gpu", nil); stBetaOK != http.StatusOK {
		t.Fatalf("expected beta-gpu to remain reachable while alpha is disabled, got %d", stBetaOK)
	}
	// Toggle Alpha back ON -> immediately usable again without re-pairing!
	time.Sleep(20 * time.Millisecond)
	if st, out := callUI(http.MethodPost, "/ui/api/peers/toggle", map[string]any{"id": idA, "enabled": true}); st != http.StatusOK {
		t.Fatalf("re-enable alpha failed: %d %+v", st, out)
	}
	if _, entry, _, err := pool.ClientFor("alpha"); err != nil || entry.HostName != "RIG-ALPHA" {
		t.Fatalf("expected re-enabled alpha to work immediately, got entry=%+v err=%v", entry, err)
	}
}
