package webui

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"riglink/internal/config"
	"riglink/internal/paths"
	"riglink/internal/updater"
)

func TestTicketBuildAndParse(t *testing.T) {
	fp := strings.Repeat("a1", 32)
	uri := BuildTicket([]string{"192.168.1.50:8787", "[2001:db8:1000:12::1]:8787", "127.0.0.1:8787"}, fp, "123456", "DESKTOP-4070TI", "https://coord.example.com")
	if !strings.HasPrefix(uri, "riglink://pair?") {
		t.Fatalf("unexpected ticket prefix: %s", uri)
	}

	parsed, err := ParseTicket(uri)
	if err != nil {
		t.Fatalf("ParseTicket failed: %v", err)
	}
	if parsed.Code != "123456" || parsed.CertSHA256 != fp || parsed.HostName != "DESKTOP-4070TI" || parsed.CoordURL != "https://coord.example.com" {
		t.Fatalf("unexpected parsed ticket: %+v", parsed)
	}
	if len(parsed.Endpoints) != 2 || parsed.Endpoints[0] != "192.168.1.50:8787" || parsed.Endpoints[1] != "[2001:db8:1000:12::1]:8787" {
		t.Fatalf("expected IPv4 + global IPv6 endpoints preserved, got %v", parsed.Endpoints)
	}
	if got := normalizeEndpointInput("2001:db8:1000:12::1"); got != "[2001:db8:1000:12::1]:8787" {
		t.Fatalf("bare IPv6 normalization failed: got %q", got)
	}

	if _, err := ParseTicket("riglink://pair?ep=1.2.3.4:8787&fp=short&code=123456"); err == nil {
		t.Fatal("expected invalid fingerprint ticket to fail")
	}
}

func TestWebUICSRFProtectionAndOneClickTicketPairingFlow(t *testing.T) {
	// Setup isolated Host dir and Controller dir
	hostDir := t.TempDir()
	clientDir := t.TempDir()

	// Configure host to listen on an ephemeral loopback port for testing
	hostCfg := config.DefaultServerConfig()
	hostCfg.ListenAddr = "127.0.0.1:0"
	hostCfg.UDPDiscoveryPort = 0
	hostCfg.AllowedRoots = []string{hostDir}
	if err := config.WriteJSONAtomic(filepath.Join(hostDir, "config.json"), hostCfg, 0o600); err != nil {
		t.Fatal(err)
	}

	hostUI, err := NewServer(paths.NewLayout(hostDir), filepath.Join(hostDir, "riglink.exe"))
	if err != nil {
		t.Fatal(err)
	}
	defer hostUI.Shutdown()
	hostTS := httptest.NewServer(hostUI.Handler())
	defer hostTS.Close()

	clientUI, err := NewServer(paths.NewLayout(clientDir), filepath.Join(clientDir, "riglink.exe"))
	if err != nil {
		t.Fatal(err)
	}
	defer clientUI.Shutdown()
	clientTS := httptest.NewServer(clientUI.Handler())
	defer clientTS.Close()

	// 1. Verify index.html injects session token and static assets serve 200
	idxResp, err := http.Get(hostTS.URL + "/")
	if err != nil || idxResp.StatusCode != 200 {
		t.Fatalf("GET / failed: resp=%v err=%v", idxResp, err)
	}
	idxResp.Body.Close()

	// 2. Verify missing UI token -> 401 and cross-site Origin -> 403
	unauthResp, err := http.Get(hostTS.URL + "/ui/api/overview")
	if err != nil || unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without UI token, got %v (%v)", unauthResp, err)
	}
	unauthResp.Body.Close()

	evilReq, _ := http.NewRequest(http.MethodGet, hostTS.URL+"/ui/api/overview", nil)
	evilReq.Header.Set("X-RigLink-UI-Token", hostUI.Token())
	evilReq.Header.Set("Origin", "https://evil.example.com")
	evilResp, err := http.DefaultClient.Do(evilReq)
	if err != nil || evilResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Origin, got %v (%v)", evilResp, err)
	}
	evilResp.Body.Close()

	callUI := func(tsURL, token, method, path string, body any) (int, map[string]any) {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, tsURL+path, rdr)
		req.Header.Set("X-RigLink-UI-Token", token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("request %s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// 3. Catch accidental 6-digit pairing code pasted into endpoint probe box
	status, probeBad := callUI(clientTS.URL, clientUI.Token(), http.MethodPost, "/ui/api/probe", map[string]string{
		"endpoint": "123456",
	})
	if status != http.StatusBadRequest || !strings.Contains(probeBad["error"].(string), "配对码") {
		t.Fatalf("expected friendly pairing-code mistake warning, got status=%d body=%+v", status, probeBad)
	}

	// 4. Start Host via Web UI API and obtain one-click riglink:// ticket
	status, hostState := callUI(hostTS.URL, hostUI.Token(), http.MethodPost, "/ui/api/host/start", nil)
	if status != 200 || hostState["running"] != true {
		t.Fatalf("failed to start host via UI API: status=%d body=%+v", status, hostState)
	}
	// Build a loopback-only ticket targeting the ephemeral host port so pairing works in sandbox.
	eps := hostState["endpoints"].([]any)
	var loopbackEP string
	for _, e := range eps {
		if s := e.(string); strings.HasPrefix(s, "127.0.0.1:") {
			loopbackEP = s
		}
	}
	if loopbackEP == "" {
		t.Fatalf("expected loopback endpoint in host state, got %v", eps)
	}
	ticket := BuildTicket([]string{loopbackEP}, hostState["cert_sha256"].(string), hostState["pairing_code"].(string), hostState["host_name"].(string), "")

	// 5. Controller 1-click pairs using the riglink:// ticket + automatic smoke check!
	status, pairOut := callUI(clientTS.URL, clientUI.Token(), http.MethodPost, "/ui/api/pair", map[string]string{
		"ticket": ticket,
	})
	if status != 200 || pairOut["paired"] != true || pairOut["smoke_ok"] != true {
		t.Fatalf("1-click ticket pairing failed: status=%d body=%+v", status, pairOut)
	}

	// 6. Run Link Check via Web UI API
	status, lcOut := callUI(clientTS.URL, clientUI.Token(), http.MethodPost, "/ui/api/link-check", map[string]bool{"smoke": true})
	if status != 200 || lcOut["tls_verified"] != true || lcOut["auth_ok"] != true || lcOut["smoke_ok"] != true {
		t.Fatalf("link-check failed: status=%d body=%+v", status, lcOut)
	}

	// 6b. Verify dual-pane file browser & async streaming transfer queue APIs (upload + download)
	localPayload := []byte("hello from laptop via UU-style transfer queue\x00\x01\x02")
	localSrc := filepath.Join(clientDir, "demo.bin")
	if err := os.WriteFile(localSrc, localPayload, 0o644); err != nil {
		t.Fatal(err)
	}
	status, localList := callUI(clientTS.URL, clientUI.Token(), http.MethodGet, "/ui/api/local/list?path="+clientDir, nil)
	if status != 200 || len(localList["entries"].([]any)) == 0 {
		t.Fatalf("local/list failed: status=%d body=%+v", status, localList)
	}
	status, _ = callUI(clientTS.URL, clientUI.Token(), http.MethodPost, "/ui/api/transfers/start", map[string]any{
		"direction":  "upload",
		"target_dir": hostDir,
		"items":      []map[string]string{{"path": localSrc, "name": "demo.bin"}},
	})
	if status != 200 {
		t.Fatalf("transfers/start upload failed: status=%d", status)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, txOut := callUI(clientTS.URL, clientUI.Token(), http.MethodGet, "/ui/api/transfers", nil)
		if int(txOut["completed_total"].(float64)) >= 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	gotUploaded, err := os.ReadFile(filepath.Join(hostDir, "demo.bin"))
	if err != nil || !bytes.Equal(gotUploaded, localPayload) {
		t.Fatalf("uploaded file mismatch on host: err=%v", err)
	}

	// 7. Verify Host sees 1 paired client and can revoke it cleanly
	status, hostState2 := callUI(hostTS.URL, hostUI.Token(), http.MethodGet, "/ui/api/host/state", nil)
	devs := hostState2["paired_devices"].([]any)
	if len(devs) != 1 {
		t.Fatalf("expected 1 paired device on host, got %d", len(devs))
	}
	clientID := devs[0].(map[string]any)["client_id"].(string)
	status, hostState3 := callUI(hostTS.URL, hostUI.Token(), http.MethodPost, "/ui/api/host/devices/revoke", map[string]string{
		"client_id": clientID,
	})
	if status != 200 || len(hostState3["paired_devices"].([]any)) != 0 {
		t.Fatalf("expected 0 devices after revoke, got status=%d body=%+v", status, hostState3)
	}

	// 8. Verify bilingual i18n.js static asset, prefs persistence, and SHA-256 verified update API flow
	i18nResp, err := http.Get(clientTS.URL + "/static/i18n.js")
	if err != nil || i18nResp.StatusCode != 200 {
		t.Fatalf("GET /static/i18n.js failed: resp=%v err=%v", i18nResp, err)
	}
	i18nResp.Body.Close()

	status, savedPrefs := callUI(clientTS.URL, clientUI.Token(), http.MethodPost, "/ui/api/prefs", map[string]any{
		"language":           "en",
		"auto_check_updates": false,
	})
	if status != 200 || savedPrefs["language"] != "en" || savedPrefs["auto_check_updates"] != false {
		t.Fatalf("prefs save failed: status=%d body=%+v", status, savedPrefs)
	}

	fakeNewExe := []byte("riglink-v9.9.9-test-binary")
	sum := sha256.Sum256(fakeNewExe)
	wantHex := hex.EncodeToString(sum[:])
	var relURL string
	relSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/release-manifest.json":
			_ = json.NewEncoder(w).Encode(updater.Manifest{
				Version:  "9.9.9",
				Tag:      "v9.9.9",
				NotesURL: "https://github.com/firstfaca/RigLink/releases/tag/v9.9.9",
				Portable: &updater.Asset{
					FileName:  "RigLink-9.9.9-portable.exe",
					SHA256:    wantHex,
					SizeBytes: int64(len(fakeNewExe)),
					URL:       relURL + "/RigLink-9.9.9-portable.exe",
				},
			})
		case "/RigLink-9.9.9-portable.exe":
			_, _ = w.Write(fakeNewExe)
		default:
			http.NotFound(w, r)
		}
	}))
	defer relSrv.Close()
	relURL = relSrv.URL

	_ = os.WriteFile(filepath.Join(clientDir, "riglink.exe"), []byte("old-binary"), 0o755)
	clientUI.SetUpdater(&updater.Updater{
		ManifestURL:  relURL + "/release-manifest.json",
		HTTPClient:   relSrv.Client(),
		AllowAnyHost: true,
	})

	status, chkOut := callUI(clientTS.URL, clientUI.Token(), http.MethodPost, "/ui/api/update/check", map[string]bool{"auto": false})
	if status != 200 || chkOut["status"] != "available" {
		t.Fatalf("update/check expected available, got status=%d body=%+v", status, chkOut)
	}

	status, _ = callUI(clientTS.URL, clientUI.Token(), http.MethodPost, "/ui/api/update/apply", nil)
	if status != 200 {
		t.Fatalf("update/apply failed: status=%d", status)
	}
	updDeadline := time.Now().Add(5 * time.Second)
	ready := false
	for time.Now().Before(updDeadline) {
		_, stOut := callUI(clientTS.URL, clientUI.Token(), http.MethodGet, "/ui/api/update/state", nil)
		if stOut["status"] == "ready" {
			ready = true
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !ready {
		t.Fatal("timed out waiting for update/apply to reach ready state")
	}
	swapped, _ := os.ReadFile(filepath.Join(clientDir, "riglink.exe"))
	if !bytes.Equal(swapped, fakeNewExe) {
		t.Fatalf("expected updated riglink.exe bytes, got %q", string(swapped))
	}
}
