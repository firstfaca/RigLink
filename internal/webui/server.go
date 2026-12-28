package webui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"riglink/internal/audit"
	"riglink/internal/client"
	"riglink/internal/config"
	"riglink/internal/discovery"
	"riglink/internal/paths"
	"riglink/internal/protocol"
	"riglink/internal/security"
	"riglink/internal/server"
	"riglink/internal/transport"
	"riglink/internal/updater"
	"riglink/internal/version"
)

//go:embed static/index.html static/styles.css static/i18n.js static/app.js
var staticFS embed.FS

// Server hosts the local-only desktop/web console on 127.0.0.1.
// Every /ui/api/* call requires the per-session X-RigLink-UI-Token header
// injected into index.html and validates loopback Host/Origin headers.
type Server struct {
	layout    paths.Layout
	exePath   string
	uiToken   string
	pool      *client.Pool
	transfers *transferManager
	updates   *updateManager

	mu             sync.Mutex
	hostRuntime    *server.Runtime
	beforeRelaunch func()
}

// NewServer creates a local Web Console server anchored to layout.
func NewServer(layout paths.Layout, exePath string) (*Server, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	s := &Server{
		layout:  layout,
		exePath: exePath,
		uiToken: hex.EncodeToString(b[:]),
		pool:    client.NewPool(layout.PeersFile(), layout.PeerFile()),
	}
	s.transfers = newTransferManager(s)
	s.updates = newUpdateManager(s)
	return s, nil
}

// Token returns the session CSRF/API token (useful for tests).
func (s *Server) Token() string { return s.uiToken }

// SetBeforeRelaunch registers a cleanup hook invoked right before spawning a
// new executable during auto-update relaunch (e.g. removing tray icon & releasing
// the single-instance mutex so the replacement process launches cleanly).
func (s *Server) SetBeforeRelaunch(fn func()) {
	s.mu.Lock()
	s.beforeRelaunch = fn
	s.mu.Unlock()
}

// Shutdown stops any running in-process HostRuntime and background transfers cleanly.
func (s *Server) Shutdown() {
	if s.transfers != nil {
		s.transfers.Stop()
	}
	s.mu.Lock()
	rt := s.hostRuntime
	s.hostRuntime = nil
	s.mu.Unlock()
	if rt != nil {
		rt.Stop()
	}
}

// IsHostRunning reports whether the in-process HostRuntime (serve mode) is active.
func (s *Server) IsHostRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hostRuntime != nil
}

// CurrentPrefs reads the current portable UI preferences (close action, language, etc.).
func (s *Server) CurrentPrefs() config.UIPrefs {
	return config.LoadUIPrefs(s.layout.PrefsFile())
}

// StartHostBackground starts the in-process HostRuntime immediately (used by --autostart-host).
func (s *Server) StartHostBackground() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hostRuntime != nil {
		return nil
	}
	rt, err := server.StartRuntime(s.layout, nil)
	if err != nil {
		return err
	}
	s.hostRuntime = rt
	return nil
}

// StartBackground binds strictly on 127.0.0.1 (preferredPort or ephemeral :0) and
// serves the embedded UI APIs without printing console banners or opening a browser.
// Used by the native Windows desktop window (WebView2).
func (s *Server) StartBackground(preferredPort int) (string, func(), error) {
	bindAddr := fmt.Sprintf("127.0.0.1:%d", preferredPort)
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil && preferredPort != 0 {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		return "", nil, fmt.Errorf("listen local UI server: %w", err)
	}
	uiURL := "http://" + ln.Addr().String()

	httpSrv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      180 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		_ = httpSrv.Serve(ln)
	}()

	stop := func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		s.Shutdown()
	}
	return uiURL, stop, nil
}

// ListenAndServe binds strictly on 127.0.0.1 (preferredPort or ephemeral :0) and serves until ctx ends.
func (s *Server) ListenAndServe(ctx context.Context, preferredPort int, autoOpen bool) (string, error) {
	bindAddr := fmt.Sprintf("127.0.0.1:%d", preferredPort)
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil && preferredPort != 0 {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		return "", fmt.Errorf("listen local Web UI: %w", err)
	}
	uiURL := "http://" + ln.Addr().String()

	httpSrv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      180 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	fmt.Println("================================================================")
	fmt.Println("  RigLink Web Console (Local Loopback Only)")
	fmt.Println("================================================================")
	fmt.Printf("  Console URL  : %s\n", uiURL)
	fmt.Printf("  Portable Dir : %s\n", s.layout.BaseDir)
	fmt.Println("  Press Ctrl+C in this window to stop RigLink cleanly.")
	fmt.Println("================================================================")

	if autoOpen {
		if err := OpenBrowser(uiURL); err != nil {
			fmt.Printf("[INFO] Could not auto-open browser (%v); please open %s manually.\n", err, uiURL)
		}
	}

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		s.Shutdown()
		return uiURL, nil
	case err := <-errCh:
		s.Shutdown()
		return uiURL, err
	}
}

// Handler builds the local HTTP router for static UI assets and protected JSON APIs.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/static/styles.css", s.handleStaticAsset("static/styles.css", "text/css; charset=utf-8"))
	mux.HandleFunc("/static/i18n.js", s.handleStaticAsset("static/i18n.js", "application/javascript; charset=utf-8"))
	mux.HandleFunc("/static/app.js", s.handleStaticAsset("static/app.js", "application/javascript; charset=utf-8"))

	// Local overview, UI prefs, updates & MCP setup
	mux.HandleFunc("/ui/api/overview", s.requireUIAuth(s.handleOverview))
	mux.HandleFunc("/ui/api/prefs", s.requireUIAuth(s.handlePrefs))
	mux.HandleFunc("/ui/api/update/state", s.requireUIAuth(s.handleUpdateState))
	mux.HandleFunc("/ui/api/update/check", s.requireUIAuth(s.handleUpdateCheck))
	mux.HandleFunc("/ui/api/update/apply", s.requireUIAuth(s.handleUpdateApply))
	mux.HandleFunc("/ui/api/update/relaunch", s.requireUIAuth(s.handleUpdateRelaunch))

	// Controller pairing, discovery & saved workstation book
	mux.HandleFunc("/ui/api/discover", s.requireUIAuth(s.handleDiscover))
	mux.HandleFunc("/ui/api/coord/devices", s.requireUIAuth(s.handleCoordDevices))
	mux.HandleFunc("/ui/api/probe", s.requireUIAuth(s.handleProbe))
	mux.HandleFunc("/ui/api/pair", s.requireUIAuth(s.handlePair))
	mux.HandleFunc("/ui/api/peer", s.requireUIAuth(s.handlePeer))
	mux.HandleFunc("/ui/api/peers", s.requireUIAuth(s.handlePeersList))
	mux.HandleFunc("/ui/api/peers/activate", s.requireUIAuth(s.handlePeersActivate))
	mux.HandleFunc("/ui/api/peers/toggle", s.requireUIAuth(s.handlePeersToggle))
	mux.HandleFunc("/ui/api/peers/rename", s.requireUIAuth(s.handlePeersRename))
	mux.HandleFunc("/ui/api/peers/remove", s.requireUIAuth(s.handlePeersRemove))
	mux.HandleFunc("/ui/api/peers/probe-all", s.requireUIAuth(s.handlePeersProbeAll))

	// Link diagnostics, smoke check & bidirectional in-memory speedtest
	mux.HandleFunc("/ui/api/link-check", s.requireUIAuth(s.handleLinkCheck))
	mux.HandleFunc("/ui/api/link-speedtest", s.requireUIAuth(s.handleLinkSpeedTest))

	// Remote workstation & GPU jobs
	mux.HandleFunc("/ui/api/remote/host-info", s.requireUIAuth(s.handleRemoteHostInfo))
	mux.HandleFunc("/ui/api/remote/jobs", s.requireUIAuth(s.handleRemoteJobs))
	mux.HandleFunc("/ui/api/remote/jobs/start", s.requireUIAuth(s.handleRemoteJobStart))
	mux.HandleFunc("/ui/api/remote/jobs/logs", s.requireUIAuth(s.handleRemoteJobLogs))
	mux.HandleFunc("/ui/api/remote/jobs/kill", s.requireUIAuth(s.handleRemoteJobKill))
	mux.HandleFunc("/ui/api/remote/exec", s.requireUIAuth(s.handleRemoteExec))

	// Dual-pane local/remote file browser & resumable streaming transfer queue
	mux.HandleFunc("/ui/api/local/roots", s.requireUIAuth(s.handleLocalRoots))
	mux.HandleFunc("/ui/api/local/list", s.requireUIAuth(s.handleLocalList))
	mux.HandleFunc("/ui/api/local/mkdir", s.requireUIAuth(s.handleLocalMkdir))
	mux.HandleFunc("/ui/api/local/delete", s.requireUIAuth(s.handleLocalDelete))
	mux.HandleFunc("/ui/api/local/rename", s.requireUIAuth(s.handleLocalRename))
	mux.HandleFunc("/ui/api/local/reveal", s.requireUIAuth(s.handleLocalReveal))
	mux.HandleFunc("/ui/api/remote/fs/roots", s.requireUIAuth(s.handleRemoteFSRoots))
	mux.HandleFunc("/ui/api/remote/fs/list", s.requireUIAuth(s.handleRemoteFSList))
	mux.HandleFunc("/ui/api/remote/fs/mkdir", s.requireUIAuth(s.handleRemoteFSMkdir))
	mux.HandleFunc("/ui/api/remote/fs/delete", s.requireUIAuth(s.handleRemoteFSDelete))
	mux.HandleFunc("/ui/api/remote/fs/rename", s.requireUIAuth(s.handleRemoteFSRename))
	mux.HandleFunc("/ui/api/transfers", s.requireUIAuth(s.handleTransfers))
	mux.HandleFunc("/ui/api/transfers/start", s.requireUIAuth(s.handleTransfersStart))
	mux.HandleFunc("/ui/api/transfers/pause", s.requireUIAuth(s.handleTransfersPause))
	mux.HandleFunc("/ui/api/transfers/resume", s.requireUIAuth(s.handleTransfersResume))
	mux.HandleFunc("/ui/api/transfers/cancel", s.requireUIAuth(s.handleTransfersCancel))
	mux.HandleFunc("/ui/api/transfers/clear", s.requireUIAuth(s.handleTransfersClear))

	// Local Host Mode (serve), device suspend & audit logs
	mux.HandleFunc("/ui/api/host/state", s.requireUIAuth(s.handleHostState))
	mux.HandleFunc("/ui/api/host/start", s.requireUIAuth(s.handleHostStart))
	mux.HandleFunc("/ui/api/host/stop", s.requireUIAuth(s.handleHostStop))
	mux.HandleFunc("/ui/api/host/rotate-code", s.requireUIAuth(s.handleHostRotateCode))
	mux.HandleFunc("/ui/api/host/config", s.requireUIAuth(s.handleHostConfig))
	mux.HandleFunc("/ui/api/host/devices/revoke", s.requireUIAuth(s.handleHostRevokeDevice))
	mux.HandleFunc("/ui/api/host/devices/suspend", s.requireUIAuth(s.handleHostSuspendDevice))
	mux.HandleFunc("/ui/api/host/audit", s.requireUIAuth(s.handleHostAudit))

	return mux
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	raw, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		http.Error(w, "missing embedded UI", http.StatusInternalServerError)
		return
	}
	html := strings.Replace(string(raw), "__RIGLINK_UI_TOKEN__", s.uiToken, 1)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, html)
}

func (s *Server) handleStaticAsset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := staticFS.ReadFile(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(raw)
	}
}

func (s *Server) requireUIAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Reject non-loopback Origin headers to defend against cross-site requests.
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			if u, err := url.Parse(origin); err != nil || !isLoopbackHost(u.Hostname()) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
				return
			}
		}
		got := strings.TrimSpace(r.Header.Get("X-RigLink-UI-Token"))
		if len(got) != len(s.uiToken) || subtle.ConstantTimeCompare([]byte(got), []byte(s.uiToken)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid local UI session token"})
			return
		}
		next(w, r)
	}
}

func isLoopbackHost(h string) bool {
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	hostName, _ := os.Hostname()
	localIPs, _ := LocalIPv4Subnets()
	localIPs = append(localIPs, LocalGlobalIPv6()...)
	// Avoid false-alarm TUN banners on the home screen before any actual link
	// fails or traverses a TUN adapter; Link Check performs live egress/bypass diagnostics.
	netWarnings := []string{}

	book, _ := config.LoadPeersBook(s.layout.PeersFile(), s.layout.PeerFile())
	var peerSummary map[string]any
	if active, ok := book.Active(); ok {
		peerSummary = map[string]any{
			"paired":      true,
			"id":          active.ID,
			"alias":       active.Alias,
			"display":     active.DisplayName(),
			"device_id":   active.DeviceID,
			"host_name":   active.HostName,
			"endpoints":   active.Endpoints,
			"coord_url":   active.CoordURL,
			"relay_url":   active.RelayURL,
			"cert_short":  security.ShortFingerprint(active.CertSHA256),
			"cert_sha256": active.CertSHA256,
			"paired_at":   active.PairedAt,
		}
	} else {
		peerSummary = map[string]any{"paired": false}
	}

	s.mu.Lock()
	hostRunning := s.hostRuntime != nil
	s.mu.Unlock()

	mcpSnippet := map[string]any{
		"mcpServers": map[string]any{
			"riglink": map[string]any{
				"command": s.exePath,
				"args":    []string{"mcp"},
			},
		},
	}
	mcpJSONBytes, _ := json.MarshalIndent(mcpSnippet, "", "  ")

	prefs := config.LoadUIPrefs(s.layout.PrefsFile())
	writeJSON(w, http.StatusOK, map[string]any{
		"version":             version.Version,
		"install_kind":        updater.DetectInstallKind(s.layout.BaseDir),
		"releases_url":        version.ReleasesURL(),
		"prefs":               prefs,
		"autostart_supported": runtime.GOOS == "windows",
		"local_hostname":      hostName,
		"base_dir":            s.layout.BaseDir,
		"exe_path":            s.exePath,
		"local_ips":           localIPs,
		"net_warnings":        netWarnings,
		"peer":                peerSummary,
		"peers":               publicPeerList(book),
		"active_peer_id":      book.ActiveID,
		"host_running":        hostRunning,
		"mcp_json":            string(mcpJSONBytes),
	})
}

func (s *Server) handleDiscover(w http.ResponseWriter, r *http.Request) {
	udpPort := config.DefaultUDPDiscoveryPort
	if pStr := r.URL.Query().Get("udp_port"); pStr != "" {
		if v, err := strconv.Atoi(pStr); err == nil && v > 0 {
			udpPort = v
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2200*time.Millisecond)
	defer cancel()
	hosts, err := discovery.DiscoverLAN(ctx, udpPort, 1800*time.Millisecond)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if hosts == nil {
		hosts = []discovery.DiscoveredHost{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": hosts})
}

func (s *Server) handleCoordDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		CoordURL    string `json:"coord_url"`
		CoordSecret string `json:"coord_secret"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	cc := discovery.NewCoordClient(req.CoordURL, req.CoordSecret)
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	list, err := cc.ListDevices(ctx)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	if list == nil {
		list = []discovery.CoordRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": list})
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Endpoint string `json:"endpoint"`
		Ticket   string `json:"ticket"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	if strings.TrimSpace(req.Ticket) != "" {
		t, err := ParseTicket(req.Ticket)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		localIPs, subnetWarn := DetectSubnetMismatch(t.Endpoints)
		writeJSON(w, http.StatusOK, map[string]any{
			"from_ticket":    true,
			"ticket":         t,
			"local_ips":      localIPs,
			"subnet_warning": subnetWarn,
		})
		return
	}

	if looksLikePairingCode(req.Endpoint) {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf("检测到你输入了 6 位纯数字 %q，这看起来是配对码而不是主机地址！这里应填写台式机的 IP:端口（如 192.168.1.50:8787 或 127.0.0.1:8787）。", strings.TrimSpace(req.Endpoint)),
		})
		return
	}

	ep := normalizeEndpointInput(req.Endpoint)
	if ep == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请填写主机 IP:端口"})
		return
	}

	localIPs, subnetWarn := DetectSubnetMismatch([]string{ep})
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	fp, err := security.ProbeLeafCertificate(ctx, ep)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":          fmt.Sprintf("连接 %s 失败: %v", ep, err),
			"local_ips":      localIPs,
			"subnet_warning": subnetWarn,
			"net_warnings":   transport.DetectNetworkInterference(ep, 0, "", ""),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"endpoint":       ep,
		"cert_sha256":    fp,
		"cert_short":     security.ShortFingerprint(fp),
		"local_ips":      localIPs,
		"subnet_warning": subnetWarn,
	})
}

func (s *Server) handlePair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Ticket         string   `json:"ticket"`
		Endpoint       string   `json:"endpoint"`
		ExtraEndpoints []string `json:"extra_endpoints"`
		CertSHA256     string   `json:"cert_sha256"`
		Code           string   `json:"code"`
		DeviceName     string   `json:"device_name"`
		CoordURL       string   `json:"coord_url"`
		CoordSecret    string   `json:"coord_secret"`
		RelayURL       string   `json:"relay_url"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	var candidates []string
	certFP := security.NormalizeFingerprint(req.CertSHA256)
	code := strings.TrimSpace(req.Code)
	coordURL := strings.TrimSpace(req.CoordURL)

	if strings.TrimSpace(req.Ticket) != "" {
		t, err := ParseTicket(req.Ticket)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		candidates = append(candidates, t.Endpoints...)
		certFP = t.CertSHA256
		if code == "" {
			code = t.Code
		}
		if coordURL == "" {
			coordURL = t.CoordURL
		}
	} else {
		if looksLikePairingCode(req.Endpoint) {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "主机地址框里填成了 6 位配对码，请填入台式机 IP:端口（如 192.168.1.50:8787）。",
			})
			return
		}
		ep := normalizeEndpointInput(req.Endpoint)
		if ep != "" {
			candidates = append(candidates, ep)
		}
		for _, extra := range req.ExtraEndpoints {
			if e := normalizeEndpointInput(extra); e != "" {
				candidates = append(candidates, e)
			}
		}
	}

	if len(candidates) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "缺少目标主机 IP:端口"})
		return
	}
	if len(code) != 6 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请输入 6 位数字配对码"})
		return
	}

	// Race all candidate endpoints (IPv4 + Global IPv6) in parallel and pick the fastest reachable one!
	chosenEP := candidates[0]
	if len(candidates) > 1 {
		raceCtx, cancelRace := context.WithTimeout(r.Context(), 2500*time.Millisecond)
		hitCh := make(chan string, len(candidates))
		var wg sync.WaitGroup
		for _, cand := range candidates {
			wg.Add(1)
			go func(addr string) {
				defer wg.Done()
				d := &net.Dialer{Timeout: 2 * time.Second}
				if conn, err := d.DialContext(raceCtx, "tcp", addr); err == nil {
					_ = conn.Close()
					select {
					case hitCh <- addr:
					default:
					}
				}
			}(cand)
		}
		go func() {
			wg.Wait()
			close(hitCh)
		}()
		if winner, ok := <-hitCh; ok && winner != "" {
			chosenEP = winner
		}
		cancelRace()
	}

	// If cert_sha256 wasn't supplied (e.g. direct LAN discovery card click), probe it first.
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if len(certFP) != 64 {
		probed, err := security.ProbeLeafCertificate(ctx, chosenEP)
		if err != nil {
			localIPs, subnetWarn := DetectSubnetMismatch(candidates)
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"error":          fmt.Sprintf("连接主机 %s 获取证书失败: %v", chosenEP, err),
				"local_ips":      localIPs,
				"subnet_warning": subnetWarn,
				"net_warnings":   transport.DetectNetworkInterference(chosenEP, 0, coordURL, req.RelayURL),
			})
			return
		}
		certFP = probed
	}

	devName := strings.TrimSpace(req.DeviceName)
	if devName == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			devName = h
		} else {
			devName = "riglink-web-controller"
		}
	}

	pairResp, err := client.SubmitPair(ctx, chosenEP, certFP, devName, code)
	if err != nil {
		localIPs, subnetWarn := DetectSubnetMismatch(candidates)
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":          err.Error(),
			"local_ips":      localIPs,
			"subnet_warning": subnetWarn,
			"net_warnings":   transport.DetectNetworkInterference(chosenEP, 0, coordURL, req.RelayURL),
		})
		return
	}

	// Merge chosen endpoint + host reported endpoints cleanly.
	merged := mergeUniqueEndpoints(chosenEP, candidates, pairResp.Endpoints)
	peerCfg := config.PeerConfig{
		DeviceID:         pairResp.DeviceID,
		HostName:         pairResp.HostName,
		Endpoints:        merged,
		CoordURL:         coordURL,
		CoordSecret:      strings.TrimSpace(req.CoordSecret),
		RelayURL:         strings.TrimSpace(req.RelayURL),
		AllowPublicRelay: false,
		CertSHA256:       certFP,
		Token:            pairResp.Token,
		PairedAt:         time.Now().UTC(),
	}
	book, _ := config.LoadPeersBook(s.layout.PeersFile(), s.layout.PeerFile())
	book.UpsertPeer(peerCfg, "")
	if err := config.SavePeersBook(s.layout.PeersFile(), s.layout.PeerFile(), book); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.invalidateCachedClient()

	// Automatically execute end-to-end link & capability self-check right after pairing!
	cli, err := client.New(peerCfg)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	route, connErr := cli.Connect(ctx, 2)
	var steps []client.SmokeStep
	smokeOK := false
	if connErr == nil {
		steps, smokeOK = cli.RunSmokeTest(ctx)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"paired":       true,
		"device_id":    peerCfg.DeviceID,
		"host_name":    peerCfg.HostName,
		"cert_short":   security.ShortFingerprint(peerCfg.CertSHA256),
		"endpoints":    peerCfg.Endpoints,
		"route":        route,
		"connect_err":  errStr(connErr),
		"smoke_ok":     smokeOK,
		"smoke_steps":  steps,
		"peer_file":    s.layout.PeerFile(),
	})
}

func (s *Server) handlePeer(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodDelete:
		book, _ := config.LoadPeersBook(s.layout.PeersFile(), s.layout.PeerFile())
		if book.ActiveID != "" {
			_ = book.Remove(book.ActiveID)
			_ = config.SavePeersBook(s.layout.PeersFile(), s.layout.PeerFile(), book)
		} else {
			_ = os.Remove(s.layout.PeerFile())
		}
		s.invalidateCachedClient()
		writeJSON(w, http.StatusOK, map[string]any{
			"unpaired":       true,
			"peers":          publicPeerList(book),
			"active_peer_id": book.ActiveID,
		})
	case http.MethodGet:
		book, _ := config.LoadPeersBook(s.layout.PeersFile(), s.layout.PeerFile())
		active, ok := book.Active()
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{"paired": false})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"paired":      true,
			"id":          active.ID,
			"alias":       active.Alias,
			"display":     active.DisplayName(),
			"device_id":   active.DeviceID,
			"host_name":   active.HostName,
			"endpoints":   active.Endpoints,
			"coord_url":   active.CoordURL,
			"relay_url":   active.RelayURL,
			"cert_short":  security.ShortFingerprint(active.CertSHA256),
			"cert_sha256": active.CertSHA256,
			"paired_at":   active.PairedAt,
		})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET or DELETE required"})
	}
}

func publicPeerList(book config.PeersBook) []map[string]any {
	out := make([]map[string]any, 0, len(book.Peers))
	for _, p := range book.Peers {
		out = append(out, map[string]any{
			"id":          p.ID,
			"alias":       p.Alias,
			"display":     p.DisplayName(),
			"device_id":   p.DeviceID,
			"host_name":   p.HostName,
			"endpoints":   p.Endpoints,
			"coord_url":   p.CoordURL,
			"relay_url":   p.RelayURL,
			"cert_short":  security.ShortFingerprint(p.CertSHA256),
			"paired_at":   p.PairedAt,
			"last_seen":   p.LastSeenAt,
			"enabled":     p.IsEnabled(),
			"active":      p.IsEnabled() && p.ID == book.ActiveID,
		})
	}
	return out
}

func (s *Server) handlePeersList(w http.ResponseWriter, r *http.Request) {
	book, err := config.LoadPeersBook(s.layout.PeersFile(), s.layout.PeerFile())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active_peer_id": book.ActiveID,
		"peers":          publicPeerList(book),
	})
}

func (s *Server) handlePeersActivate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	book, err := config.LoadPeersBook(s.layout.PeersFile(), s.layout.PeerFile())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if _, err := book.SetActive(req.ID); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	if err := config.SavePeersBook(s.layout.PeersFile(), s.layout.PeerFile(), book); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.invalidateCachedClient()
	writeJSON(w, http.StatusOK, map[string]any{
		"active_peer_id": book.ActiveID,
		"peers":          publicPeerList(book),
	})
}

func (s *Server) handlePeersToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ID      string `json:"id"`
		Enabled bool   `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	book, err := config.LoadPeersBook(s.layout.PeersFile(), s.layout.PeerFile())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if _, err := book.SetEnabled(req.ID, req.Enabled); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	if err := config.SavePeersBook(s.layout.PeersFile(), s.layout.PeerFile(), book); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.invalidateCachedClient()
	writeJSON(w, http.StatusOK, map[string]any{
		"active_peer_id": book.ActiveID,
		"peers":          publicPeerList(book),
	})
}

func (s *Server) handlePeersRename(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ID    string `json:"id"`
		Alias string `json:"alias"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	book, err := config.LoadPeersBook(s.layout.PeersFile(), s.layout.PeerFile())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if _, err := book.Rename(req.ID, req.Alias); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	if err := config.SavePeersBook(s.layout.PeersFile(), s.layout.PeerFile(), book); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active_peer_id": book.ActiveID,
		"peers":          publicPeerList(book),
	})
}

func (s *Server) handlePeersRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	book, err := config.LoadPeersBook(s.layout.PeersFile(), s.layout.PeerFile())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if err := book.Remove(req.ID); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	if err := config.SavePeersBook(s.layout.PeersFile(), s.layout.PeerFile(), book); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.invalidateCachedClient()
	writeJSON(w, http.StatusOK, map[string]any{
		"active_peer_id": book.ActiveID,
		"peers":          publicPeerList(book),
	})
}

func (s *Server) handlePeersProbeAll(w http.ResponseWriter, r *http.Request) {
	book, _ := config.LoadPeersBook(s.layout.PeersFile(), s.layout.PeerFile())
	type statusItem struct {
		ID       string  `json:"id"`
		Enabled  bool    `json:"enabled"`
		Online   bool    `json:"online"`
		RTTMS    float64 `json:"rtt_ms,omitempty"`
		Endpoint string  `json:"endpoint,omitempty"`
	}
	out := make([]statusItem, len(book.Peers))
	ctx, cancel := context.WithTimeout(r.Context(), 3500*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	for i, p := range book.Peers {
		if p.Disabled {
			out[i] = statusItem{ID: p.ID, Enabled: false, Online: false}
			continue
		}
		wg.Add(1)
		go func(idx int, entry config.PeerEntry) {
			defer wg.Done()
			conn := transport.NewConnector(entry.ToPeerConfig())
			conn.ProbeWait = 1200 * time.Millisecond
			rt, err := conn.Resolve(ctx, 1)
			item := statusItem{ID: entry.ID, Enabled: true}
			if err == nil {
				item.Online = true
				item.RTTMS = rt.AvgRTTMS
				item.Endpoint = rt.Endpoint
			}
			out[idx] = item
		}(i, p)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"statuses": out})
}

func (s *Server) handleLinkSpeedTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Target string `json:"target"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req)

	cli, entry, err := s.getRemoteClientFor(req.Target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	res, err := cli.SpeedTest(ctx)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"target_id":              entry.ID,
		"target_name":            entry.DisplayName(),
		"download_bytes_per_sec": res.DownloadBytesPerSec,
		"upload_bytes_per_sec":   res.UploadBytesPerSec,
		"download_bytes":         res.DownloadBytes,
		"upload_bytes":           res.UploadBytes,
		"download_ms":            res.DownloadMS,
		"upload_ms":              res.UploadMS,
		"rtt_min_ms":             res.RTTMinMS,
		"rtt_avg_ms":             res.RTTAvgMS,
		"rtt_p95_ms":             res.RTTP95MS,
		"jitter_ms":              res.JitterMS,
		"loss_pct":               res.LossPct,
		"path_type":              res.PathType,
		"endpoint":               res.Endpoint,
		"duration_ms":            res.DurationMS,
	})
}

func (s *Server) handleLinkCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Smoke  bool   `json:"smoke"`
		Target string `json:"target"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req)

	book, err := s.pool.Book()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	entry, err := book.ResolveTarget(req.Target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "尚未配对主机（未找到 peer.json），请先在“配对与连接”页完成配对。"})
		return
	}
	peer := entry.ToPeerConfig()

	cli, err := client.New(peer)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()

	route, connErr := cli.Connect(ctx, 4)
	localIPs, subnetWarn := DetectSubnetMismatch(peer.Endpoints)
	if subnetWarn != "" {
		route.Warnings = append(route.Warnings, subnetWarn)
	}

	resp := map[string]any{
		"target_id":      entry.ID,
		"target_name":    entry.DisplayName(),
		"host_name":      peer.HostName,
		"device_id":      peer.DeviceID,
		"cert_short":     security.ShortFingerprint(peer.CertSHA256),
		"local_ips":      localIPs,
		"route":          route,
		"connect_error":  errStr(connErr),
		"tls_verified":   false,
		"auth_ok":        false,
		"subnet_warning": subnetWarn,
		"ai_diag_prompt": buildAIDiagPrompt(peer, localIPs, route, connErr),
	}

	if connErr == nil {
		pingResp, pingErr := cli.Ping(ctx)
		if pingErr == nil {
			resp["tls_verified"] = true
			resp["auth_ok"] = true
			resp["ping"] = pingResp
		} else {
			resp["auth_error"] = pingErr.Error()
		}

		if info, infoErr := cli.HostInfo(ctx, false); infoErr == nil {
			resp["host_info"] = info
		}
		if req.Smoke {
			steps, ok := cli.RunSmokeTest(ctx)
			resp["smoke_ok"] = ok
			resp["smoke_steps"] = steps
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) getRemoteClient() (*client.Client, error) {
	cli, _, err := s.getRemoteClientFor("")
	return cli, err
}

func (s *Server) getRemoteClientFor(target string) (*client.Client, config.PeerEntry, error) {
	cli, entry, _, err := s.pool.ClientFor(target)
	if err != nil {
		return nil, config.PeerEntry{}, err
	}
	return cli, entry, nil
}

func (s *Server) invalidateCachedClient() {
	if s.pool != nil {
		s.pool.Invalidate()
	}
}

func (s *Server) handleRemoteHostInfo(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	cli, entry, err := s.getRemoteClientFor(target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	refresh := r.URL.Query().Get("refresh_envs") == "true"
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	info, err := cli.HostInfo(ctx, refresh)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"target_id":   entry.ID,
		"target_name": entry.DisplayName(),
		"route":       cli.Route(),
		"host_info":   info,
	})
}

func (s *Server) handleRemoteJobs(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	cli, _, err := s.getRemoteClientFor(target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	st, err := cli.JobStatus(ctx, r.URL.Query().Get("job_id"))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleRemoteJobStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var payload struct {
		Target string `json:"target"`
		protocol.JobStartRequest
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	cli, _, err := s.getRemoteClientFor(payload.Target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	meta, err := cli.JobStart(ctx, payload.JobStartRequest)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, meta)
}

func (s *Server) handleRemoteJobLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cli, _, err := s.getRemoteClientFor(strings.TrimSpace(q.Get("target")))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req := protocol.JobLogsRequest{
		JobID: strings.TrimSpace(q.Get("job_id")),
		Mode:  strings.TrimSpace(q.Get("mode")),
	}
	if v, err := strconv.Atoi(q.Get("lines")); err == nil && v > 0 {
		req.Lines = v
	}
	if v, err := strconv.Atoi(q.Get("offset_line")); err == nil && v > 0 {
		req.OffsetLine = v
	}
	if v, err := strconv.Atoi(q.Get("limit_lines")); err == nil && v > 0 {
		req.LimitLines = v
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	resp, err := cli.JobLogs(ctx, req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRemoteJobKill(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Target string `json:"target"`
		JobID  string `json:"job_id"`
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
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	resp, err := cli.JobKill(ctx, req.JobID)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRemoteExec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var payload struct {
		Target string `json:"target"`
		protocol.ExecCmdRequest
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	cli, _, err := s.getRemoteClientFor(payload.Target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 130*time.Second)
	defer cancel()
	resp, err := cli.ExecCmd(ctx, payload.ExecCmdRequest)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- Local Host Mode (serve) APIs ---

func (s *Server) handleHostState(w http.ResponseWriter, r *http.Request) {
	cfg, _, cfgErr := config.LoadOrInitServerConfig(s.layout.ConfigFile())
	if cfgErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": cfgErr.Error()})
		return
	}

	rootStatus := make([]map[string]any, 0, len(cfg.AllowedRoots))
	for _, root := range cfg.AllowedRoots {
		_, err := os.Stat(root)
		rootStatus = append(rootStatus, map[string]any{
			"path":   root,
			"exists": err == nil,
		})
	}

	s.mu.Lock()
	rt := s.hostRuntime
	s.mu.Unlock()

	resp := map[string]any{
		"running":        rt != nil,
		"config":         cfg,
		"roots_status":   rootStatus,
		"firewall_cmd":   firewallPowerShellCmd(cfg),
	}

	if rt != nil {
		code, exp, active := rt.Host.Pairing.Current()
		eps := rt.Endpoints()
		ticket := ""
		if active {
			ticket = BuildTicket(eps, rt.CertSHA256, code, rt.Cfg.HostName, rt.Cfg.CoordURL)
		}
		resp["device_id"] = rt.Cfg.DeviceID
		resp["host_name"] = rt.Cfg.HostName
		resp["endpoints"] = eps
		resp["cert_sha256"] = rt.CertSHA256
		resp["cert_short"] = security.ShortFingerprint(rt.CertSHA256)
		resp["pairing_code"] = code
		resp["pairing_active"] = active
		resp["pairing_expires_in_s"] = maxInt64(0, int64(time.Until(exp).Seconds()))
		resp["ticket"] = ticket
		resp["paired_devices"] = rt.Host.Tokens.List()
		resp["logs"] = rt.RecentLogs()
	} else {
		df, _ := config.LoadDevices(s.layout.DevicesFile())
		resp["paired_devices"] = df.Devices
		resp["logs"] = []string{}
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleHostStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	s.mu.Lock()
	if s.hostRuntime != nil {
		s.mu.Unlock()
		s.handleHostState(w, r)
		return
	}
	rt, err := server.StartRuntime(s.layout, nil)
	if err != nil {
		s.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.hostRuntime = rt
	s.mu.Unlock()
	s.handleHostState(w, r)
}

func (s *Server) handleHostStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	s.mu.Lock()
	rt := s.hostRuntime
	s.hostRuntime = nil
	s.mu.Unlock()
	if rt != nil {
		rt.Stop()
	}
	s.handleHostState(w, r)
}

func (s *Server) handleHostRotateCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	s.mu.Lock()
	rt := s.hostRuntime
	s.mu.Unlock()
	if rt == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "主机服务尚未启动"})
		return
	}
	rt.Host.Pairing.Rotate()
	s.handleHostState(w, r)
}

func (s *Server) handleHostConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var payload struct {
		Config  config.ServerConfig `json:"config"`
		Restart bool                `json:"restart"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	// Preserve existing device_id & blocked_command_patterns if omitted by form.
	if existing, _, err := config.LoadOrInitServerConfig(s.layout.ConfigFile()); err == nil {
		if payload.Config.DeviceID == "" {
			payload.Config.DeviceID = existing.DeviceID
		}
		if payload.Config.BlockedCommandPatterns == nil {
			payload.Config.BlockedCommandPatterns = existing.BlockedCommandPatterns
		}
	}
	payload.Config.AllowPublicRelay = false
	if err := payload.Config.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := config.WriteJSONAtomic(s.layout.ConfigFile(), payload.Config, 0o600); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	if payload.Restart {
		s.mu.Lock()
		oldRT := s.hostRuntime
		s.hostRuntime = nil
		s.mu.Unlock()
		if oldRT != nil {
			oldRT.Stop()
			newRT, err := server.StartRuntime(s.layout, nil)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "配置已保存，但重启服务失败: " + err.Error()})
				return
			}
			s.mu.Lock()
			s.hostRuntime = newRT
			s.mu.Unlock()
		}
	}
	s.handleHostState(w, r)
}

func (s *Server) handleHostRevokeDevice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ClientID string `json:"client_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	s.mu.Lock()
	rt := s.hostRuntime
	s.mu.Unlock()

	if rt != nil {
		if err := rt.Host.Tokens.Revoke(req.ClientID); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	} else {
		store, err := security.NewTokenStore(s.layout.DevicesFile())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if err := store.Revoke(req.ClientID); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	s.handleHostState(w, r)
}

func (s *Server) handleHostSuspendDevice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ClientID  string `json:"client_id"`
		Suspended bool   `json:"suspended"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	s.mu.Lock()
	rt := s.hostRuntime
	s.mu.Unlock()

	if rt != nil {
		if err := rt.Host.Tokens.SetSuspended(req.ClientID, req.Suspended); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if rt.Host.Audit != nil {
			act := "device_resumed"
			if req.Suspended {
				act = "device_suspended"
			}
			rt.Host.Audit.Record(audit.Entry{
				ClientID: req.ClientID,
				Action:   act,
				Target:   req.ClientID,
				OK:       true,
				Detail:   "updated by host operator",
			})
		}
	} else {
		store, err := security.NewTokenStore(s.layout.DevicesFile())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if err := store.SetSuspended(req.ClientID, req.Suspended); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	s.handleHostState(w, r)
}

func (s *Server) handleHostAudit(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	rt := s.hostRuntime
	s.mu.Unlock()

	var logger *audit.Logger
	if rt != nil && rt.Host.Audit != nil {
		logger = rt.Host.Audit
	} else {
		logger = audit.NewLogger(s.layout.AuditFile())
	}

	switch r.Method {
	case http.MethodGet:
		limit := 60
		if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
			limit = v
		}
		writeJSON(w, http.StatusOK, map[string]any{"entries": logger.List(limit)})
	case http.MethodDelete:
		if err := logger.Clear(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"entries": []audit.Entry{}})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET or DELETE required"})
	}
}

func firewallPowerShellCmd(cfg config.ServerConfig) string {
	port := "8787"
	if _, p, err := net.SplitHostPort(cfg.ListenAddr); err == nil && p != "" {
		port = p
	}
	lines := []string{
		fmt.Sprintf(`New-NetFirewallRule -DisplayName "RigLink HTTPS (%s)" -Direction Inbound -Protocol TCP -LocalPort %s -Action Allow`, port, port),
	}
	if cfg.UDPDiscoveryPort > 0 {
		lines = append(lines, fmt.Sprintf(`New-NetFirewallRule -DisplayName "RigLink UDP Discovery (%d)" -Direction Inbound -Protocol UDP -LocalPort %d -Action Allow`, cfg.UDPDiscoveryPort, cfg.UDPDiscoveryPort))
	}
	return strings.Join(lines, "\n")
}

func buildAIDiagPrompt(peer config.PeerConfig, localIPs []string, route transport.RouteResult, connErr error) string {
	var sb strings.Builder
	sb.WriteString("请帮我排查 RigLink 双机连接问题：\n")
	sb.WriteString(fmt.Sprintf("- 本机（控制端）活跃 IPv4: %v\n", localIPs))
	sb.WriteString(fmt.Sprintf("- 目标台式机: %s (%s), 候选地址: %v\n", peer.HostName, peer.DeviceID, peer.Endpoints))
	if connErr != nil {
		sb.WriteString(fmt.Sprintf("- 当前结果: 不可达 (%v)\n", connErr))
	} else {
		sb.WriteString(fmt.Sprintf("- 当前选路: %s -> %s (RTT %.1f ms, 抖动 %.1f ms, 丢包 %.0f%%)\n", route.PathType, route.Endpoint, route.AvgRTTMS, route.JitterMS, route.LossPct))
	}
	if len(route.Warnings) > 0 {
		sb.WriteString("- 诊断告警:\n")
		for _, w := range route.Warnings {
			sb.WriteString("  * " + w + "\n")
		}
	}
	sb.WriteString("请告诉我具体是防火墙、不同子网/路由器隔离，还是本地代理/TUN 规则拦截导致，并给出可直接执行的修复步骤。")
	return sb.String()
}

func mergeUniqueEndpoints(primary string, groups ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(ep string) {
		ep = normalizeEndpointInput(ep)
		if ep == "" || seen[ep] {
			return
		}
		seen[ep] = true
		out = append(out, ep)
	}
	add(primary)
	for _, g := range groups {
		for _, ep := range g {
			add(ep)
		}
	}
	return out
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
