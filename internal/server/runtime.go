package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"riglink/internal/audit"
	"riglink/internal/config"
	"riglink/internal/discovery"
	"riglink/internal/execengine"
	"riglink/internal/fsops"
	"riglink/internal/paths"
	"riglink/internal/scheduler"
	"riglink/internal/security"
	"riglink/internal/sysinfo"
	"riglink/internal/transport"
)

// Runtime encapsulates a live running HostServer lifecycle (HTTPS, LAN UDP
// discovery, optional Coord heartbeat, optional Stage-2 P2P/Relay, GPU scheduler)
// so both `riglink.exe serve` and the embedded Web UI Host Mode share identical logic.
type Runtime struct {
	Layout      paths.Layout
	Cfg         config.ServerConfig
	CreatedCfg  bool
	CreatedCert bool
	CertSHA256  string
	ListenPort  int
	P2PUDPPort  int

	Host    *HostServer
	httpSrv *http.Server

	ctx    context.Context
	cancel context.CancelFunc
	doneCh chan struct{}
	errCh  chan error

	mu     sync.Mutex
	logs   []string
	onLog  func(string)
	closed bool
}

// StartRuntime boots all host-side services anchored to layout.
func StartRuntime(layout paths.Layout, onLog func(string)) (*Runtime, error) {
	cfg, createdCfg, err := config.LoadOrInitServerConfig(layout.ConfigFile())
	if err != nil {
		return nil, fmt.Errorf("load config.json: %w", err)
	}

	cert, certSHA256, createdCert, err := security.LoadOrGenerateIdentity(layout.IdentityFile(), cfg.HostName)
	if err != nil {
		return nil, fmt.Errorf("load identity.pem: %w", err)
	}

	tokens, err := security.NewTokenStore(layout.DevicesFile())
	if err != nil {
		return nil, fmt.Errorf("load devices.json: %w", err)
	}

	pairing := security.NewPairingManager(
		security.DefaultPairingTTL,
		security.DefaultMaxPairAttempts,
		security.DefaultPairLockout,
	)

	fsPolicy := fsops.NewPolicy(cfg)
	fsSvc := fsops.NewService(fsPolicy)
	fsSvc.SetBackupRoot(layout.BackupsDir())

	engine, err := execengine.NewEngine(cfg, layout.BaseDir)
	if err != nil {
		return nil, fmt.Errorf("init exec engine: %w", err)
	}

	collector := sysinfo.NewCollector(cfg)
	collector.SetBaseDir(layout.BaseDir)
	sched, err := scheduler.NewScheduler(layout, cfg, engine, collector, 2500*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("init job scheduler: %w", err)
	}

	ln, err := listenDualStack(cfg.ListenAddr)
	if err != nil {
		sched.Shutdown()
		return nil, fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}
	actualPort := 8787
	if ta, ok := ln.Addr().(*net.TCPAddr); ok {
		actualPort = ta.Port
	} else if _, portStr, err := net.SplitHostPort(ln.Addr().String()); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil {
			actualPort = p
		}
	}

	auditLog := audit.NewLogger(layout.AuditFile())

	hostSrv := &HostServer{
		Cfg:        cfg,
		Cert:       cert,
		CertSHA256: certSHA256,
		Pairing:    pairing,
		Tokens:     tokens,
		FS:         fsSvc,
		Engine:     engine,
		Scheduler:  sched,
		SysInfo:    collector,
		Audit:      auditLog,
		ListenPort: actualPort,
	}

	httpSrv := hostSrv.NewHTTPServer()
	tlsLn := tls.NewListener(ln, httpSrv.TLSConfig)

	ctx, cancel := context.WithCancel(context.Background())
	rt := &Runtime{
		Layout:      layout,
		Cfg:         cfg,
		CreatedCfg:  createdCfg,
		CreatedCert: createdCert,
		CertSHA256:  certSHA256,
		ListenPort:  actualPort,
		Host:        hostSrv,
		httpSrv:     httpSrv,
		ctx:         ctx,
		cancel:      cancel,
		doneCh:      make(chan struct{}),
		errCh:       make(chan error, 1),
		onLog:       onLog,
	}

	pairing.SetEventCallback(func(ev string) {
		rt.logf("[PAIR] %s", ev)
	})

	go func() {
		ticker := time.NewTicker(30 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if removed := hostSrv.CleanupStaleUploadParts(24 * time.Hour); removed > 0 {
					rt.logf("[UPLOAD] Cleaned %d stale partial upload file(s)", removed)
				}
			}
		}
	}()

	if cfg.UDPDiscoveryPort > 0 {
		go func() {
			ann := discovery.Announcement{
				DeviceID:        cfg.DeviceID,
				HostName:        cfg.HostName,
				Port:            actualPort,
				CertSHA256Short: security.ShortFingerprint(certSHA256),
				AccessMode:      cfg.AccessMode,
			}
			if err := discovery.ListenLANResponder(ctx, cfg.UDPDiscoveryPort, ann); err != nil {
				rt.logf("[WARN] UDP discovery disabled: %v", err)
			}
		}()
	}

	if strings.TrimSpace(cfg.CoordURL) != "" {
		cc := discovery.NewCoordClient(cfg.CoordURL, cfg.CoordSecret)
		if cfg.P2PEnabled {
			if port, err := transport.RunP2PHostResponder(ctx, cc, cfg.DeviceID, actualPort+2); err == nil {
				rt.P2PUDPPort = port
			} else {
				rt.logf("[WARN] P2P UDP responder failed: %v", err)
			}
		}
		go rt.runCoordHeartbeatLoop(cc)
	}

	if strings.TrimSpace(cfg.RelayURL) != "" {
		localAddr := fmt.Sprintf("127.0.0.1:%d", actualPort)
		transport.RunHostRelayBridge(ctx, cfg.RelayURL, cfg.DeviceID, cfg.CoordSecret, localAddr)
	}

	rt.logf("[HOST] Listening on %s (device=%s, mode=%s)", cfg.ListenAddr, cfg.DeviceID, cfg.AccessMode)

	go func() {
		defer close(rt.doneCh)
		if err := httpSrv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			rt.errCh <- err
		}
	}()

	return rt, nil
}

// listenDualStack binds dual-stack IPv4+IPv6 (`:<port>`) when addr is wildcard
// (`:port` or legacy `0.0.0.0:port`) so campus IPv6 direct connections work
// out of the box without editing existing config.json files, falling back to
// IPv4-only if the OS disables IPv6.
func listenDualStack(addr string) (net.Listener, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err == nil && (host == "" || host == "0.0.0.0" || host == "::") {
		if ln, errDual := net.Listen("tcp", ":"+port); errDual == nil {
			return ln, nil
		}
		return net.Listen("tcp4", "0.0.0.0:"+port)
	}
	return net.Listen("tcp", addr)
}

// Err returns a channel receiving any unexpected HTTPS serve error.
func (rt *Runtime) Err() <-chan error {
	return rt.errCh
}

// Endpoints returns live candidate IP:port addresses for this host.
func (rt *Runtime) Endpoints() []string {
	return discovery.LocalHostEndpoints(rt.ListenPort)
}

// RecentLogs returns up to the last 80 runtime log lines.
func (rt *Runtime) RecentLogs() []string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	out := make([]string, len(rt.logs))
	copy(out, rt.logs)
	return out
}

// Stop gracefully shuts down HTTPS, discovery, Coord/Relay loops, and reaps active job trees.
func (rt *Runtime) Stop() {
	rt.mu.Lock()
	if rt.closed {
		rt.mu.Unlock()
		return
	}
	rt.closed = true
	rt.mu.Unlock()

	rt.cancel()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = rt.httpSrv.Shutdown(shutCtx)
	rt.Host.Scheduler.Shutdown()
	<-rt.doneCh
	rt.logf("[HOST] Stopped cleanly.")
}

func (rt *Runtime) logf(format string, args ...any) {
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	rt.mu.Lock()
	rt.logs = append(rt.logs, line)
	if len(rt.logs) > 80 {
		rt.logs = rt.logs[len(rt.logs)-80:]
	}
	cb := rt.onLog
	rt.mu.Unlock()
	if cb != nil {
		cb(line)
	}
}

func (rt *Runtime) runCoordHeartbeatLoop(cc *discovery.CoordClient) {
	shortFP := security.ShortFingerprint(rt.CertSHA256)
	send := func(isRegister bool) error {
		rec := discovery.CoordRecord{
			DeviceID:        rt.Cfg.DeviceID,
			HostName:        rt.Cfg.HostName,
			Candidates:      discovery.LocalHostEndpoints(rt.ListenPort),
			UDPPort:         rt.P2PUDPPort,
			CertSHA256Short: shortFP,
		}
		reqCtx, cancel := context.WithTimeout(rt.ctx, 5*time.Second)
		defer cancel()
		var err error
		if isRegister {
			_, err = cc.Register(reqCtx, rec)
		} else {
			_, err = cc.Heartbeat(reqCtx, rec)
		}
		if err != nil {
			rt.logf("[COORD] sync warning: %v", err)
		}
		return err
	}

	const healthyInterval = 25 * time.Second
	failBackoff := 5 * time.Second
	registered := send(true) == nil

	for {
		wait := healthyInterval
		if !registered {
			wait = failBackoff
		}
		jitterRange := int64(wait / 5)
		if jitterRange > 0 {
			wait = wait - time.Duration(jitterRange/2) + time.Duration(rand.Int63n(jitterRange))
		}

		select {
		case <-rt.ctx.Done():
			return
		case <-time.After(wait):
			err := send(!registered)
			if err != nil {
				registered = false
				if failBackoff < 60*time.Second {
					failBackoff *= 2
				}
			} else {
				registered = true
				failBackoff = 5 * time.Second
			}
		}
	}
}
