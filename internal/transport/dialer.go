package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"riglink/internal/config"
	"riglink/internal/discovery"
	"riglink/internal/security"
)

const (
	PathLANDirect = "lan_direct"
	PathP2PDirect = "p2p_direct"
	PathRelay     = "relay"
)

// CandidateProbe stores direct TCP reachability and RTT stats for one address.
type CandidateProbe struct {
	Address         string  `json:"address"`
	Reachable       bool    `json:"reachable"`
	MinRTTMS        float64 `json:"min_rtt_ms,omitempty"`
	AvgRTTMS        float64 `json:"avg_rtt_ms"`
	P95RTTMS        float64 `json:"p95_rtt_ms,omitempty"`
	JitterMS        float64 `json:"jitter_ms,omitempty"`
	LossPct         float64 `json:"loss_pct"`
	Error           string  `json:"error,omitempty"`
	BypassedTUN     bool    `json:"bypassed_tun,omitempty"`
	EgressInterface string  `json:"egress_interface,omitempty"`
	bypassNIC       *PhysicalNIC
}

// NetWarning is a structured, localizable network/TUN diagnostic item.
type NetWarning struct {
	Code     string  `json:"code"` // "proxy_env" | "tun_active" | "tun_hijack" | "high_rtt"
	Adapters string  `json:"adapters,omitempty"`
	Egress   string  `json:"egress,omitempty"`
	Endpoint string  `json:"endpoint,omitempty"`
	RTTMS    float64 `json:"rtt_ms,omitempty"`
	Vars     string  `json:"vars,omitempty"`
	FakeIP   bool    `json:"fake_ip,omitempty"`
	HasCoord bool    `json:"has_coord,omitempty"`
	Message  string  `json:"message"`
}

// PhysicalNIC describes one active non-TUN physical network adapter suitable
// for socket-level TUN bypass dialing on Windows.
type PhysicalNIC struct {
	Index int
	Name  string
	IPv4  net.IP
	IPv6  net.IP
}

// DialFunc matches http.Transport.DialContext.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// RouteResult summarizes the chosen staged transport path and diagnostics.
type RouteResult struct {
	PathType        string           `json:"path_type"`
	Endpoint        string           `json:"endpoint"`
	Candidates      []CandidateProbe `json:"candidates"`
	MinRTTMS        float64          `json:"min_rtt_ms,omitempty"`
	AvgRTTMS        float64          `json:"avg_rtt_ms"`
	P95RTTMS        float64          `json:"p95_rtt_ms,omitempty"`
	JitterMS        float64          `json:"jitter_ms,omitempty"`
	LossPct         float64          `json:"loss_pct"`
	EgressInterface string           `json:"egress_interface,omitempty"`
	BypassedTUN     bool             `json:"bypassed_tun,omitempty"`
	TUNAdapters     []string         `json:"tun_adapters,omitempty"`
	Warnings        []string         `json:"warnings,omitempty"`
	WarningDetails  []NetWarning     `json:"warning_details,omitempty"`
	CoordUsed       bool             `json:"coord_used"`
	CoordError      string           `json:"coord_error,omitempty"`
	FreshEndpoints  []string         `json:"fresh_endpoints,omitempty"`
	P2PNote         string           `json:"p2p_note,omitempty"`
	DialContext     DialFunc         `json:"-"`
}

// Connector implements the 3-stage fallback connection strategy:
//
//	(a) lan_direct  -> direct LAN / campus / static IP TCP+TLS
//	(b) p2p_direct  -> decoupled UDP hole-punching via private Coord signaling
//	(c) relay       -> explicit self-hosted blind ciphertext relay (never public)
//
// Regardless of which path succeeds, the upper HTTP client ALWAYS enforces
// end-to-end TLS leaf certificate SHA-256 pinning and Bearer token auth.
type Connector struct {
	Peer      config.PeerConfig
	P2P       *P2PConnector
	ProbeWait time.Duration
}

// NewConnector constructs a staged Connector for peer.
func NewConnector(peer config.PeerConfig) *Connector {
	return &Connector{
		Peer:      peer,
		P2P:       NewP2PConnector(),
		ProbeWait: 1800 * time.Millisecond,
	}
}

// Resolve selects the best reachable route and gathers link diagnostics.
// probeRounds controls how many TCP probe samples are averaged (use 1 for fast
// MCP/API startup, 3-4 for `riglink status`).
func (c *Connector) Resolve(ctx context.Context, probeRounds int) (RouteResult, error) {
	if c.Peer.AllowPublicRelay {
		return RouteResult{}, errors.New("allow_public_relay is strictly forbidden; configure a self-hosted relay_url instead")
	}
	if probeRounds <= 0 {
		probeRounds = 1
	}

	result := RouteResult{}
	candidates := dedupeStrings(c.Peer.Endpoints)

	var coordClient *discovery.CoordClient
	var coordRec discovery.CoordRecord
	if strings.TrimSpace(c.Peer.CoordURL) != "" && strings.TrimSpace(c.Peer.DeviceID) != "" {
		coordClient = discovery.NewCoordClient(c.Peer.CoordURL, c.Peer.CoordSecret)
		lookupCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		rec, err := coordClient.LookupDevice(lookupCtx, c.Peer.DeviceID)
		cancel()
		if err != nil {
			result.CoordError = err.Error()
		} else {
			result.CoordUsed = true
			coordRec = rec
			// Prioritize fresh campus/LAN DHCP candidates returned by Coord.
			fresh := append([]string(nil), rec.Candidates...)
			if rec.ObservedIP != "" && len(rec.Candidates) > 0 {
				if _, port, err := net.SplitHostPort(rec.Candidates[0]); err == nil && port != "" {
					fresh = append(fresh, net.JoinHostPort(rec.ObservedIP, port))
				}
			}
			candidates = dedupeStrings(append(fresh, candidates...))
			result.FreshEndpoints = candidates
		}
	}

	// Build pinned TLS config for candidate verification so proxy TUN stacks
	// (e.g. Wintun/gVisor local TCP SYN-ACK in <1ms for unreachable IPv4s) or
	// unrelated hosts on :8787 can NEVER win candidate probing.
	var probeTLS *tls.Config
	if strings.TrimSpace(c.Peer.CertSHA256) != "" {
		if cfg, err := security.PinnedClientTLSConfig(c.Peer.CertSHA256); err == nil {
			probeTLS = cfg
		}
	}

	// Snapshot active TUN/VPN adapters and candidate physical NICs once for racing.
	tunAdapters, fakeIPFound := detectTUNAdapters()
	result.TUNAdapters = tunAdapters
	var physNICs []PhysicalNIC
	if len(tunAdapters) > 0 && supportsPhysicalNICBypass() {
		physNICs = listPhysicalDirectNICs()
	}

	// Stage (a): lan_direct probing across all known candidates (racing physical NIC
	// bypass against default route whenever an active TUN adapter is present).
	probes := c.probeAll(ctx, candidates, probeRounds, physNICs, probeTLS)
	result.Candidates = probes

	bestIdx := -1
	for i, p := range probes {
		if !p.Reachable {
			continue
		}
		if bestIdx == -1 || p.AvgRTTMS < probes[bestIdx].AvgRTTMS {
			bestIdx = i
		}
	}

	if bestIdx >= 0 {
		best := probes[bestIdx]
		// Promote all currently reachable endpoints ahead of stale addresses so
		// Client.Connect naturally retires expired SLAAC IPv6 addresses.
		reachable := make([]string, 0, len(probes))
		for _, p := range probes {
			if p.Reachable {
				reachable = append(reachable, p.Address)
			}
		}
		if len(reachable) > 0 {
			result.FreshEndpoints = dedupeStrings(append(reachable, result.FreshEndpoints...))
		}
		result.PathType = PathLANDirect
		result.Endpoint = best.Address
		result.MinRTTMS = best.MinRTTMS
		result.AvgRTTMS = best.AvgRTTMS
		result.P95RTTMS = best.P95RTTMS
		result.JitterMS = best.JitterMS
		result.LossPct = best.LossPct
		result.BypassedTUN = best.BypassedTUN
		result.EgressInterface = best.EgressInterface

		targetAddr := best.Address
		var winNIC *PhysicalNIC
		if best.BypassedTUN && best.bypassNIC != nil {
			cp := *best.bypassNIC
			winNIC = &cp
		}
		isTargetV6 := isEndpointIPv6(targetAddr)
		result.DialContext = func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			if winNIC != nil {
				if bd := newPhysicalNICDialer(*winNIC, isTargetV6, 5*time.Second, 30*time.Second); bd != nil {
					if conn, err := bd.DialContext(dialCtx, "tcp", targetAddr); err == nil {
						return conn, nil
					}
				}
			}
			d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
			return d.DialContext(dialCtx, "tcp", targetAddr)
		}

		egressName := best.EgressInterface
		egressIsTUN := false
		if !best.BypassedTUN {
			detectedName, detectedTUN := DetectEgressInterface(best.Address)
			if detectedName != "" {
				egressName = detectedName
				result.EgressInterface = detectedName
			}
			egressIsTUN = detectedTUN
		}
		result.WarningDetails = evaluateRouteWarnings(routeDiagInput{
			Connected:       true,
			Endpoint:        best.Address,
			AvgRTTMS:        best.AvgRTTMS,
			BypassedTUN:     best.BypassedTUN,
			EgressInterface: egressName,
			EgressIsTUN:     egressIsTUN,
			TUNAdapters:     tunAdapters,
			FakeIPFound:     fakeIPFound,
			CoordURL:        c.Peer.CoordURL,
			RelayURL:        c.Peer.RelayURL,
		})
		result.Warnings = warningMessages(result.WarningDetails)
		return result, nil
	}

	// Stage (b): p2p_direct (decoupled P2P module using private Coord signaling).
	if coordClient != nil && result.CoordUsed && c.P2P != nil {
		p2pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		p2pRes, err := c.P2P.AttemptPunch(p2pCtx, coordClient, coordRec)
		cancel()
		if err == nil && p2pRes.DialContext != nil {
			result.PathType = PathP2PDirect
			result.Endpoint = p2pRes.PeerAddr
			result.AvgRTTMS = p2pRes.RTTMS
			result.LossPct = 0
			result.DialContext = p2pRes.DialContext
			result.P2PNote = p2pRes.Note
			result.WarningDetails = evaluateRouteWarnings(routeDiagInput{
				Connected:   true,
				Endpoint:    p2pRes.PeerAddr,
				AvgRTTMS:    p2pRes.RTTMS,
				TUNAdapters: tunAdapters,
				FakeIPFound: fakeIPFound,
				CoordURL:    c.Peer.CoordURL,
				RelayURL:    c.Peer.RelayURL,
			})
			result.Warnings = warningMessages(result.WarningDetails)
			return result, nil
		}
		if err != nil {
			result.P2PNote = err.Error()
		}
	}

	// Stage (c): self-hosted blind-forwarding relay (ONLY when explicitly configured).
	if strings.TrimSpace(c.Peer.RelayURL) != "" {
		relayURL := strings.TrimSpace(c.Peer.RelayURL)
		deviceID := c.Peer.DeviceID
		secret := c.Peer.CoordSecret

		start := time.Now()
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		testConn, err := DialViaRelay(probeCtx, relayURL, deviceID, secret)
		cancel()
		if err == nil {
			rtt := float64(time.Since(start).Microseconds()) / 1000.0
			_ = testConn.Close()
			result.PathType = PathRelay
			result.Endpoint = relayURL + " -> " + deviceID
			result.AvgRTTMS = rtt
			result.LossPct = 0
			result.DialContext = func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				return DialViaRelay(dialCtx, relayURL, deviceID, secret)
			}
			result.WarningDetails = evaluateRouteWarnings(routeDiagInput{
				Connected:   true,
				Endpoint:    "",
				AvgRTTMS:    rtt,
				TUNAdapters: tunAdapters,
				FakeIPFound: fakeIPFound,
				CoordURL:    c.Peer.CoordURL,
				RelayURL:    c.Peer.RelayURL,
			})
			result.Warnings = warningMessages(result.WarningDetails)
			return result, nil
		}
		result.WarningDetails = evaluateRouteWarnings(routeDiagInput{
			Connected:   false,
			TUNAdapters: tunAdapters,
			FakeIPFound: fakeIPFound,
			CoordURL:    c.Peer.CoordURL,
			RelayURL:    c.Peer.RelayURL,
		})
		result.Warnings = warningMessages(result.WarningDetails)
		return result, fmt.Errorf("all paths failed (lan_direct unreachable across %d candidates; relay %s failed: %w)",
			len(candidates), relayURL, err)
	}

	result.WarningDetails = evaluateRouteWarnings(routeDiagInput{
		Connected:   false,
		TUNAdapters: tunAdapters,
		FakeIPFound: fakeIPFound,
		CoordURL:    c.Peer.CoordURL,
		RelayURL:    c.Peer.RelayURL,
	})
	result.Warnings = warningMessages(result.WarningDetails)
	return result, fmt.Errorf("host unreachable across %d direct candidate(s); check Windows Firewall, campus subnet routing, or configure private Coord/self-hosted Relay",
		len(candidates))
}

func (c *Connector) probeAll(ctx context.Context, candidates []string, rounds int, physNICs []PhysicalNIC, probeTLS *tls.Config) []CandidateProbe {
	results := make([]CandidateProbe, len(candidates))
	var wg sync.WaitGroup
	for i, addr := range candidates {
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			results[idx] = c.probeCandidate(ctx, target, rounds, physNICs, probeTLS)
		}(i, addr)
	}
	wg.Wait()

	// Stable display order: reachable fastest first, then unreachable.
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Reachable != results[j].Reachable {
			return results[i].Reachable
		}
		return results[i].AvgRTTMS < results[j].AvgRTTMS
	})
	return results
}

func (c *Connector) probeCandidate(ctx context.Context, addr string, rounds int, physNICs []PhysicalNIC, probeTLS *tls.Config) CandidateProbe {
	defDialer := &net.Dialer{Timeout: c.ProbeWait}
	nic := selectPhysicalNICForTarget(addr, physNICs)
	var bypassDialer *net.Dialer
	if nic != nil {
		bypassDialer = newPhysicalNICDialer(*nic, isEndpointIPv6(addr), c.ProbeWait, 0)
	}

	// When an active TUN adapter exists and a physical NIC dialer is available,
	// race the first round concurrently between Physical-NIC Bypass and Default
	// System Route. Prefer Physical-NIC Bypass whenever reachable and competitive
	// so traffic skips Wintun user-space copies while preserving VPN/Tailscale routes.
	if bypassDialer == nil {
		return runProbeRounds(ctx, addr, rounds, defDialer, nil, probeTLS)
	}

	var defRes, bypRes CandidateProbe
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defRes = runProbeRounds(ctx, addr, 1, defDialer, nil, probeTLS)
	}()
	go func() {
		defer wg.Done()
		bypRes = runProbeRounds(ctx, addr, 1, bypassDialer, nic, probeTLS)
	}()
	wg.Wait()

	useBypass := false
	switch {
	case bypRes.Reachable && !defRes.Reachable:
		useBypass = true
	case bypRes.Reachable && defRes.Reachable:
		// Prefer direct physical NIC unless default route is significantly faster (>15ms).
		if bypRes.AvgRTTMS <= defRes.AvgRTTMS+15.0 {
			useBypass = true
		}
	}

	if rounds <= 1 {
		if useBypass {
			return bypRes
		}
		if defRes.Reachable {
			return defRes
		}
		return defRes
	}

	if useBypass {
		return runProbeRounds(ctx, addr, rounds, bypassDialer, nic, probeTLS)
	}
	return runProbeRounds(ctx, addr, rounds, defDialer, nil, probeTLS)
}

func runProbeRounds(ctx context.Context, addr string, rounds int, d *net.Dialer, nic *PhysicalNIC, probeTLS *tls.Config) CandidateProbe {
	samples := make([]float64, 0, rounds)
	var lastErr string

	hsTimeout := d.Timeout
	if hsTimeout <= 0 {
		hsTimeout = 1800 * time.Millisecond
	}

	for r := 0; r < rounds; r++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err().Error()
			break
		}
		start := time.Now()
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			lastErr = err.Error()
			continue
		}

		var elapsed float64
		if probeTLS != nil {
			// Perform an end-to-end pinned TLS handshake to defeat Wintun/gVisor
			// local fake SYN-ACKs (which accept TCP in <1ms and then EOF/timeout
			// on unreachable IPv4 addresses) and verify exact leaf cert identity.
			hsStart := time.Now()
			hsCtx, cancel := context.WithTimeout(ctx, hsTimeout)
			tlsConn := tls.Client(conn, probeTLS.Clone())
			hsErr := tlsConn.HandshakeContext(hsCtx)
			cancel()
			if hsErr != nil {
				_ = conn.Close()
				lastErr = hsErr.Error()
				if r == 0 {
					// Fail fast on first round when endpoint fails TLS pinning / EOFs via TUN.
					break
				}
				continue
			}
			// Measure real network round-trip via TLS handshake (never fooled by
			// local Wintun 0.1ms TCP SYN-ACK).
			elapsed = float64(time.Since(hsStart).Microseconds()) / 1000.0
			_ = tlsConn.Close()
		} else {
			elapsed = float64(time.Since(start).Microseconds()) / 1000.0
			_ = conn.Close()
		}
		samples = append(samples, elapsed)
		if r+1 < rounds {
			time.Sleep(40 * time.Millisecond)
		}
	}

	probe := CandidateProbe{Address: addr}
	if len(samples) > 0 {
		probe.Reachable = true
		if nic != nil {
			cp := *nic
			probe.BypassedTUN = true
			probe.EgressInterface = cp.Name
			probe.bypassNIC = &cp
		}
		var sum, jitterSum float64
		for i, v := range samples {
			sum += v
			if i > 0 {
				jitterSum += math.Abs(v - samples[i-1])
			}
		}
		sorted := append([]float64(nil), samples...)
		sort.Float64s(sorted)
		probe.MinRTTMS = math.Round(sorted[0]*100) / 100
		probe.AvgRTTMS = math.Round((sum/float64(len(samples)))*100) / 100
		p95Idx := int(math.Ceil(float64(len(sorted))*0.95)) - 1
		if p95Idx < 0 {
			p95Idx = 0
		}
		if p95Idx >= len(sorted) {
			p95Idx = len(sorted) - 1
		}
		probe.P95RTTMS = math.Round(sorted[p95Idx]*100) / 100
		if len(samples) > 1 {
			probe.JitterMS = math.Round((jitterSum/float64(len(samples)-1))*100) / 100
		}
		probe.LossPct = float64(rounds-len(samples)) * 100.0 / float64(rounds)
	} else {
		probe.Reachable = false
		probe.LossPct = 100
		probe.Error = lastErr
	}
	return probe
}

type routeDiagInput struct {
	Connected       bool
	Endpoint        string
	AvgRTTMS        float64
	BypassedTUN     bool
	EgressInterface string
	EgressIsTUN     bool
	TUNAdapters     []string
	FakeIPFound     bool
	CoordURL        string
	RelayURL        string
}

func evaluateRouteWarnings(in routeDiagInput) []NetWarning {
	var out []NetWarning
	hasCoord := strings.TrimSpace(in.CoordURL) != "" || strings.TrimSpace(in.RelayURL) != ""

	// 1. Only warn about TUN adapters when connection failed, actually traversed a TUN
	// adapter, or suffers high RTT on a local/campus route. Never false-alarm when
	// traffic already succeeded cleanly via a physical NIC with low RTT!
	if len(in.TUNAdapters) > 0 && !in.BypassedTUN {
		adapters := strings.Join(in.TUNAdapters, ", ")
		if !in.Connected {
			msg := fmt.Sprintf("Detected active VPN/TUN adapter(s): %s.", adapters)
			if in.FakeIPFound {
				msg += " Fake-IP (198.18.0.0/15) interface detected."
			}
			msg += " Direct connect failed — add your campus/LAN CIDR or riglink.exe to your proxy/TUN DIRECT/route-exclude rules."
			out = append(out, NetWarning{
				Code:     "tun_active",
				Adapters: adapters,
				FakeIP:   in.FakeIPFound,
				HasCoord: hasCoord,
				Message:  msg,
			})
		} else if in.EgressIsTUN {
			egress := in.EgressInterface
			if egress == "" {
				egress = adapters
			}
			msg := fmt.Sprintf("Direct traffic to %s is currently routed via TUN adapter %s (RTT %.1f ms). Add your campus/LAN CIDR to route-exclude-address for native physical NIC speed.",
				in.Endpoint, egress, in.AvgRTTMS)
			out = append(out, NetWarning{
				Code:     "tun_hijack",
				Adapters: adapters,
				Egress:   egress,
				Endpoint: in.Endpoint,
				RTTMS:    in.AvgRTTMS,
				FakeIP:   in.FakeIPFound,
				HasCoord: hasCoord,
				Message:  msg,
			})
		}
	}

	// 2. Abnormally high RTT on private/LAN IPv4 address (even if egress wasn't matched by keyword).
	if in.Connected && in.Endpoint != "" && in.AvgRTTMS > 80 {
		if host, _, err := net.SplitHostPort(in.Endpoint); err == nil {
			if ip := net.ParseIP(host); ip != nil && (ip.IsPrivate() || ip.IsLoopback()) {
				out = append(out, NetWarning{
					Code:     "high_rtt",
					Endpoint: in.Endpoint,
					RTTMS:    in.AvgRTTMS,
					Message: fmt.Sprintf(
						"Private/LAN endpoint %s has unusually high RTT (%.1f ms); traffic may be hijacked by a local VPN/TUN adapter.",
						in.Endpoint, in.AvgRTTMS),
				})
			}
		}
	}

	// 3. Proxy env vars only matter if direct connect failed or Coord/Relay is configured.
	if !in.Connected || hasCoord {
		if foundVars := detectProxyEnvVars(); len(foundVars) > 0 {
			joined := strings.Join(foundVars, ", ")
			out = append(out, NetWarning{
				Code:     "proxy_env",
				Vars:     joined,
				HasCoord: hasCoord,
				Message: fmt.Sprintf(
					"Detected proxy env vars (%s). Ensure NO_PROXY / bypass list includes your LAN/campus subnet and private Coord/Relay.",
					joined),
			})
		}
	}

	return out
}

func warningMessages(details []NetWarning) []string {
	if len(details) == 0 {
		return nil
	}
	msgs := make([]string, 0, len(details))
	for _, d := range details {
		if d.Message != "" {
			msgs = append(msgs, d.Message)
		}
	}
	return msgs
}

// DetectNetworkInterference checks for local proxy env vars, active VPN/TUN virtual
// adapters, Fake-IP ranges (198.18.0.0/15), or abnormally high LAN RTT.
// Note: when selectedEndpoint != "" and avgRTTMS > 0, checks actual egress routing
// so healthy physical-NIC direct connections do not emit false-alarm TUN warnings.
func DetectNetworkInterference(selectedEndpoint string, avgRTTMS float64, coordURL, relayURL string) []string {
	return warningMessages(DetectNetworkInterferenceDetailed(selectedEndpoint, avgRTTMS, coordURL, relayURL))
}

// DetectNetworkInterferenceDetailed returns structured, localizable warnings for UI & CLI.
func DetectNetworkInterferenceDetailed(selectedEndpoint string, avgRTTMS float64, coordURL, relayURL string) []NetWarning {
	tunAdapters, fakeIPFound := detectTUNAdapters()
	connected := selectedEndpoint != "" && avgRTTMS > 0
	egressName := ""
	egressIsTUN := false
	if connected {
		egressName, egressIsTUN = DetectEgressInterface(selectedEndpoint)
	}
	return evaluateRouteWarnings(routeDiagInput{
		Connected:       connected,
		Endpoint:        selectedEndpoint,
		AvgRTTMS:        avgRTTMS,
		EgressInterface: egressName,
		EgressIsTUN:     egressIsTUN,
		TUNAdapters:     tunAdapters,
		FakeIPFound:     fakeIPFound,
		CoordURL:        coordURL,
		RelayURL:        relayURL,
	})
}

// DetectEgressInterface performs a zero-packet UDP route lookup against targetAddr
// to identify which local network adapter the OS routing table actually selects.
func DetectEgressInterface(targetAddr string) (string, bool) {
	if strings.TrimSpace(targetAddr) == "" {
		return "", false
	}
	conn, err := net.DialTimeout("udp", targetAddr, 300*time.Millisecond)
	if err != nil {
		return "", false
	}
	defer conn.Close()
	ua, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || ua.IP == nil || ua.IP.IsLoopback() {
		return "", false
	}
	localIP := ua.IP
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", false
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil && ipNet.IP.Equal(localIP) {
				isTUN, _ := isTUNOrFakeIPInterface(iface, addrs)
				return iface.Name, isTUN
			}
		}
	}
	return "", false
}

func detectProxyEnvVars() []string {
	proxyVars := []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}
	var foundVars []string
	for _, k := range proxyVars {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			foundVars = append(foundVars, k+"="+v)
		}
	}
	return foundVars
}

func detectTUNAdapters() ([]string, bool) {
	var tunIfaces []string
	var fakeIPFound bool
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, _ := iface.Addrs()
			isTUN, hasFake := isTUNOrFakeIPInterface(iface, addrs)
			if hasFake {
				fakeIPFound = true
			}
			if isTUN {
				tunIfaces = append(tunIfaces, iface.Name)
			}
		}
	}
	return tunIfaces, fakeIPFound
}

func isTUNOrFakeIPInterface(iface net.Interface, addrs []net.Addr) (bool, bool) {
	tunKeywords := []string{
		"wintun", "utun", "tun", "tap-windows", "clash", "mihomo",
		"sing-box", "singbox", "bettbox", "v2ray", "nekoray", "flclash",
		"wireguard", "tailscale", "zerotier", "openvpn", "meta",
	}
	lowerName := strings.ToLower(iface.Name)
	matched := false
	for _, kw := range tunKeywords {
		if strings.Contains(lowerName, kw) {
			matched = true
			break
		}
	}
	fakeIP := false
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
			if ip4 := ipNet.IP.To4(); ip4 != nil && ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
				fakeIP = true
				matched = true
			}
		}
	}
	return matched, fakeIP
}

func isVirtualNonPhysicalInterface(iface net.Interface, addrs []net.Addr) bool {
	if isTUN, _ := isTUNOrFakeIPInterface(iface, addrs); isTUN {
		return true
	}
	low := strings.ToLower(iface.Name)
	for _, kw := range []string{"vethernet", "hyper-v", "wsl", "docker", "vmware", "virtualbox", "loopback", "teredo", "isatap"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func listPhysicalDirectNICs() []PhysicalNIC {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []PhysicalNIC
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil || len(addrs) == 0 {
			continue
		}
		if isVirtualNonPhysicalInterface(iface, addrs) {
			continue
		}
		var v4, v6 net.IP
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip := ipNet.IP
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
				continue
			}
			if ip4 := ip.To4(); ip4 != nil {
				if v4 == nil {
					v4 = ip4
				}
				continue
			}
			if ip.IsGlobalUnicast() && !ip.IsPrivate() && v6 == nil {
				v6 = ip
			}
		}
		if v4 != nil || v6 != nil {
			out = append(out, PhysicalNIC{
				Index: iface.Index,
				Name:  iface.Name,
				IPv4:  v4,
				IPv6:  v6,
			})
		}
	}
	return out
}

func selectPhysicalNICForTarget(addr string, nics []PhysicalNIC) *PhysicalNIC {
	if len(nics) == 0 {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil
	}
	targetIP := net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]"))
	if targetIP == nil || targetIP.IsLoopback() {
		return nil
	}
	isV6 := targetIP.To4() == nil
	var fallback *PhysicalNIC
	for i := range nics {
		n := &nics[i]
		if isV6 {
			if n.IPv6 == nil {
				continue
			}
			if fallback == nil {
				fallback = n
			}
			// Prefer a NIC sharing the same /32 campus IPv6 prefix.
			t16 := targetIP.To16()
			l16 := n.IPv6.To16()
			if len(t16) == 16 && len(l16) == 16 && t16[0] == l16[0] && t16[1] == l16[1] && t16[2] == l16[2] && t16[3] == l16[3] {
				return n
			}
		} else {
			if n.IPv4 == nil {
				continue
			}
			if fallback == nil {
				fallback = n
			}
			// Prefer a NIC sharing the same /16 IPv4 prefix.
			t4 := targetIP.To4()
			l4 := n.IPv4.To4()
			if t4 != nil && l4 != nil && t4[0] == l4[0] && t4[1] == l4[1] {
				return n
			}
		}
	}
	return fallback
}

func isEndpointIPv6(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]"))
	return ip != nil && ip.To4() == nil
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
