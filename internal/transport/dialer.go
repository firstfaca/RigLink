package transport

import (
	"context"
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
)

const (
	PathLANDirect = "lan_direct"
	PathP2PDirect = "p2p_direct"
	PathRelay     = "relay"
)

// CandidateProbe stores direct TCP reachability and RTT stats for one address.
type CandidateProbe struct {
	Address   string  `json:"address"`
	Reachable bool    `json:"reachable"`
	MinRTTMS  float64 `json:"min_rtt_ms,omitempty"`
	AvgRTTMS  float64 `json:"avg_rtt_ms"`
	P95RTTMS  float64 `json:"p95_rtt_ms,omitempty"`
	JitterMS  float64 `json:"jitter_ms,omitempty"`
	LossPct   float64 `json:"loss_pct"`
	Error     string  `json:"error,omitempty"`
}

// DialFunc matches http.Transport.DialContext.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// RouteResult summarizes the chosen staged transport path and diagnostics.
type RouteResult struct {
	PathType       string           `json:"path_type"`
	Endpoint       string           `json:"endpoint"`
	Candidates     []CandidateProbe `json:"candidates"`
	MinRTTMS       float64          `json:"min_rtt_ms,omitempty"`
	AvgRTTMS       float64          `json:"avg_rtt_ms"`
	P95RTTMS       float64          `json:"p95_rtt_ms,omitempty"`
	JitterMS       float64          `json:"jitter_ms,omitempty"`
	LossPct        float64          `json:"loss_pct"`
	Warnings       []string         `json:"warnings,omitempty"`
	CoordUsed      bool             `json:"coord_used"`
	CoordError     string           `json:"coord_error,omitempty"`
	FreshEndpoints []string         `json:"fresh_endpoints,omitempty"`
	P2PNote        string           `json:"p2p_note,omitempty"`
	DialContext    DialFunc         `json:"-"`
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

	// Stage (a): lan_direct probing across all known candidates.
	probes := c.probeAll(ctx, candidates, probeRounds)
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
		targetAddr := best.Address
		result.DialContext = func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
			return d.DialContext(dialCtx, "tcp", targetAddr)
		}
		result.Warnings = DetectNetworkInterference(best.Address, best.AvgRTTMS, c.Peer.CoordURL, c.Peer.RelayURL)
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
			result.Warnings = DetectNetworkInterference(p2pRes.PeerAddr, p2pRes.RTTMS, c.Peer.CoordURL, c.Peer.RelayURL)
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
			result.Warnings = DetectNetworkInterference("", rtt, c.Peer.CoordURL, c.Peer.RelayURL)
			return result, nil
		}
		result.Warnings = DetectNetworkInterference("", 0, c.Peer.CoordURL, c.Peer.RelayURL)
		return result, fmt.Errorf("all paths failed (lan_direct unreachable across %d candidates; relay %s failed: %w)",
			len(candidates), relayURL, err)
	}

	result.Warnings = DetectNetworkInterference("", 0, c.Peer.CoordURL, c.Peer.RelayURL)
	return result, fmt.Errorf("host unreachable across %d direct candidate(s); check Windows Firewall, campus subnet routing, or configure private Coord/self-hosted Relay",
		len(candidates))
}

func (c *Connector) probeAll(ctx context.Context, candidates []string, rounds int) []CandidateProbe {
	results := make([]CandidateProbe, len(candidates))
	var wg sync.WaitGroup
	for i, addr := range candidates {
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			results[idx] = c.probeCandidate(ctx, target, rounds)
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

func (c *Connector) probeCandidate(ctx context.Context, addr string, rounds int) CandidateProbe {
	d := &net.Dialer{Timeout: c.ProbeWait}
	samples := make([]float64, 0, rounds)
	var lastErr string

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
		elapsed := float64(time.Since(start).Microseconds()) / 1000.0
		_ = conn.Close()
		samples = append(samples, elapsed)
		if r+1 < rounds {
			time.Sleep(40 * time.Millisecond)
		}
	}

	probe := CandidateProbe{Address: addr}
	if len(samples) > 0 {
		probe.Reachable = true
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

// DetectNetworkInterference checks for local proxy env vars, active VPN/TUN virtual
// adapters, Fake-IP ranges (198.18.0.0/15), or abnormally high LAN RTT.
func DetectNetworkInterference(selectedEndpoint string, avgRTTMS float64, coordURL, relayURL string) []string {
	var warnings []string

	// 1. Proxy environment variables.
	proxyVars := []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}
	var foundVars []string
	for _, k := range proxyVars {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			foundVars = append(foundVars, k+"="+v)
		}
	}
	if len(foundVars) > 0 {
		warnings = append(warnings, fmt.Sprintf(
			"Detected proxy env vars (%s). Ensure NO_PROXY / bypass list includes your LAN/campus subnet and private Coord/Relay.",
			strings.Join(foundVars, ", ")))
	}

	// 2. TUN / VPN virtual adapters or Fake-IP interfaces (198.18.0.0/15).
	tunKeywords := []string{
		"wintun", "utun", "tun", "tap-windows", "clash", "mihomo",
		"sing-box", "singbox", "v2ray", "nekoray", "flclash",
		"wireguard", "tailscale", "zerotier", "openvpn", "meta",
	}
	var tunIfaces []string
	var fakeIPFound bool
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 {
				continue
			}
			lowerName := strings.ToLower(iface.Name)
			matched := false
			for _, kw := range tunKeywords {
				if strings.Contains(lowerName, kw) {
					matched = true
					break
				}
			}
			if addrs, err := iface.Addrs(); err == nil {
				for _, a := range addrs {
					if ipNet, ok := a.(*net.IPNet); ok {
						if ip4 := ipNet.IP.To4(); ip4 != nil && ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
							fakeIPFound = true
							matched = true
						}
					}
				}
			}
			if matched {
				tunIfaces = append(tunIfaces, iface.Name)
			}
		}
	}
	if len(tunIfaces) > 0 {
		msg := fmt.Sprintf("Detected active VPN/TUN adapter(s): %s.", strings.Join(tunIfaces, ", "))
		if fakeIPFound {
			msg += " Fake-IP (198.18.0.0/15) interface detected."
		}
		msg += " If latency is high or campus direct connect fails, add your campus/LAN CIDR"
		if coordURL != "" || relayURL != "" {
			msg += " and Coord/Relay hosts"
		}
		msg += " to your proxy/TUN DIRECT bypass rules."
		warnings = append(warnings, msg)
	}

	// 3. Abnormally high RTT on private/LAN IPv4 address.
	if selectedEndpoint != "" && avgRTTMS > 80 {
		if host, _, err := net.SplitHostPort(selectedEndpoint); err == nil {
			if ip := net.ParseIP(host); ip != nil && (ip.IsPrivate() || ip.IsLoopback()) {
				warnings = append(warnings, fmt.Sprintf(
					"Private/LAN endpoint %s has unusually high RTT (%.1f ms); traffic may be hijacked by a local VPN/TUN adapter.",
					selectedEndpoint, avgRTTMS))
			}
		}
	}

	return warnings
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
