package transport

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"riglink/internal/discovery"
)

const (
	punchMagic    = "RIGLINK_PUNCH_V1:"
	punchAckMagic = "RIGLINK_PUNCH_ACK_V1:"
)

// P2PResult describes a Stage-2 direct P2P hole-punch outcome.
type P2PResult struct {
	PeerAddr    string
	RTTMS       float64
	Note        string
	DialContext DialFunc
}

// P2PConnector encapsulates Stage-2 UDP hole-punching and rendezvous signaling
// via the user's private Coord server. Keeping P2P cleanly decoupled from the
// HTTP/MCP/TLS layers allows swapping or adding a QUIC/KCP stream transport
// over the punched UDP socket without touching upper-layer authentication.
type P2PConnector struct {
	PunchAttempts int
	PunchInterval time.Duration
}

// NewP2PConnector returns a Stage-2 P2P connector with default pacing.
func NewP2PConnector() *P2PConnector {
	return &P2PConnector{
		PunchAttempts: 6,
		PunchInterval: 250 * time.Millisecond,
	}
}

// AttemptPunch executes a coordinated UDP rendezvous probe using Coord signaling.
// When a peer is behind cone NAT and answers the punch probe, AttemptPunch verifies
// bidirectional UDP reachability and attempts direct TCP/reflexive connection if
// port-mapped, or returns a clear diagnostic explaining why fallback to self-hosted
// Relay is required (e.g., Symmetric NAT or QUIC stream transport pending).
func (p *P2PConnector) AttemptPunch(ctx context.Context, coord *discovery.CoordClient, target discovery.CoordRecord) (P2PResult, error) {
	if coord == nil || target.DeviceID == "" {
		return P2PResult{}, errors.New("p2p skipped: Coord not configured")
	}

	// Build candidate UDP endpoints from target's Coord record (observed reflexive IP + LAN candidates).
	var udpTargets []*net.UDPAddr
	addUDP := func(host string, port int) {
		if host == "" || port <= 0 {
			return
		}
		if addr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, fmt.Sprintf("%d", port))); err == nil {
			udpTargets = append(udpTargets, addr)
		}
	}
	if target.UDPPort > 0 {
		if target.ObservedIP != "" {
			addUDP(target.ObservedIP, target.UDPPort)
		}
		for _, cand := range target.Candidates {
			if host, _, err := net.SplitHostPort(cand); err == nil {
				addUDP(host, target.UDPPort)
			}
		}
	}
	if len(udpTargets) == 0 {
		return P2PResult{}, errors.New("p2p skipped: host did not publish a UDP punch port to Coord")
	}

	pc, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return P2PResult{}, fmt.Errorf("p2p open UDP socket: %w", err)
	}
	defer pc.Close()

	nonce := randomNonce()
	localAddr := pc.LocalAddr().String()

	// Signal the remote host via private Coord so both sides punch simultaneously.
	_ = coord.PostSignal(ctx, target.DeviceID, discovery.SignalMessage{
		From:    "controller",
		Kind:    "punch_offer",
		UDPAddr: localAddr,
		Nonce:   nonce,
	})

	payload := []byte(punchMagic + nonce)
	wantAck := punchAckMagic + nonce

	type ackHit struct {
		addr *net.UDPAddr
		rtt  time.Duration
	}
	ackCh := make(chan ackHit, 1)
	sentAt := time.Now()

	go func() {
		buf := make([]byte, 512)
		_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			n, from, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			if strings.TrimSpace(string(buf[:n])) == wantAck {
				if ua, ok := from.(*net.UDPAddr); ok {
					ackCh <- ackHit{addr: ua, rtt: time.Since(sentAt)}
					return
				}
			}
		}
	}()

	for i := 0; i < p.PunchAttempts; i++ {
		if ctx.Err() != nil {
			return P2PResult{}, ctx.Err()
		}
		for _, dst := range udpTargets {
			_, _ = pc.WriteTo(payload, dst)
		}
		select {
		case hit := <-ackCh:
			// UDP hole-punch succeeded! Attempt direct TCP to the verified peer IP on
			// the host's HTTPS port if a port mapping/firewall pinhole exists; otherwise
			// report verified UDP path so a Stage-2 QUIC/KCP adapter or Relay can carry streams.
			httpsPort := extractPort(target.Candidates)
			if httpsPort != "" {
				tcpAddr := net.JoinHostPort(hit.addr.IP.String(), httpsPort)
				d := &net.Dialer{Timeout: 1500 * time.Millisecond}
				if conn, err := d.DialContext(ctx, "tcp", tcpAddr); err == nil {
					_ = conn.Close()
					return P2PResult{
						PeerAddr: tcpAddr,
						RTTMS:    float64(hit.rtt.Microseconds()) / 1000.0,
						Note:     "UDP rendezvous succeeded and direct HTTPS port reachable",
						DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
							d2 := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
							return d2.DialContext(dialCtx, "tcp", tcpAddr)
						},
					}, nil
				}
			}
			return P2PResult{}, fmt.Errorf(
				"p2p UDP punch acknowledged by %s (RTT %.1f ms), but direct TCP HTTPS port is NAT-filtered; plug a QUIC/KCP stream adapter or configure self-hosted relay_url",
				hit.addr.String(), float64(hit.rtt.Microseconds())/1000.0)
		case <-time.After(p.PunchInterval):
		case <-ctx.Done():
			return P2PResult{}, ctx.Err()
		}
	}

	return P2PResult{}, errors.New("p2p UDP hole-punch timed out (likely Symmetric NAT or UDP blocked); falling back to self-hosted relay if configured")
}

// RunP2PHostResponder runs on the desktop host (serve mode) when P2PEnabled and
// CoordURL are configured. It opens a UDP punch listener, polls Coord signals,
// and replies to verified punch probes.
func RunP2PHostResponder(ctx context.Context, coord *discovery.CoordClient, deviceID string, udpPort int) (int, error) {
	if coord == nil || deviceID == "" {
		return 0, nil
	}
	bindAddr := fmt.Sprintf("0.0.0.0:%d", udpPort)
	pc, err := net.ListenPacket("udp4", bindAddr)
	if err != nil {
		// Fall back to ephemeral UDP port if requested port is busy.
		pc, err = net.ListenPacket("udp4", "0.0.0.0:0")
		if err != nil {
			return 0, fmt.Errorf("p2p host UDP listen: %w", err)
		}
	}
	actualPort := pc.LocalAddr().(*net.UDPAddr).Port

	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()

	// Listener loop: reply with ACK to any RIGLINK_PUNCH_V1:<nonce> probe.
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			msg := strings.TrimSpace(string(buf[:n]))
			if strings.HasPrefix(msg, punchMagic) {
				nonce := strings.TrimPrefix(msg, punchMagic)
				_, _ = pc.WriteTo([]byte(punchAckMagic+nonce), from)
			}
		}
	}()

	// Signal poller loop: proactively punch outward toward incoming offers from Coord.
	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				pollCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
				msgs, err := coord.PollSignals(pollCtx, deviceID)
				cancel()
				if err != nil {
					continue
				}
				for _, m := range msgs {
					if m.Kind == "punch_offer" && m.UDPAddr != "" && m.Nonce != "" {
						if dst, err := net.ResolveUDPAddr("udp4", m.UDPAddr); err == nil {
							for i := 0; i < 3; i++ {
								_, _ = pc.WriteTo([]byte(punchAckMagic+m.Nonce), dst)
							}
						}
					}
				}
			}
		}
	}()

	return actualPort, nil
}

func randomNonce() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func extractPort(candidates []string) string {
	for _, c := range candidates {
		if _, port, err := net.SplitHostPort(c); err == nil && port != "" {
			return port
		}
	}
	return ""
}
