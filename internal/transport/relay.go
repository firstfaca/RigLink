package transport

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Blind-forwarding self-hosted Relay (Stage 2).
//
// Security invariant:
//   - The relay ONLY splices opaque TCP byte streams between the host and client.
//   - The client STILL executes the full end-to-end TLS handshake with leaf
//     certificate SHA-256 pinning directly against the desktop host through the
//     relay tunnel. The relay never terminates the host's TLS certificate and
//     cannot inspect or tamper with Bearer tokens, files, commands, or logs.
//   - RigLink has NO built-in public relay (`allow_public_relay` is always false).

const relayUpgradeProto = "riglink-blind-relay-v1"

// DialViaRelay opens a blind TCP tunnel through a user-configured self-hosted relay
// to target deviceID. The returned net.Conn carries raw end-to-end TLS bytes directly
// to the desktop host's local TLS listener.
func DialViaRelay(ctx context.Context, relayURL, deviceID, secret string) (net.Conn, error) {
	if strings.TrimSpace(relayURL) == "" {
		return nil, errors.New("relay_url is empty")
	}
	if strings.TrimSpace(deviceID) == "" {
		return nil, errors.New("device_id is required for relay dial")
	}

	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(relayURL), "/"))
	if err != nil {
		return nil, fmt.Errorf("parse relay_url: %w", err)
	}
	rawConn, hostHeader, err := dialRelayTransport(ctx, u)
	if err != nil {
		return nil, err
	}

	reqPath := "/relay/dial/" + url.PathEscape(deviceID)
	var sb strings.Builder
	sb.WriteString("POST " + reqPath + " HTTP/1.1\r\n")
	sb.WriteString("Host: " + hostHeader + "\r\n")
	sb.WriteString("Connection: Upgrade\r\n")
	sb.WriteString("Upgrade: " + relayUpgradeProto + "\r\n")
	if secret != "" {
		sb.WriteString("X-Coord-Secret: " + secret + "\r\n")
	}
	sb.WriteString("\r\n")

	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}
	if _, err := io.WriteString(rawConn, sb.String()); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("send relay upgrade request: %w", err)
	}

	br := bufio.NewReader(rawConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("read relay upgrade response: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		_ = rawConn.Close()
		return nil, fmt.Errorf("relay rejected dial (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	_ = rawConn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: rawConn, r: br}, nil
}

// RunHostRelayBridge runs on the desktop host when relay_url is explicitly configured.
// It maintains standby reverse tunnel slots against the user's self-hosted relay and
// blindly splices each incoming relayed stream straight to localHTTPSAddr (where the
// host's own TLS listener terminates the E2E pinned TLS connection).
func RunHostRelayBridge(ctx context.Context, relayURL, deviceID, secret, localHTTPSAddr string) {
	if strings.TrimSpace(relayURL) == "" || strings.TrimSpace(deviceID) == "" {
		return
	}
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(relayURL), "/"))
	if err != nil {
		return
	}

	// Keep 2 standby reverse-tunnel workers ready for concurrent requests.
	const workers = 2
	for i := 0; i < workers; i++ {
		go func() {
			backoff := 1 * time.Second
			for {
				if ctx.Err() != nil {
					return
				}
				err := serveOneRelaySlot(ctx, u, deviceID, secret, localHTTPSAddr)
				if ctx.Err() != nil {
					return
				}
				if err != nil {
					// Exponential backoff with +/-25% random jitter to prevent reconnect storms.
					jitter := time.Duration(rand.Int63n(int64(backoff/2+1))) - backoff/4
					sleepFor := backoff + jitter
					if sleepFor < 250*time.Millisecond {
						sleepFor = 250 * time.Millisecond
					}
					select {
					case <-ctx.Done():
						return
					case <-time.After(sleepFor):
					}
					if backoff < 30*time.Second {
						backoff *= 2
					}
				} else {
					backoff = 1 * time.Second
				}
			}
		}()
	}
}

func serveOneRelaySlot(ctx context.Context, u *url.URL, deviceID, secret, localHTTPSAddr string) error {
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	rawConn, hostHeader, err := dialRelayTransport(dialCtx, u)
	cancel()
	if err != nil {
		return err
	}

	reqPath := "/relay/host/" + url.PathEscape(deviceID)
	var sb strings.Builder
	sb.WriteString("POST " + reqPath + " HTTP/1.1\r\n")
	sb.WriteString("Host: " + hostHeader + "\r\n")
	sb.WriteString("Connection: Upgrade\r\n")
	sb.WriteString("Upgrade: " + relayUpgradeProto + "\r\n")
	if secret != "" {
		sb.WriteString("X-Coord-Secret: " + secret + "\r\n")
	}
	sb.WriteString("\r\n")

	if _, err := io.WriteString(rawConn, sb.String()); err != nil {
		_ = rawConn.Close()
		return err
	}

	br := bufio.NewReader(rawConn)
	// Wait until the relay upgrades this standby slot when a controller dials in.
	go func() {
		<-ctx.Done()
		_ = rawConn.Close()
	}()

	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		_ = rawConn.Close()
		return err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		_ = rawConn.Close()
		return fmt.Errorf("relay host slot status %d", resp.StatusCode)
	}

	relayStream := &bufferedConn{Conn: rawConn, r: br}
	localConn, err := net.DialTimeout("tcp", localHTTPSAddr, 4*time.Second)
	if err != nil {
		_ = relayStream.Close()
		return err
	}

	// Blind bidirectional splice of opaque TLS ciphertext.
	spliceConns(relayStream, localConn)
	return nil
}

// RelayServer is an embeddable HTTP handler implementing a minimal self-hosted
// blind-forwarding relay (/relay/host/{id} and /relay/dial/{id}) protected by
// X-Coord-Secret. It never sees plaintext payloads.
type RelayServer struct {
	Secret string

	mu      sync.Mutex
	waiting map[string][]chan net.Conn
}

// NewRelayServer creates a self-hosted blind-forwarding RelayServer.
func NewRelayServer(secret string) *RelayServer {
	return &RelayServer{
		Secret:  strings.TrimSpace(secret),
		waiting: make(map[string][]chan net.Conn),
	}
}

// RegisterRoutes mounts /relay/host/ and /relay/dial/ on mux.
func (rs *RelayServer) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/relay/host/", rs.handleHost)
	mux.HandleFunc("/relay/dial/", rs.handleDial)
}

func (rs *RelayServer) authorize(r *http.Request) bool {
	if rs.Secret == "" {
		return false
	}
	got := strings.TrimSpace(r.Header.Get("X-Coord-Secret"))
	return len(got) == len(rs.Secret) && subtle.ConstantTimeCompare([]byte(got), []byte(rs.Secret)) == 1
}

func (rs *RelayServer) handleHost(w http.ResponseWriter, r *http.Request) {
	if !rs.authorize(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	deviceID := strings.TrimPrefix(r.URL.Path, "/relay/host/")
	if deviceID == "" {
		http.Error(w, "missing device_id", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}

	peerCh := make(chan net.Conn, 1)
	rs.mu.Lock()
	rs.waiting[deviceID] = append(rs.waiting[deviceID], peerCh)
	rs.mu.Unlock()

	defer func() {
		rs.mu.Lock()
		q := rs.waiting[deviceID]
		for i, ch := range q {
			if ch == peerCh {
				rs.waiting[deviceID] = append(q[:i], q[i+1:]...)
				break
			}
		}
		rs.mu.Unlock()
	}()

	select {
	case clientConn := <-peerCh:
		hostConn, rw, err := hj.Hijack()
		if err != nil {
			_ = clientConn.Close()
			return
		}
		_, _ = io.WriteString(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+relayUpgradeProto+"\r\n\r\n")
		_ = rw.Flush()
		spliceConns(&bufferedConn{Conn: hostConn, r: rw.Reader}, clientConn)
	case <-r.Context().Done():
		return
	case <-time.After(55 * time.Second):
		w.WriteHeader(http.StatusRequestTimeout)
	}
}

func (rs *RelayServer) handleDial(w http.ResponseWriter, r *http.Request) {
	if !rs.authorize(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	deviceID := strings.TrimPrefix(r.URL.Path, "/relay/dial/")
	if deviceID == "" {
		http.Error(w, "missing device_id", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}

	rs.mu.Lock()
	q := rs.waiting[deviceID]
	var slot chan net.Conn
	if len(q) > 0 {
		slot = q[0]
		rs.waiting[deviceID] = q[1:]
	}
	rs.mu.Unlock()

	if slot == nil {
		http.Error(w, "target host has no standby relay tunnel connected", http.StatusBadGateway)
		return
	}

	clientConn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	_, _ = io.WriteString(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+relayUpgradeProto+"\r\n\r\n")
	_ = rw.Flush()
	slot <- &bufferedConn{Conn: clientConn, r: rw.Reader}
}

func dialRelayTransport(ctx context.Context, u *url.URL) (net.Conn, string, error) {
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	d := &net.Dialer{Timeout: 6 * time.Second}
	if u.Scheme == "https" {
		raw, err := d.DialContext(ctx, "tcp", host)
		if err != nil {
			return nil, "", err
		}
		serverName := u.Hostname()
		tc := tls.Client(raw, &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, "", err
		}
		return tc, u.Host, nil
	}
	raw, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, "", err
	}
	return raw, u.Host, nil
}

func spliceConns(a, b net.Conn) {
	defer a.Close()
	defer b.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}
