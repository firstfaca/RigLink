package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"riglink/internal/discovery"
	"riglink/internal/security"
	"riglink/internal/transport"
)

func TestCoordDynamicRegistrationAuthAndSignaling(t *testing.T) {
	coord := NewCoordServer("top-secret-coord-key", 60*time.Second, false)
	ts := httptest.NewServer(coord.Handler())
	defer ts.Close()

	// 1. Unauthenticated / wrong secret must be rejected with 401
	badClient := discovery.NewCoordClient(ts.URL, "wrong-secret")
	if _, err := badClient.ListDevices(context.Background()); err == nil {
		t.Fatal("expected Coord to reject invalid X-Coord-Secret")
	}

	// 2. Register with valid secret and verify dynamic candidate updates on heartbeat
	cc := discovery.NewCoordClient(ts.URL, "top-secret-coord-key")
	rec, err := cc.Register(context.Background(), discovery.CoordRecord{
		DeviceID:        "rig-4070ti",
		HostName:        "DESKTOP-GPU",
		Candidates:      []string{"10.10.1.50:8787"},
		UDPPort:         8789,
		CertSHA256Short: "ABCD-1234-EF56-7890",
	})
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	if !rec.Online || rec.ObservedIP == "" {
		t.Fatalf("expected online=true and observed_ip populated, got %+v", rec)
	}

	// Simulate campus DHCP IP renewal via heartbeat
	_, err = cc.Heartbeat(context.Background(), discovery.CoordRecord{
		DeviceID:   "rig-4070ti",
		HostName:   "DESKTOP-GPU",
		Candidates: []string{"10.10.2.88:8787"},
		UDPPort:    8789,
	})
	if err != nil {
		t.Fatalf("heartbeat failed: %v", err)
	}

	found, err := cc.LookupDevice(context.Background(), "rig-4070ti")
	if err != nil {
		t.Fatalf("lookup failed: %v", err)
	}
	if len(found.Candidates) != 1 || found.Candidates[0] != "10.10.2.88:8787" {
		t.Fatalf("expected updated campus IP candidate, got %v", found.Candidates)
	}

	// 3. Ephemeral P2P signaling mailbox round-trip
	if err := cc.PostSignal(context.Background(), "rig-4070ti", discovery.SignalMessage{
		From:    "laptop",
		Kind:    "punch_offer",
		UDPAddr: "192.168.1.99:55123",
		Nonce:   "deadbeef",
	}); err != nil {
		t.Fatalf("post signal failed: %v", err)
	}
	msgs, err := cc.PollSignals(context.Background(), "rig-4070ti")
	if err != nil || len(msgs) != 1 || msgs[0].Nonce != "deadbeef" {
		t.Fatalf("unexpected polled signals: %+v (err=%v)", msgs, err)
	}
	// Second poll should be drained
	msgs2, err := cc.PollSignals(context.Background(), "rig-4070ti")
	if err != nil || len(msgs2) != 0 {
		t.Fatalf("expected drained mailbox, got %+v", msgs2)
	}
}

func TestStage2SelfHostedBlindRelayPreservesE2EPinnedTLS(t *testing.T) {
	// Start Coord with Stage-2 optional blind relay enabled
	coord := NewCoordServer("relay-secret", 60*time.Second, true)
	relaySrv := httptest.NewServer(coord.Handler())
	defer relaySrv.Close()

	// Start a local pinned-identity TLS host server
	pemPath := filepath.Join(t.TempDir(), "identity.pem")
	cert, fp, _, err := security.LoadOrGenerateIdentity(pemPath, "relayed-rig")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, security.ServerTLSConfig(cert))
	hostHTTP := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("e2e-pinned-over-relay"))
		}),
	}
	go hostHTTP.Serve(tlsLn)
	defer hostHTTP.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Host establishes blind reverse tunnel to self-hosted relay
	transport.RunHostRelayBridge(ctx, relaySrv.URL, "rig-relayed", "relay-secret", ln.Addr().String())
	time.Sleep(200 * time.Millisecond)

	// Controller dials through relay and runs strict pinned TLS directly to host!
	pinnedTLS, err := security.PinnedClientTLSConfig(fp)
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: pinnedTLS,
			DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				return transport.DialViaRelay(dialCtx, relaySrv.URL, "rig-relayed", "relay-secret")
			},
		},
		Timeout: 5 * time.Second,
	}

	resp, err := hc.Get("https://riglink.peer/check")
	if err != nil {
		t.Fatalf("E2E pinned TLS over blind relay failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "e2e-pinned-over-relay" {
		t.Fatalf("unexpected relayed body: %q", string(body))
	}
}
