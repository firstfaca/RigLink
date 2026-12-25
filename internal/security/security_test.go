package security

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPairingSingleUseAndFiveAttemptLockout(t *testing.T) {
	pm := NewPairingManager(10*time.Minute, 5, 5*time.Minute)
	code, _, active := pm.Current()
	if !active || len(code) != 6 {
		t.Fatalf("expected active 6-digit code, got %q (active=%v)", code, active)
	}

	// First valid consumption succeeds
	if err := pm.ValidateAndConsume(code); err != nil {
		t.Fatalf("valid pairing code failed: %v", err)
	}
	// Second use of same code must fail (single-use)
	if err := pm.ValidateAndConsume(code); !errors.Is(err, ErrPairingUsed) {
		t.Fatalf("expected ErrPairingUsed on replay, got: %v", err)
	}

	// Rotate fresh code and test 5 consecutive failures -> lockout
	validCode, _ := pm.Rotate()
	for i := 1; i <= 4; i++ {
		err := pm.ValidateAndConsume("000000")
		if validCode == "000000" {
			err = pm.ValidateAndConsume("999999")
		}
		if !errors.Is(err, ErrPairingInvalid) {
			t.Fatalf("attempt %d: expected ErrPairingInvalid, got %v", i, err)
		}
	}
	// 5th consecutive wrong attempt triggers lockout
	wrong5 := "111111"
	if validCode == wrong5 {
		wrong5 = "222222"
	}
	if err := pm.ValidateAndConsume(wrong5); !errors.Is(err, ErrPairingLocked) {
		t.Fatalf("5th wrong attempt expected ErrPairingLocked, got %v", err)
	}
	// Even submitting the previously-valid code must now be rejected while locked
	if err := pm.ValidateAndConsume(validCode); !errors.Is(err, ErrPairingLocked) {
		t.Fatalf("expected ErrPairingLocked even with old valid code, got %v", err)
	}
}

func TestTokenStoreStoresOnlyHash(t *testing.T) {
	devicesPath := filepath.Join(t.TempDir(), "devices.json")
	store, err := NewTokenStore(devicesPath)
	if err != nil {
		t.Fatal(err)
	}
	_, rawToken, err := store.AddDevice("thinkpad-x1")
	if err != nil {
		t.Fatal(err)
	}
	if len(rawToken) != 64 {
		t.Fatalf("expected 256-bit hex token (64 chars), got %d", len(rawToken))
	}

	// Verify raw token is NOT persisted in plaintext in devices.json
	diskBytes, err := os.ReadFile(devicesPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(diskBytes), rawToken) {
		t.Fatal("raw Bearer token leaked into devices.json!")
	}
	if !strings.Contains(string(diskBytes), HashToken(rawToken)) {
		t.Fatal("expected SHA-256 token hash in devices.json")
	}

	if dev, ok := store.VerifyBearer(rawToken); !ok || dev.DeviceName != "thinkpad-x1" {
		t.Fatalf("VerifyBearer failed for valid token")
	}
	if _, ok := store.VerifyBearer(rawToken + "x"); ok {
		t.Fatalf("VerifyBearer accepted tampered token")
	}
}

func TestTLSCertFingerprintPinningRejectsMismatch(t *testing.T) {
	pemPath := filepath.Join(t.TempDir(), "identity.pem")
	cert, fp, created, err := LoadOrGenerateIdentity(pemPath, "test-rig")
	if err != nil || !created {
		t.Fatalf("LoadOrGenerateIdentity failed: %v (created=%v)", err, created)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, ServerTLSConfig(cert))
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("pinned-ok"))
		}),
	}
	go srv.Serve(tlsLn)
	defer srv.Close()

	// 1. Matching fingerprint succeeds
	goodTLS, err := PinnedClientTLSConfig(fp)
	if err != nil {
		t.Fatal(err)
	}
	goodClient := &http.Client{Transport: &http.Transport{TLSClientConfig: goodTLS}}
	resp, err := goodClient.Get("https://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("expected pinned TLS request to succeed, got: %v", err)
	}
	resp.Body.Close()

	// 2. Mismatched fingerprint MUST fail handshake with ErrCertFingerprintMismatch
	badFP := strings.Repeat("a", 64)
	if badFP == fp {
		badFP = strings.Repeat("b", 64)
	}
	badTLS, err := PinnedClientTLSConfig(badFP)
	if err != nil {
		t.Fatal(err)
	}
	badClient := &http.Client{Transport: &http.Transport{TLSClientConfig: badTLS}}
	_, err = badClient.Get("https://" + ln.Addr().String())
	if err == nil {
		t.Fatal("expected TLS handshake failure on mismatched certificate fingerprint")
	}
	if !errors.Is(err, ErrCertFingerprintMismatch) {
		t.Fatalf("expected ErrCertFingerprintMismatch, got: %v", err)
	}
}
