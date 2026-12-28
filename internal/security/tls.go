package security

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"

	"riglink/internal/config"
)

var (
	ErrCertFingerprintMismatch = errors.New("TLS certificate SHA-256 fingerprint mismatch")
	ErrNoPeerCertificate       = errors.New("peer presented no TLS certificate")
)

// NormalizeFingerprint trims spaces/colons/hyphens and lowercases a SHA-256 hex string.
func NormalizeFingerprint(fp string) string {
	fp = strings.TrimSpace(fp)
	fp = strings.ReplaceAll(fp, ":", "")
	fp = strings.ReplaceAll(fp, "-", "")
	fp = strings.ReplaceAll(fp, " ", "")
	return strings.ToLower(fp)
}

// ShortFingerprint formats the first 16 hex chars (64 bits) as XXXX-XXXX-XXXX-XXXX
// for easy console verification during pairing.
func ShortFingerprint(sha256Hex string) string {
	n := strings.ToUpper(NormalizeFingerprint(sha256Hex))
	if len(n) < 16 {
		return n
	}
	return fmt.Sprintf("%s-%s-%s-%s", n[0:4], n[4:8], n[8:12], n[12:16])
}

// CertSHA256 computes the lowercase hex SHA-256 digest of a raw DER leaf certificate.
func CertSHA256(rawDER []byte) string {
	sum := sha256.Sum256(rawDER)
	return hex.EncodeToString(sum[:])
}

// LoadOrGenerateIdentity loads an ECDSA P-256 cert+key from pemPath, or generates
// and atomically saves a new self-signed identity certificate on first launch.
func LoadOrGenerateIdentity(pemPath string, hostName string) (tls.Certificate, string, bool, error) {
	if data, err := os.ReadFile(pemPath); err == nil {
		cert, err := tls.X509KeyPair(data, data)
		if err != nil {
			return tls.Certificate{}, "", false, fmt.Errorf("parse identity.pem: %w", err)
		}
		if len(cert.Certificate) == 0 {
			return tls.Certificate{}, "", false, errors.New("identity.pem contains no certificate")
		}
		return cert, CertSHA256(cert.Certificate[0]), false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return tls.Certificate{}, "", false, fmt.Errorf("read identity.pem: %w", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", false, fmt.Errorf("generate ECDSA P-256 key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, "", false, fmt.Errorf("generate cert serial: %w", err)
	}
	if hostName == "" {
		hostName = "riglink-host"
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "RigLink-" + hostName,
			Organization: []string{"RigLink Portable Workstation"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", hostName},
		IPAddresses:           collectCertIPs(),
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", false, fmt.Errorf("create self-signed certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, "", false, fmt.Errorf("marshal EC private key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	combined := append(certPEM, keyPEM...)

	if err := config.WriteFileAtomic(pemPath, combined, 0o600); err != nil {
		return tls.Certificate{}, "", false, fmt.Errorf("save identity.pem: %w", err)
	}

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", false, fmt.Errorf("load generated keypair: %w", err)
	}
	return cert, CertSHA256(derBytes), true, nil
}

func collectCertIPs() []net.IP {
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	seen := map[string]bool{"127.0.0.1": true, "::1": true}
	ifaces, err := net.Interfaces()
	if err != nil {
		return ips
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				continue
			}
			s := ip.String()
			if !seen[s] {
				seen[s] = true
				ips = append(ips, ip)
			}
		}
	}
	return ips
}

// ServerTLSConfig returns a TLS configuration for the desktop HTTPS server.
func ServerTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
}

// PinnedClientTLSConfig builds a *tls.Config that enforces exact SHA-256 pinning
// of the remote leaf certificate via VerifyPeerCertificate.
func PinnedClientTLSConfig(expectedSHA256 string) (*tls.Config, error) {
	norm := NormalizeFingerprint(expectedSHA256)
	expectedBytes, err := hex.DecodeString(norm)
	if err != nil || len(expectedBytes) != sha256.Size {
		return nil, fmt.Errorf("invalid cert_sha256 %q: must be 64 hex characters", expectedSHA256)
	}

	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Setting ServerName to an IP literal suppresses the TLS SNI extension
		// (RFC 6066) so proxy TUN SNI sniffers (e.g. Mihomo/Clash/Bettbox) never
		// mistake the logical "riglink.peer" URL host for an external DNS domain.
		ServerName: "127.0.0.1",
		// Self-signed certs cannot pass system CA validation; cryptographic
		// identity is strictly enforced by VerifyPeerCertificate below.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return ErrNoPeerCertificate
			}
			sum := sha256.Sum256(rawCerts[0])
			if subtle.ConstantTimeCompare(sum[:], expectedBytes) != 1 {
				got := hex.EncodeToString(sum[:])
				return fmt.Errorf("%w: got %s (short %s), expected %s (short %s)",
					ErrCertFingerprintMismatch,
					got, ShortFingerprint(got),
					norm, ShortFingerprint(norm))
			}
			return nil
		},
	}, nil
}

// ProbeLeafCertificate dials addr over TLS without pinning (used strictly during
// interactive pairing before the user confirms the fingerprint) and returns the
// peer leaf certificate's SHA-256 hex digest.
func ProbeLeafCertificate(ctx context.Context, addr string) (string, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	rawConn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", fmt.Errorf("dial %s: %w", addr, err)
	}
	return ProbeLeafCertificateOverConn(ctx, rawConn)
}

// ProbeLeafCertificateOverConn performs a TLS handshake on an existing net.Conn
// and returns the peer leaf certificate's SHA-256 hex digest.
func ProbeLeafCertificateOverConn(ctx context.Context, rawConn net.Conn) (string, error) {
	tlsConn := tls.Client(rawConn, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
	})
	defer tlsConn.Close()

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return "", fmt.Errorf("TLS handshake: %w", err)
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return "", ErrNoPeerCertificate
	}
	return CertSHA256(state.PeerCertificates[0].Raw), nil
}
