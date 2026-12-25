package security

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"riglink/internal/config"
)

var (
	ErrPairingInvalid  = errors.New("invalid pairing code")
	ErrPairingExpired  = errors.New("pairing code has expired")
	ErrPairingUsed     = errors.New("pairing code has already been used")
	ErrPairingLocked   = errors.New("pairing temporarily locked due to too many failed attempts")
	ErrUnauthorized    = errors.New("invalid Bearer token")
	ErrDeviceSuspended = errors.New("device access is temporarily suspended by host")
)

const (
	DefaultPairingTTL      = 10 * time.Minute
	DefaultMaxPairAttempts = 5
	DefaultPairLockout     = 5 * time.Minute
)

// PairingManager manages one-time 6-digit pairing codes with TTL, single-use
// burn, and lockout/rotation after consecutive failures.
type PairingManager struct {
	mu           sync.Mutex
	code         string
	expiresAt    time.Time
	used         bool
	failures     int
	lockedUntil  time.Time
	ttl          time.Duration
	maxFailures  int
	lockDuration time.Duration
	nowFn        func() time.Time
	onEvent      func(event string)
}

// NewPairingManager constructs a PairingManager and immediately generates an active 6-digit code.
func NewPairingManager(ttl time.Duration, maxFailures int, lockDuration time.Duration) *PairingManager {
	if ttl <= 0 {
		ttl = DefaultPairingTTL
	}
	if maxFailures <= 0 {
		maxFailures = DefaultMaxPairAttempts
	}
	if lockDuration <= 0 {
		lockDuration = DefaultPairLockout
	}
	pm := &PairingManager{
		ttl:          ttl,
		maxFailures:  maxFailures,
		lockDuration: lockDuration,
		nowFn:        time.Now,
	}
	pm.rotateLocked()
	return pm
}

// SetEventCallback attaches an optional logger callback for console notifications.
func (p *PairingManager) SetEventCallback(fn func(string)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.onEvent = fn
}

func (p *PairingManager) generateSixDigits() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		// Fallback should never happen on healthy OS CSPRNG.
		return fmt.Sprintf("%06d", p.nowFn().UnixNano()%1000000)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

func (p *PairingManager) rotateLocked() (string, time.Time) {
	p.code = p.generateSixDigits()
	p.expiresAt = p.nowFn().Add(p.ttl)
	p.used = false
	p.failures = 0
	p.lockedUntil = time.Time{}
	return p.code, p.expiresAt
}

// Rotate generates a fresh 6-digit pairing code and resets lockout state.
func (p *PairingManager) Rotate() (string, time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rotateLocked()
}

// Current returns the currently active pairing code and expiry.
func (p *PairingManager) Current() (code string, expiresAt time.Time, active bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.nowFn()
	if p.used || now.After(p.expiresAt) || now.Before(p.lockedUntil) || p.code == "" {
		return "", p.expiresAt, false
	}
	return p.code, p.expiresAt, true
}

// ValidateAndConsume verifies a submitted 6-digit pairing code.
// On success the code is burned immediately (single-use).
// After maxFailures consecutive wrong codes, pairing is locked and the old code is invalidated.
func (p *PairingManager) ValidateAndConsume(submitted string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.nowFn()
	if !p.lockedUntil.IsZero() && now.Before(p.lockedUntil) {
		return fmt.Errorf("%w (retry after %s)", ErrPairingLocked, p.lockedUntil.Sub(now).Round(time.Second))
	}
	// If a previous lockout elapsed and invalidated the old code, automatically
	// issue a fresh code and emit an event so the host operator sees the new code.
	if !p.lockedUntil.IsZero() && !now.Before(p.lockedUntil) {
		p.lockedUntil = time.Time{}
		newCode, exp := p.rotateLocked()
		if p.onEvent != nil {
			p.onEvent(fmt.Sprintf("Pairing lockout expired; new pairing code: %s (valid until %s)", newCode, exp.Format("15:04:05")))
		}
		return fmt.Errorf("%w: previous code was invalidated after lockout; check host console for the new code", ErrPairingExpired)
	}

	if p.used || p.code == "" {
		return ErrPairingUsed
	}
	if now.After(p.expiresAt) {
		return ErrPairingExpired
	}

	cleaned := strings.TrimSpace(submitted)
	if len(cleaned) == len(p.code) && subtle.ConstantTimeCompare([]byte(cleaned), []byte(p.code)) == 1 {
		p.used = true
		p.code = ""
		p.failures = 0
		if p.onEvent != nil {
			p.onEvent("Pairing code consumed successfully and invalidated (single-use).")
		}
		return nil
	}

	p.failures++
	if p.failures >= p.maxFailures {
		p.lockedUntil = now.Add(p.lockDuration)
		p.used = true
		p.code = ""
		if p.onEvent != nil {
			p.onEvent(fmt.Sprintf("Pairing LOCKED for %s after %d consecutive wrong codes; previous code invalidated.", p.lockDuration, p.failures))
		}
		return fmt.Errorf("%w (locked for %s; previous code invalidated)", ErrPairingLocked, p.lockDuration)
	}
	return fmt.Errorf("%w (%d/%d attempts used)", ErrPairingInvalid, p.failures, p.maxFailures)
}

// TokenStore manages authorized client devices in devices.json, storing only
// SHA-256 hashes of 256-bit Bearer tokens.
type TokenStore struct {
	mu   sync.RWMutex
	path string
	data config.DevicesFile
}

// NewTokenStore loads existing paired devices from devicesPath.
func NewTokenStore(devicesPath string) (*TokenStore, error) {
	df, err := config.LoadDevices(devicesPath)
	if err != nil {
		return nil, err
	}
	return &TokenStore{
		path: devicesPath,
		data: df,
	}, nil
}

// GenerateToken generates a 256-bit cryptographically random hex token.
func GenerateToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate 256-bit token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// HashToken returns the hex SHA-256 hash of a raw Bearer token.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// AddDevice creates a new 256-bit Bearer token, saves only its SHA-256 hash to
// devices.json, and returns the client ID and plaintext token (shown once).
func (s *TokenStore) AddDevice(deviceName string) (clientID string, rawToken string, err error) {
	if strings.TrimSpace(deviceName) == "" {
		deviceName = "unnamed-client"
	}
	rawToken, err = GenerateToken()
	if err != nil {
		return "", "", err
	}
	var idBytes [6]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return "", "", err
	}
	clientID = "cli-" + hex.EncodeToString(idBytes[:])

	entry := config.PairedDevice{
		ClientID:    clientID,
		DeviceName:  strings.TrimSpace(deviceName),
		TokenSHA256: HashToken(rawToken),
		PairedAt:    time.Now().UTC(),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Devices = append(s.data.Devices, entry)
	if err := config.SaveDevices(s.path, s.data); err != nil {
		// Roll back in-memory slice if disk persistence fails.
		s.data.Devices = s.data.Devices[:len(s.data.Devices)-1]
		return "", "", fmt.Errorf("save devices.json: %w", err)
	}
	return clientID, rawToken, nil
}

// VerifyBearer validates a raw Bearer token in constant time across all active
// (non-suspended) paired devices.
func (s *TokenStore) VerifyBearer(rawToken string) (config.PairedDevice, bool) {
	dev, err := s.VerifyBearerStatus(rawToken)
	return dev, err == nil
}

// VerifyBearerStatus validates a raw Bearer token in constant time and distinguishes
// unknown tokens (ErrUnauthorized) from paused devices (ErrDeviceSuspended).
func (s *TokenStore) VerifyBearerStatus(rawToken string) (config.PairedDevice, error) {
	if rawToken == "" {
		return config.PairedDevice{}, ErrUnauthorized
	}
	sum := sha256.Sum256([]byte(rawToken))
	gotHex := hex.EncodeToString(sum[:])
	gotBytes := []byte(gotHex)

	s.mu.RLock()
	defer s.mu.RUnlock()

	var matched config.PairedDevice
	found := false
	for _, d := range s.data.Devices {
		want := []byte(strings.ToLower(strings.TrimSpace(d.TokenSHA256)))
		if len(want) == len(gotBytes) && subtle.ConstantTimeCompare(gotBytes, want) == 1 {
			matched = d
			found = true
		}
	}
	if !found {
		return config.PairedDevice{}, ErrUnauthorized
	}
	if matched.Suspended {
		return matched, ErrDeviceSuspended
	}
	return matched, nil
}

// SetSuspended temporarily pauses or resumes a paired device without revoking its token.
func (s *TokenStore) SetSuspended(clientID string, suspended bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, d := range s.data.Devices {
		if d.ClientID == clientID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("device not found: %s", clientID)
	}
	prev := s.data.Devices[idx].Suspended
	s.data.Devices[idx].Suspended = suspended
	if err := config.SaveDevices(s.path, s.data); err != nil {
		s.data.Devices[idx].Suspended = prev
		return fmt.Errorf("save devices.json: %w", err)
	}
	return nil
}

// Count returns the number of paired devices.
func (s *TokenStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.data.Devices)
}

// List returns a copy of all paired devices (hashes only, never raw tokens).
func (s *TokenStore) List() []config.PairedDevice {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]config.PairedDevice, len(s.data.Devices))
	copy(out, s.data.Devices)
	return out
}

// Revoke removes a paired device by client_id and persists devices.json atomically.
func (s *TokenStore) Revoke(clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, d := range s.data.Devices {
		if d.ClientID == clientID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("device not found: %s", clientID)
	}
	prev := append([]config.PairedDevice(nil), s.data.Devices...)
	s.data.Devices = append(s.data.Devices[:idx], s.data.Devices[idx+1:]...)
	if err := config.SaveDevices(s.path, s.data); err != nil {
		s.data.Devices = prev
		return fmt.Errorf("save devices.json: %w", err)
	}
	return nil
}
