package config

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const (
	AccessModeScoped   = "scoped"
	AccessModeFullHost = "full_host"

	DefaultListenAddr           = ":8787"
	DefaultUDPDiscoveryPort     = 8788
	DefaultMinFreeVRAMMB        = 512
	DefaultMaxConcurrentCPUJobs = 2
	DefaultMaxReadBytes         = 262144 // 256 KB
	DefaultLogTailMaxChars      = 8000
	DefaultShell                = "powershell"
)

// DefaultBlockedCommandPatterns guards against obvious catastrophic operations.
// Users may customize or extend this list in config.json.
func DefaultBlockedCommandPatterns() []string {
	return []string{
		`(?i)\bformat(\.com)?\s+[a-z]:`,
		`(?i)\bdiskpart\b`,
		`(?i)\bbcdedit\b`,
		`(?i)\bcipher\s+/w`,
		`(?i)\bremove-item\b[^\n]*-recurse[^\n]*\b[a-z]:\\(\s|$|["'])`,
		`(?i)\b(rd|rmdir)\b[^\n]*/s[^\n]*\b[a-z]:\\(\s|$|["'])`,
		`(?i)\brm\s+-rf\s+/(\s|$)`,
		`(?i)\breg\s+delete\s+hklm\\(system|software|sam|security)\b`,
		`(?i)\bshutdown(\.exe)?\s+/[sr]`,
	}
}

// ServerConfig is persisted to config.json on the desktop host (serve mode).
type ServerConfig struct {
	DeviceID               string   `json:"device_id"`
	HostName               string   `json:"host_name"`
	ListenAddr             string   `json:"listen_addr"`
	UDPDiscoveryPort       int      `json:"udp_discovery_port"`
	AccessMode             string   `json:"access_mode"`
	AllowedRoots           []string `json:"allowed_roots"`
	EnableShell            bool     `json:"enable_shell"`
	DefaultShell           string   `json:"default_shell"`
	BlockedCommandPatterns []string `json:"blocked_command_patterns"`
	MinFreeVRAMMB          int      `json:"min_free_vram_mb"`
	MaxConcurrentCPUJobs   int      `json:"max_concurrent_cpu_jobs"`
	MaxReadBytes           int      `json:"max_read_bytes"`
	LogTailMaxChars        int      `json:"log_tail_max_chars"`
	AllowPublicRelay       bool     `json:"allow_public_relay"`
	CoordURL               string   `json:"coord_url,omitempty"`
	CoordSecret            string   `json:"coord_secret,omitempty"`
	RelayURL               string   `json:"relay_url,omitempty"`
	P2PEnabled             bool     `json:"p2p_enabled"`
}

// DefaultServerConfig returns the safe default template written on first serve.
func DefaultServerConfig() ServerConfig {
	hostName, err := os.Hostname()
	if err != nil || hostName == "" {
		hostName = "riglink-host"
	}
	return ServerConfig{
		DeviceID:               generateDeviceID(),
		HostName:               hostName,
		ListenAddr:             DefaultListenAddr,
		UDPDiscoveryPort:       DefaultUDPDiscoveryPort,
		AccessMode:             AccessModeScoped,
		AllowedRoots:           []string{},
		EnableShell:            true,
		DefaultShell:           DefaultShell,
		BlockedCommandPatterns: DefaultBlockedCommandPatterns(),
		MinFreeVRAMMB:          DefaultMinFreeVRAMMB,
		MaxConcurrentCPUJobs:   DefaultMaxConcurrentCPUJobs,
		MaxReadBytes:           DefaultMaxReadBytes,
		LogTailMaxChars:        DefaultLogTailMaxChars,
		AllowPublicRelay:       false,
		P2PEnabled:             false,
	}
}

func generateDeviceID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("rig-%d", time.Now().UnixNano())
	}
	return "rig-" + hex.EncodeToString(b[:])
}

// Validate checks and normalizes ServerConfig.
func (c *ServerConfig) Validate() error {
	if c.DeviceID == "" {
		c.DeviceID = generateDeviceID()
	}
	if c.HostName == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			c.HostName = h
		} else {
			c.HostName = "riglink-host"
		}
	}
	if c.ListenAddr == "" {
		c.ListenAddr = DefaultListenAddr
	}
	if c.UDPDiscoveryPort < 0 || c.UDPDiscoveryPort > 65535 {
		return fmt.Errorf("invalid udp_discovery_port: %d", c.UDPDiscoveryPort)
	}
	if c.AccessMode == "" {
		c.AccessMode = AccessModeScoped
	}
	if c.AccessMode != AccessModeScoped && c.AccessMode != AccessModeFullHost {
		return fmt.Errorf("invalid access_mode %q (must be %q or %q)", c.AccessMode, AccessModeScoped, AccessModeFullHost)
	}
	if c.DefaultShell == "" {
		c.DefaultShell = DefaultShell
	}
	if c.DefaultShell != "powershell" && c.DefaultShell != "cmd" {
		return fmt.Errorf("invalid default_shell %q (must be powershell or cmd)", c.DefaultShell)
	}
	if c.MinFreeVRAMMB <= 0 {
		c.MinFreeVRAMMB = DefaultMinFreeVRAMMB
	}
	if c.MaxConcurrentCPUJobs <= 0 {
		c.MaxConcurrentCPUJobs = DefaultMaxConcurrentCPUJobs
	}
	if c.MaxReadBytes <= 0 {
		c.MaxReadBytes = DefaultMaxReadBytes
	}
	if c.LogTailMaxChars <= 0 {
		c.LogTailMaxChars = DefaultLogTailMaxChars
	}
	// Public relays are strictly prohibited in v1.
	if c.AllowPublicRelay {
		return errors.New("allow_public_relay must remain false; built-in or public relays are forbidden (configure a self-hosted relay_url instead)")
	}
	return nil
}

// LoadOrInitServerConfig reads config.json, or creates a safe default template if missing.
func LoadOrInitServerConfig(path string) (ServerConfig, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	cfg := DefaultServerConfig()
			if err := WriteJSONAtomic(path, cfg, 0o600); err != nil {
				return ServerConfig{}, false, fmt.Errorf("write default config.json: %w", err)
			}
			return cfg, true, nil
		}
		return ServerConfig{}, false, fmt.Errorf("read config.json: %w", err)
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	cfg := DefaultServerConfig()
	// Reset slices that may be explicitly overridden in JSON.
	cfg.AllowedRoots = nil
	cfg.BlockedCommandPatterns = nil
	if err := json.Unmarshal(data, &cfg); err != nil {
		return ServerConfig{}, false, fmt.Errorf("parse config.json: %w", err)
	}
	if cfg.AllowedRoots == nil {
		cfg.AllowedRoots = []string{}
	}
	if cfg.BlockedCommandPatterns == nil {
		cfg.BlockedCommandPatterns = DefaultBlockedCommandPatterns()
	}
	if err := cfg.Validate(); err != nil {
		return ServerConfig{}, false, err
	}
	return cfg, false, nil
}

// PairedDevice represents one authorized client stored in devices.json on the host.
// Only the SHA-256 hash of the Bearer token is stored.
type PairedDevice struct {
	ClientID    string    `json:"client_id"`
	DeviceName  string    `json:"device_name"`
	TokenSHA256 string    `json:"token_sha256"`
	PairedAt    time.Time `json:"paired_at"`
	Suspended   bool      `json:"suspended,omitempty"`
}

// DevicesFile is the root structure of devices.json.
type DevicesFile struct {
	Devices []PairedDevice `json:"devices"`
}

// LoadDevices reads devices.json; missing file returns empty list.
func LoadDevices(path string) (DevicesFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DevicesFile{Devices: []PairedDevice{}}, nil
		}
		return DevicesFile{}, err
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	var df DevicesFile
	if err := json.Unmarshal(data, &df); err != nil {
		return DevicesFile{}, fmt.Errorf("parse devices.json: %w", err)
	}
	if df.Devices == nil {
		df.Devices = []PairedDevice{}
	}
	return df, nil
}

// SaveDevices atomically persists devices.json.
func SaveDevices(path string, df DevicesFile) error {
	return WriteJSONAtomic(path, df, 0o600)
}

// PeerConfig is stored in peer.json on the laptop / AI controller side.
type PeerConfig struct {
	DeviceID         string    `json:"device_id"`
	HostName         string    `json:"host_name"`
	Endpoints        []string  `json:"endpoints"`
	CoordURL         string    `json:"coord_url,omitempty"`
	CoordSecret      string    `json:"coord_secret,omitempty"`
	RelayURL         string    `json:"relay_url,omitempty"`
	AllowPublicRelay bool      `json:"allow_public_relay"`
	CertSHA256       string    `json:"cert_sha256"`
	Token            string    `json:"token"`
	PairedAt         time.Time `json:"paired_at"`
}

// LoadPeerConfig loads peer.json.
func LoadPeerConfig(path string) (PeerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PeerConfig{}, fmt.Errorf("read peer.json: %w", err)
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	var pc PeerConfig
	if err := json.Unmarshal(data, &pc); err != nil {
		return PeerConfig{}, fmt.Errorf("parse peer.json: %w", err)
	}
	if pc.CertSHA256 == "" {
		return PeerConfig{}, errors.New("peer.json missing cert_sha256")
	}
	if pc.Token == "" {
		return PeerConfig{}, errors.New("peer.json missing token")
	}
	if len(pc.Endpoints) == 0 && pc.CoordURL == "" && pc.RelayURL == "" {
		return PeerConfig{}, errors.New("peer.json has no endpoints, coord_url, or relay_url")
	}
	if pc.AllowPublicRelay {
		return PeerConfig{}, errors.New("peer.json allow_public_relay must be false")
	}
	return pc, nil
}

// SavePeerConfig atomically writes peer.json.
func SavePeerConfig(path string, pc PeerConfig) error {
	pc.AllowPublicRelay = false
	return WriteJSONAtomic(path, pc, 0o600)
}

// WriteJSONAtomic marshals v with indentation and replaces target atomically.
func WriteJSONAtomic(path string, v any, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return WriteFileAtomic(path, data, perm)
}

// WriteFileAtomic writes data to a temp file in the target directory and atomically renames it.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".riglink-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpPath, perm)
	if err := RenameOverwrite(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// RenameOverwrite atomically moves src onto dst. On Windows, os.Rename fails
// with "Access is denied" when dst already exists with FILE_ATTRIBUTE_READONLY
// (common inside .git/objects/* and .git/objects/pack/*), so on Windows it
// clears the ReadOnly attribute on dst and retries the rename cleanly.
func RenameOverwrite(src, dst string) error {
	err := os.Rename(src, dst)
	if err == nil || runtime.GOOS != "windows" {
		return err
	}
	if fi, statErr := os.Stat(dst); statErr == nil && !fi.IsDir() {
		_ = os.Chmod(dst, 0o666)
		if retryErr := os.Rename(src, dst); retryErr == nil {
			return nil
		} else {
			return retryErr
		}
	}
	return err
}
