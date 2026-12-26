package paths

import (
	"fmt"
	"os"
	"path/filepath"
)

// ExeDir returns the directory containing the currently running executable.
// RigLink strictly anchors all portable files (config, certs, tokens, jobs)
// relative to the executable location and never relies on os.Getwd(), registry,
// or %AppData%.
func ExeDir() (string, error) {
	exePath, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	return filepath.Dir(exePath), nil
}

// ExePath returns the absolute path of the current executable.
func ExePath() (string, error) {
	exePath, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	return filepath.Abs(exePath)
}

// Layout holds all portable file paths anchored to BaseDir.
type Layout struct {
	BaseDir string
}

// NewLayout creates a Layout anchored at baseDir.
func NewLayout(baseDir string) Layout {
	return Layout{BaseDir: baseDir}
}

// DefaultLayout creates a Layout anchored at the executable's directory.
func DefaultLayout() (Layout, error) {
	dir, err := ExeDir()
	if err != nil {
		return Layout{}, err
	}
	return Layout{BaseDir: dir}, nil
}

func (l Layout) ConfigFile() string          { return filepath.Join(l.BaseDir, "config.json") }
func (l Layout) IdentityFile() string        { return filepath.Join(l.BaseDir, "identity.pem") }
func (l Layout) DevicesFile() string         { return filepath.Join(l.BaseDir, "devices.json") }
func (l Layout) PeerFile() string            { return filepath.Join(l.BaseDir, "peer.json") }
func (l Layout) PeersFile() string           { return filepath.Join(l.BaseDir, "peers.json") }
func (l Layout) AuditFile() string           { return filepath.Join(l.BaseDir, "audit.jsonl") }
func (l Layout) PrefsFile() string           { return filepath.Join(l.BaseDir, "ui-prefs.json") }
func (l Layout) InstalledMarkerFile() string { return filepath.Join(l.BaseDir, ".riglink-installed") }
func (l Layout) BackupsDir() string          { return filepath.Join(l.BaseDir, "backups") }
func (l Layout) JobsDir() string             { return filepath.Join(l.BaseDir, "jobs") }
func (l Layout) JobDir(id string) string {
	return filepath.Join(l.JobsDir(), id)
}
func (l Layout) JobMetaFile(id string) string {
	return filepath.Join(l.JobDir(id), "meta.json")
}
func (l Layout) JobLogFile(id string) string {
	return filepath.Join(l.JobDir(id), "output.log")
}
