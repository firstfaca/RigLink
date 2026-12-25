package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"riglink/internal/version"
)

const (
	InstallKindPortable  = "portable"
	InstallKindInstaller = "installer"

	maxManifestBytes = 256 << 10       // 256 KB
	maxDownloadBytes = 200 << 20       // 200 MB safety ceiling
	AutoCheckInterval = 6 * time.Hour
)

// Asset describes one downloadable release artifact in release-manifest.json.
type Asset struct {
	FileName  string `json:"fileName"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"sizeBytes"`
	URL       string `json:"url"`
}

// Manifest matches the GitHub Releases release-manifest.json contract.
type Manifest struct {
	Version     string `json:"version"`
	Tag         string `json:"tag"`
	PublishedAt string `json:"publishedAt"`
	NotesURL    string `json:"notesUrl"`
	Installer   *Asset `json:"installer,omitempty"`
	Portable    *Asset `json:"portable,omitempty"`
}

// CheckResult summarizes an update check against GitHub Releases.
type CheckResult struct {
	CurrentVersion string    `json:"current_version"`
	LatestVersion  string    `json:"latest_version"`
	LatestTag      string    `json:"latest_tag"`
	HasUpdate      bool      `json:"has_update"`
	InstallKind    string    `json:"install_kind"` // "portable" | "installer"
	PublishedAt    string    `json:"published_at,omitempty"`
	NotesURL       string    `json:"notes_url,omitempty"`
	Asset          *Asset    `json:"asset,omitempty"`
	CheckedAt      time.Time `json:"checked_at"`
}

// ApplyResult summarizes an executed SHA-256 verified update.
type ApplyResult struct {
	Mode              string `json:"mode"` // "portable" | "installer"
	Updated           bool   `json:"updated"`
	NewVersion        string `json:"new_version"`
	SHA256            string `json:"sha256"`
	RestartRequired   bool   `json:"restart_required"`
	InstallerLaunched bool   `json:"installer_launched"`
	TargetPath        string `json:"target_path"`
	Message           string `json:"message"`
}

// ProgressFunc reports download progress during Apply.
type ProgressFunc func(doneBytes, totalBytes int64)

// Updater checks GitHub Releases manifests and applies SHA-256 verified updates.
type Updater struct {
	ManifestURL   string
	HTTPClient    *http.Client
	AllowAnyHost  bool // false in production: restricts downloads to GitHub HTTPS hosts
	LaunchCommand func(path string, args ...string) error
}

// New creates a production Updater targeting the configured GitHub Releases manifest.
func New() *Updater {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = proxyForRequest
	tr.TLSHandshakeTimeout = 15 * time.Second
	tr.ResponseHeaderTimeout = 20 * time.Second

	return &Updater{
		ManifestURL: version.ManifestURL(),
		HTTPClient: &http.Client{
			Transport: tr,
			Timeout:   25 * time.Second,
		},
	}
}

// DetectInstallKind reports whether the binary in baseDir was installed via the
// Windows Setup Wizard (.riglink-installed or unins000.exe present) or is Portable.
func DetectInstallKind(baseDir string) string {
	for _, marker := range []string{".riglink-installed", "unins000.exe"} {
		if _, err := os.Stat(filepath.Join(baseDir, marker)); err == nil {
			return InstallKindInstaller
		}
	}
	return InstallKindPortable
}

// Check fetches release-manifest.json and compares it against currentVersion.
func (u *Updater) Check(ctx context.Context, currentVersion, baseDir string) (CheckResult, error) {
	manifestURL := strings.TrimSpace(u.ManifestURL)
	if manifestURL == "" {
		manifestURL = version.ManifestURL()
	}
	if err := u.validateURL(manifestURL); err != nil {
		return CheckResult{}, err
	}

	hc := u.httpClient(20 * time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return CheckResult{}, err
	}
	req.Header.Set("User-Agent", "RigLink/"+strings.TrimPrefix(currentVersion, "v"))
	req.Header.Set("Accept", "application/json")

	resp, err := hc.Do(req)
	if err != nil {
		return CheckResult{}, fmt.Errorf("fetch update manifest: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return CheckResult{}, errors.New("no published GitHub Release found yet (release-manifest.json 404)")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return CheckResult{}, fmt.Errorf("update manifest HTTP %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestBytes))
	if err != nil {
		return CheckResult{}, fmt.Errorf("read update manifest: %w", err)
	}
	raw = trimUTF8BOM(raw)

	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return CheckResult{}, fmt.Errorf("parse release-manifest.json: %w", err)
	}
	latestVer := strings.TrimSpace(m.Version)
	if latestVer == "" {
		latestVer = strings.TrimPrefix(strings.TrimSpace(m.Tag), "v")
	}
	if latestVer == "" {
		return CheckResult{}, errors.New("release manifest missing version")
	}
	latestTag := strings.TrimSpace(m.Tag)
	if latestTag == "" {
		latestTag = "v" + strings.TrimPrefix(latestVer, "v")
	}

	kind := DetectInstallKind(baseDir)
	var chosen *Asset
	if kind == InstallKindInstaller && m.Installer != nil && strings.TrimSpace(m.Installer.URL) != "" {
		cp := *m.Installer
		chosen = &cp
	} else if m.Portable != nil && strings.TrimSpace(m.Portable.URL) != "" {
		cp := *m.Portable
		chosen = &cp
		kind = InstallKindPortable
	} else if m.Installer != nil && strings.TrimSpace(m.Installer.URL) != "" {
		cp := *m.Installer
		chosen = &cp
		kind = InstallKindInstaller
	}

	notesURL := strings.TrimSpace(m.NotesURL)
	if notesURL == "" {
		notesURL = version.ReleasesURL()
	}

	return CheckResult{
		CurrentVersion: normalizeDisplayVersion(currentVersion),
		LatestVersion:  normalizeDisplayVersion(latestVer),
		LatestTag:      latestTag,
		HasUpdate:      CompareSemver(latestVer, currentVersion) > 0,
		InstallKind:    kind,
		PublishedAt:    strings.TrimSpace(m.PublishedAt),
		NotesURL:       notesURL,
		Asset:          chosen,
		CheckedAt:      time.Now().UTC(),
	}, nil
}

// Apply downloads the target release asset, strictly verifies its SHA-256 digest,
// and either atomically swaps the portable riglink.exe in place or launches the
// Windows installer silently.
func (u *Updater) Apply(
	ctx context.Context,
	check CheckResult,
	exePath string,
	baseDir string,
	onProgress ProgressFunc,
) (ApplyResult, error) {
	if !check.HasUpdate {
		return ApplyResult{
			Mode:       check.InstallKind,
			Updated:    false,
			NewVersion: check.CurrentVersion,
			Message:    "already up to date",
		}, nil
	}
	if check.Asset == nil || strings.TrimSpace(check.Asset.URL) == "" {
		return ApplyResult{}, errors.New("release manifest does not provide a downloadable asset")
	}
	expectedSHA := strings.ToLower(strings.TrimSpace(check.Asset.SHA256))
	if len(expectedSHA) != 64 {
		return ApplyResult{}, fmt.Errorf("refusing update: invalid or missing SHA-256 in release manifest (%q)", check.Asset.SHA256)
	}
	if err := u.validateURL(check.Asset.URL); err != nil {
		return ApplyResult{}, err
	}

	// Download to temporary staging file inside baseDir so same-volume atomic rename works.
	tmpPath := filepath.Join(baseDir, ".riglink-update.tmp")
	_ = os.Remove(tmpPath)
	tmp, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("create update staging file: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	hc := u.httpClient(0) // no fixed client timeout; governed by ctx
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, check.Asset.URL, nil)
	if err != nil {
		_ = tmp.Close()
		return ApplyResult{}, err
	}
	req.Header.Set("User-Agent", "RigLink/"+strings.TrimPrefix(check.CurrentVersion, "v"))

	resp, err := hc.Do(req)
	if err != nil {
		_ = tmp.Close()
		return ApplyResult{}, fmt.Errorf("download update: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = tmp.Close()
		return ApplyResult{}, fmt.Errorf("download update HTTP %d", resp.StatusCode)
	}

	totalBytes := check.Asset.SizeBytes
	if totalBytes <= 0 && resp.ContentLength > 0 {
		totalBytes = resp.ContentLength
	}

	hasher := sha256.New()
	var done int64
	buf := make([]byte, 64*1024)
	limited := io.LimitReader(resp.Body, maxDownloadBytes+1)
	for {
		n, rErr := limited.Read(buf)
		if n > 0 {
			done += int64(n)
			if done > maxDownloadBytes {
				_ = tmp.Close()
				return ApplyResult{}, errors.New("update file exceeds 200 MB safety limit")
			}
			if _, wErr := tmp.Write(buf[:n]); wErr != nil {
				_ = tmp.Close()
				return ApplyResult{}, fmt.Errorf("write staging file: %w", wErr)
			}
			_, _ = hasher.Write(buf[:n])
			if onProgress != nil {
				onProgress(done, totalBytes)
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			_ = tmp.Close()
			return ApplyResult{}, fmt.Errorf("download interrupted: %w", rErr)
		}
	}

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return ApplyResult{}, err
	}
	if err := tmp.Close(); err != nil {
		return ApplyResult{}, err
	}

	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if gotSHA != expectedSHA {
		return ApplyResult{}, fmt.Errorf("SHA-256 verification failed: got %s, expected %s", gotSHA, expectedSHA)
	}

	if check.InstallKind == InstallKindInstaller {
		setupPath := filepath.Join(baseDir, ".riglink-setup-update.exe")
		_ = os.Remove(setupPath)
		if err := os.Rename(tmpPath, setupPath); err != nil {
			return ApplyResult{}, fmt.Errorf("stage installer: %w", err)
		}
		cleanupTmp = false
		launcher := u.LaunchCommand
		if launcher == nil {
			launcher = defaultLaunchDetached
		}
		if err := launcher(setupPath, "/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART"); err != nil {
			return ApplyResult{}, fmt.Errorf("launch installer: %w", err)
		}
		return ApplyResult{
			Mode:              InstallKindInstaller,
			Updated:           true,
			NewVersion:        check.LatestVersion,
			SHA256:            gotSHA,
			RestartRequired:   true,
			InstallerLaunched: true,
			TargetPath:        setupPath,
			Message:           fmt.Sprintf("Verified installer %s launched; upgrading in place while preserving your config and credentials.", check.LatestVersion),
		}, nil
	}

	// Portable atomic self-replacement: Windows permits renaming a running .exe.
	// If riglink.old.exe is still locked by an older MCP session, fall back to a
	// timestamped .old name so upgrades never fail due to an active MCP server.
	backupPath := filepath.Join(filepath.Dir(exePath), "riglink.old.exe")
	if err := os.Remove(backupPath); err != nil && !os.IsNotExist(err) {
		backupPath = filepath.Join(filepath.Dir(exePath), fmt.Sprintf("riglink.old.%d.exe", time.Now().Unix()))
	}
	if _, err := os.Stat(exePath); err == nil {
		if err := os.Rename(exePath, backupPath); err != nil {
			return ApplyResult{}, fmt.Errorf("prepare in-place swap (rename current exe): %w", err)
		}
	}
	if err := os.Rename(tmpPath, exePath); err != nil {
		// Roll back backup if final rename failed.
		_ = os.Rename(backupPath, exePath)
		return ApplyResult{}, fmt.Errorf("commit updated binary: %w", err)
	}
	cleanupTmp = false

	return ApplyResult{
		Mode:            InstallKindPortable,
		Updated:         true,
		NewVersion:      check.LatestVersion,
		SHA256:          gotSHA,
		RestartRequired: true,
		TargetPath:      exePath,
		Message:         fmt.Sprintf("Updated to %s (SHA-256 verified). Restart RigLink to use the new version.", check.LatestVersion),
	}, nil
}

// Relaunch starts a fresh detached copy of exePath so portable updates can restart seamlessly.
func Relaunch(exePath string) error {
	return defaultLaunchDetached(exePath)
}

func defaultLaunchDetached(path string, args ...string) error {
	cmd := exec.Command(path, args...)
	cmd.Dir = filepath.Dir(path)
	if runtime.GOOS == "windows" {
		// Let GUI binary / Inno Setup wizard launch normally without attaching our handles.
		cmd.Stdin = nil
		cmd.Stdout = nil
		cmd.Stderr = nil
	}
	return cmd.Start()
}

func (u *Updater) httpClient(timeout time.Duration) *http.Client {
	if u.HTTPClient != nil {
		if timeout == 0 && u.HTTPClient.Timeout > 0 {
			cp := *u.HTTPClient
			cp.Timeout = 0
			return &cp
		}
		return u.HTTPClient
	}
	return &http.Client{Timeout: timeout}
}

func (u *Updater) validateURL(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid update URL: %w", err)
	}
	if u.AllowAnyHost {
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return fmt.Errorf("unsupported update URL scheme %q", parsed.Scheme)
		}
		return nil
	}
	if parsed.Scheme != "https" {
		return fmt.Errorf("refusing non-HTTPS update URL: %s", raw)
	}
	host := strings.ToLower(parsed.Hostname())
	allowed := host == "github.com" ||
		host == "raw.githubusercontent.com" ||
		host == "objects.githubusercontent.com" ||
		host == "release-assets.githubusercontent.com" ||
		host == "github-releases.githubusercontent.com" ||
		strings.HasSuffix(host, ".githubusercontent.com")
	if !allowed {
		return fmt.Errorf("refusing untrusted update host %q (only GitHub Releases HTTPS hosts allowed)", host)
	}
	return nil
}

// CompareSemver compares two semantic version strings (e.g. "v0.2.0" vs "0.1.9").
// Returns 1 if a > b, -1 if a < b, 0 if equal.
func CompareSemver(a, b string) int {
	pa := parseSemver(a)
	pb := parseSemver(b)
	for i := 0; i < 3; i++ {
		if pa.nums[i] > pb.nums[i] {
			return 1
		}
		if pa.nums[i] < pb.nums[i] {
			return -1
		}
	}
	// Release version > prerelease version (e.g. 1.0.0 > 1.0.0-rc.1)
	if pa.pre == "" && pb.pre != "" {
		return 1
	}
	if pa.pre != "" && pb.pre == "" {
		return -1
	}
	if pa.pre > pb.pre {
		return 1
	}
	if pa.pre < pb.pre {
		return -1
	}
	return 0
}

type semver struct {
	nums [3]int
	pre  string
}

func parseSemver(s string) semver {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	var sv semver
	sv.pre = pre
	for i := 0; i < 3 && i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err == nil && n >= 0 {
			sv.nums[i] = n
		}
	}
	return sv
}

func normalizeDisplayVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "v0.0.0"
	}
	if !strings.HasPrefix(v, "v") && !strings.HasPrefix(v, "V") {
		return "v" + v
	}
	return "v" + v[1:]
}

func trimUTF8BOM(b []byte) []byte {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return b[3:]
	}
	return b
}
