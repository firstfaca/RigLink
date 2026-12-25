package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v0.1.0", "0.1.0", 0},
		{"v0.2.0", "v0.1.9", 1},
		{"v0.1.0", "v0.1.1", -1},
		{"v1.0.0", "v1.0.0-rc.1", 1},
		{"v1.0.0-beta.1", "v1.0.0-beta.2", -1},
		{"v1.2.3+build45", "v1.2.3", 0},
	}
	for _, tc := range cases {
		if got := CompareSemver(tc.a, tc.b); got != tc.want {
			t.Fatalf("CompareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestUpdaterPortableSHA256VerifyAndSwap(t *testing.T) {
	payload := []byte("MZ-riglink-v0.2.0-verified-binary-payload")
	sum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(sum[:])

	var srvURL string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			m := Manifest{
				Version:     "0.2.0",
				Tag:         "v0.2.0",
				PublishedAt: "2026-12-26T00:00:00Z",
				NotesURL:    "https://github.com/firstfaca/RigLink/releases/tag/v0.2.0",
				Portable: &Asset{
					FileName:  "RigLink-0.2.0-portable.exe",
					SHA256:    wantHex,
					SizeBytes: int64(len(payload)),
					URL:       srvURL + "/RigLink-0.2.0-portable.exe",
				},
			}
			_ = json.NewEncoder(w).Encode(m)
		case "/RigLink-0.2.0-portable.exe":
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	srvURL = ts.URL

	baseDir := t.TempDir()
	exePath := filepath.Join(baseDir, "riglink.exe")
	if err := os.WriteFile(exePath, []byte("old-v0.1.0-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	u := &Updater{
		ManifestURL:  srvURL + "/manifest.json",
		HTTPClient:   ts.Client(),
		AllowAnyHost: true,
	}

	check, err := u.Check(context.Background(), "v0.1.0", baseDir)
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if !check.HasUpdate || check.LatestVersion != "v0.2.0" || check.InstallKind != InstallKindPortable {
		t.Fatalf("unexpected check result: %+v", check)
	}

	// Tampered SHA-256 must be rejected before modifying riglink.exe!
	badCheck := check
	badAsset := *check.Asset
	badAsset.SHA256 = strings.Repeat("0", 64)
	badCheck.Asset = &badAsset
	if _, err := u.Apply(context.Background(), badCheck, exePath, baseDir, nil); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 mismatch failure, got: %v", err)
	}
	stillOld, _ := os.ReadFile(exePath)
	if string(stillOld) != "old-v0.1.0-binary" {
		t.Fatalf("binary must remain untouched after SHA-256 mismatch")
	}

	// Valid SHA-256 swaps riglink.exe cleanly and backs up previous exe as riglink.old.exe.
	res, err := u.Apply(context.Background(), check, exePath, baseDir, nil)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !res.Updated || res.Mode != InstallKindPortable || res.SHA256 != wantHex {
		t.Fatalf("unexpected ApplyResult: %+v", res)
	}
	gotNew, _ := os.ReadFile(exePath)
	if string(gotNew) != string(payload) {
		t.Fatalf("updated binary content mismatch: got %q", string(gotNew))
	}
	gotOld, _ := os.ReadFile(filepath.Join(baseDir, "riglink.old.exe"))
	if string(gotOld) != "old-v0.1.0-binary" {
		t.Fatalf("expected riglink.old.exe backup, got %q", string(gotOld))
	}
}

func TestUpdaterInstallerDetectionAndHostGuard(t *testing.T) {
	baseDir := t.TempDir()
	if DetectInstallKind(baseDir) != InstallKindPortable {
		t.Fatal("expected portable by default")
	}
	_ = os.WriteFile(filepath.Join(baseDir, ".riglink-installed"), []byte("1"), 0o644)
	if DetectInstallKind(baseDir) != InstallKindInstaller {
		t.Fatal("expected installer when .riglink-installed exists")
	}

	prod := New()
	if err := prod.validateURL("http://github.com/firstfaca/RigLink/releases/latest/download/release-manifest.json"); err == nil {
		t.Fatal("expected non-HTTPS URL rejected")
	}
	if err := prod.validateURL("https://evil.example.com/riglink.exe"); err == nil {
		t.Fatal("expected non-GitHub host rejected")
	}
	if err := prod.validateURL("https://github.com/firstfaca/RigLink/releases/download/v0.2.0/RigLink-0.2.0-setup.exe"); err != nil {
		t.Fatalf("expected valid GitHub HTTPS URL accepted, got: %v", err)
	}
}
