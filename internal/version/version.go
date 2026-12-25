package version

import (
	"os"
	"strings"
)

// Version, Commit, BuildDate, and Repo can be overridden at build time via -ldflags:
//
//	go build -ldflags="-s -w -H=windowsgui -X riglink/internal/version.Version=v0.1.0" .
var (
	Version   = "v0.2.0"
	Commit    = "dev"
	BuildDate = ""
	Repo      = "firstfaca/RigLink"
)

// Display returns a concise version label suitable for UI and CLI output.
func Display() string {
	if Commit != "" && Commit != "dev" && len(Commit) >= 7 {
		return Version + " (" + Commit[:7] + ")"
	}
	return Version
}

// ManifestURL returns the GitHub Releases manifest URL used by the built-in updater.
// Uses /releases/latest/download/release-manifest.json to avoid GitHub REST API rate limits.
func ManifestURL() string {
	if override := strings.TrimSpace(os.Getenv("RIGLINK_UPDATE_MANIFEST_URL")); override != "" {
		return override
	}
	return "https://github.com/" + Repo + "/releases/latest/download/release-manifest.json"
}

// ReleasesURL returns the public GitHub Releases page URL.
func ReleasesURL() string {
	return "https://github.com/" + Repo + "/releases"
}
