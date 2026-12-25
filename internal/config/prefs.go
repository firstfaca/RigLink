package config

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"time"
)

// UIPrefs stores lightweight desktop UI preferences beside riglink.exe
// (portable, never writes to %AppData% or the Windows Registry).
type UIPrefs struct {
	Language         string    `json:"language"` // "zh-CN" | "en"
	AutoCheckUpdates bool      `json:"auto_check_updates"`
	LastUpdateCheck  time.Time `json:"last_update_check,omitempty"`
}

// DefaultUIPrefs returns the default portable UI preferences.
func DefaultUIPrefs() UIPrefs {
	return UIPrefs{
		Language:         "zh-CN",
		AutoCheckUpdates: true,
	}
}

// LoadUIPrefs reads ui-prefs.json if present, falling back to defaults cleanly.
func LoadUIPrefs(path string) UIPrefs {
	prefs := DefaultUIPrefs()
	raw, err := os.ReadFile(path)
	if err != nil {
		return prefs
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if err := json.Unmarshal(raw, &prefs); err != nil {
		return DefaultUIPrefs()
	}
	prefs.Language = NormalizeLanguage(prefs.Language)
	return prefs
}

// SaveUIPrefs persists UI preferences atomically.
func SaveUIPrefs(path string, prefs UIPrefs) error {
	prefs.Language = NormalizeLanguage(prefs.Language)
	return WriteJSONAtomic(path, prefs, 0o600)
}

// NormalizeLanguage canonicalizes supported UI locales ("zh-CN" or "en").
func NormalizeLanguage(lang string) string {
	l := strings.ToLower(strings.TrimSpace(lang))
	if strings.HasPrefix(l, "en") {
		return "en"
	}
	return "zh-CN"
}
