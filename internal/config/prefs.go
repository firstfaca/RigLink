package config

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"time"
)

const (
	CloseActionExit = "exit"
	CloseActionTray = "tray"

	ConflictOverwrite = "overwrite"
	ConflictSkip      = "skip"
	ConflictRename    = "rename"
)

// UIPrefs stores lightweight desktop UI preferences beside riglink.exe.
type UIPrefs struct {
	Language         string    `json:"language"`                    // "zh-CN" | "en"
	AutoCheckUpdates bool      `json:"auto_check_updates"`          // check GitHub Releases automatically
	CloseAction      string    `json:"close_action"`                // "exit" | "tray"
	AutoStartHost    bool      `json:"autostart_host"`              // launch in tray and start host on Windows sign-in
	TransferConflict string    `json:"transfer_conflict,omitempty"` // "overwrite" | "skip" | "rename"
	LastUpdateCheck  time.Time `json:"last_update_check,omitempty"`
}

// DefaultUIPrefs returns the default portable UI preferences.
func DefaultUIPrefs() UIPrefs {
	return UIPrefs{
		Language:         "zh-CN",
		AutoCheckUpdates: true,
		CloseAction:      CloseActionTray,
		AutoStartHost:    false,
		TransferConflict: ConflictOverwrite,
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
	prefs.CloseAction = NormalizeCloseAction(prefs.CloseAction)
	prefs.TransferConflict = NormalizeConflictPolicy(prefs.TransferConflict)
	return prefs
}

// SaveUIPrefs persists UI preferences atomically.
func SaveUIPrefs(path string, prefs UIPrefs) error {
	prefs.Language = NormalizeLanguage(prefs.Language)
	prefs.CloseAction = NormalizeCloseAction(prefs.CloseAction)
	prefs.TransferConflict = NormalizeConflictPolicy(prefs.TransferConflict)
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

// NormalizeCloseAction canonicalizes close behavior ("exit" or "tray").
func NormalizeCloseAction(action string) string {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case CloseActionExit:
		return CloseActionExit
	case CloseActionTray:
		return CloseActionTray
	default:
		return CloseActionTray
	}
}

// NormalizeConflictPolicy canonicalizes file transfer conflict strategy.
func NormalizeConflictPolicy(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case ConflictSkip:
		return ConflictSkip
	case ConflictRename:
		return ConflictRename
	default:
		return ConflictOverwrite
	}
}
