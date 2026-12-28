//go:build !windows

package webui

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// MoveToRecycleBin removes local files on non-Windows platforms (fallback).
func MoveToRecycleBin(paths []string) error {
	if len(paths) == 0 {
		return errors.New("no paths provided")
	}
	for _, raw := range paths {
		abs, err := filepath.Abs(strings.TrimSpace(raw))
		if err != nil {
			return err
		}
		if abs == "/" || abs == "" {
			return fmt.Errorf("refusing to delete root path: %s", abs)
		}
		if err := os.RemoveAll(abs); err != nil {
			return err
		}
	}
	return nil
}

// RevealInExplorer opens the containing folder on non-Windows platforms.
func RevealInExplorer(targetPath string) error {
	dir := filepath.Dir(targetPath)
	if runtime.GOOS == "darwin" {
		return exec.Command("open", "-R", targetPath).Start()
	}
	return exec.Command("xdg-open", dir).Start()
}

// SetAutoStartHost is a no-op outside Windows.
func SetAutoStartHost(_ string, _ bool) error {
	return errors.New("autostart is only supported on Windows")
}

// SetLaunchAtLogin is a no-op outside Windows.
func SetLaunchAtLogin(_ string, _ bool, _ bool) error {
	return errors.New("autostart is only supported on Windows")
}

// IsAutoStartHostEnabled returns false outside Windows.
func IsAutoStartHostEnabled() bool { return false }

// IsLocalEntryHidden reports whether a local entry starts with a leading dot.
func IsLocalEntryHidden(_, name string) bool {
	return strings.HasPrefix(name, ".")
}
