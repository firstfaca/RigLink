//go:build !windows

package fsops

import "os"

// deleteToRecycleBin falls back to standard removal on non-Windows platforms.
func deleteToRecycleBin(targetPath string) (bool, error) {
	return false, os.RemoveAll(targetPath)
}
