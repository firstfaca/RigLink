//go:build windows

package server

import "syscall"

// setFileHidden toggles the Windows FILE_ATTRIBUTE_HIDDEN attribute so
// in-flight resumable .riglink-up-*.part files do not visually clutter user
// folders such as Desktop, while committed files are always restored to normal visibility.
func setFileHidden(path string, hidden bool) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return
	}
	attrs, err := syscall.GetFileAttributes(p)
	if err != nil {
		return
	}
	if hidden {
		attrs |= syscall.FILE_ATTRIBUTE_HIDDEN
	} else {
		attrs &^= syscall.FILE_ATTRIBUTE_HIDDEN
	}
	_ = syscall.SetFileAttributes(p, attrs)
}
