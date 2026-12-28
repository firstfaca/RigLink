//go:build windows

package webui

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	shell32DLL          = syscall.NewLazyDLL("shell32.dll")
	procSHFileOperation = shell32DLL.NewProc("SHFileOperationW")

	advapi32DLL        = syscall.NewLazyDLL("advapi32.dll")
	procRegCreateKeyEx = advapi32DLL.NewProc("RegCreateKeyExW")
	procRegSetValueEx  = advapi32DLL.NewProc("RegSetValueExW")
	procRegDeleteValue = advapi32DLL.NewProc("RegDeleteValueW")
	procRegOpenKeyEx   = advapi32DLL.NewProc("RegOpenKeyExW")
	procRegQueryValEx  = advapi32DLL.NewProc("RegQueryValueExW")
	procRegCloseKey    = advapi32DLL.NewProc("RegCloseKey")
)

const (
	foDelete           = 0x0003
	fofSilent          = 0x0004
	fofNoConfirmation  = 0x0010
	fofAllowUndo       = 0x0040
	fofNoErrorUI       = 0x0400

	hkeyCurrentUser = 0x80000001
	keyRead         = 0x20019
	keySetValue     = 0x0002
	regSZ           = 1
	runKeySubPath   = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValueName    = "RigLink"
)

// shFileOpStructW matches 64-bit Windows SHFILEOPSTRUCTW alignment (56 bytes).
type shFileOpStructW struct {
	hwnd                  uintptr
	wFunc                 uint32
	pFrom                 *uint16
	pTo                   *uint16
	fFlags                uint16
	fAnyOperationsAborted int32
	hNameMappings         uintptr
	lpszProgressTitle     *uint16
}

// MoveToRecycleBin safely moves one or more local files/directories to the
// Windows Recycle Bin (reversible) after checking system-path guards.
func MoveToRecycleBin(paths []string) error {
	if len(paths) == 0 {
		return errors.New("no paths provided")
	}

	var buf []uint16
	for _, raw := range paths {
		abs, err := filepath.Abs(strings.TrimSpace(raw))
		if err != nil {
			return fmt.Errorf("invalid path %q: %w", raw, err)
		}
		if isProtectedLocalDeletePath(abs) {
			return fmt.Errorf("refusing to delete protected system or root directory: %s", abs)
		}
		if _, err := os.Stat(abs); err != nil {
			return fmt.Errorf("path not found: %s", abs)
		}
		u, err := syscall.UTF16FromString(abs)
		if err != nil {
			return err
		}
		buf = append(buf, u...) // includes single NUL terminator
	}
	buf = append(buf, 0) // double-NUL terminator required by SHFileOperationW

	op := shFileOpStructW{
		wFunc:  foDelete,
		pFrom:  &buf[0],
		fFlags: fofAllowUndo | fofNoConfirmation | fofSilent | fofNoErrorUI,
	}
	r, _, _ := procSHFileOperation.Call(uintptr(unsafe.Pointer(&op)))
	if r != 0 {
		return fmt.Errorf("move to Recycle Bin failed (code 0x%x)", r)
	}
	if op.fAnyOperationsAborted != 0 {
		return errors.New("delete operation was aborted")
	}
	return nil
}

// RevealInExplorer opens Windows File Explorer highlighting targetPath.
func RevealInExplorer(targetPath string) error {
	abs, err := filepath.Abs(strings.TrimSpace(targetPath))
	if err != nil {
		return err
	}
	if _, err := os.Stat(abs); err != nil {
		return err
	}
	cmd := exec.Command("explorer.exe", "/select,"+abs)
	return cmd.Start()
}

// SetAutoStartHost configures HKCU\...\Run\RigLink with Host Mode auto-start enabled.
func SetAutoStartHost(exePath string, enabled bool) error {
	return SetLaunchAtLogin(exePath, enabled, true)
}

// SetLaunchAtLogin configures HKCU\...\Run\RigLink (no admin privileges required)
// so RigLink starts silently in the tray on Windows sign-in, optionally enabling Host Mode.
func SetLaunchAtLogin(exePath string, enabled bool, withHost bool) error {
	subKeyPtr, err := syscall.UTF16PtrFromString(runKeySubPath)
	if err != nil {
		return err
	}
	valNamePtr, err := syscall.UTF16PtrFromString(runValueName)
	if err != nil {
		return err
	}

	var hKey uintptr
	r, _, _ := procRegCreateKeyEx.Call(
		uintptr(hkeyCurrentUser),
		uintptr(unsafe.Pointer(subKeyPtr)),
		0, 0, 0,
		uintptr(keySetValue),
		0,
		uintptr(unsafe.Pointer(&hKey)),
		0,
	)
	if r != 0 {
		return fmt.Errorf("open HKCU Run key failed (code %d)", r)
	}
	defer procRegCloseKey.Call(hKey)

	if !enabled {
		rDel, _, _ := procRegDeleteValue.Call(hKey, uintptr(unsafe.Pointer(valNamePtr)))
		// ERROR_FILE_NOT_FOUND (2) is fine when already absent.
		if rDel != 0 && rDel != 2 {
			return fmt.Errorf("remove autostart entry failed (code %d)", rDel)
		}
		return nil
	}

	absExe, err := filepath.Abs(strings.TrimSpace(exePath))
	if err != nil || absExe == "" {
		return errors.New("cannot resolve riglink.exe path for autostart")
	}
	cmdVal := fmt.Sprintf(`"%s" ui --tray`, absExe)
	if withHost {
		cmdVal += " --autostart-host"
	}
	cmdUTF16, err := syscall.UTF16FromString(cmdVal)
	if err != nil {
		return err
	}
	byteLen := uint32(len(cmdUTF16) * 2)
	rSet, _, _ := procRegSetValueEx.Call(
		hKey,
		uintptr(unsafe.Pointer(valNamePtr)),
		0,
		uintptr(regSZ),
		uintptr(unsafe.Pointer(&cmdUTF16[0])),
		uintptr(byteLen),
	)
	if rSet != 0 {
		return fmt.Errorf("write autostart entry failed (code %d)", rSet)
	}
	return nil
}

// IsAutoStartHostEnabled checks whether HKCU\...\Run\RigLink is currently registered.
func IsAutoStartHostEnabled() bool {
	subKeyPtr, err := syscall.UTF16PtrFromString(runKeySubPath)
	if err != nil {
		return false
	}
	valNamePtr, err := syscall.UTF16PtrFromString(runValueName)
	if err != nil {
		return false
	}
	var hKey uintptr
	r, _, _ := procRegOpenKeyEx.Call(
		uintptr(hkeyCurrentUser),
		uintptr(unsafe.Pointer(subKeyPtr)),
		0,
		uintptr(keyRead),
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r != 0 {
		return false
	}
	defer procRegCloseKey.Call(hKey)

	var valType uint32
	var dataLen uint32
	rQ, _, _ := procRegQueryValEx.Call(
		hKey,
		uintptr(unsafe.Pointer(valNamePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		0,
		uintptr(unsafe.Pointer(&dataLen)),
	)
	return rQ == 0 && dataLen > 2
}

// IsLocalEntryHidden reports whether a local file or folder is dot-prefixed
// or marked with Windows FILE_ATTRIBUTE_HIDDEN / FILE_ATTRIBUTE_SYSTEM.
func IsLocalEntryHidden(fullPath, name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	p, err := syscall.UTF16PtrFromString(fullPath)
	if err != nil {
		return false
	}
	attrs, err := syscall.GetFileAttributes(p)
	if err != nil {
		return false
	}
	return attrs&(syscall.FILE_ATTRIBUTE_HIDDEN|syscall.FILE_ATTRIBUTE_SYSTEM) != 0
}

func isProtectedLocalDeletePath(abs string) bool {
	clean := filepath.Clean(abs)
	if len(clean) <= 3 && strings.HasSuffix(clean, `\`) {
		return true // drive root like C:\
	}
	lower := strings.ToLower(clean)
	protected := []string{
		`c:\windows`,
		`c:\program files`,
		`c:\program files (x86)`,
		`c:\programdata`,
		`c:\users`,
		`c:\system volume information`,
		`c:\$recycle.bin`,
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		protected = append(protected, strings.ToLower(filepath.Clean(home)))
	}
	for _, p := range protected {
		if lower == p {
			return true
		}
	}
	return false
}
