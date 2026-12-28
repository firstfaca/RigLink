//go:build windows

package desktop

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

var (
	kernel32Single = syscall.NewLazyDLL("kernel32.dll")

	procCreateMutexW            = kernel32Single.NewProc("CreateMutexW")
	procCloseHandleSingle       = kernel32Single.NewProc("CloseHandle")
	procRegisterWindowMessageW  = user32.NewProc("RegisterWindowMessageW")
	procAllowSetForegroundWin   = user32.NewProc("AllowSetForegroundWindow")
	procIsWindow                = user32.NewProc("IsWindow")
)

const (
	errorAlreadyExists = syscall.Errno(183)
	hwndBroadcast      = uintptr(0xFFFF)
	hwndFileName       = ".riglink-ui.hwnd"
)

// InstanceLock holds the Windows per-BaseDir single-instance mutex so
// double-clicking riglink.exe while already running in the tray never creates
// a second process or duplicate tray icon.
type InstanceLock struct {
	mu       sync.Mutex
	handle   uintptr
	hwndFile string
	released bool
}

func instanceScopeHash(baseDir string) string {
	clean := strings.ToLower(filepath.Clean(strings.TrimSpace(baseDir)))
	if clean == "" {
		clean = "default"
	}
	sum := sha256.Sum256([]byte(clean))
	return hex.EncodeToString(sum[:8])
}

func registerActivateMessage(baseDir string) uintptr {
	msgName := "RigLink_Activate_" + instanceScopeHash(baseDir)
	ptr, err := syscall.UTF16PtrFromString(msgName)
	if err != nil {
		return 0
	}
	r, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(ptr)))
	return r
}

func hwndHintFile(baseDir string) string {
	if strings.TrimSpace(baseDir) == "" {
		return ""
	}
	return filepath.Join(baseDir, hwndFileName)
}

func writeWindowHint(baseDir string, hwnd uintptr) {
	path := hwndHintFile(baseDir)
	if path == "" || hwnd == 0 {
		return
	}
	content := fmt.Sprintf("%d %d", os.Getpid(), uint64(hwnd))
	_ = os.WriteFile(path, []byte(content), 0o600)
	if p, err := syscall.UTF16PtrFromString(path); err == nil {
		if attrs, aErr := syscall.GetFileAttributes(p); aErr == nil {
			_ = syscall.SetFileAttributes(p, attrs|syscall.FILE_ATTRIBUTE_HIDDEN)
		}
	}
}

func removeWindowHint(baseDir string) {
	if path := hwndHintFile(baseDir); path != "" {
		_ = os.Remove(path)
	}
}

func notifyExistingInstance(baseDir string) {
	msg := registerActivateMessage(baseDir)
	if msg == 0 {
		return
	}

	// Best path: read the exact PID + HWND written by the running instance,
	// grant it foreground permission, and post the custom activate message.
	if path := hwndHintFile(baseDir); path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			fields := strings.Fields(strings.TrimSpace(string(raw)))
			if len(fields) == 2 {
				pid, err1 := strconv.ParseUint(fields[0], 10, 32)
				hwndVal, err2 := strconv.ParseUint(fields[1], 10, 64)
				if err1 == nil && err2 == nil && hwndVal != 0 {
					if pid > 0 {
						_, _, _ = procAllowSetForegroundWin.Call(uintptr(pid))
					}
					if ok, _, _ := procIsWindow.Call(uintptr(hwndVal)); ok != 0 {
						_, _, _ = procPostMessageW.Call(uintptr(hwndVal), msg, 0, 0)
						return
					}
				}
			}
		}
	}

	// Fallback if the first instance is still initializing its HWND file.
	_, _, _ = procPostMessageW.Call(hwndBroadcast, msg, 0, 0)
}

// AcquireSingleInstance acquires a named Windows mutex scoped to baseDir.
// If another RigLink UI instance for the same directory is already running,
// it optionally wakes and restores that window from the tray and returns
// (nil, true, nil).
func AcquireSingleInstance(baseDir string, activateIfRunning bool) (*InstanceLock, bool, error) {
	mutexName := `Local\RigLink_UI_Instance_` + instanceScopeHash(baseDir)
	namePtr, err := syscall.UTF16PtrFromString(mutexName)
	if err != nil {
		return nil, false, err
	}
	h, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(namePtr)))
	if h == 0 {
		return nil, false, fmt.Errorf("create single-instance mutex: %w", callErr)
	}
	if callErr == errorAlreadyExists {
		_, _, _ = procCloseHandleSingle.Call(h)
		if activateIfRunning {
			notifyExistingInstance(baseDir)
		}
		return nil, true, nil
	}
	return &InstanceLock{
		handle:   h,
		hwndFile: hwndHintFile(baseDir),
	}, false, nil
}

// Release releases the single-instance mutex and removes the HWND hint file.
func (l *InstanceLock) Release() {
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.released {
		l.mu.Unlock()
		return
	}
	l.released = true
	h := l.handle
	l.handle = 0
	hint := l.hwndFile
	l.mu.Unlock()

	if hint != "" {
		_ = os.Remove(hint)
	}
	if h != 0 {
		_, _, _ = procCloseHandleSingle.Call(h)
	}
}

// CleanupActiveTrays removes any active system tray icons before an explicit
// process exit (such as auto-update relaunch) so Windows never leaves a ghost icon.
func CleanupActiveTrays() {
	trayMu.Lock()
	list := make([]*trayController, 0, len(activeTrays))
	for _, tc := range activeTrays {
		list = append(list, tc)
	}
	trayMu.Unlock()
	for _, tc := range list {
		tc.removeTray()
	}
}
