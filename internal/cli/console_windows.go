//go:build windows

package cli

import (
	"os"
	"syscall"
)

var (
	kernel32Console  = syscall.NewLazyDLL("kernel32.dll")
	procAttachCons   = kernel32Console.NewProc("AttachConsole")
	procGetFileType  = kernel32Console.NewProc("GetFileType")
)

const (
	attachParentProcess = ^uint32(0) // (DWORD)-1
	fileTypeUnknown     = 0x0000
)

// attachParentConsoleIfNeeded re-binds os.Stdin/Stdout/Stderr to the caller's
// PowerShell/CMD terminal when a -H=windowsgui binary is invoked with CLI
// subcommands (serve, pair, status, print-mcp, cli, help).
// It does nothing when stdout is already redirected (e.g. pipes or `mcp` stdio)
// and is never called during double-click GUI startup so no console ever flashes.
func attachParentConsoleIfNeeded() {
	hOut, err := syscall.GetStdHandle(syscall.STD_OUTPUT_HANDLE)
	if err == nil && hOut != 0 && hOut != syscall.InvalidHandle {
		ft, _, _ := procGetFileType.Call(uintptr(hOut))
		if ft != fileTypeUnknown {
			// Already attached to a valid console, pipe, or redirected file.
			return
		}
	}

	r, _, _ := procAttachCons.Call(uintptr(attachParentProcess))
	if r == 0 {
		return
	}

	if fOut, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
		os.Stdout = fOut
		os.Stderr = fOut
	}
	if fIn, err := os.OpenFile("CONIN$", os.O_RDONLY, 0); err == nil {
		os.Stdin = fIn
	}
}
