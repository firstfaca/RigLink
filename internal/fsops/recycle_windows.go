//go:build windows

package fsops

import (
	"errors"
	"fmt"
	"path/filepath"
	"syscall"
	"unsafe"
)

var (
	shell32DLL          = syscall.NewLazyDLL("shell32.dll")
	procSHFileOperation = shell32DLL.NewProc("SHFileOperationW")
)

const (
	foDelete          = 0x0003
	fofSilent         = 0x0004
	fofNoConfirmation = 0x0010
	fofAllowUndo      = 0x0040
	fofNoErrorUI      = 0x0400
)

// shFileOpStructW matches 64-bit Windows SHFILEOPSTRUCTW natural alignment (56 bytes).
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

// deleteToRecycleBin moves targetPath safely into the Windows Recycle Bin (reversible).
func deleteToRecycleBin(targetPath string) (bool, error) {
	abs, err := filepath.Abs(targetPath)
	if err != nil {
		return false, err
	}
	u, err := syscall.UTF16FromString(abs)
	if err != nil {
		return false, err
	}
	// SHFileOperationW requires a double-NUL terminated list of absolute paths.
	u = append(u, 0)

	op := shFileOpStructW{
		wFunc:  foDelete,
		pFrom:  &u[0],
		fFlags: fofAllowUndo | fofNoConfirmation | fofSilent | fofNoErrorUI,
	}
	r, _, _ := procSHFileOperation.Call(uintptr(unsafe.Pointer(&op)))
	if r != 0 {
		return false, fmt.Errorf("move to Windows Recycle Bin failed (code 0x%x)", r)
	}
	if op.fAnyOperationsAborted != 0 {
		return false, errors.New("move to Windows Recycle Bin was aborted")
	}
	return true, nil
}
