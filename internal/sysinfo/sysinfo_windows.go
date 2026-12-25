//go:build windows

package sysinfo

import (
	"fmt"
	"math"
	"os/exec"
	"syscall"
	"unsafe"

	"riglink/internal/protocol"
)

const createNoWindow = 0x08000000

// configureHiddenCmd prevents console popup flashes when riglink.exe runs as a
// Windows GUI subsystem binary (-H=windowsgui) with no attached console.
func configureHiddenCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
}

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetLogicalDrives     = kernel32.NewProc("GetLogicalDrives")
	procGetDriveTypeW        = kernel32.NewProc("GetDriveTypeW")
	procGetDiskFreeSpaceExW  = kernel32.NewProc("GetDiskFreeSpaceExW")
)

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

func readSystemMemoryMB() (totalMB uint64, availMB uint64) {
	var m memoryStatusEx
	m.Length = uint32(unsafe.Sizeof(m))
	r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m)))
	if r == 0 {
		return 0, 0
	}
	return m.TotalPhys / (1024 * 1024), m.AvailPhys / (1024 * 1024)
}

func readDiskInfo() []protocol.DiskInfo {
	mask, _, _ := procGetLogicalDrives.Call()
	if mask == 0 {
		return nil
	}
	var disks []protocol.DiskInfo
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		drive := fmt.Sprintf("%c:\\", 'A'+i)
		ptr, err := syscall.UTF16PtrFromString(drive)
		if err != nil {
			continue
		}
		dt, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(ptr)))
		var typeName string
		switch dt {
		case 2:
			typeName = "removable"
		case 3:
			typeName = "fixed"
		case 4:
			typeName = "network"
		case 6:
			typeName = "ramdisk"
		default:
			// Skip CDROM, unknown, no-root
			continue
		}

		var freeAvail, totalBytes, totalFree uint64
		r, _, _ := procGetDiskFreeSpaceExW.Call(
			uintptr(unsafe.Pointer(ptr)),
			uintptr(unsafe.Pointer(&freeAvail)),
			uintptr(unsafe.Pointer(&totalBytes)),
			uintptr(unsafe.Pointer(&totalFree)),
		)
		if r == 0 {
			continue
		}
		const gb = 1024.0 * 1024.0 * 1024.0
		disks = append(disks, protocol.DiskInfo{
			Path:      drive,
			DriveType: typeName,
			TotalGB:   math.Round((float64(totalBytes)/gb)*100) / 100,
			FreeGB:    math.Round((float64(freeAvail)/gb)*100) / 100,
		})
	}
	return disks
}
