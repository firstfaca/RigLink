//go:build windows

package sysinfo

import (
	"fmt"
	"math"
	"os/exec"
	"sync"
	"syscall"
	"time"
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
	procGetSystemTimes       = kernel32.NewProc("GetSystemTimes")
	procGetLogicalDrives     = kernel32.NewProc("GetLogicalDrives")
	procGetDriveTypeW        = kernel32.NewProc("GetDriveTypeW")
	procGetDiskFreeSpaceExW  = kernel32.NewProc("GetDiskFreeSpaceExW")
)

type fileTime struct {
	LowDateTime  uint32
	HighDateTime uint32
}

func (ft fileTime) uint64() uint64 {
	return (uint64(ft.HighDateTime) << 32) | uint64(ft.LowDateTime)
}

var (
	cpuSampleMu   sync.Mutex
	lastCPUIdle   uint64
	lastCPUKernel uint64
	lastCPUUser   uint64
	lastCPUAt     time.Time
	lastCPUPct    float64
	hasCPUSample  bool
)

func sampleRawCPUTimes() (idle, kernel, user uint64, ok bool) {
	var ftIdle, ftKernel, ftUser fileTime
	r, _, _ := procGetSystemTimes.Call(
		uintptr(unsafe.Pointer(&ftIdle)),
		uintptr(unsafe.Pointer(&ftKernel)),
		uintptr(unsafe.Pointer(&ftUser)),
	)
	if r == 0 {
		return 0, 0, 0, false
	}
	return ftIdle.uint64(), ftKernel.uint64(), ftUser.uint64(), true
}

func computeCPUPercentDelta(idle1, kernel1, user1, idle2, kernel2, user2 uint64) float64 {
	// Windows GetSystemTimes includes idle time inside kernel time.
	dIdle := idle2 - idle1
	dKernel := kernel2 - kernel1
	dUser := user2 - user1
	total := dKernel + dUser
	if total == 0 || dIdle > total {
		return 0
	}
	busy := total - dIdle
	pct := (float64(busy) * 100.0) / float64(total)
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return math.Round(pct*10) / 10
}

// readCPUPercent returns live system-wide CPU utilization (0..100%) via Win32
// GetSystemTimes with zero subprocess overhead. Reuses a recent baseline when
// polled within 15s, or takes a crisp 120ms delta on first call.
func readCPUPercent() float64 {
	cpuSampleMu.Lock()
	defer cpuSampleMu.Unlock()

	now := time.Now()
	idle, kernel, user, ok := sampleRawCPUTimes()
	if !ok {
		return lastCPUPct
	}
	if hasCPUSample {
		elapsed := now.Sub(lastCPUAt)
		if elapsed < 200*time.Millisecond {
			return lastCPUPct
		}
		if elapsed <= 15*time.Second {
			pct := computeCPUPercentDelta(lastCPUIdle, lastCPUKernel, lastCPUUser, idle, kernel, user)
			lastCPUIdle, lastCPUKernel, lastCPUUser = idle, kernel, user
			lastCPUAt = now
			lastCPUPct = pct
			return pct
		}
	}

	// First sample or stale baseline: take a short 120ms window without blocking long.
	time.Sleep(120 * time.Millisecond)
	idle2, kernel2, user2, ok2 := sampleRawCPUTimes()
	if !ok2 {
		return lastCPUPct
	}
	pct := computeCPUPercentDelta(idle, kernel, user, idle2, kernel2, user2)
	lastCPUIdle, lastCPUKernel, lastCPUUser = idle2, kernel2, user2
	lastCPUAt = time.Now()
	lastCPUPct = pct
	hasCPUSample = true
	return pct
}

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
