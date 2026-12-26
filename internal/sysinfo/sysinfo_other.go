//go:build !windows

package sysinfo

import (
	"os/exec"

	"riglink/internal/protocol"
)

func configureHiddenCmd(_ *exec.Cmd) {}

func readSystemMemoryMB() (uint64, uint64) {
	return 0, 0
}

func readCPUPercent() float64 {
	return 0
}

func readDiskInfo() []protocol.DiskInfo {
	return nil
}
