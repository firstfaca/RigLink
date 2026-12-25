//go:build windows

package sysinfo

import (
	"os/exec"
	"testing"
)

func TestConfigureHiddenCmdSetsNoWindowFlags(t *testing.T) {
	cmd := exec.Command("cmd.exe", "/C", "echo", "ok")
	configureHiddenCmd(cmd)
	if cmd.SysProcAttr == nil {
		t.Fatal("expected SysProcAttr to be initialized")
	}
	if !cmd.SysProcAttr.HideWindow {
		t.Fatal("expected HideWindow=true")
	}
	if cmd.SysProcAttr.CreationFlags&createNoWindow == 0 {
		t.Fatalf("expected CREATE_NO_WINDOW flag (0x%x), got 0x%x", createNoWindow, cmd.SysProcAttr.CreationFlags)
	}
}
