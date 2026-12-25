//go:build !windows

package execengine

import (
	"errors"
	"io"
	"os/exec"
	"strings"
	"sync"
	"syscall"
)

type ManagedProcess struct {
	cmd      *exec.Cmd
	pid      int
	waitOnce sync.Once
	exitCode int
	waitErr  error
}

func StartManaged(spec CommandSpec, combinedOut io.Writer) (*ManagedProcess, error) {
	cmd := exec.Command(spec.AppPath, spec.Args...)
	cmd.Dir = spec.Dir
	cmd.Env = spec.Env
	cmd.Stdout = combinedOut
	cmd.Stderr = combinedOut
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &ManagedProcess{cmd: cmd, pid: cmd.Process.Pid}, nil
}

func (m *ManagedProcess) PID() int { return m.pid }

func (m *ManagedProcess) KillAndVerify() error {
	if m.pid > 0 {
		return syscall.Kill(-m.pid, syscall.SIGKILL)
	}
	return nil
}

func (m *ManagedProcess) Wait() (int, error) {
	m.waitOnce.Do(func() {
		err := m.cmd.Wait()
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				m.exitCode = ee.ExitCode()
			} else {
				m.exitCode = -1
				m.waitErr = err
			}
		}
	})
	return m.exitCode, m.waitErr
}

func escapeCommandLine(args ...string) string {
	return strings.Join(args, " ")
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return syscall.Kill(pid, 0) == nil
}
