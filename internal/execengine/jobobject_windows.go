//go:build windows

package execengine

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32                    = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW        = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject = kernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObj   = kernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject      = kernel32.NewProc("TerminateJobObject")
	procOpenProcess             = kernel32.NewProc("OpenProcess")
	procGetExitCodeProcess      = kernel32.NewProc("GetExitCodeProcess")
	procResumeThread            = kernel32.NewProc("ResumeThread")
)

const (
	jobObjectExtendedLimitInfoClass = 9
	jobObjectLimitKillOnJobClose    = 0x00002000

	processTerminate               = 0x0001
	processSetQuota                = 0x0100
	processQueryLimitedInformation = 0x1000

	createSuspended          = 0x00000004
	createNewProcessGroup    = 0x00000200
	createUnicodeEnvironment = 0x00000400
	createNoWindow           = 0x08000000
	stillActiveExitCode      = 259
)

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type jobObjectExtendedLimitInformation struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// ProcessTree binds a started command and all of its descendants to a Windows
// Job Object configured with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
type ProcessTree struct {
	mu       sync.Mutex
	job      syscall.Handle
	pid      int
	assigned bool
	closed   bool
}

// NewProcessTree creates a Windows Job Object with KILL_ON_JOB_CLOSE enabled.
func NewProcessTree() (*ProcessTree, error) {
	h, _, err := procCreateJobObjectW.Call(0, 0)
	if h == 0 {
		return nil, fmt.Errorf("CreateJobObjectW failed: %w", err)
	}
	job := syscall.Handle(h)

	var info jobObjectExtendedLimitInformation
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose

	r, _, err := procSetInformationJobObject.Call(
		uintptr(job),
		uintptr(jobObjectExtendedLimitInfoClass),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r == 0 {
		_ = syscall.CloseHandle(job)
		return nil, fmt.Errorf("SetInformationJobObject failed: %w", err)
	}

	return &ProcessTree{job: job}, nil
}

// AssignHandle binds an already-opened process handle (typically returned by
// CreateProcess with CREATE_SUSPENDED) to the Job Object BEFORE ResumeThread,
// eliminating the race window where a fast child could escape the Job Object.
func (t *ProcessTree) AssignHandle(hProc syscall.Handle, pid int) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pid = pid
	if t.closed || t.job == 0 {
		return fmt.Errorf("job object already closed")
	}
	r, _, err := procAssignProcessToJobObj.Call(uintptr(t.job), uintptr(hProc))
	if r == 0 {
		return fmt.Errorf("AssignProcessToJobObject(pid=%d) failed: %w", pid, err)
	}
	t.assigned = true
	return nil
}

// KillAndVerify terminates the entire Job Object process tree, closes the handle,
// verifies root process exit, and falls back to taskkill /T /F /PID if needed.
func (t *ProcessTree) KillAndVerify() error {
	t.mu.Lock()
	job := t.job
	pid := t.pid
	assigned := t.assigned
	alreadyClosed := t.closed
	t.job = 0
	t.closed = true
	t.mu.Unlock()

	var firstErr error
	if !alreadyClosed && job != 0 {
		if assigned {
			r, _, err := procTerminateJobObject.Call(uintptr(job), 1)
			if r == 0 {
				firstErr = fmt.Errorf("TerminateJobObject: %w", err)
			}
		}
		_ = syscall.CloseHandle(job)
	}

	// Post-kill verification + taskkill /T /F fallback.
	if pid > 0 {
		if !assigned || isProcessAlive(pid) {
			time.Sleep(100 * time.Millisecond)
			if !assigned || isProcessAlive(pid) {
				tk := exec.Command("taskkill.exe", "/T", "/F", "/PID", strconv.Itoa(pid))
				tk.SysProcAttr = &syscall.SysProcAttr{
					HideWindow:    true,
					CreationFlags: createNoWindow,
				}
				_ = tk.Run()
				time.Sleep(150 * time.Millisecond)
			}
		}
		if isProcessAlive(pid) && firstErr == nil {
			firstErr = fmt.Errorf("process %d still reported active after job termination and taskkill", pid)
		}
	}
	return firstErr
}

// Close releases the Job Object handle (also reaping any remaining orphan children).
func (t *ProcessTree) Close() {
	t.mu.Lock()
	job := t.job
	t.job = 0
	t.closed = true
	t.mu.Unlock()
	if job != 0 {
		_ = syscall.CloseHandle(job)
	}
}

// ManagedProcess represents a running child process bound zero-race to a Windows Job Object.
type ManagedProcess struct {
	pid        int
	procHandle syscall.Handle
	tree       *ProcessTree
	copyDone   chan struct{}

	waitOnce sync.Once
	exitCode int
	waitErr  error
}

// StartManaged creates the target process with CREATE_SUSPENDED, binds it to a
// Windows Job Object (KILL_ON_JOB_CLOSE) before any user-mode instruction runs,
// and only then resumes its main thread via ResumeThread.
func StartManaged(spec CommandSpec, combinedOut io.Writer) (*ManagedProcess, error) {
	tree, err := NewProcessTree()
	if err != nil {
		return nil, err
	}

	// Create pipe for combined stdout + stderr.
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		tree.Close()
		return nil, fmt.Errorf("create output pipe: %w", err)
	}

	curProc, err := syscall.GetCurrentProcess()
	if err != nil {
		_ = rPipe.Close()
		_ = wPipe.Close()
		tree.Close()
		return nil, err
	}

	var childOutHandle syscall.Handle
	if err := syscall.DuplicateHandle(
		curProc,
		syscall.Handle(wPipe.Fd()),
		curProc,
		&childOutHandle,
		0,
		true, // inheritable by child
		syscall.DUPLICATE_SAME_ACCESS,
	); err != nil {
		_ = rPipe.Close()
		_ = wPipe.Close()
		tree.Close()
		return nil, fmt.Errorf("duplicate stdout handle: %w", err)
	}
	// Parent no longer needs the original non-inheritable write end.
	_ = wPipe.Close()

	// Bind child stdin to NUL so interactive prompts never hang forever.
	nulFile, err := os.OpenFile("NUL", os.O_RDONLY, 0)
	var childInHandle syscall.Handle
	if err == nil {
		_ = syscall.DuplicateHandle(
			curProc,
			syscall.Handle(nulFile.Fd()),
			curProc,
			&childInHandle,
			0,
			true,
			syscall.DUPLICATE_SAME_ACCESS,
		)
		_ = nulFile.Close()
	}

	cleanupChildHandles := func() {
		if childOutHandle != 0 {
			_ = syscall.CloseHandle(childOutHandle)
			childOutHandle = 0
		}
		if childInHandle != 0 {
			_ = syscall.CloseHandle(childInHandle)
			childInHandle = 0
		}
	}

	var appPtr *uint16
	if spec.AppPath != "" {
		appPtr, err = syscall.UTF16PtrFromString(spec.AppPath)
		if err != nil {
			cleanupChildHandles()
			_ = rPipe.Close()
			tree.Close()
			return nil, err
		}
	}
	cmdLinePtr, err := syscall.UTF16PtrFromString(spec.CommandLine)
	if err != nil {
		cleanupChildHandles()
		_ = rPipe.Close()
		tree.Close()
		return nil, err
	}
	var dirPtr *uint16
	if spec.Dir != "" {
		dirPtr, err = syscall.UTF16PtrFromString(spec.Dir)
		if err != nil {
			cleanupChildHandles()
			_ = rPipe.Close()
			tree.Close()
			return nil, err
		}
	}
	envBlock := createUTF16EnvBlock(spec.Env)
	var envPtr *uint16
	if len(envBlock) > 0 {
		envPtr = &envBlock[0]
	}

	var si syscall.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = syscall.STARTF_USESTDHANDLES | syscall.STARTF_USESHOWWINDOW
	si.ShowWindow = syscall.SW_HIDE
	si.StdInput = childInHandle
	si.StdOutput = childOutHandle
	si.StdErr = childOutHandle

	var pi syscall.ProcessInformation
	flags := uint32(createSuspended | createNewProcessGroup | createNoWindow | createUnicodeEnvironment)
	err = syscall.CreateProcess(
		appPtr,
		cmdLinePtr,
		nil,
		nil,
		true, // inherit handles
		flags,
		envPtr,
		dirPtr,
		&si,
		&pi,
	)
	// Always close parent's copy of child's inherited handles right after CreateProcess.
	cleanupChildHandles()
	if err != nil {
		_ = rPipe.Close()
		tree.Close()
		return nil, fmt.Errorf("CreateProcess(%s): %w", spec.AppPath, err)
	}

	// Zero-race step: assign suspended process to Job Object BEFORE ResumeThread!
	assignErr := tree.AssignHandle(pi.Process, int(pi.ProcessId))
	if assignErr != nil {
		// On modern Windows (8+/10/11) nested job objects are supported; if a restricted
		// host still blocks assignment, fail-safe by keeping taskkill fallback active rather
		// than silently leaking, or terminate if fatal. Here we note the fallback only when
		// OS denies nested assignment, while still recording PID for taskkill /T /F.
		tree.mu.Lock()
		tree.pid = int(pi.ProcessId)
		tree.mu.Unlock()
	}

	// Resume the primary thread now that Job Object containment is active.
	r, _, resumeErr := procResumeThread.Call(uintptr(pi.Thread))
	_ = syscall.CloseHandle(pi.Thread)
	if r == ^uintptr(0) {
		_ = syscall.TerminateProcess(pi.Process, 1)
		_ = syscall.CloseHandle(pi.Process)
		_ = rPipe.Close()
		tree.Close()
		return nil, fmt.Errorf("ResumeThread failed: %w", resumeErr)
	}

	copyDone := make(chan struct{})
	go func() {
		defer close(copyDone)
		defer rPipe.Close()
		if combinedOut != nil {
			_, _ = io.Copy(combinedOut, rPipe)
		} else {
			_, _ = io.Copy(io.Discard, rPipe)
		}
	}()

	return &ManagedProcess{
		pid:        int(pi.ProcessId),
		procHandle: pi.Process,
		tree:       tree,
		copyDone:   copyDone,
	}, nil
}

func (m *ManagedProcess) PID() int { return m.pid }

// KillAndVerify terminates the entire Windows Job Object process tree.
func (m *ManagedProcess) KillAndVerify() error {
	return m.tree.KillAndVerify()
}

// Wait blocks until the root process exits, drains captured output, and closes the Job Object.
func (m *ManagedProcess) Wait() (int, error) {
	m.waitOnce.Do(func() {
		_, waitErr := syscall.WaitForSingleObject(m.procHandle, syscall.INFINITE)
		var code uint32
		if waitErr == nil {
			if err := syscall.GetExitCodeProcess(m.procHandle, &code); err != nil {
				m.exitCode = -1
				m.waitErr = err
			} else {
				m.exitCode = int(int32(code))
			}
		} else {
			m.exitCode = -1
			m.waitErr = waitErr
		}
		_ = syscall.CloseHandle(m.procHandle)
		// Wait briefly for output pipe to drain; closing the Job Object afterwards reaps any stray grandchildren.
		select {
		case <-m.copyDone:
		case <-time.After(1500 * time.Millisecond):
			m.tree.Close()
			select {
			case <-m.copyDone:
			case <-time.After(500 * time.Millisecond):
			}
		}
		m.tree.Close()
	})
	return m.exitCode, m.waitErr
}

func escapeCommandLine(args ...string) string {
	escaped := make([]string, len(args))
	for i, a := range args {
		escaped[i] = syscall.EscapeArg(a)
	}
	return strings.Join(escaped, " ")
}

func createUTF16EnvBlock(env []string) []uint16 {
	if len(env) == 0 {
		return nil
	}
	var block []uint16
	for _, kv := range env {
		if kv == "" {
			continue
		}
		u, err := syscall.UTF16FromString(kv)
		if err != nil {
			continue
		}
		block = append(block, u...) // includes trailing NUL for this entry
	}
	block = append(block, 0) // final double-NUL terminator
	return block
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	hProc, _, _ := procOpenProcess.Call(uintptr(processQueryLimitedInformation), 0, uintptr(pid))
	if hProc == 0 {
		return false
	}
	defer syscall.CloseHandle(syscall.Handle(hProc))
	var code uint32
	r, _, _ := procGetExitCodeProcess.Call(hProc, uintptr(unsafe.Pointer(&code)))
	if r == 0 {
		return false
	}
	return code == stillActiveExitCode
}
