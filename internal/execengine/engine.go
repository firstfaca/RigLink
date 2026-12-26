package execengine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"riglink/internal/config"
	"riglink/internal/logclean"
	"riglink/internal/protocol"
	"riglink/internal/sysinfo"
)

const (
	defaultExecTimeoutS = 30
	maxExecTimeoutS     = 120
	maxSyncCaptureBytes = 2 * 1024 * 1024 // 2 MB raw safety cap
)

// CommandSpec describes a fully resolved shell invocation ready for StartManaged.
type CommandSpec struct {
	AppPath     string
	CommandLine string
	Args        []string // used on non-Windows
	Dir         string
	Env         []string
	Shell       string
}

type blockedRule struct {
	pattern string
	re      *regexp.Regexp
}

// Engine handles stateless short commands (exec_cmd) and builds standardized
// UTF-8, unbuffered shell specs for both sync execution and async jobs.
type Engine struct {
	cfg     config.ServerConfig
	baseDir string
	blocked []blockedRule
}

// NewEngine initializes the execution engine and compiles blocked_command_patterns.
func NewEngine(cfg config.ServerConfig, baseDir string) (*Engine, error) {
	rules := make([]blockedRule, 0, len(cfg.BlockedCommandPatterns))
	for _, pat := range cfg.BlockedCommandPatterns {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("invalid blocked_command_patterns regex %q: %w", pat, err)
		}
		rules = append(rules, blockedRule{pattern: pat, re: re})
	}
	return &Engine{
		cfg:     cfg,
		baseDir: baseDir,
		blocked: rules,
	}, nil
}

// CheckCommand enforces enable_shell and blocked_command_patterns.
func (e *Engine) CheckCommand(command string) error {
	if !e.cfg.EnableShell {
		return errors.New("shell execution is disabled in config.json (enable_shell=false)")
	}
	if strings.TrimSpace(command) == "" {
		return errors.New("command must not be empty")
	}
	for _, rule := range e.blocked {
		if rule.re.MatchString(command) {
			return fmt.Errorf("command blocked by safety policy (matched pattern %q); modify blocked_command_patterns in config.json if intentional", rule.pattern)
		}
	}
	return nil
}

// BuildSpec prepares a CommandSpec with Windows UTF-8 configuration,
// PYTHONUTF8/PYTHONIOENCODING/PYTHONUNBUFFERED injection, optional conda_env
// PATH/CONDA_PREFIX activation, and clean shell args.
func (e *Engine) BuildSpec(command, cwd, shellName, condaEnv string) (CommandSpec, error) {
	return e.BuildSpecWithEnv(command, cwd, shellName, condaEnv, nil)
}

// BuildSpecWithEnv behaves like BuildSpec and merges any extra key=value
// environment variables (such as CUDA_VISIBLE_DEVICES for per-GPU job isolation).
func (e *Engine) BuildSpecWithEnv(command, cwd, shellName, condaEnv string, extraEnv map[string]string) (CommandSpec, error) {
	if err := e.CheckCommand(command); err != nil {
		return CommandSpec{}, err
	}

	sh := strings.ToLower(strings.TrimSpace(shellName))
	if sh == "" {
		sh = strings.ToLower(strings.TrimSpace(e.cfg.DefaultShell))
	}
	if sh == "" {
		sh = "powershell"
	}
	if sh != "powershell" && sh != "cmd" {
		return CommandSpec{}, fmt.Errorf("unsupported shell %q (must be powershell or cmd)", sh)
	}

	resolvedCwd, err := e.resolveCwd(cwd)
	if err != nil {
		return CommandSpec{}, err
	}

	envList := injectUTF8PythonEnv(os.Environ())
	if strings.TrimSpace(condaEnv) != "" {
		envDir, err := sysinfo.ResolveCondaEnvDir(condaEnv)
		if err != nil {
			return CommandSpec{}, fmt.Errorf("conda_env %q not found on host (call host_info to see discovered environments)", condaEnv)
		}
		envList = applyCondaEnv(envList, strings.TrimSpace(condaEnv), envDir)
	}
	if len(extraEnv) > 0 {
		envList = mergeEnvOverrides(envList, extraEnv)
	}

	spec := CommandSpec{
		Dir:   resolvedCwd,
		Env:   envList,
		Shell: sh,
	}

	if runtime.GOOS == "windows" {
		switch sh {
		case "powershell":
			psBin, err := exec.LookPath("powershell.exe")
			if err != nil {
				if p, err2 := exec.LookPath("pwsh.exe"); err2 == nil {
					psBin = p
				} else {
					psBin = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
				}
			}
			utf8Script := "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; " +
				"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; " +
				"$OutputEncoding = [System.Text.Encoding]::UTF8; " +
				"$global:LASTEXITCODE = 0\n" +
				strings.TrimRight(command, "\r\n") + "\n" +
				"$__rl_ok = $?\n" +
				"if (-not $__rl_ok) { if ($LASTEXITCODE -is [int] -and $LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; exit 1 }\n" +
				"exit 0"
			spec.AppPath = psBin
			spec.CommandLine = escapeCommandLine(
				psBin,
				"-NoProfile",
				"-NonInteractive",
				"-ExecutionPolicy", "Bypass",
				"-Command", utf8Script,
			)
		case "cmd":
			cmdBin, err := exec.LookPath("cmd.exe")
			if err != nil {
				cmdBin = `C:\Windows\System32\cmd.exe`
			}
			spec.AppPath = cmdBin
			// cmd.exe caches GetConsoleOutputCP() at process startup, so running
			// `chcp 65001 & <cmd>` in a single cmd.exe still emits the system OEM
			// codepage (turning CJK into `??` on en-US Windows CP437). Switching
			// the headless console to 65001 first and invoking a nested cmd.exe
			// guarantees genuine UTF-8 output on all Windows locales while keeping
			// quotes, operators, %ENV% vars, and exit codes intact.
			spec.CommandLine = `cmd.exe /D /C chcp 65001>nul & cmd.exe /D /S /C ^"` + escapeOuterCmd(strings.TrimRight(command, "\r\n")) + `^"`
		}
	} else {
		shBin, err := exec.LookPath("sh")
		if err != nil {
			shBin = "/bin/sh"
		}
		spec.AppPath = shBin
		spec.Args = []string{"-c", command}
	}

	return spec, nil
}

// ExecSync executes a short stateless command with timeout, zero-race Windows
// Job Object containment, UTF-8/GBK decoding, and head+tail log cleaning.
func (e *Engine) ExecSync(ctx context.Context, req protocol.ExecCmdRequest) (protocol.ExecCmdResponse, error) {
	timeoutS := req.TimeoutS
	if timeoutS <= 0 {
		timeoutS = defaultExecTimeoutS
	}
	if timeoutS > maxExecTimeoutS {
		timeoutS = maxExecTimeoutS
	}

	execCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutS)*time.Second)
	defer cancel()

	spec, err := e.BuildSpec(req.Command, req.Cwd, req.Shell, req.CondaEnv)
	if err != nil {
		return protocol.ExecCmdResponse{}, err
	}

	buf := &cappedBuffer{max: maxSyncCaptureBytes}

	start := time.Now()
	proc, err := StartManaged(spec, buf)
	if err != nil {
		return protocol.ExecCmdResponse{}, fmt.Errorf("start %s command: %w", spec.Shell, err)
	}

	type waitResult struct {
		exitCode int
		err      error
	}
	waitDone := make(chan waitResult, 1)
	go func() {
		code, wErr := proc.Wait()
		waitDone <- waitResult{exitCode: code, err: wErr}
	}()

	var res waitResult
	timedOut := false
	select {
	case res = <-waitDone:
	case <-execCtx.Done():
		timedOut = errors.Is(execCtx.Err(), context.DeadlineExceeded)
		_ = proc.KillAndVerify()
		res = <-waitDone
	}
	durationMS := time.Since(start).Milliseconds()

	exitCode := res.exitCode
	if timedOut && exitCode == 0 {
		exitCode = -1
	}

	rawOut := DecodeConsoleOutput(buf.Bytes())
	cleaned := logclean.Clean(rawOut, 0, e.cfg.LogTailMaxChars)
	truncated := cleaned.Truncated || buf.Truncated()
	outText := cleaned.Text
	if timedOut {
		if outText != "" && !strings.HasSuffix(outText, "\n") {
			outText += "\n"
		}
		outText += fmt.Sprintf("[riglink: command timed out after %ds; entire process tree terminated]", timeoutS)
	}

	return protocol.ExecCmdResponse{
		ExitCode:   exitCode,
		TimedOut:   timedOut,
		DurationMS: durationMS,
		Output:     outText,
		Truncated:  truncated,
		Shell:      spec.Shell,
		Cwd:        spec.Dir,
	}, nil
}

func (e *Engine) resolveCwd(cwd string) (string, error) {
	cwd = strings.TrimSpace(cwd)
	if cwd != "" {
		abs, err := filepath.Abs(cwd)
		if err != nil {
			return "", fmt.Errorf("invalid cwd %q: %w", cwd, err)
		}
		info, err := os.Stat(abs)
		if err != nil {
			return "", fmt.Errorf("cwd does not exist: %s", abs)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("cwd is not a directory: %s", abs)
		}
		return abs, nil
	}
	if e.cfg.AccessMode == config.AccessModeScoped {
		for _, root := range e.cfg.AllowedRoots {
			if info, err := os.Stat(root); err == nil && info.IsDir() {
				return root, nil
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if info, statErr := os.Stat(home); statErr == nil && info.IsDir() {
			return home, nil
		}
	}
	if e.baseDir != "" {
		return e.baseDir, nil
	}
	return ".", nil
}

func escapeOuterCmd(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '^', '&', '|', '<', '>', '(', ')', '"', '%':
			b.WriteByte('^')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func injectUTF8PythonEnv(base []string) []string {
	overrides := map[string]string{
		"PYTHONUTF8":       "1",
		"PYTHONIOENCODING": "utf-8",
		"PYTHONUNBUFFERED": "1",
	}
	out := make([]string, 0, len(base)+len(overrides))
	seen := make(map[string]bool, len(overrides))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok {
			upper := strings.ToUpper(k)
			if v, exists := overrides[upper]; exists {
				out = append(out, upper+"="+v)
				seen[upper] = true
				continue
			}
		}
		out = append(out, kv)
	}
	for k, v := range overrides {
		if !seen[k] {
			out = append(out, k+"="+v)
		}
	}
	return out
}

// applyCondaEnv prepends Conda/venv binary & Windows DLL directories to PATH and sets
// CONDA_PREFIX / CONDA_DEFAULT_ENV without requiring fragile interactive `conda activate`.
func applyCondaEnv(base []string, envName, envDir string) []string {
	var prepend []string
	if runtime.GOOS == "windows" {
		prepend = []string{
			envDir,
			filepath.Join(envDir, "Library", "mingw-w64", "bin"),
			filepath.Join(envDir, "Library", "usr", "bin"),
			filepath.Join(envDir, "Library", "bin"),
			filepath.Join(envDir, "Scripts"),
			filepath.Join(envDir, "bin"),
		}
	} else {
		prepend = []string{filepath.Join(envDir, "bin")}
	}
	prefixPath := strings.Join(prepend, string(os.PathListSeparator))

	cleanName := strings.TrimPrefix(envName, "conda:")
	overrides := map[string]string{
		"CONDA_PREFIX":      envDir,
		"CONDA_DEFAULT_ENV": cleanName,
	}

	out := make([]string, 0, len(base)+3)
	pathUpdated := false
	seen := map[string]bool{}
	for _, kv := range base {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			out = append(out, kv)
			continue
		}
		upper := strings.ToUpper(k)
		if upper == "PATH" {
			out = append(out, k+"="+prefixPath+string(os.PathListSeparator)+v)
			pathUpdated = true
			continue
		}
		if ov, exists := overrides[upper]; exists {
			out = append(out, upper+"="+ov)
			seen[upper] = true
			continue
		}
		out = append(out, kv)
	}
	if !pathUpdated {
		out = append(out, "PATH="+prefixPath)
	}
	for k, v := range overrides {
		if !seen[k] {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func mergeEnvOverrides(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	seen := make(map[string]bool, len(overrides))
	upperOverrides := make(map[string]struct{ k, v string }, len(overrides))
	for k, v := range overrides {
		if strings.TrimSpace(k) == "" {
			continue
		}
		upperOverrides[strings.ToUpper(k)] = struct{ k, v string }{k: k, v: v}
	}
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			out = append(out, kv)
			continue
		}
		uk := strings.ToUpper(k)
		if ov, exists := upperOverrides[uk]; exists {
			out = append(out, ov.k+"="+ov.v)
			seen[uk] = true
			continue
		}
		out = append(out, kv)
	}
	for uk, ov := range upperOverrides {
		if !seen[uk] {
			out = append(out, ov.k+"="+ov.v)
		}
	}
	return out
}

// cappedBuffer preserves both a head prefix (25%) and a sliding tail window (75%)
// when raw sync command output exceeds max bytes, so head+tail truncation still
// retains opening context even on huge outputs.
type cappedBuffer struct {
	mu        sync.Mutex
	head      bytes.Buffer
	tail      bytes.Buffer
	max       int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	origLen := len(p)

	headCap := c.max / 4
	tailCap := c.max - headCap

	if !c.truncated {
		if c.head.Len()+c.tail.Len()+len(p) <= c.max {
			if c.head.Len() < headCap {
				rem := headCap - c.head.Len()
				if len(p) <= rem {
					c.head.Write(p)
					return origLen, nil
				}
				c.head.Write(p[:rem])
				p = p[rem:]
			}
			c.tail.Write(p)
			return origLen, nil
		}
		c.truncated = true
		// Ensure head is topped up before switching tail into sliding window mode.
		if c.head.Len() < headCap {
			rem := headCap - c.head.Len()
			if len(p) <= rem {
				c.head.Write(p)
				return origLen, nil
			}
			c.head.Write(p[:rem])
			p = p[rem:]
		}
	}

	if len(p) >= tailCap {
		c.tail.Reset()
		c.tail.Write(p[len(p)-tailCap:])
		return origLen, nil
	}
	if c.tail.Len()+len(p) > tailCap {
		excess := c.tail.Len() + len(p) - tailCap
		existing := c.tail.Bytes()
		if excess < len(existing) {
			trimmed := append([]byte(nil), existing[excess:]...)
			c.tail.Reset()
			c.tail.Write(trimmed)
		} else {
			c.tail.Reset()
		}
	}
	c.tail.Write(p)
	return origLen, nil
}

func (c *cappedBuffer) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]byte, 0, c.head.Len()+c.tail.Len()+64)
	out = append(out, c.head.Bytes()...)
	if c.truncated {
		out = append(out, []byte("\n...[raw capture buffer exceeded 2MB cap]...\n")...)
	}
	out = append(out, c.tail.Bytes()...)
	return out
}

func (c *cappedBuffer) Truncated() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.truncated
}
