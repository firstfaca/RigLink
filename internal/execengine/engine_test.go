package execengine

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"riglink/internal/config"
	"riglink/internal/protocol"
)

func TestBlockedCommandsUTF8AndZeroRaceJobObjectCleanup(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultServerConfig()
	cfg.AllowedRoots = []string{dir}

	eng, err := NewEngine(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Catastrophic command must be blocked
	if _, err := eng.ExecSync(context.Background(), protocol.ExecCmdRequest{
		Command: "format C: /fs:NTFS",
		Cwd:     dir,
	}); err == nil || !strings.Contains(err.Error(), "blocked by safety policy") {
		t.Fatalf("expected format command to be blocked, got: %v", err)
	}

	if runtime.GOOS != "windows" {
		return
	}

	// 2. UTF-8 Chinese output through PowerShell and cmd on Windows
	resPS, err := eng.ExecSync(context.Background(), protocol.ExecCmdRequest{
		Command:  `Write-Output "你好RigLink-PS"`,
		Cwd:      dir,
		Shell:    "powershell",
		TimeoutS: 15,
	})
	if err != nil || resPS.ExitCode != 0 || !strings.Contains(resPS.Output, "你好RigLink-PS") {
		t.Fatalf("PowerShell UTF-8 exec failed: resp=%+v err=%v", resPS, err)
	}

	resCMD, err := eng.ExecSync(context.Background(), protocol.ExecCmdRequest{
		Command:  `echo 你好RigLink-CMD`,
		Cwd:      dir,
		Shell:    "cmd",
		TimeoutS: 15,
	})
	if err != nil || resCMD.ExitCode != 0 || !strings.Contains(resCMD.Output, "你好RigLink-CMD") {
		t.Fatalf("cmd UTF-8 exec failed: resp=%+v err=%v", resCMD, err)
	}

	// Verify cmd.exe emits genuine UTF-8 bytes directly (not OEM/GBK fallback),
	// so non-CJK Windows locales (e.g. en-US CP437 CI runners) never emit "??".
	specUTF8, err := eng.BuildSpec(`echo 你好RigLink-CMD`, dir, "cmd", "")
	if err != nil {
		t.Fatalf("BuildSpec cmd failed: %v", err)
	}
	var rawCMD bytes.Buffer
	procUTF8, err := StartManaged(specUTF8, &rawCMD)
	if err != nil {
		t.Fatalf("StartManaged cmd failed: %v", err)
	}
	codeUTF8, err := procUTF8.Wait()
	if err != nil || codeUTF8 != 0 || !utf8.Valid(rawCMD.Bytes()) || !strings.Contains(rawCMD.String(), "你好RigLink-CMD") {
		t.Fatalf("cmd raw bytes must be valid UTF-8: code=%d err=%v validUTF8=%v hex=%x", codeUTF8, err, utf8.Valid(rawCMD.Bytes()), rawCMD.Bytes())
	}

	// Verify nested cmd.exe preserves quotes, operators, %ENV%, and non-zero exit codes.
	resCMDEdge, err := eng.ExecSync(context.Background(), protocol.ExecCmdRequest{
		Command:  `echo "a & b" && echo %OS% | findstr Windows & exit /b 7`,
		Cwd:      dir,
		Shell:    "cmd",
		TimeoutS: 15,
	})
	if err != nil || resCMDEdge.ExitCode != 7 || !strings.Contains(resCMDEdge.Output, `"a & b"`) || !strings.Contains(resCMDEdge.Output, "Windows") {
		t.Fatalf("cmd quoting/operator/exit-code check failed: resp=%+v err=%v", resCMDEdge, err)
	}

	// 3. Zero-race CREATE_SUSPENDED Job Object must reap BOTH parent shell AND spawned grandchild process!
	resTO, err := eng.ExecSync(context.Background(), protocol.ExecCmdRequest{
		Command:  `$c = Start-Process powershell.exe -ArgumentList '-NoProfile','-Command','Start-Sleep -Seconds 60' -PassThru -WindowStyle Hidden; Write-Output ("CHILD_PID=" + $c.Id); Start-Sleep -Seconds 30`,
		Cwd:      dir,
		Shell:    "powershell",
		TimeoutS: 3,
	})
	if err != nil {
		t.Fatalf("timeout exec returned error instead of TimedOut response: %v", err)
	}
	if !resTO.TimedOut {
		t.Fatalf("expected TimedOut=true, got %+v", resTO)
	}

	m := regexp.MustCompile(`CHILD_PID=(\d+)`).FindStringSubmatch(resTO.Output)
	if len(m) == 2 {
		childPID, _ := strconv.Atoi(m[1])
		time.Sleep(250 * time.Millisecond)
		if isProcessAlive(childPID) {
			t.Fatalf("grandchild process pid=%d survived Job Object termination!", childPID)
		}
	}

	// 4. conda_env injects CONDA_PREFIX, CONDA_DEFAULT_ENV, and prepends env path to PATH
	fakeEnvDir := t.TempDir()
	resConda, err := eng.ExecSync(context.Background(), protocol.ExecCmdRequest{
		Command:  `Write-Output ("PREFIX=" + $env:CONDA_PREFIX + "|PATH0=" + ($env:PATH -split ';')[0])`,
		Cwd:      dir,
		Shell:    "powershell",
		CondaEnv: fakeEnvDir,
		TimeoutS: 15,
	})
	if err != nil || resConda.ExitCode != 0 || !strings.Contains(resConda.Output, "PREFIX="+fakeEnvDir) || !strings.Contains(resConda.Output, "PATH0="+fakeEnvDir) {
		t.Fatalf("conda_env activation mismatch: resp=%+v err=%v", resConda, err)
	}

	// 5. PowerShell preserves exact native exit codes, stderr+exit0, trailing comments, and cmdlet failures.
	resPSExit5, err := eng.ExecSync(context.Background(), protocol.ExecCmdRequest{
		Command:  `cmd.exe /c exit 5`,
		Cwd:      dir,
		Shell:    "powershell",
		TimeoutS: 15,
	})
	if err != nil || resPSExit5.ExitCode != 5 {
		t.Fatalf("expected PowerShell exact native exit_code=5, got resp=%+v err=%v", resPSExit5, err)
	}

	resPSSterrOK, err := eng.ExecSync(context.Background(), protocol.ExecCmdRequest{
		Command:  `cmd.exe /c "echo warn 1>&2 & exit 0" # trailing comment`,
		Cwd:      dir,
		Shell:    "powershell",
		TimeoutS: 15,
	})
	if err != nil || resPSSterrOK.ExitCode != 0 || !strings.Contains(resPSSterrOK.Output, "warn") {
		t.Fatalf("expected PowerShell stderr+exit0+comment to exit 0, got resp=%+v err=%v", resPSSterrOK, err)
	}

	resPSCmdletFail, err := eng.ExecSync(context.Background(), protocol.ExecCmdRequest{
		Command:  `Get-Item C:\riglink_definitely_nonexistent_98765 -ErrorAction SilentlyContinue`,
		Cwd:      dir,
		Shell:    "powershell",
		TimeoutS: 15,
	})
	if err != nil || resPSCmdletFail.ExitCode != 1 {
		t.Fatalf("expected failed PowerShell cmdlet to exit 1, got resp=%+v err=%v", resPSCmdletFail, err)
	}

	// 6. full_host mode defaults cwd to user_home instead of RigLink's install baseDir.
	fullCfg := config.DefaultServerConfig()
	fullCfg.AccessMode = config.AccessModeFullHost
	fullEng, err := NewEngine(fullCfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	specFull, err := fullEng.BuildSpec(`Write-Output ok`, "", "powershell", "")
	if err != nil {
		t.Fatal(err)
	}
	if home, hErr := os.UserHomeDir(); hErr == nil && home != "" {
		if !strings.EqualFold(filepath.Clean(specFull.Dir), filepath.Clean(home)) {
			t.Fatalf("expected full_host default cwd=%q, got %q", home, specFull.Dir)
		}
	}
}
