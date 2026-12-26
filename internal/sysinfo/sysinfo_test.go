package sysinfo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"riglink/internal/config"
	"riglink/internal/protocol"
)

func TestNvidiaSMIProberFailureBackoffAndRecovery(t *testing.T) {
	now := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)
	calls := 0
	shouldFail := true

	p := NewNvidiaSMIProber()
	p.Timeout = 2 * time.Second
	p.BaseBackoff = 10 * time.Second
	p.MaxBackoff = 40 * time.Second
	p.nowFn = func() time.Time { return now }
	p.queryFn = func(ctx context.Context) (string, string, error) {
		calls++
		if shouldFail {
			return "", "", errors.New("driver hang timeout")
		}
		return "NVIDIA GeForce RTX 4070 Ti, 1200, 11082, 12282, 15\n",
			"1234, python.exe, 1100\n9999, explorer.exe, [N/A]\n8888, QQ.exe, 0\n", nil
	}

	// 1. First failure triggers 10s backoff cache
	st1 := p.ProbeGPU(context.Background())
	if st1.Available || calls != 1 {
		t.Fatalf("expected initial failure with calls=1, got available=%v calls=%d", st1.Available, calls)
	}

	// 2. Subsequent call within 10s hits cache without invoking nvidia-smi again
	now = now.Add(5 * time.Second)
	st2 := p.ProbeGPU(context.Background())
	if st2.Available || calls != 1 {
		t.Fatalf("expected cached backoff hit (calls still 1), got available=%v calls=%d", st2.Available, calls)
	}

	// 3. After 10s expires, second failure doubles backoff to 20s
	now = now.Add(6 * time.Second)
	_ = p.ProbeGPU(context.Background())
	if calls != 2 {
		t.Fatalf("expected second probe after 10s backoff, got calls=%d", calls)
	}
	now = now.Add(15 * time.Second) // still inside 20s backoff!
	_ = p.ProbeGPU(context.Background())
	if calls != 2 {
		t.Fatalf("expected 20s exponential backoff cache hit, got calls=%d", calls)
	}

	// 4. After 20s expires and driver recovers, probe succeeds and resets backoff
	shouldFail = false
	now = now.Add(6 * time.Second)
	stOK := p.ProbeGPU(context.Background())
	if !stOK.Available || calls != 3 || len(stOK.GPUs) != 1 || stOK.GPUs[0].MemoryFreeMB != 11082 {
		t.Fatalf("expected recovery probe success, got %+v (calls=%d)", stOK, calls)
	}
	if len(stOK.GPUs[0].Processes) != 1 || stOK.GPUs[0].Processes[0].ProcessName != "python.exe" || stOK.GPUs[0].DesktopProcessCount != 2 {
		t.Fatalf("expected 0MB WDDM desktop procs filtered into DesktopProcessCount=2, got procs=%+v desktop=%d",
			stOK.GPUs[0].Processes, stOK.GPUs[0].DesktopProcessCount)
	}
}

func TestDetectCondaPythonVersionAndHostPaths(t *testing.T) {
	envDir := t.TempDir()
	metaDir := filepath.Join(envDir, "conda-meta")
	if err := os.MkdirAll(metaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Non-interpreter packages with python prefixes must be ignored.
	_ = os.WriteFile(filepath.Join(metaDir, "python-dateutil-2.9.0-pyhd8ed1ab_0.json"), []byte("{}"), 0o644)
	_ = os.WriteFile(filepath.Join(metaDir, "python_abi-3.10-4_cp310.json"), []byte("{}"), 0o644)
	_ = os.WriteFile(filepath.Join(metaDir, "python-3.10.14-he1021f5_0.json"), []byte("{}"), 0o644)

	if got := detectCondaPythonVersion(envDir); got != "Python 3.10.14" {
		t.Fatalf("expected 'Python 3.10.14', got %q", got)
	}

	c := NewCollector(config.DefaultServerConfig())
	c.SetBaseDir(envDir)
	c.SetGPUProber(stubGPUProber{})
	info := c.HostInfo(context.Background(), false, protocol.JobSummary{})
	if info.BaseDir != filepath.Clean(envDir) {
		t.Fatalf("expected base_dir=%q, got %q", envDir, info.BaseDir)
	}
	if info.UserHome == "" {
		t.Fatal("expected user_home populated in host_info")
	}
	if info.Version == "" {
		t.Fatal("expected host_info version to be populated")
	}
}

type stubGPUProber struct{}

func (stubGPUProber) ProbeGPU(context.Context) protocol.GPUStatus {
	return protocol.GPUStatus{Available: false, Note: "stub"}
}

func TestMultiGPUUUIDProcessMappingAndCPUPercent(t *testing.T) {
	p := NewNvidiaSMIProber()
	p.queryFn = func(ctx context.Context) (string, string, error) {
		gpuCSV := "0, GPU-aaaa-0000, NVIDIA GeForce RTX 4070 Ti, 2800, 9482, 12282, 30\n" +
			"1, GPU-bbbb-1111, NVIDIA GeForce RTX 3090, 9600, 14976, 24576, 72\n"
		appsCSV := "GPU-aaaa-0000, 1001, C:\\Python\\python.exe, 2400\n" +
			"GPU-aaaa-0000, 1002, C:\\Windows\\dwm.exe, 0\n" +
			"GPU-aaaa-0000, 1003, [Insufficient Permissions], [N/A]\n" +
			"GPU-bbbb-1111, 2001, C:\\miniconda3\\python.exe, [N/A]\n" +
			"GPU-bbbb-1111, 2002, C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\msedgewebview2.exe, [N/A]\n"
		return gpuCSV, appsCSV, nil
	}

	st := p.ProbeGPU(context.Background())
	if !st.Available || len(st.GPUs) != 2 {
		t.Fatalf("expected 2 GPUs, got %+v", st)
	}
	g0, g1 := st.GPUs[0], st.GPUs[1]
	if g0.Index != 0 || g0.UUID != "GPU-aaaa-0000" || len(g0.Processes) != 1 || g0.Processes[0].PID != 1001 || g0.DesktopProcessCount != 2 {
		t.Fatalf("unexpected GPU 0 attribution: %+v", g0)
	}
	// Under Windows WDDM, python.exe with [N/A] VRAM must remain visible in Processes
	// while browser/desktop noise (msedgewebview2.exe) folds into DesktopProcessCount.
	if g1.Index != 1 || g1.UUID != "GPU-bbbb-1111" || len(g1.Processes) != 1 || g1.Processes[0].PID != 2001 || g1.Processes[0].ProcessName != "python.exe" || g1.DesktopProcessCount != 1 {
		t.Fatalf("unexpected GPU 1 WDDM attribution: %+v", g1)
	}

	pct := readCPUPercent()
	if pct < 0 || pct > 100 {
		t.Fatalf("readCPUPercent out of range: %v", pct)
	}
}
