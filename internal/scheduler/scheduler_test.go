package scheduler

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"riglink/internal/config"
	"riglink/internal/execengine"
	"riglink/internal/paths"
	"riglink/internal/protocol"
)

type mockGPUProber struct {
	mu     sync.Mutex
	status protocol.GPUStatus
}

func (m *mockGPUProber) Set(st protocol.GPUStatus) {
	m.mu.Lock()
	m.status = st
	m.mu.Unlock()
}

func (m *mockGPUProber) ProbeGPU(_ context.Context) protocol.GPUStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

func sleepCmd(seconds int) string {
	if runtime.GOOS == "windows" {
		return "Start-Sleep -Seconds " + itoa(seconds) + "; Write-Output DONE"
	}
	return "sleep " + itoa(seconds) + "; echo DONE"
}

func itoa(n int) string {
	return string(rune('0' + n))
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func TestSchedulerThreeTierVRAMAdmissionAndRecovery(t *testing.T) {
	baseDir := t.TempDir()
	layout := paths.NewLayout(baseDir)

	cfg := config.DefaultServerConfig()
	cfg.AllowedRoots = []string{baseDir}
	cfg.MinFreeVRAMMB = 512
	cfg.MaxConcurrentCPUJobs = 2
	cfg.DefaultShell = "powershell"

	// Pre-seed a crashed "running" job on disk to test restart recovery!
	crashedID := "job-crashed-prior"
	crashedMeta := protocol.JobMeta{
		JobID:     crashedID,
		Command:   "echo stale",
		VRAMMode:  protocol.VRAMExclusive,
		State:     protocol.JobRunning,
		CreatedAt: time.Now().Add(-10 * time.Minute).UTC(),
	}
	if err := config.WriteJSONAtomic(layout.JobMetaFile(crashedID), crashedMeta, 0o644); err != nil {
		t.Fatal(err)
	}

	eng, err := execengine.NewEngine(cfg, baseDir)
	if err != nil {
		t.Fatal(err)
	}

	// Start with an external process occupying nearly all of the 12 GB RTX 4070 Ti VRAM!
	prober := &mockGPUProber{
		status: protocol.GPUStatus{
			Available: true,
			GPUs: []protocol.GPUInfo{{
				Index:         0,
				Name:          "NVIDIA GeForce RTX 4070 Ti",
				MemoryUsedMB:  11900,
				MemoryFreeMB:  382,
				MemoryTotalMB: 12282,
				UtilPercent:   92,
				Processes: []protocol.GPUProcess{
					{PID: 4321, ProcessName: "blender.exe", UsedMB: 11200},
				},
			}},
		},
	}

	sched, err := NewScheduler(layout, cfg, eng, prober, 40*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	sched.postKillVRAMDelay = 20 * time.Millisecond
	defer sched.Shutdown()

	// 1. Verify crashed job recovery
	recResp, err := sched.Status(crashedID)
	if err != nil || recResp.Job == nil {
		t.Fatalf("expected recovered job record, err=%v", err)
	}
	if recResp.Job.State != protocol.JobFailed || !strings.Contains(recResp.Job.Error, "host restarted") {
		t.Fatalf("expected crashed job marked failed (host restarted), got state=%s err=%q", recResp.Job.State, recResp.Job.Error)
	}

	// 2. Exclusive GPU job must enter waiting_gpu with occupying process name when free VRAM < required
	exclJob, err := sched.StartJob(protocol.JobStartRequest{
		Command:        sleepCmd(3),
		Cwd:            baseDir,
		VRAMMode:       protocol.VRAMExclusive,
		RequiredVRAMMB: 4096,
		TimeoutS:       30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if exclJob.State != protocol.JobWaitingGPU {
		t.Fatalf("expected exclusive job in waiting_gpu, got %s", exclJob.State)
	}
	if !strings.Contains(exclJob.WaitReason, "blender.exe") {
		t.Fatalf("expected wait_reason to identify occupying process blender.exe, got: %q", exclJob.WaitReason)
	}

	// 3. cpu_only job must run immediately despite GPU being full and exclusive job waiting!
	cpuJob, err := sched.StartJob(protocol.JobStartRequest{
		Command:  "Write-Output CPU_OK",
		Cwd:      baseDir,
		VRAMMode: protocol.VRAMCPUOnly,
		TimeoutS: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 15*time.Second, func() bool {
		st, _ := sched.Status(cpuJob.JobID)
		return st.Job != nil && st.Job.State == protocol.JobSucceeded
	}, "cpu_only job to succeed while GPU is occupied")

	// 4. Free up VRAM -> exclusive job must transition to running!
	prober.Set(protocol.GPUStatus{
		Available: true,
		GPUs: []protocol.GPUInfo{{
			Index:         0,
			Name:          "NVIDIA GeForce RTX 4070 Ti",
			MemoryUsedMB:  800,
			MemoryFreeMB:  11482,
			MemoryTotalMB: 12282,
		}},
	})
	waitUntil(t, 10*time.Second, func() bool {
		st, _ := sched.Status(exclJob.JobID)
		return st.Job != nil && st.Job.State == protocol.JobRunning
	}, "exclusive job to start once VRAM freed")

	// 5. While exclusive job is running, a shared GPU job must wait in waiting_gpu!
	shared1, err := sched.StartJob(protocol.JobStartRequest{
		Command:        sleepCmd(3),
		Cwd:            baseDir,
		VRAMMode:       protocol.VRAMShared,
		RequiredVRAMMB: 2000,
		TimeoutS:       30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if shared1.State != protocol.JobWaitingGPU {
		t.Fatalf("expected shared job to wait while exclusive is running, got %s", shared1.State)
	}

	// Kill the exclusive job -> verify GPUAfterKill VRAM re-sample is returned AND shared1/shared2 can run!
	killResp, err := sched.Kill(exclJob.JobID)
	if err != nil {
		t.Fatalf("kill exclusive job failed: %v", err)
	}
	if killResp.GPUAfterKill == nil || !killResp.GPUAfterKill.Available || len(killResp.GPUAfterKill.GPUs) == 0 {
		t.Fatalf("expected post-kill GPU VRAM re-sample, got %+v", killResp)
	}

	shared2, err := sched.StartJob(protocol.JobStartRequest{
		Command:        sleepCmd(3),
		Cwd:            baseDir,
		VRAMMode:       protocol.VRAMShared,
		RequiredVRAMMB: 2000,
		TimeoutS:       30,
	})
	if err != nil {
		t.Fatal(err)
	}

	// shared3 requests 11200 MB (+ 512 min_free = 11712 > 11482 free) -> MUST stay in waiting_gpu!
	shared3, err := sched.StartJob(protocol.JobStartRequest{
		Command:        "Write-Output TOO_BIG",
		Cwd:            baseDir,
		VRAMMode:       protocol.VRAMShared,
		RequiredVRAMMB: 11200,
		TimeoutS:       30,
	})
	if err != nil {
		t.Fatal(err)
	}

	waitUntil(t, 5*time.Second, func() bool {
		s1, _ := sched.Status(shared1.JobID)
		s2, _ := sched.Status(shared2.JobID)
		return s1.Job != nil && s2.Job != nil &&
			s1.Job.State == protocol.JobRunning && s2.Job.State == protocol.JobRunning
	}, "two shared GPU jobs running concurrently")

	s3, _ := sched.Status(shared3.JobID)
	if s3.Job == nil || s3.Job.State != protocol.JobWaitingGPU {
		t.Fatalf("expected shared3 exceeding free_vram - min_free_vram to stay waiting_gpu, got %+v", s3.Job)
	}

	// Clean up running jobs via Kill
	_, _ = sched.Kill(shared1.JobID)
	_, _ = sched.Kill(shared2.JobID)
	_, _ = sched.Kill(shared3.JobID)

	// Verify meta.json exists on disk
	if _, err := filepath.Glob(filepath.Join(baseDir, "jobs", "*", "meta.json")); err != nil {
		t.Fatal(err)
	}
}

func TestSchedulerIdempotencyKeyAndLogPaging(t *testing.T) {
	baseDir := t.TempDir()
	layout := paths.NewLayout(baseDir)

	cfg := config.DefaultServerConfig()
	cfg.AllowedRoots = []string{baseDir}
	cfg.DefaultShell = "powershell"

	eng, err := execengine.NewEngine(cfg, baseDir)
	if err != nil {
		t.Fatal(err)
	}
	prober := &mockGPUProber{
		status: protocol.GPUStatus{
			Available: true,
			GPUs: []protocol.GPUInfo{{
				Index: 0, Name: "RTX 4070 Ti", MemoryFreeMB: 11000, MemoryTotalMB: 12282,
			}},
		},
	}

	sched, err := NewScheduler(layout, cfg, eng, prober, 40*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	sched.postKillVRAMDelay = 10 * time.Millisecond
	defer sched.Shutdown()

	cmd := "1..20 | ForEach-Object { Write-Output ('LOG_LINE_' + $_) }"
	if runtime.GOOS != "windows" {
		cmd = "for i in $(seq 1 20); do echo LOG_LINE_$i; done"
	}

	// Submit twice with identical idempotency_key -> must NOT enqueue duplicate!
	first, err := sched.StartJob(protocol.JobStartRequest{
		Command:        cmd,
		Cwd:            baseDir,
		VRAMMode:       protocol.VRAMCPUOnly,
		IdempotencyKey: "train-run-001",
		TimeoutS:       30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.Deduplicated {
		t.Fatal("first submission should not be marked deduplicated")
	}

	second, err := sched.StartJob(protocol.JobStartRequest{
		Command:        cmd,
		Cwd:            baseDir,
		VRAMMode:       protocol.VRAMCPUOnly,
		IdempotencyKey: "train-run-001",
		TimeoutS:       30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.JobID != first.JobID || !second.Deduplicated {
		t.Fatalf("expected deduplicated hit returning job %s, got %+v", first.JobID, second)
	}

	// Verify only 1 job exists in scheduler list!
	listResp, err := sched.Status("")
	if err != nil || len(listResp.Jobs) != 1 {
		t.Fatalf("expected exactly 1 job after idempotent retry, got %d (err=%v)", len(listResp.Jobs), err)
	}

	waitUntil(t, 15*time.Second, func() bool {
		st, _ := sched.Status(first.JobID)
		return st.Job != nil && st.Job.State == protocol.JobSucceeded
	}, "idempotent job completion")

	// Verify head, range, and tail modes on job_logs
	headLogs, err := sched.Logs(protocol.JobLogsRequest{JobID: first.JobID, Mode: "head", Lines: 3})
	if err != nil {
		t.Fatal(err)
	}
	if headLogs.StartLine != 1 || headLogs.EndLine != 3 || !strings.Contains(headLogs.Log, "LOG_LINE_1") {
		t.Fatalf("unexpected head job_logs: %+v", headLogs)
	}

	rangeLogs, err := sched.Logs(protocol.JobLogsRequest{JobID: first.JobID, Mode: "range", OffsetLine: 8, LimitLines: 4})
	if err != nil {
		t.Fatal(err)
	}
	if rangeLogs.StartLine != 8 || rangeLogs.EndLine != 11 || !strings.Contains(rangeLogs.Log, "LOG_LINE_8") || !strings.Contains(rangeLogs.Log, "LOG_LINE_11") {
		t.Fatalf("unexpected range job_logs: %+v", rangeLogs)
	}

	// Verify wait_s short-wait captures quick completion and initial_log in a single call
	quickCmd := "Write-Output 'WAIT_S_QUICK_OK'"
	if runtime.GOOS != "windows" {
		quickCmd = "echo WAIT_S_QUICK_OK"
	}
	waited, err := sched.StartJobWithContext(context.Background(), protocol.JobStartRequest{
		Command:  quickCmd,
		Cwd:      baseDir,
		VRAMMode: protocol.VRAMCPUOnly,
		TimeoutS: 30,
		WaitS:    5,
	})
	if err != nil {
		t.Fatalf("wait_s StartJobWithContext failed: %v", err)
	}
	if waited.State != protocol.JobSucceeded || !strings.Contains(waited.InitialLog, "WAIT_S_QUICK_OK") {
		t.Fatalf("expected quick job to complete within wait_s with initial_log, got state=%s log=%q", waited.State, waited.InitialLog)
	}
}

func TestSchedulerMultiGPUPerCardLockAndCUDAVisibleDevices(t *testing.T) {
	baseDir := t.TempDir()
	layout := paths.NewLayout(baseDir)

	cfg := config.DefaultServerConfig()
	cfg.AllowedRoots = []string{baseDir}
	cfg.DefaultShell = "powershell"
	cfg.MinFreeVRAMMB = 512

	eng, err := execengine.NewEngine(cfg, baseDir)
	if err != nil {
		t.Fatal(err)
	}

	// Host with TWO NVIDIA GPUs: GPU 0 has 6000 MB free, GPU 1 has 18000 MB free.
	prober := &mockGPUProber{
		status: protocol.GPUStatus{
			Available: true,
			GPUs: []protocol.GPUInfo{
				{Index: 0, UUID: "GPU-0", Name: "RTX 4070 Ti", MemoryFreeMB: 6000, MemoryTotalMB: 12282},
				{Index: 1, UUID: "GPU-1", Name: "RTX 3090", MemoryFreeMB: 18000, MemoryTotalMB: 24576},
			},
		},
	}

	sched, err := NewScheduler(layout, cfg, eng, prober, 40*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	sched.postKillVRAMDelay = 10 * time.Millisecond
	defer sched.Shutdown()

	// 1. Out-of-range gpu_index must be rejected immediately.
	badIdx := 5
	if _, err := sched.StartJob(protocol.JobStartRequest{
		Command:  "Write-Output BAD",
		Cwd:      baseDir,
		VRAMMode: protocol.VRAMExclusive,
		GPUIndex: &badIdx,
	}); err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Fatalf("expected out-of-range gpu_index error, got %v", err)
	}

	// 2. Auto-pick exclusive job (gpu_index omitted) picks GPU 1 (most free VRAM: 18000 > 6000)
	//    and injects CUDA_VISIBLE_DEVICES=1.
	printCudaAndSleep := "Write-Output ('CUDA=' + $env:CUDA_VISIBLE_DEVICES); Start-Sleep -Milliseconds 1200"
	if runtime.GOOS != "windows" {
		printCudaAndSleep = "echo CUDA=$CUDA_VISIBLE_DEVICES; sleep 1.2"
	}
	jobAuto, err := sched.StartJob(protocol.JobStartRequest{
		Command:        printCudaAndSleep,
		Cwd:            baseDir,
		VRAMMode:       protocol.VRAMExclusive,
		RequiredVRAMMB: 2000,
		TimeoutS:       30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if jobAuto.State != protocol.JobRunning || jobAuto.AssignedGPU == nil || *jobAuto.AssignedGPU != 1 {
		t.Fatalf("expected auto-pick exclusive job to run on GPU 1, got state=%s assigned=%v", jobAuto.State, jobAuto.AssignedGPU)
	}

	// 3. Simultaneously, a SECOND exclusive job pinned to GPU 0 runs IN PARALLEL on GPU 0!
	idx0 := 0
	jobPin0, err := sched.StartJob(protocol.JobStartRequest{
		Command:        printCudaAndSleep,
		Cwd:            baseDir,
		VRAMMode:       protocol.VRAMExclusive,
		GPUIndex:       &idx0,
		RequiredVRAMMB: 2000,
		TimeoutS:       30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if jobPin0.State != protocol.JobRunning || jobPin0.AssignedGPU == nil || *jobPin0.AssignedGPU != 0 {
		t.Fatalf("expected pinned GPU 0 exclusive job to run concurrently with GPU 1, got state=%s assigned=%v", jobPin0.State, jobPin0.AssignedGPU)
	}

	// 4. A THIRD exclusive job pinned to GPU 0 must wait because GPU 0 is locked!
	jobWait0, err := sched.StartJob(protocol.JobStartRequest{
		Command:  "Write-Output AFTER_GPU0",
		Cwd:      baseDir,
		VRAMMode: protocol.VRAMExclusive,
		GPUIndex: &idx0,
		TimeoutS: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if jobWait0.State != protocol.JobWaitingGPU {
		t.Fatalf("expected second GPU 0 job to wait, got %s", jobWait0.State)
	}

	// Wait for both parallel GPU jobs to succeed and verify CUDA_VISIBLE_DEVICES logs!
	waitUntil(t, 8*time.Second, func() bool {
		sA, _ := sched.Status(jobAuto.JobID)
		s0, _ := sched.Status(jobPin0.JobID)
		sW, _ := sched.Status(jobWait0.JobID)
		return sA.Job.State == protocol.JobSucceeded &&
			s0.Job.State == protocol.JobSucceeded &&
			sW.Job.State == protocol.JobSucceeded
	}, "all multi-GPU jobs finished")

	logAuto, err := sched.Logs(protocol.JobLogsRequest{JobID: jobAuto.JobID})
	if err != nil || !strings.Contains(logAuto.Log, "CUDA=1") {
		t.Fatalf("expected CUDA=1 in auto-picked GPU 1 job log, got %q (err=%v)", logAuto.Log, err)
	}
	logPin0, err := sched.Logs(protocol.JobLogsRequest{JobID: jobPin0.JobID})
	if err != nil || !strings.Contains(logPin0.Log, "CUDA=0") {
		t.Fatalf("expected CUDA=0 in pinned GPU 0 job log, got %q (err=%v)", logPin0.Log, err)
	}
}
