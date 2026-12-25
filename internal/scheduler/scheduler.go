package scheduler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"riglink/internal/config"
	"riglink/internal/execengine"
	"riglink/internal/logclean"
	"riglink/internal/paths"
	"riglink/internal/protocol"
	"riglink/internal/sysinfo"
)

const (
	defaultJobTimeoutS      = 3600
	maxJobTimeoutS          = 7 * 24 * 3600
	defaultPollPeriod       = 2500 * time.Millisecond
	defaultIdempotencyTTL   = 10 * time.Minute
	defaultPostKillVRAMWait = 1500 * time.Millisecond
	maxLogReadTail          = 2 * 1024 * 1024  // 2 MB tail read cap for huge logs
	maxLogReadFull          = 16 * 1024 * 1024 // 16 MB cap for head/range reads
)

type runningHandle struct {
	cancel context.CancelFunc
	proc   *execengine.ManagedProcess
	done   chan struct{}
}

// Scheduler manages async CPU/GPU jobs with a 3-tier RTX 4070 Ti VRAM lock,
// atomic meta.json persistence, crash recovery, idempotency_key deduplication,
// zero-race Windows Job Object containment, and post-kill VRAM re-sampling.
type Scheduler struct {
	layout            paths.Layout
	cfg               config.ServerConfig
	engine            *execengine.Engine
	gpuProber         sysinfo.GPUProber
	pollInterval      time.Duration
	idempotencyTTL    time.Duration
	postKillVRAMDelay time.Duration

	mu      sync.Mutex
	jobs    map[string]*protocol.JobMeta
	order   []string // FIFO insertion order
	running map[string]*runningHandle

	wakeCh chan struct{}
	stopCh chan struct{}
	wg     sync.WaitGroup
}

// NewScheduler loads existing jobs, marks stale running jobs from prior runs as
// failed (host restarted), and starts the admission polling loop.
func NewScheduler(
	layout paths.Layout,
	cfg config.ServerConfig,
	engine *execengine.Engine,
	gpuProber sysinfo.GPUProber,
	pollInterval time.Duration,
) (*Scheduler, error) {
	if pollInterval <= 0 {
		pollInterval = defaultPollPeriod
	}
	if gpuProber == nil {
		gpuProber = sysinfo.NewNvidiaSMIProber()
	}
	if err := os.MkdirAll(layout.JobsDir(), 0o755); err != nil {
		return nil, fmt.Errorf("create jobs directory: %w", err)
	}

	s := &Scheduler{
		layout:            layout,
		cfg:               cfg,
		engine:            engine,
		gpuProber:         gpuProber,
		pollInterval:      pollInterval,
		idempotencyTTL:    defaultIdempotencyTTL,
		postKillVRAMDelay: defaultPostKillVRAMWait,
		jobs:              make(map[string]*protocol.JobMeta),
		running:           make(map[string]*runningHandle),
		wakeCh:            make(chan struct{}, 1),
		stopCh:            make(chan struct{}),
	}

	if err := s.recoverFromDisk(); err != nil {
		return nil, err
	}

	s.wg.Add(1)
	go s.loop()
	return s, nil
}

func (s *Scheduler) recoverFromDisk() error {
	entries, err := os.ReadDir(s.layout.JobsDir())
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	var loaded []*protocol.JobMeta
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		metaPath := s.layout.JobMetaFile(e.Name())
		data, err := os.ReadFile(metaPath)
		if err != nil {
			continue
		}
		var m protocol.JobMeta
		if err := json.Unmarshal(data, &m); err != nil {
			continue
		}
		if m.JobID == "" {
			m.JobID = e.Name()
		}
		switch m.State {
		case protocol.JobRunning, protocol.JobQueued, protocol.JobWaitingGPU:
			m.State = protocol.JobFailed
			m.Error = "failed (host restarted)"
			m.WaitReason = ""
			m.FinishedAt = &now
			if m.StartedAt != nil {
				m.DurationMS = now.Sub(*m.StartedAt).Milliseconds()
			}
			_ = s.persistMetaLocked(&m)
		}
		copyMeta := m
		loaded = append(loaded, &copyMeta)
	}
	sort.Slice(loaded, func(i, j int) bool {
		return loaded[i].CreatedAt.Before(loaded[j].CreatedAt)
	})
	for _, m := range loaded {
		s.jobs[m.JobID] = m
		s.order = append(s.order, m.JobID)
	}
	return nil
}

// StartJob validates, deduplicates (when idempotency_key is provided), persists,
// and enqueues an async job, returning its metadata immediately (or after up to
// wait_s seconds if requested).
func (s *Scheduler) StartJob(req protocol.JobStartRequest) (protocol.JobMeta, error) {
	return s.StartJobWithContext(context.Background(), req)
}

// StartJobWithContext is identical to StartJob but honors ctx cancellation during
// optional wait_s short waiting.
func (s *Scheduler) StartJobWithContext(ctx context.Context, req protocol.JobStartRequest) (protocol.JobMeta, error) {
	if err := s.engine.CheckCommand(req.Command); err != nil {
		return protocol.JobMeta{}, err
	}
	mode := req.VRAMMode
	if mode == "" {
		mode = protocol.VRAMExclusive
	}
	switch mode {
	case protocol.VRAMExclusive, protocol.VRAMShared, protocol.VRAMCPUOnly:
	default:
		return protocol.JobMeta{}, fmt.Errorf("invalid vram_mode %q (must be exclusive, shared, or cpu_only)", mode)
	}
	if req.RequiredVRAMMB < 0 {
		return protocol.JobMeta{}, errors.New("required_vram_mb cannot be negative")
	}

	timeoutS := req.TimeoutS
	if timeoutS <= 0 {
		timeoutS = defaultJobTimeoutS
	}
	if timeoutS > maxJobTimeoutS {
		timeoutS = maxJobTimeoutS
	}

	idemKey := strings.TrimSpace(req.IdempotencyKey)

	// Dry-check shell, cwd, and optional conda_env validity before persisting a job.
	spec, err := s.engine.BuildSpec(req.Command, req.Cwd, req.Shell, req.CondaEnv)
	if err != nil {
		return protocol.JobMeta{}, err
	}

	s.mu.Lock()
	// Check idempotency_key under mutex to prevent duplicate GPU jobs from MCP retries.
	if idemKey != "" {
		now := time.Now().UTC()
		for i := len(s.order) - 1; i >= 0; i-- {
			existing := s.jobs[s.order[i]]
			if existing == nil || existing.IdempotencyKey != idemKey {
				continue
			}
			active := existing.State == protocol.JobQueued ||
				existing.State == protocol.JobWaitingGPU ||
				existing.State == protocol.JobRunning
			withinTTL := now.Sub(existing.CreatedAt) <= s.idempotencyTTL
			if active || withinTTL {
				cp := cloneMeta(existing)
				cp.Deduplicated = true
				s.mu.Unlock()
				return cp, nil
			}
		}
	}

	jobID := newJobID()
	jobDir := s.layout.JobDir(jobID)
	if err := os.MkdirAll(jobDir, 0o755); err != nil {
		s.mu.Unlock()
		return protocol.JobMeta{}, fmt.Errorf("create job dir: %w", err)
	}
	if err := os.WriteFile(s.layout.JobLogFile(jobID), nil, 0o644); err != nil {
		s.mu.Unlock()
		return protocol.JobMeta{}, fmt.Errorf("init output.log: %w", err)
	}

	meta := &protocol.JobMeta{
		JobID:          jobID,
		IdempotencyKey: idemKey,
		Command:        req.Command,
		Cwd:            spec.Dir,
		Shell:          spec.Shell,
		CondaEnv:       strings.TrimSpace(req.CondaEnv),
		VRAMMode:       mode,
		RequiredVRAMMB: req.RequiredVRAMMB,
		TimeoutS:       timeoutS,
		State:          protocol.JobQueued,
		CreatedAt:      time.Now().UTC(),
	}

	if err := s.persistMetaLocked(meta); err != nil {
		s.mu.Unlock()
		return protocol.JobMeta{}, fmt.Errorf("persist job meta: %w", err)
	}
	s.jobs[jobID] = meta
	s.order = append(s.order, jobID)
	s.dispatchLocked()
	snapshot := cloneMeta(meta)
	s.mu.Unlock()

	s.wake()

	waitS := req.WaitS
	if waitS > 10 {
		waitS = 10
	}
	if waitS > 0 && !isTerminalJobState(snapshot.State) {
		snapshot = s.waitBriefly(ctx, jobID, time.Duration(waitS)*time.Second)
	}
	return snapshot, nil
}

func isTerminalJobState(st protocol.JobState) bool {
	switch st {
	case protocol.JobSucceeded, protocol.JobFailed, protocol.JobCancelled, protocol.JobTimedOut:
		return true
	default:
		return false
	}
}

func (s *Scheduler) waitBriefly(ctx context.Context, jobID string, maxWait time.Duration) protocol.JobMeta {
	deadline := time.NewTimer(maxWait)
	defer deadline.Stop()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	for {
		s.mu.Lock()
		m, ok := s.jobs[jobID]
		var snap protocol.JobMeta
		if ok {
			snap = cloneMeta(m)
		}
		s.mu.Unlock()
		if !ok || isTerminalJobState(snap.State) {
			if ok {
				if logs, err := s.Logs(protocol.JobLogsRequest{JobID: jobID, Lines: 80, Mode: "tail"}); err == nil && logs.Log != "" {
					snap.InitialLog = logs.Log
				}
			}
			return snap
		}
		select {
		case <-ctx.Done():
			return snap
		case <-s.stopCh:
			return snap
		case <-deadline.C:
			if logs, err := s.Logs(protocol.JobLogsRequest{JobID: jobID, Lines: 80, Mode: "tail"}); err == nil && logs.Log != "" {
				snap.InitialLog = logs.Log
			}
			return snap
		case <-ticker.C:
		}
	}
}

// Status returns a single job by ID, or the 30 most recent jobs if jobID is empty.
func (s *Scheduler) Status(jobID string) (protocol.JobStatusResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if strings.TrimSpace(jobID) != "" {
		m, ok := s.jobs[jobID]
		if !ok {
			return protocol.JobStatusResponse{}, fmt.Errorf("job not found: %s", jobID)
		}
		cp := cloneMeta(m)
		return protocol.JobStatusResponse{Job: &cp}, nil
	}

	const maxList = 30
	out := make([]protocol.JobMeta, 0, minInt(len(s.order), maxList))
	for i := len(s.order) - 1; i >= 0 && len(out) < maxList; i-- {
		if m, ok := s.jobs[s.order[i]]; ok {
			out = append(out, cloneMeta(m))
		}
	}
	return protocol.JobStatusResponse{Jobs: out}, nil
}

// Summary returns live job counts for host_info.
func (s *Scheduler) Summary() protocol.JobSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	var sum protocol.JobSummary
	for _, m := range s.jobs {
		switch m.State {
		case protocol.JobRunning:
			sum.Running++
		case protocol.JobWaitingGPU:
			sum.WaitingGPU++
		case protocol.JobQueued:
			sum.Queued++
		}
	}
	return sum
}

// Logs reads output.log and supports tail (default), head, and range (offset_line +
// limit_lines) inspection with ANSI stripping, \r progress folding, UTF-8/GBK
// decoding, and head+tail character truncation preserving both start context and tracebacks.
func (s *Scheduler) Logs(req protocol.JobLogsRequest) (protocol.JobLogsResponse, error) {
	jobID := strings.TrimSpace(req.JobID)
	if jobID == "" {
		return protocol.JobLogsResponse{}, errors.New("job_id is required")
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		if req.OffsetLine > 0 || req.LimitLines > 0 {
			mode = logclean.ModeRange
		} else {
			mode = logclean.ModeTail
		}
	}
	if mode != logclean.ModeTail && mode != logclean.ModeHead && mode != logclean.ModeRange {
		return protocol.JobLogsResponse{}, fmt.Errorf("invalid mode %q (must be tail, head, or range)", req.Mode)
	}

	lines := req.Lines
	if mode == logclean.ModeRange && req.LimitLines > 0 {
		lines = req.LimitLines
	}
	if lines <= 0 {
		lines = 80
	}
	if lines > 500 {
		lines = 500
	}

	s.mu.Lock()
	m, ok := s.jobs[jobID]
	if !ok {
		s.mu.Unlock()
		return protocol.JobLogsResponse{}, fmt.Errorf("job not found: %s", jobID)
	}
	state := m.State
	s.mu.Unlock()

	var (
		rawBytes      []byte
		fileTruncated bool
		err           error
	)
	logPath := s.layout.JobLogFile(jobID)
	if mode == logclean.ModeTail {
		rawBytes, fileTruncated, err = readFileTail(logPath, maxLogReadTail)
	} else {
		rawBytes, fileTruncated, err = readFileHead(logPath, maxLogReadFull)
	}
	if err != nil {
		return protocol.JobLogsResponse{}, fmt.Errorf("read job log: %w", err)
	}

	cleaned := logclean.CleanWithOptions(execengine.DecodeConsoleOutput(rawBytes), logclean.Options{
		Mode:       mode,
		Lines:      lines,
		OffsetLine: req.OffsetLine,
		LimitLines: lines,
		MaxChars:   s.cfg.LogTailMaxChars,
		HeadRatio:  logclean.DefaultHeadRatio,
	})

	return protocol.JobLogsResponse{
		JobID:          jobID,
		State:          state,
		Mode:           cleaned.Mode,
		TotalLines:     cleaned.TotalLines,
		StartLine:      cleaned.StartLine,
		EndLine:        cleaned.EndLine,
		LinesRequested: lines,
		LinesReturned:  cleaned.LinesReturned,
		Truncated:      cleaned.Truncated || fileTruncated,
		Log:            cleaned.Text,
	}, nil
}

// Kill cancels a queued/waiting job or terminates a running job's entire Windows
// Job Object tree. After terminating a running process tree, it briefly waits and
// re-samples GPU VRAM so the AI can confirm VRAM release immediately.
func (s *Scheduler) Kill(jobID string) (protocol.JobKillResponse, error) {
	if strings.TrimSpace(jobID) == "" {
		return protocol.JobKillResponse{}, errors.New("job_id is required")
	}

	s.mu.Lock()
	m, ok := s.jobs[jobID]
	if !ok {
		s.mu.Unlock()
		return protocol.JobKillResponse{}, fmt.Errorf("job not found: %s", jobID)
	}

	switch m.State {
	case protocol.JobQueued, protocol.JobWaitingGPU:
		now := time.Now().UTC()
		m.State = protocol.JobCancelled
		m.WaitReason = ""
		m.Error = "cancelled before start"
		m.FinishedAt = &now
		_ = s.persistMetaLocked(m)
		s.mu.Unlock()
		s.wake()
		return protocol.JobKillResponse{
			JobID:   jobID,
			State:   protocol.JobCancelled,
			Message: "pending job cancelled",
		}, nil

	case protocol.JobRunning:
		h := s.running[jobID]
		m.State = protocol.JobCancelled
		m.WaitReason = ""
		m.Error = "cancelled by request"
		_ = s.persistMetaLocked(m)
		s.mu.Unlock()

		if h != nil {
			h.cancel()
			if h.proc != nil {
				_ = h.proc.KillAndVerify()
			}
			select {
			case <-h.done:
			case <-time.After(3 * time.Second):
			}
		}
		s.wake()

		// Wait briefly for Windows/CUDA driver to reclaim VRAM, then re-sample live GPU telemetry.
		if s.postKillVRAMDelay > 0 {
			time.Sleep(s.postKillVRAMDelay)
		}
		probeCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		gpuAfter := s.gpuProber.ProbeGPU(probeCtx)
		cancel()

		msg := "running process tree terminated"
		if gpuAfter.Available && len(gpuAfter.GPUs) > 0 {
			g := gpuAfter.GPUs[0]
			msg = fmt.Sprintf("running process tree terminated; GPU free VRAM: %d/%d MB on %s (%d compute processes)",
				g.MemoryFreeMB, g.MemoryTotalMB, g.Name, len(g.Processes))
		}
		return protocol.JobKillResponse{
			JobID:        jobID,
			State:        protocol.JobCancelled,
			Message:      msg,
			GPUAfterKill: &gpuAfter,
		}, nil

	default:
		st := m.State
		s.mu.Unlock()
		return protocol.JobKillResponse{
			JobID:   jobID,
			State:   st,
			Message: fmt.Sprintf("job already in terminal state %s", st),
		}, nil
	}
}

// Shutdown stops the scheduling loop and reaps all active job process trees.
func (s *Scheduler) Shutdown() {
	select {
	case <-s.stopCh:
		return
	default:
		close(s.stopCh)
	}

	s.mu.Lock()
	handles := make([]*runningHandle, 0, len(s.running))
	for _, h := range s.running {
		handles = append(handles, h)
	}
	s.mu.Unlock()

	for _, h := range handles {
		h.cancel()
		if h.proc != nil {
			_ = h.proc.KillAndVerify()
		}
	}
	s.wg.Wait()
}

func (s *Scheduler) wake() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func (s *Scheduler) loop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopCh:
			return
		case <-s.wakeCh:
			s.mu.Lock()
			s.dispatchLocked()
			s.mu.Unlock()
		case <-ticker.C:
			s.mu.Lock()
			s.dispatchLocked()
			s.mu.Unlock()
		}
	}
}

func (s *Scheduler) dispatchLocked() {
	var runningCPU int
	var runningExclusiveID string
	var runningSharedIDs []string

	for id, m := range s.jobs {
		if m.State != protocol.JobRunning {
			continue
		}
		switch m.VRAMMode {
		case protocol.VRAMCPUOnly:
			runningCPU++
		case protocol.VRAMExclusive:
			runningExclusiveID = id
		case protocol.VRAMShared:
			runningSharedIDs = append(runningSharedIDs, id)
		}
	}

	var gpuCached bool
	var gpuStatus protocol.GPUStatus
	getGPU := func() protocol.GPUStatus {
		if !gpuCached {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			gpuStatus = s.gpuProber.ProbeGPU(ctx)
			cancel()
			gpuCached = true
		}
		return gpuStatus
	}

	exclusiveWaitingAhead := false

	for _, id := range s.order {
		m := s.jobs[id]
		if m == nil || (m.State != protocol.JobQueued && m.State != protocol.JobWaitingGPU) {
			continue
		}

		switch m.VRAMMode {
		case protocol.VRAMCPUOnly:
			if runningCPU < s.cfg.MaxConcurrentCPUJobs {
				s.launchLocked(m)
				runningCPU++
			} else {
				s.setWaitLocked(m, protocol.JobQueued,
					fmt.Sprintf("waiting for CPU slot (%d/%d running)", runningCPU, s.cfg.MaxConcurrentCPUJobs))
			}

		case protocol.VRAMExclusive:
			if runningExclusiveID != "" {
				s.setWaitLocked(m, protocol.JobWaitingGPU,
					fmt.Sprintf("waiting for exclusive GPU job %s to finish", runningExclusiveID))
				exclusiveWaitingAhead = true
				continue
			}
			if len(runningSharedIDs) > 0 {
				s.setWaitLocked(m, protocol.JobWaitingGPU,
					fmt.Sprintf("waiting for %d shared GPU job(s) to finish (%s)", len(runningSharedIDs), strings.Join(runningSharedIDs, ", ")))
				exclusiveWaitingAhead = true
				continue
			}
			gpu := getGPU()
			reqVRAM := m.RequiredVRAMMB
			if reqVRAM < s.cfg.MinFreeVRAMMB {
				reqVRAM = s.cfg.MinFreeVRAMMB
			}
			if gpu.Available && len(gpu.GPUs) > 0 {
				primary := gpu.GPUs[0]
				if primary.MemoryFreeMB < reqVRAM {
					s.setWaitLocked(m, protocol.JobWaitingGPU, formatGPUWaitReason(primary, reqVRAM, "exclusive"))
					exclusiveWaitingAhead = true
					continue
				}
			} else if m.RequiredVRAMMB > 0 {
				s.setWaitLocked(m, protocol.JobWaitingGPU,
					fmt.Sprintf("waiting for GPU (%d MB required), but GPU telemetry unavailable: %s", m.RequiredVRAMMB, gpu.Note))
				exclusiveWaitingAhead = true
				continue
			}

			s.launchLocked(m)
			runningExclusiveID = m.JobID

		case protocol.VRAMShared:
			if runningExclusiveID != "" {
				s.setWaitLocked(m, protocol.JobWaitingGPU,
					fmt.Sprintf("waiting for exclusive GPU job %s to finish", runningExclusiveID))
				continue
			}
			if exclusiveWaitingAhead {
				s.setWaitLocked(m, protocol.JobWaitingGPU,
					"waiting behind queued exclusive GPU job")
				continue
			}
			gpu := getGPU()
			reqVRAM := m.RequiredVRAMMB + s.cfg.MinFreeVRAMMB
			if gpu.Available && len(gpu.GPUs) > 0 {
				primary := gpu.GPUs[0]
				if primary.MemoryFreeMB < reqVRAM {
					s.setWaitLocked(m, protocol.JobWaitingGPU, formatGPUWaitReason(primary, reqVRAM, "shared"))
					continue
				}
			} else if m.RequiredVRAMMB > 0 {
				s.setWaitLocked(m, protocol.JobWaitingGPU,
					fmt.Sprintf("waiting for GPU (%d MB required), but GPU telemetry unavailable: %s", reqVRAM, gpu.Note))
				continue
			}

			s.launchLocked(m)
			runningSharedIDs = append(runningSharedIDs, m.JobID)
		}
	}
}

func (s *Scheduler) setWaitLocked(m *protocol.JobMeta, state protocol.JobState, reason string) {
	if m.State == state && m.WaitReason == reason {
		return
	}
	m.State = state
	m.WaitReason = reason
	_ = s.persistMetaLocked(m)
}

func (s *Scheduler) launchLocked(m *protocol.JobMeta) {
	now := time.Now().UTC()
	m.State = protocol.JobRunning
	m.WaitReason = ""
	m.StartedAt = &now
	_ = s.persistMetaLocked(m)

	jobCtx, cancel := context.WithTimeout(context.Background(), time.Duration(m.TimeoutS)*time.Second)
	done := make(chan struct{})
	handle := &runningHandle{
		cancel: cancel,
		done:   done,
	}
	s.running[m.JobID] = handle

	s.wg.Add(1)
	go s.runJob(m.JobID, m.Command, m.Cwd, m.Shell, m.CondaEnv, jobCtx, handle)
}

func (s *Scheduler) runJob(jobID, command, cwd, shellName, condaEnv string, jobCtx context.Context, handle *runningHandle) {
	defer s.wg.Done()
	defer close(handle.done)
	defer handle.cancel()
	defer func() {
		s.mu.Lock()
		delete(s.running, jobID)
		s.mu.Unlock()
		s.wake()
	}()

	logFile, err := os.OpenFile(s.layout.JobLogFile(jobID), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		s.finishJob(jobID, protocol.JobFailed, nil, fmt.Sprintf("open output.log: %v", err))
		return
	}
	defer logFile.Close()

	spec, err := s.engine.BuildSpec(command, cwd, shellName, condaEnv)
	if err != nil {
		s.finishJob(jobID, protocol.JobFailed, nil, err.Error())
		return
	}

	proc, err := execengine.StartManaged(spec, logFile)
	if err != nil {
		s.finishJob(jobID, protocol.JobFailed, nil, fmt.Sprintf("start process: %v", err))
		return
	}

	pid := proc.PID()
	s.mu.Lock()
	handle.proc = proc
	if m, ok := s.jobs[jobID]; ok {
		m.PID = pid
		_ = s.persistMetaLocked(m)
	}
	s.mu.Unlock()

	type waitRes struct {
		code int
		err  error
	}
	waitDone := make(chan waitRes, 1)
	go func() {
		c, wErr := proc.Wait()
		waitDone <- waitRes{code: c, err: wErr}
	}()

	var res waitRes
	timedOut := false
	cancelled := false

	select {
	case res = <-waitDone:
	case <-jobCtx.Done():
		if errors.Is(jobCtx.Err(), context.DeadlineExceeded) {
			timedOut = true
		} else {
			cancelled = true
		}
		_ = proc.KillAndVerify()
		res = <-waitDone
	}

	exitCode := res.code
	if res.err != nil && exitCode == 0 {
		exitCode = -1
	}

	s.mu.Lock()
	alreadyCancelled := s.jobs[jobID] != nil && s.jobs[jobID].State == protocol.JobCancelled
	s.mu.Unlock()

	switch {
	case alreadyCancelled || cancelled:
		s.finishJob(jobID, protocol.JobCancelled, &exitCode, "cancelled")
	case timedOut:
		s.finishJob(jobID, protocol.JobTimedOut, &exitCode, "job exceeded timeout_s and process tree was terminated")
	case exitCode == 0:
		s.finishJob(jobID, protocol.JobSucceeded, &exitCode, "")
	default:
		s.finishJob(jobID, protocol.JobFailed, &exitCode, fmt.Sprintf("process exited with code %d", exitCode))
	}
}

func (s *Scheduler) finishJob(jobID string, finalState protocol.JobState, exitCode *int, errMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.jobs[jobID]
	if !ok {
		return
	}
	now := time.Now().UTC()
	m.State = finalState
	m.WaitReason = ""
	m.ExitCode = exitCode
	m.FinishedAt = &now
	if errMsg != "" {
		m.Error = errMsg
	}
	if m.StartedAt != nil {
		m.DurationMS = now.Sub(*m.StartedAt).Milliseconds()
	}
	_ = s.persistMetaLocked(m)
}

func (s *Scheduler) persistMetaLocked(m *protocol.JobMeta) error {
	return config.WriteJSONAtomic(s.layout.JobMetaFile(m.JobID), m, 0o644)
}

func formatGPUWaitReason(gpu protocol.GPUInfo, requiredMB int, mode string) string {
	base := fmt.Sprintf("waiting for GPU (%s): free %d MB < required %d MB on %s (used %d/%d MB)",
		mode, gpu.MemoryFreeMB, requiredMB, gpu.Name, gpu.MemoryUsedMB, gpu.MemoryTotalMB)
	if len(gpu.Processes) == 0 {
		return base
	}
	procs := append([]protocol.GPUProcess(nil), gpu.Processes...)
	sort.Slice(procs, func(i, j int) bool { return procs[i].UsedMB > procs[j].UsedMB })
	limit := minInt(len(procs), 3)
	parts := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		parts = append(parts, fmt.Sprintf("%s(pid=%d, %d MB)", procs[i].ProcessName, procs[i].PID, procs[i].UsedMB))
	}
	return base + "; occupied by: " + strings.Join(parts, ", ")
}

func cloneMeta(m *protocol.JobMeta) protocol.JobMeta {
	cp := *m
	if m.ExitCode != nil {
		ec := *m.ExitCode
		cp.ExitCode = &ec
	}
	if m.StartedAt != nil {
		t := *m.StartedAt
		cp.StartedAt = &t
		if m.FinishedAt == nil && m.State == protocol.JobRunning {
			cp.DurationMS = time.Since(t).Milliseconds()
		}
	}
	if m.FinishedAt != nil {
		t := *m.FinishedAt
		cp.FinishedAt = &t
	}
	return cp
}

func newJobID() string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("job-%s-%s", time.Now().Format("20060102-150405"), hex.EncodeToString(b[:]))
}

func readFileTail(path string, maxBytes int64) ([]byte, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	truncated := false
	if fi.Size() > maxBytes {
		if _, err := f.Seek(fi.Size()-maxBytes, io.SeekStart); err != nil {
			return nil, false, err
		}
		truncated = true
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, false, err
	}
	return data, truncated, nil
}

func readFileHead(path string, maxBytes int64) ([]byte, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxBytes {
		return data[:maxBytes], true, nil
	}
	return data, false, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
