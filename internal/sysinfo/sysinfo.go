package sysinfo

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"riglink/internal/config"
	"riglink/internal/protocol"
	"riglink/internal/version"
)

// GPUProber allows injecting a mock GPU status reader in tests.
type GPUProber interface {
	ProbeGPU(ctx context.Context) protocol.GPUStatus
}

// Collector gathers host hardware, disk, GPU telemetry, and cached dev environments.
type Collector struct {
	cfg       config.ServerConfig
	baseDir   string
	gpuProber GPUProber

	mu           sync.Mutex
	scanMu       sync.Mutex
	cachedEnvs   []protocol.ToolEnv
	envsCachedAt time.Time
	cacheTTL     time.Duration
}

// NewCollector creates a Collector with a 5-minute environment scan cache
// and a timeout+backoff-protected nvidia-smi prober.
func NewCollector(cfg config.ServerConfig) *Collector {
	return &Collector{
		cfg:       cfg,
		gpuProber: NewNvidiaSMIProber(),
		cacheTTL:  5 * time.Minute,
	}
}

// SetBaseDir records the portable riglink.exe working directory for host_info.
func (c *Collector) SetBaseDir(dir string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.baseDir = filepath.Clean(strings.TrimSpace(dir))
}

// SetGPUProber overrides the GPU prober (for testing).
func (c *Collector) SetGPUProber(p GPUProber) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gpuProber = p
}

// ProbeGPU returns live GPU status via the configured prober.
func (c *Collector) ProbeGPU(ctx context.Context) protocol.GPUStatus {
	c.mu.Lock()
	p := c.gpuProber
	c.mu.Unlock()
	if p == nil {
		p = NewNvidiaSMIProber()
	}
	return p.ProbeGPU(ctx)
}

// HostInfo gathers live hardware, disk, GPU, and cached/refreshed environment details.
func (c *Collector) HostInfo(ctx context.Context, refreshEnvs bool, jobSummary protocol.JobSummary) protocol.HostInfoResponse {
	cpuPct := readCPUPercent()
	totalMB, availMB := readSystemMemoryMB()
	disks := readDiskInfo()
	gpu := c.ProbeGPU(ctx)
	envs, cachedAt := c.getEnvs(ctx, refreshEnvs)

	userHome, _ := os.UserHomeDir()
	desktopDir := ""
	if userHome != "" {
		cand := filepath.Join(userHome, "Desktop")
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			desktopDir = cand
		}
	}
	c.mu.Lock()
	baseDir := c.baseDir
	c.mu.Unlock()

	resp := protocol.HostInfoResponse{
		DeviceID:         c.cfg.DeviceID,
		HostName:         c.cfg.HostName,
		Version:          version.Version,
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		NumCPU:           runtime.NumCPU(),
		CPUPercent:       cpuPct,
		MemoryTotalMB:    totalMB,
		MemoryAvailMB:    availMB,
		UserHome:         userHome,
		DesktopDir:       desktopDir,
		BaseDir:          baseDir,
		Disks:            disks,
		AccessMode:       c.cfg.AccessMode,
		EnableShell:      c.cfg.EnableShell,
		DefaultShell:     c.cfg.DefaultShell,
		GPU:              gpu,
		Envs:             envs,
		EnvsCachedAt:     cachedAt,
		ActiveJobSummary: jobSummary,
	}
	if c.cfg.AccessMode == config.AccessModeScoped {
		resp.AllowedRoots = append([]string(nil), c.cfg.AllowedRoots...)
	}
	return resp
}

func (c *Collector) getEnvs(ctx context.Context, refresh bool) ([]protocol.ToolEnv, time.Time) {
	c.mu.Lock()
	if !refresh && !c.envsCachedAt.IsZero() && time.Since(c.envsCachedAt) < c.cacheTTL {
		out := append([]protocol.ToolEnv(nil), c.cachedEnvs...)
		ts := c.envsCachedAt
		c.mu.Unlock()
		return out, ts
	}
	c.mu.Unlock()

	// Serialize concurrent environment scans to prevent stampeding subprocess probes.
	c.scanMu.Lock()
	defer c.scanMu.Unlock()

	c.mu.Lock()
	if !refresh && !c.envsCachedAt.IsZero() && time.Since(c.envsCachedAt) < c.cacheTTL {
		out := append([]protocol.ToolEnv(nil), c.cachedEnvs...)
		ts := c.envsCachedAt
		c.mu.Unlock()
		return out, ts
	}
	c.mu.Unlock()

	envs := discoverEnvironments(ctx, c.cfg.AllowedRoots)
	now := time.Now().UTC()

	c.mu.Lock()
	c.cachedEnvs = envs
	c.envsCachedAt = now
	c.mu.Unlock()

	return append([]protocol.ToolEnv(nil), envs...), now
}

// NvidiaSMIProber queries nvidia-smi with an independent short timeout (4s)
// and exponential failure backoff caching so a stalled/unavailable GPU driver
// never blocks host_info or the scheduler loop.
type NvidiaSMIProber struct {
	Timeout    time.Duration
	BaseBackoff time.Duration
	MaxBackoff time.Duration

	// Injectable hooks for deterministic testing.
	nowFn   func() time.Time
	queryFn func(ctx context.Context) (gpuCSV string, appsCSV string, err error)

	mu            sync.Mutex
	failCount     int
	backoffUntil  time.Time
	cachedFailure protocol.GPUStatus
}

// NewNvidiaSMIProber constructs a default timeout+backoff-guarded GPU prober.
func NewNvidiaSMIProber() *NvidiaSMIProber {
	return &NvidiaSMIProber{
		Timeout:     4 * time.Second,
		BaseBackoff: 10 * time.Second,
		MaxBackoff:  60 * time.Second,
		nowFn:       time.Now,
	}
}

func (p *NvidiaSMIProber) ProbeGPU(ctx context.Context) protocol.GPUStatus {
	nowFn := p.nowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	baseBackoff := p.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = 10 * time.Second
	}
	maxBackoff := p.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = 60 * time.Second
	}

	now := nowFn()
	p.mu.Lock()
	if !p.backoffUntil.IsZero() && now.Before(p.backoffUntil) {
		cached := p.cachedFailure
		p.mu.Unlock()
		return cached
	}
	p.mu.Unlock()

	var (
		gpuCSV  string
		appsCSV string
		err     error
	)
	if p.queryFn != nil {
		qCtx, cancel := context.WithTimeout(ctx, timeout)
		gpuCSV, appsCSV, err = p.queryFn(qCtx)
		cancel()
	} else {
		gpuCSV, appsCSV, err = runNvidiaSMI(ctx, timeout)
	}

	if err != nil {
		st := protocol.GPUStatus{
			Available: false,
			Note:      err.Error(),
		}
		p.recordFailure(nowFn(), st, baseBackoff, maxBackoff)
		return st
	}

	gpus := ParseNvidiaSMIGPUs(gpuCSV)
	if len(gpus) == 0 {
		st := protocol.GPUStatus{
			Available: false,
			Note:      "nvidia-smi returned no GPUs",
		}
		p.recordFailure(nowFn(), st, baseBackoff, maxBackoff)
		return st
	}
	if appsCSV != "" {
		procs := ParseNvidiaSMIComputeApps(appsCSV)
		// Map each compute process to its exact NVIDIA GPU via gpu_uuid (falling
		// back to GPU 0 for legacy 3-column CSV without uuid). Fold 0 MB WDDM
		// desktop graphics processes per GPU to keep MCP context lean.
		uuidToIdx := make(map[string]int, len(gpus))
		for i, g := range gpus {
			if u := strings.ToLower(strings.TrimSpace(g.UUID)); u != "" {
				uuidToIdx[u] = i
			}
		}
		for _, proc := range procs {
			targetIdx := 0
			if u := strings.ToLower(strings.TrimSpace(proc.GPUUUID)); u != "" {
				if idx, ok := uuidToIdx[u]; ok {
					targetIdx = idx
				} else {
					continue
				}
			}
			// Always report processes with explicit VRAM usage. Under Windows WDDM,
			// nvidia-smi often reports [N/A] (0 MB) even for active CUDA training
			// processes like python.exe — only fold known desktop/GUI/system noise
			// processes into DesktopProcessCount so real compute workloads stay visible.
			if proc.UsedMB > 0 || !isWindowsDesktopNoiseProcess(proc.ProcessName) {
				gpus[targetIdx].Processes = append(gpus[targetIdx].Processes, proc)
			} else {
				gpus[targetIdx].DesktopProcessCount++
			}
		}
	}

	// Healthy probe: immediately reset failure backoff cache.
	p.mu.Lock()
	p.failCount = 0
	p.backoffUntil = time.Time{}
	p.cachedFailure = protocol.GPUStatus{}
	p.mu.Unlock()

	return protocol.GPUStatus{
		Available: true,
		GPUs:      gpus,
	}
}

func (p *NvidiaSMIProber) recordFailure(now time.Time, st protocol.GPUStatus, baseBackoff, maxBackoff time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failCount++
	delay := baseBackoff
	for i := 1; i < p.failCount && delay < maxBackoff; i++ {
		delay *= 2
	}
	if delay > maxBackoff {
		delay = maxBackoff
	}
	p.backoffUntil = now.Add(delay)
	st.Note = st.Note + " (cached backoff " + delay.Round(time.Second).String() + ")"
	p.cachedFailure = st
}

func runNvidiaSMI(ctx context.Context, timeout time.Duration) (string, string, error) {
	smiPath, err := exec.LookPath("nvidia-smi")
	if err != nil {
		winFallback := `C:\Windows\System32\nvidia-smi.exe`
		if _, statErr := os.Stat(winFallback); statErr == nil {
			smiPath = winFallback
		} else {
			return "", "", os.ErrNotExist
		}
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	gpuCmd := exec.CommandContext(
		probeCtx,
		smiPath,
		"--query-gpu=index,uuid,name,memory.used,memory.free,memory.total,utilization.gpu",
		"--format=csv,noheader,nounits",
	)
	configureHiddenCmd(gpuCmd)
	gpuOut, err := gpuCmd.Output()
	if err != nil {
		return "", "", err
	}

	procCtx, procCancel := context.WithTimeout(ctx, timeout)
	defer procCancel()
	procCmd := exec.CommandContext(
		procCtx,
		smiPath,
		"--query-compute-apps=gpu_uuid,pid,process_name,used_memory",
		"--format=csv,noheader,nounits",
	)
	configureHiddenCmd(procCmd)
	procOut, procErr := procCmd.Output()
	if procErr != nil {
		return string(gpuOut), "", nil
	}
	return string(gpuOut), string(procOut), nil
}

// ParseNvidiaSMIGPUs parses CSV lines from nvidia-smi --query-gpu.
// Supports both 7-column (index,uuid,name,used,free,total,util) and legacy
// 5-column (name,used,free,total,util) outputs.
func ParseNvidiaSMIGPUs(csvOut string) []protocol.GPUInfo {
	var gpus []protocol.GPUInfo
	lines := strings.Split(strings.ReplaceAll(csvOut, "\r\n", "\n"), "\n")
	seqIdx := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) >= 7 {
			idx := parseIntRelaxed(parts[0])
			uuid := strings.TrimSpace(parts[1])
			name := strings.TrimSpace(parts[2])
			used := parseIntRelaxed(parts[3])
			free := parseIntRelaxed(parts[4])
			total := parseIntRelaxed(parts[5])
			util := parseIntRelaxed(parts[6])
			gpus = append(gpus, protocol.GPUInfo{
				Index:         idx,
				UUID:          uuid,
				Name:          name,
				MemoryUsedMB:  used,
				MemoryFreeMB:  free,
				MemoryTotalMB: total,
				UtilPercent:   util,
			})
			seqIdx++
			continue
		}
		if len(parts) < 5 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		used := parseIntRelaxed(parts[1])
		free := parseIntRelaxed(parts[2])
		total := parseIntRelaxed(parts[3])
		util := parseIntRelaxed(parts[4])
		gpus = append(gpus, protocol.GPUInfo{
			Index:         seqIdx,
			Name:          name,
			MemoryUsedMB:  used,
			MemoryFreeMB:  free,
			MemoryTotalMB: total,
			UtilPercent:   util,
		})
		seqIdx++
	}
	return gpus
}

// ParseNvidiaSMIComputeApps parses CSV lines from nvidia-smi --query-compute-apps.
// Supports both 4-column (gpu_uuid,pid,process_name,used_memory) and legacy
// 3-column (pid,process_name,used_memory) outputs.
func ParseNvidiaSMIComputeApps(csvOut string) []protocol.GPUProcess {
	var procs []protocol.GPUProcess
	lines := strings.Split(strings.ReplaceAll(csvOut, "\r\n", "\n"), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(strings.ToLower(line), "[not supported]") {
			continue
		}
		parts := strings.Split(line, ",")
		var gpuUUID, name string
		var pid, used int
		if len(parts) >= 4 {
			gpuUUID = strings.TrimSpace(parts[0])
			pid = parseIntRelaxed(parts[1])
			name = strings.TrimSpace(parts[2])
			used = parseIntRelaxed(parts[3])
		} else if len(parts) >= 3 {
			pid = parseIntRelaxed(parts[0])
			name = strings.TrimSpace(parts[1])
			used = parseIntRelaxed(parts[2])
		} else {
			continue
		}
		if pid <= 0 && name == "" {
			continue
		}
		procs = append(procs, protocol.GPUProcess{
			GPUUUID:     gpuUUID,
			PID:         pid,
			ProcessName: filepath.Base(name),
			UsedMB:      used,
		})
	}
	return procs
}

// windowsDesktopNoiseProcs lists common Windows GUI/shell/browser/overlay
// processes that attach to WDDM GPUs with [N/A] VRAM usage and should be
// folded into DesktopProcessCount rather than cluttering compute process lists.
var windowsDesktopNoiseProcs = map[string]bool{
	"dwm.exe":                       true,
	"csrss.exe":                     true,
	"explorer.exe":                  true,
	"shellhost.exe":                 true,
	"shellexperiencehost.exe":       true,
	"startmenuexperiencehost.exe":   true,
	"searchhost.exe":                true,
	"searchapp.exe":                 true,
	"textinputhost.exe":             true,
	"applicationframehost.exe":      true,
	"crossdeviceresume.exe":         true,
	"systemsettings.exe":            true,
	"lockapp.exe":                   true,
	"widgetservice.exe":             true,
	"widgets.exe":                   true,
	"phoneexperiencehost.exe":       true,
	"windowsterminal.exe":           true,
	"conhost.exe":                   true,
	"sihost.exe":                    true,
	"runtimebroker.exe":             true,
	"taskmgr.exe":                   true,
	"snippingtool.exe":              true,
	"screenclippinghost.exe":        true,
	"msedge.exe":                    true,
	"msedgewebview2.exe":            true,
	"chrome.exe":                    true,
	"firefox.exe":                   true,
	"code.exe":                      true,
	"nvidia overlay.exe":            true,
	"nvcontainer.exe":               true,
	"nvdisplay.container.exe":       true,
	"steamwebhelper.exe":            true,
	"discord.exe":                   true,
	"wechat.exe":                    true,
	"qq.exe":                        true,
	"lark.exe":                      true,
	"feishu.exe":                    true,
	"riglink.exe":                   true,
}

func isWindowsDesktopNoiseProcess(name string) bool {
	low := strings.ToLower(strings.TrimSpace(filepath.Base(name)))
	if low == "" || low == "." || strings.HasPrefix(low, "[") {
		return true
	}
	return windowsDesktopNoiseProcs[low]
}

func parseIntRelaxed(s string) int {
	s = strings.TrimSpace(s)
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0
	}
	if v, err := strconv.Atoi(fields[0]); err == nil {
		return v
	}
	if f, err := strconv.ParseFloat(fields[0], 64); err == nil {
		return int(f)
	}
	return 0
}

// LocalDisks returns active logical drives and free space on the current host.
func LocalDisks() []protocol.DiskInfo {
	return readDiskInfo()
}

// ResolveCondaEnvDir locates a named Conda environment (e.g. "base", "pytorch",
// "conda:pytorch") or direct environment directory path on the host.
func ResolveCondaEnvDir(envName string) (string, error) {
	name := strings.TrimSpace(envName)
	if name == "" {
		return "", nil
	}
	name = strings.TrimPrefix(name, "conda:")
	name = strings.TrimSpace(name)

	// Allow direct path to an environment directory (Conda env or .venv).
	if filepath.IsAbs(name) {
		if info, err := os.Stat(name); err == nil && info.IsDir() {
			return filepath.Clean(name), nil
		}
		return "", os.ErrNotExist
	}

	bases := candidateCondaBases()
	if strings.EqualFold(name, "base") {
		for _, base := range bases {
			if hasPythonInEnv(base) {
				return filepath.Clean(base), nil
			}
		}
		return "", os.ErrNotExist
	}

	for _, base := range bases {
		cand := filepath.Join(base, "envs", name)
		if hasPythonInEnv(cand) {
			return filepath.Clean(cand), nil
		}
		// Case-insensitive match on Windows envs/ folder
		if entries, err := os.ReadDir(filepath.Join(base, "envs")); err == nil {
			for _, e := range entries {
				if e.IsDir() && strings.EqualFold(e.Name(), name) {
					matched := filepath.Join(base, "envs", e.Name())
					if hasPythonInEnv(matched) {
						return filepath.Clean(matched), nil
					}
				}
			}
		}
	}
	return "", os.ErrNotExist
}

func hasPythonInEnv(dir string) bool {
	candidates := []string{
		filepath.Join(dir, "python.exe"),
		filepath.Join(dir, "Scripts", "python.exe"),
		filepath.Join(dir, "bin", "python"),
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func candidateCondaBases() []string {
	var bases []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		bases = append(bases,
			filepath.Join(home, "miniconda3"),
			filepath.Join(home, "anaconda3"),
			filepath.Join(home, "miniforge3"),
			filepath.Join(home, "mambaforge"),
			filepath.Join(home, ".conda"),
		)
	}
	if runtime.GOOS == "windows" {
		bases = append(bases,
			`C:\ProgramData\miniconda3`,
			`C:\ProgramData\anaconda3`,
			`C:\ProgramData\miniforge3`,
			`C:\Miniconda3`,
			`C:\Anaconda3`,
			`D:\miniconda3`,
			`D:\anaconda3`,
		)
	}
	return bases
}

func discoverEnvironments(ctx context.Context, allowedRoots []string) []protocol.ToolEnv {
	seen := make(map[string]bool)
	var envs []protocol.ToolEnv
	add := func(name, path, kind, version string) {
		path = filepath.Clean(path)
		key := strings.ToLower(name + "|" + path)
		if seen[key] {
			return
		}
		seen[key] = true
		envs = append(envs, protocol.ToolEnv{
			Name:    name,
			Path:    path,
			Kind:    kind,
			Version: version,
		})
	}

	// 1. Probe standard PATH tools quickly.
	tools := []struct {
		name string
		bins []string
		args []string
	}{
		{"python", []string{"python", "python3"}, []string{"--version"}},
		{"uv", []string{"uv"}, []string{"--version"}},
		{"conda", []string{"conda"}, []string{"--version"}},
		{"git", []string{"git"}, []string{"--version"}},
		{"node", []string{"node"}, []string{"--version"}},
		{"go", []string{"go"}, []string{"version"}},
		{"ffmpeg", []string{"ffmpeg"}, []string{"-version"}},
		{"pwsh", []string{"pwsh"}, []string{"--version"}},
		{"powershell", []string{"powershell"}, []string{"-NoProfile", "-NonInteractive", "-Command", "$PSVersionTable.PSVersion.ToString()"}},
	}

	for _, t := range tools {
		for _, bin := range t.bins {
			p, err := exec.LookPath(bin)
			if err != nil {
				continue
			}
			// Skip Windows Store python stub that opens Microsoft Store instead of running Python.
			if strings.Contains(strings.ToLower(p), `windowsapps\python`) {
				continue
			}
			ver := quickVersion(ctx, p, t.args)
			add(t.name, p, "system", ver)
			break
		}
	}

	// 2. Discover multiple Python executables via `where python` on Windows.
	if runtime.GOOS == "windows" {
		wCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		wCmd := exec.CommandContext(wCtx, "where.exe", "python")
		configureHiddenCmd(wCmd)
		if out, err := wCmd.Output(); err == nil {
			for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
				p := strings.TrimSpace(line)
				if p == "" || strings.Contains(strings.ToLower(p), `windowsapps\python`) {
					continue
				}
				add("python", p, "system", quickVersion(ctx, p, []string{"--version"}))
			}
		}
		cancel()
	}

	// 3. Scan common Conda / Miniconda / Anaconda / Mambaforge environments on Windows.
	home, _ := os.UserHomeDir()
	condaBases := []string{}
	if home != "" {
		condaBases = append(condaBases,
			filepath.Join(home, "miniconda3"),
			filepath.Join(home, "anaconda3"),
			filepath.Join(home, "miniforge3"),
			filepath.Join(home, "mambaforge"),
			filepath.Join(home, ".conda"),
		)
	}
	if runtime.GOOS == "windows" {
		condaBases = append(condaBases,
			`C:\ProgramData\miniconda3`,
			`C:\ProgramData\anaconda3`,
			`C:\ProgramData\miniforge3`,
			`C:\Miniconda3`,
			`C:\Anaconda3`,
			`D:\miniconda3`,
			`D:\anaconda3`,
		)
	}
	for _, base := range condaBases {
		basePy := filepath.Join(base, "python.exe")
		if runtime.GOOS != "windows" {
			basePy = filepath.Join(base, "bin", "python")
		}
		if _, err := os.Stat(basePy); err == nil {
			add("conda:base", basePy, "conda", detectCondaPythonVersion(base))
		}
		envsDir := filepath.Join(base, "envs")
		entries, err := os.ReadDir(envsDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			envDir := filepath.Join(envsDir, e.Name())
			py := filepath.Join(envDir, "python.exe")
			if runtime.GOOS != "windows" {
				py = filepath.Join(envDir, "bin", "python")
			}
			if _, err := os.Stat(py); err == nil {
				add("conda:"+e.Name(), py, "conda", detectCondaPythonVersion(envDir))
			}
		}
	}

	// 4. Scan shallow .venv folders inside configured allowed_roots (max depth 2).
	for _, root := range allowedRoots {
		checkVenv := func(dir string) {
			for _, vname := range []string{".venv", "venv"} {
				py := filepath.Join(dir, vname, "Scripts", "python.exe")
				if runtime.GOOS != "windows" {
					py = filepath.Join(dir, vname, "bin", "python")
				}
				if _, err := os.Stat(py); err == nil {
					add("venv:"+filepath.Base(dir), py, "venv", "")
				}
			}
		}
		checkVenv(root)
		if entries, err := os.ReadDir(root); err == nil {
			for _, e := range entries {
				if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
					checkVenv(filepath.Join(root, e.Name()))
				}
			}
		}
	}

	sort.Slice(envs, func(i, j int) bool {
		if envs[i].Kind != envs[j].Kind {
			return envs[i].Kind < envs[j].Kind
		}
		return envs[i].Name < envs[j].Name
	})
	return envs
}

func quickVersion(ctx context.Context, bin string, args []string) string {
	vCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(vCtx, bin, args...)
	configureHiddenCmd(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n")[0])
	if len(line) > 80 {
		line = line[:80]
	}
	return line
}

// detectCondaPythonVersion reads conda-meta/python-<ver>-*.json purely via
// os.ReadDir (zero subprocess overhead) to report the environment's Python version.
func detectCondaPythonVersion(envDir string) string {
	entries, err := os.ReadDir(filepath.Join(envDir, "conda-meta"))
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if !strings.HasPrefix(name, "python-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		rest := strings.TrimSuffix(strings.TrimPrefix(name, "python-"), ".json")
		ver, _, _ := strings.Cut(rest, "-")
		if len(ver) > 0 && ver[0] >= '0' && ver[0] <= '9' {
			return "Python " + ver
		}
	}
	return ""
}
