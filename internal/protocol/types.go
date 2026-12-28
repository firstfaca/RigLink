package protocol

import "time"

// APIError is the uniform JSON error envelope returned by /api/v1/* endpoints.
type APIError struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
}

// PairRequest is submitted by the controller to POST /api/v1/pair.
type PairRequest struct {
	DeviceName string `json:"device_name"`
	Code       string `json:"code"`
}

// PairResponse is returned by the host on successful pairing.
type PairResponse struct {
	DeviceID   string   `json:"device_id"`
	HostName   string   `json:"host_name"`
	ClientID   string   `json:"client_id"`
	Token      string   `json:"token"`
	Endpoints  []string `json:"endpoints"`
	CertSHA256 string   `json:"cert_sha256"`
}

// PingResponse is returned by GET /api/v1/ping.
type PingResponse struct {
	OK          bool      `json:"ok"`
	DeviceID    string    `json:"device_id"`
	HostName    string    `json:"host_name"`
	Version     string    `json:"version,omitempty"`
	Time        time.Time `json:"time"`
	AccessMode  string    `json:"access_mode"`
	AuthChecked bool      `json:"auth_checked"`
}

// DiskInfo describes a disk drive on the remote host.
type DiskInfo struct {
	Path      string `json:"path"`
	DriveType string `json:"drive_type"`
	TotalGB   float64 `json:"total_gb"`
	FreeGB    float64 `json:"free_gb"`
}

// GPUProcess describes one compute process occupying GPU VRAM.
type GPUProcess struct {
	GPUUUID     string `json:"-"`
	PID         int    `json:"pid"`
	ProcessName string `json:"process_name"`
	UsedMB      int    `json:"used_mb"`
}

// GPUInfo describes one NVIDIA GPU discovered via nvidia-smi.
type GPUInfo struct {
	Index               int          `json:"index"`
	UUID                string       `json:"uuid,omitempty"`
	Name                string       `json:"name"`
	MemoryUsedMB        int          `json:"memory_used_mb"`
	MemoryFreeMB        int          `json:"memory_free_mb"`
	MemoryTotalMB       int          `json:"memory_total_mb"`
	UtilPercent         int          `json:"util_percent"`
	Processes           []GPUProcess `json:"processes,omitempty"`
	DesktopProcessCount int          `json:"desktop_process_count,omitempty"`
}

// GPUStatus wraps GPU telemetry with graceful degradation details.
type GPUStatus struct {
	Available bool      `json:"available"`
	Note      string    `json:"note,omitempty"`
	GPUs      []GPUInfo `json:"gpus,omitempty"`
}

// ToolEnv describes an automatically discovered tool or runtime environment.
type ToolEnv struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Version string `json:"version,omitempty"`
	Kind    string `json:"kind,omitempty"` // system, conda, venv, uv
}

// HostInfoResponse is returned by host_info / GET /api/v1/host_info.
type HostInfoResponse struct {
	DeviceID         string     `json:"device_id"`
	HostName         string     `json:"host_name"`
	Version          string     `json:"version,omitempty"`
	OS               string     `json:"os"`
	Arch             string     `json:"arch"`
	NumCPU           int        `json:"num_cpu"`
	CPUPercent       float64    `json:"cpu_percent"`
	MemoryTotalMB    uint64     `json:"memory_total_mb"`
	MemoryAvailMB    uint64     `json:"memory_avail_mb"`
	UserHome         string     `json:"user_home,omitempty"`
	DesktopDir       string     `json:"desktop_dir,omitempty"`
	BaseDir          string     `json:"base_dir,omitempty"`
	Disks            []DiskInfo `json:"disks"`
	AccessMode       string     `json:"access_mode"`
	AllowedRoots     []string   `json:"allowed_roots,omitempty"`
	EnableShell      bool       `json:"enable_shell"`
	DefaultShell     string     `json:"default_shell"`
	GPU              GPUStatus  `json:"gpu"`
	Envs             []ToolEnv  `json:"envs"`
	EnvsCachedAt     time.Time  `json:"envs_cached_at"`
	ActiveJobSummary JobSummary `json:"active_job_summary"`
}

// JobSummary summarizes active jobs on the host.
type JobSummary struct {
	Running    int `json:"running"`
	WaitingGPU int `json:"waiting_gpu"`
	Queued     int `json:"queued"`
}

// --- Filesystem tool payloads ---

type FSListRequest struct {
	Path          string `json:"path"`
	Depth         int    `json:"depth,omitempty"`
	Glob          string `json:"glob,omitempty"`
	IncludeHidden bool   `json:"include_hidden,omitempty"`
}

type FSEntry struct {
	Path    string    `json:"path"`
	Name    string    `json:"name"`
	Type    string    `json:"type"` // file, dir, symlink
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
	Hidden  bool      `json:"hidden,omitempty"`
}

type FSListResponse struct {
	Path      string    `json:"path"`
	Entries   []FSEntry `json:"entries"`
	Truncated bool      `json:"truncated,omitempty"`
}

type FSReadRequest struct {
	Path      string `json:"path"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
}

type FSReadResponse struct {
	Path       string `json:"path"`
	StartLine  int    `json:"start_line"`
	EndLine    int    `json:"end_line"`
	TotalLines int    `json:"total_lines"`
	SizeBytes  int64  `json:"size_bytes"`
	HasBOM     bool   `json:"has_bom,omitempty"`
	Truncated  bool   `json:"truncated"`
	Content    string `json:"content"`
}

type FSWriteRequest struct {
	Path       string `json:"path"`
	Content    string `json:"content"`
	CreateDirs *bool  `json:"create_dirs,omitempty"`
}

type FSWriteResponse struct {
	Path         string `json:"path"`
	BytesWritten int    `json:"bytes_written"`
	LineEnding   string `json:"line_ending,omitempty"`
	HasBOM       bool   `json:"has_bom,omitempty"`
	BackupPath   string `json:"backup_path,omitempty"`
}

type FSEditOp struct {
	OldText    string `json:"old_text"`
	NewText    string `json:"new_text"`
	ReplaceAll bool   `json:"replace_all,omitempty"`
}

type FSEditRequest struct {
	Path       string     `json:"path"`
	OldText    string     `json:"old_text,omitempty"`
	NewText    string     `json:"new_text,omitempty"`
	ReplaceAll bool       `json:"replace_all,omitempty"`
	Edits      []FSEditOp `json:"edits,omitempty"`
}

type FSEditResponse struct {
	Path         string `json:"path"`
	Replacements int    `json:"replacements"`
	LineEnding   string `json:"line_ending"` // CRLF or LF
	HasBOM       bool   `json:"has_bom,omitempty"`
	BackupPath   string `json:"backup_path,omitempty"`
}

type FSSearchRequest struct {
	Root       string `json:"root"`
	Pattern    string `json:"pattern"`
	IsRegex    bool   `json:"is_regex,omitempty"`
	FileGlob   string `json:"file_glob,omitempty"`
	MaxResults int    `json:"max_results,omitempty"`
}

type FSSearchMatch struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

type FSSearchResponse struct {
	Root      string          `json:"root"`
	Matches   []FSSearchMatch `json:"matches"`
	Truncated bool            `json:"truncated"`
}

type FSManageRequest struct {
	Op        string `json:"op"` // mkdir, move, copy, delete
	Src       string `json:"src"`
	Dst       string `json:"dst,omitempty"`
	Recursive bool   `json:"recursive,omitempty"`
}

type FSManageResponse struct {
	Op       string `json:"op"`
	Src      string `json:"src"`
	Dst      string `json:"dst,omitempty"`
	Recycled bool   `json:"recycled,omitempty"`
	Message  string `json:"message"`
}

// --- Streaming cross-machine file transfer (zero base64 in MCP context) ---

type FSTransferRequest struct {
	Direction  string `json:"direction"` // upload (local -> remote) | download (remote -> local)
	LocalPath  string `json:"local_path"`
	RemotePath string `json:"remote_path"`
	Overwrite  *bool  `json:"overwrite,omitempty"`
	Conflict   string `json:"conflict,omitempty"` // overwrite | skip | rename
}

type FSTransferResponse struct {
	Direction        string  `json:"direction"`
	LocalPath        string  `json:"local_path"`
	RemotePath       string  `json:"remote_path"`
	FilesTransferred int     `json:"files_transferred"`
	FilesSkipped     int     `json:"files_skipped,omitempty"`
	BytesTransferred int64   `json:"bytes_transferred"`
	DurationMS       int64   `json:"duration_ms"`
	SpeedMBPS        float64 `json:"speed_mbps"`
	SpeedBytesPerSec float64 `json:"speed_bytes_per_sec,omitempty"`
	SHA256           string  `json:"sha256,omitempty"`
}

// SpeedTestResult holds bidirectional in-memory link throughput and jitter measurements.
type SpeedTestResult struct {
	DownloadBytesPerSec float64 `json:"download_bytes_per_sec"`
	UploadBytesPerSec   float64 `json:"upload_bytes_per_sec"`
	DownloadBytes       int64   `json:"download_bytes"`
	UploadBytes         int64   `json:"upload_bytes"`
	DownloadMS          int64   `json:"download_ms"`
	UploadMS            int64   `json:"upload_ms"`
	RTTMinMS            float64 `json:"rtt_min_ms"`
	RTTAvgMS            float64 `json:"rtt_avg_ms"`
	RTTP95MS            float64 `json:"rtt_p95_ms"`
	JitterMS            float64 `json:"jitter_ms"`
	LossPct             float64 `json:"loss_pct"`
	PathType            string  `json:"path_type"`
	Endpoint            string  `json:"endpoint"`
	DurationMS          int64   `json:"duration_ms"`
}

// --- Short command execution ---

type ExecCmdRequest struct {
	Command  string `json:"command"`
	Cwd      string `json:"cwd,omitempty"`
	Shell    string `json:"shell,omitempty"` // powershell | cmd
	CondaEnv string `json:"conda_env,omitempty"`
	TimeoutS int    `json:"timeout_s,omitempty"`
}

type ExecCmdResponse struct {
	ExitCode   int    `json:"exit_code"`
	TimedOut   bool   `json:"timed_out"`
	DurationMS int64  `json:"duration_ms"`
	Output     string `json:"output"`
	Truncated  bool   `json:"truncated"`
	Shell      string `json:"shell"`
	Cwd        string `json:"cwd"`
}

// --- Async Jobs ---

type JobState string

const (
	JobQueued     JobState = "queued"
	JobWaitingGPU JobState = "waiting_gpu"
	JobRunning    JobState = "running"
	JobSucceeded  JobState = "succeeded"
	JobFailed     JobState = "failed"
	JobCancelled  JobState = "cancelled"
	JobTimedOut   JobState = "timed_out"
)

type VRAMMode string

const (
	VRAMExclusive VRAMMode = "exclusive"
	VRAMShared    VRAMMode = "shared"
	VRAMCPUOnly   VRAMMode = "cpu_only"
)

type JobStartRequest struct {
	Command        string   `json:"command"`
	Cwd            string   `json:"cwd,omitempty"`
	Shell          string   `json:"shell,omitempty"`
	CondaEnv       string   `json:"conda_env,omitempty"`
	VRAMMode       VRAMMode `json:"vram_mode,omitempty"`
	GPUIndex       *int     `json:"gpu_index,omitempty"`
	RequiredVRAMMB int      `json:"required_vram_mb,omitempty"`
	TimeoutS       int      `json:"timeout_s,omitempty"`
	IdempotencyKey string   `json:"idempotency_key,omitempty"`
	WaitS          int      `json:"wait_s,omitempty"` // Optional short sync wait (0-10s) to capture quick job completion + initial log
}

type JobMeta struct {
	JobID          string     `json:"job_id"`
	IdempotencyKey string     `json:"idempotency_key,omitempty"`
	Deduplicated   bool       `json:"deduplicated,omitempty"`
	Command        string     `json:"command"`
	Cwd            string     `json:"cwd"`
	Shell          string     `json:"shell"`
	CondaEnv       string     `json:"conda_env,omitempty"`
	VRAMMode       VRAMMode   `json:"vram_mode"`
	GPUIndex       *int       `json:"gpu_index,omitempty"`
	AssignedGPU    *int       `json:"assigned_gpu,omitempty"`
	RequiredVRAMMB int        `json:"required_vram_mb"`
	TimeoutS       int        `json:"timeout_s"`
	State          JobState   `json:"state"`
	ExitCode       *int       `json:"exit_code,omitempty"`
	PID            int        `json:"pid,omitempty"`
	WaitReason     string     `json:"wait_reason,omitempty"`
	Error          string     `json:"error,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	StartedAt      *time.Time `json:"started_at,omitempty"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
	DurationMS     int64      `json:"duration_ms,omitempty"`
	InitialLog     string     `json:"initial_log,omitempty"`
}

type JobStatusResponse struct {
	Job  *JobMeta  `json:"job,omitempty"`
	Jobs []JobMeta `json:"jobs,omitempty"`
}

type JobLogsRequest struct {
	JobID      string `json:"job_id"`
	Lines      int    `json:"lines,omitempty"`
	Mode       string `json:"mode,omitempty"` // tail (default) | head | range
	OffsetLine int    `json:"offset_line,omitempty"`
	LimitLines int    `json:"limit_lines,omitempty"`
}

type JobLogsResponse struct {
	JobID          string   `json:"job_id"`
	State          JobState `json:"state"`
	Mode           string   `json:"mode"`
	TotalLines     int      `json:"total_lines"`
	StartLine      int      `json:"start_line"`
	EndLine        int      `json:"end_line"`
	LinesRequested int      `json:"lines_requested"`
	LinesReturned  int      `json:"lines_returned"`
	Truncated      bool     `json:"truncated"`
	Log            string   `json:"log"`
}

type JobKillResponse struct {
	JobID        string     `json:"job_id"`
	State        JobState   `json:"state"`
	Message      string     `json:"message"`
	GPUAfterKill *GPUStatus `json:"gpu_after_kill,omitempty"`
}
