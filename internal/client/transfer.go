package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"riglink/internal/config"
	"riglink/internal/protocol"
	"riglink/internal/security"
)

const (
	transferDirConcurrency = 4
	resumableChunkBytes    = 4 * 1024 * 1024 // 4 MiB chunks for instant pause & exact offset resume
)

// TransferProgressFunc reports live streaming transfer progress.
type TransferProgressFunc func(bytesDone, bytesTotal int64, currentFile string)

// TransferOptions configures conflict strategy, resumable task tracking, and callbacks.
type TransferOptions struct {
	Conflict         string // overwrite | skip | rename
	TaskID           string // stable task ID enabling offset resume across pause/resume
	CompletedFiles   map[string]bool
	OnFileCompleted  func(key string)
	OnPartFile       func(localPartPath string)
	OnRemotePartFile func(remotePath, uploadID string)
	OnProgress       TransferProgressFunc
}

// FSTransfer implements the unified fs_transfer MCP tool (upload / download)
// using raw binary HTTP streaming with SHA-256 verification and zero base64 overhead.
func (c *Client) FSTransfer(ctx context.Context, req protocol.FSTransferRequest) (protocol.FSTransferResponse, error) {
	conflict := strings.ToLower(strings.TrimSpace(req.Conflict))
	if conflict == "" {
		if req.Overwrite != nil && !*req.Overwrite {
			conflict = config.ConflictSkip
		} else {
			conflict = config.ConflictOverwrite
		}
	}
	opts := TransferOptions{Conflict: conflict}
	dir := strings.ToLower(strings.TrimSpace(req.Direction))
	switch dir {
	case "upload":
		return c.UploadPathWithOptions(ctx, req.LocalPath, req.RemotePath, opts)
	case "download":
		return c.DownloadPathWithOptions(ctx, req.RemotePath, req.LocalPath, opts)
	default:
		return protocol.FSTransferResponse{}, fmt.Errorf("invalid direction %q (must be upload or download)", req.Direction)
	}
}

func (c *Client) streamHTTPClient(ctx context.Context) (*http.Client, error) {
	base, err := c.ensureClient(ctx)
	if err != nil {
		return nil, err
	}
	// Share the pinned-TLS transport but remove the 150s JSON timeout so large
	// multi-GB transfers are governed strictly by ctx cancellation.
	return &http.Client{
		Transport: base.Transport,
		Timeout:   0,
	}, nil
}

// UploadPath streams a local file or directory recursively to the remote workstation.
func (c *Client) UploadPath(
	ctx context.Context,
	localPath string,
	remotePath string,
	overwrite bool,
	onProgress TransferProgressFunc,
) (protocol.FSTransferResponse, error) {
	conflict := config.ConflictOverwrite
	if !overwrite {
		conflict = "fail"
	}
	return c.UploadPathWithOptions(ctx, localPath, remotePath, TransferOptions{
		Conflict:   conflict,
		OnProgress: onProgress,
	})
}

// UploadPathWithOptions streams a local file or directory recursively with support for
// offset-based pause/resume, conflict policies (overwrite/skip/rename), and multi-worker dirs.
func (c *Client) UploadPathWithOptions(
	ctx context.Context,
	localPath string,
	remotePath string,
	opts TransferOptions,
) (protocol.FSTransferResponse, error) {
	localPath = strings.TrimSpace(localPath)
	remotePath = strings.TrimSpace(remotePath)
	if localPath == "" || remotePath == "" {
		return protocol.FSTransferResponse{}, errors.New("local_path and remote_path are required")
	}

	info, err := os.Stat(localPath)
	if err != nil {
		return protocol.FSTransferResponse{}, fmt.Errorf("stat local path: %w", err)
	}

	type fileJob struct {
		key    string
		local  string
		remote string
		size   int64
	}
	var jobs []fileJob
	var totalBytes int64

	if !info.IsDir() {
		jobs = append(jobs, fileJob{
			key:    filepath.Base(localPath),
			local:  localPath,
			remote: remotePath,
			size:   info.Size(),
		})
		totalBytes = info.Size()
	} else {
		walkErr := filepath.WalkDir(localPath, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(localPath, p)
			if err != nil {
				return err
			}
			dst := joinRemotePath(remotePath, rel)
			jobs = append(jobs, fileJob{key: rel, local: p, remote: dst, size: fi.Size()})
			totalBytes += fi.Size()
			return nil
		})
		if walkErr != nil {
			return protocol.FSTransferResponse{}, walkErr
		}
		if len(jobs) == 0 {
			if _, err := c.FSManage(ctx, protocol.FSManageRequest{Op: "mkdir", Src: remotePath}); err != nil {
				return protocol.FSTransferResponse{}, err
			}
			return protocol.FSTransferResponse{
				Direction:  "upload",
				LocalPath:  localPath,
				RemotePath: remotePath,
			}, nil
		}
	}

	start := time.Now()
	var bytesDone atomic.Int64
	var skippedCount atomic.Int32
	var lastSHA string

	reportDelta := func(fileName string) func(int64) {
		return func(delta int64) {
			cur := bytesDone.Add(delta)
			if cur < 0 {
				cur = 0
			}
			if opts.OnProgress != nil {
				opts.OnProgress(cur, totalBytes, fileName)
			}
		}
	}

	runJob := func(jctx context.Context, j fileJob) (string, error) {
		if opts.CompletedFiles != nil && opts.CompletedFiles[j.key] {
			reportDelta(filepath.Base(j.local))(j.size)
			return "", nil
		}
		sha, skipped, err := c.uploadSingleFileResumable(jctx, j.local, j.remote, j.size, opts, reportDelta(filepath.Base(j.local)))
		if err != nil {
			return "", err
		}
		if skipped {
			skippedCount.Add(1)
		}
		if opts.OnFileCompleted != nil {
			opts.OnFileCompleted(j.key)
		}
		return sha, nil
	}

	if len(jobs) == 1 {
		sha, err := runJob(ctx, jobs[0])
		if err != nil {
			return protocol.FSTransferResponse{}, err
		}
		lastSHA = sha
	} else {
		workers := transferDirConcurrency
		if len(jobs) < workers {
			workers = len(jobs)
		}
		workCtx, cancelWork := context.WithCancel(ctx)
		defer cancelWork()

		jobCh := make(chan fileJob)
		var (
			wg       sync.WaitGroup
			errOnce  sync.Once
			firstErr error
		)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range jobCh {
					if workCtx.Err() != nil {
						return
					}
					if _, err := runJob(workCtx, j); err != nil {
						errOnce.Do(func() {
							firstErr = err
							cancelWork()
						})
						return
					}
				}
			}()
		}
	enqueueUploadLoop:
		for _, j := range jobs {
			select {
			case <-workCtx.Done():
				break enqueueUploadLoop
			case jobCh <- j:
			}
		}
		close(jobCh)
		wg.Wait()
		if firstErr != nil {
			return protocol.FSTransferResponse{}, firstErr
		}
		if ctx.Err() != nil {
			return protocol.FSTransferResponse{}, ctx.Err()
		}
	}

	done := bytesDone.Load()
	elapsed := time.Since(start)
	bps := calcBytesPerSec(done, elapsed)
	return protocol.FSTransferResponse{
		Direction:        "upload",
		LocalPath:        localPath,
		RemotePath:       remotePath,
		FilesTransferred: len(jobs) - int(skippedCount.Load()),
		FilesSkipped:     int(skippedCount.Load()),
		BytesTransferred: done,
		DurationMS:       elapsed.Milliseconds(),
		SpeedMBPS:        calcSpeedMBPS(done, elapsed),
		SpeedBytesPerSec: bps,
		SHA256:           singleOrEmpty(len(jobs), lastSHA),
	}, nil
}

type uploadProbeResp struct {
	Exists     bool  `json:"exists"`
	Offset     int64 `json:"offset"`
	DestExists bool  `json:"dest_exists"`
	DestSize   int64 `json:"dest_size"`
	Resumable  bool  `json:"resumable"`
}

func (c *Client) probeRemoteUploadOffset(ctx context.Context, remoteFile, uploadID string) (uploadProbeResp, bool, error) {
	hc, err := c.streamHTTPClient(ctx)
	if err != nil {
		return uploadProbeResp{}, false, err
	}
	vals := url.Values{}
	vals.Set("path", remoteFile)
	vals.Set("upload_id", uploadID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://riglink.peer/api/v1/fs/upload?"+vals.Encode(), nil)
	if err != nil {
		return uploadProbeResp{}, false, err
	}
	req.Header.Set("Authorization", "Bearer "+c.peer.Token)
	resp, err := hc.Do(req)
	if err != nil {
		return uploadProbeResp{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotFound {
		// Older v0.1.0 host without GET upload probe support.
		return uploadProbeResp{}, false, nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return uploadProbeResp{}, false, fmt.Errorf("probe upload offset (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out uploadProbeResp
	if err := json.Unmarshal(raw, &out); err != nil {
		return uploadProbeResp{}, false, nil
	}
	return out, out.Resumable, nil
}

// AbortRemoteUpload requests the remote host to delete an incomplete
// .riglink-up-<uploadID>.part file after a user cancels a resumable upload.
func (c *Client) AbortRemoteUpload(ctx context.Context, remoteFile, uploadID string) error {
	remoteFile = strings.TrimSpace(remoteFile)
	uploadID = strings.TrimSpace(uploadID)
	if remoteFile == "" || uploadID == "" {
		return nil
	}
	hc, err := c.streamHTTPClient(ctx)
	if err != nil {
		return err
	}
	vals := url.Values{}
	vals.Set("path", remoteFile)
	vals.Set("upload_id", uploadID)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, "https://riglink.peer/api/v1/fs/upload?"+vals.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.peer.Token)
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("abort remote upload (%d)", resp.StatusCode)
	}
	return nil
}

func (c *Client) uploadSingleFileResumable(
	ctx context.Context,
	localFile string,
	remoteFile string,
	size int64,
	opts TransferOptions,
	onDelta func(int64),
) (string, bool, error) {
	// Use chunked offset resume for files larger than one chunk when TaskID is set.
	if opts.TaskID != "" && size > resumableChunkBytes {
		uploadID := stableTransferID(opts.TaskID, remoteFile)
		probe, supported, probeErr := c.probeRemoteUploadOffset(ctx, remoteFile, uploadID)
		if probeErr == nil && supported {
			if probe.DestExists && probe.Offset == 0 && opts.Conflict == config.ConflictSkip {
				if onDelta != nil {
					onDelta(size)
				}
				return "", true, nil
			}
			if opts.OnRemotePartFile != nil {
				opts.OnRemotePartFile(remoteFile, uploadID)
			}
			return c.uploadFileInChunks(ctx, localFile, remoteFile, size, uploadID, probe.Offset, opts.Conflict, onDelta)
		}
	}
	return c.uploadSingleFileWithRetry(ctx, localFile, remoteFile, size, opts.Conflict, onDelta)
}

func (c *Client) uploadFileInChunks(
	ctx context.Context,
	localFile string,
	remoteFile string,
	size int64,
	uploadID string,
	startOffset int64,
	conflict string,
	onDelta func(int64),
) (string, bool, error) {
	f, err := os.Open(localFile)
	if err != nil {
		return "", false, err
	}
	defer f.Close()

	offset := startOffset
	if offset < 0 || offset > size {
		offset = 0
	}
	if offset > 0 && onDelta != nil {
		onDelta(offset)
	}

	// Precompute full file SHA-256 only when finalizing a multi-chunk upload so the
	// host verifies complete file integrity before atomic rename.
	fullSHA, err := hashLocalFileSHA256(localFile)
	if err != nil {
		return "", false, err
	}

	for offset < size {
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return "", false, err
		}
		chunkLen := int64(resumableChunkBytes)
		if size-offset < chunkLen {
			chunkLen = size - offset
		}
		isFinal := offset+chunkLen >= size

		var chunkSent int64
		chunkDelta := func(d int64) {
			chunkSent += d
			if onDelta != nil {
				onDelta(d)
			}
		}

		skipped, actualOff, err := c.sendUploadChunk(ctx, f, remoteFile, uploadID, offset, chunkLen, isFinal, conflict, fullSHA, chunkDelta)
		if err == nil {
			if skipped {
				if rem := size - offset - chunkSent; rem > 0 && onDelta != nil {
					onDelta(rem)
				}
				return "", true, nil
			}
			offset += chunkLen
			continue
		}

		// Handle offset mismatch reported by host by syncing to host's actual offset.
		if actualOff >= 0 && actualOff <= size {
			if onDelta != nil {
				onDelta(actualOff - (offset + chunkSent))
			}
			offset = actualOff
			continue
		}

		if !isRetryableTransferErr(ctx, err) {
			return "", false, err
		}
		// Roll back only this unfinished chunk, reconnect (multi-path racing), and re-probe offset.
		if chunkSent > 0 && onDelta != nil {
			onDelta(-chunkSent)
		}
		if !sleepWithJitter(ctx, 250*time.Millisecond) {
			return "", false, ctx.Err()
		}
		_, _ = c.Connect(ctx, 1)
		if probe, ok, pErr := c.probeRemoteUploadOffset(ctx, remoteFile, uploadID); pErr == nil && ok {
			if probe.Offset >= 0 && probe.Offset <= size && probe.Offset != offset {
				if onDelta != nil {
					onDelta(probe.Offset - offset)
				}
				offset = probe.Offset
			}
		}
	}

	return fullSHA, false, nil
}

func (c *Client) sendUploadChunk(
	ctx context.Context,
	f *os.File,
	remoteFile string,
	uploadID string,
	offset int64,
	chunkLen int64,
	isFinal bool,
	conflict string,
	fullSHA string,
	onDelta func(int64),
) (skipped bool, actualOffset int64, err error) {
	actualOffset = -1
	hc, err := c.streamHTTPClient(ctx)
	if err != nil {
		return false, -1, err
	}

	pr := &progressReader{
		r:       io.LimitReader(f, chunkLen),
		onDelta: onDelta,
	}

	vals := url.Values{}
	vals.Set("path", remoteFile)
	vals.Set("upload_id", uploadID)
	vals.Set("offset", strconv.FormatInt(offset, 10))
	vals.Set("final", strconv.FormatBool(isFinal))
	if conflict == "fail" {
		vals.Set("overwrite", "false")
	} else {
		vals.Set("conflict", config.NormalizeConflictPolicy(conflict))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://riglink.peer/api/v1/fs/upload?"+vals.Encode(), pr)
	if err != nil {
		return false, -1, err
	}
	req.Header.Set("Authorization", "Bearer "+c.peer.Token)
	req.Header.Set("Content-Type", "application/octet-stream")
	if isFinal && fullSHA != "" {
		req.Header.Set("X-Expected-SHA256", fullSHA)
	}
	req.ContentLength = chunkLen

	resp, err := hc.Do(req)
	if err != nil {
		return false, -1, err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusConflict {
		var cm struct {
			Error        string `json:"error"`
			Code         string `json:"code"`
			ActualOffset *int64 `json:"actual_offset"`
		}
		if json.Unmarshal(raw, &cm) == nil && cm.Code == "offset_mismatch" && cm.ActualOffset != nil {
			return false, *cm.ActualOffset, errors.New(cm.Error)
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var ae protocol.APIError
		if json.Unmarshal(raw, &ae) == nil && ae.Error != "" {
			return false, -1, &RemoteAPIError{Status: resp.StatusCode, Code: ae.Code, Message: ae.Error}
		}
		return false, -1, fmt.Errorf("upload chunk failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var out struct {
		Skipped bool   `json:"skipped"`
		SHA256  string `json:"sha256"`
	}
	_ = json.Unmarshal(raw, &out)
	if out.Skipped {
		return true, -1, nil
	}
	if isFinal && out.SHA256 != "" && fullSHA != "" && !strings.EqualFold(out.SHA256, fullSHA) {
		return false, -1, fmt.Errorf("upload SHA-256 verification failed: local=%s remote=%s", fullSHA, out.SHA256)
	}
	return false, -1, nil
}

func (c *Client) uploadSingleFileWithRetry(
	ctx context.Context,
	localFile string,
	remoteFile string,
	size int64,
	conflict string,
	onDelta func(int64),
) (string, bool, error) {
	var sentThisAttempt int64
	wrappedDelta := func(delta int64) {
		sentThisAttempt += delta
		if onDelta != nil {
			onDelta(delta)
		}
	}
	sha, skipped, err := c.uploadSingleFile(ctx, localFile, remoteFile, size, conflict, wrappedDelta)
	if err == nil || !isRetryableTransferErr(ctx, err) {
		return sha, skipped, err
	}
	if sentThisAttempt > 0 && onDelta != nil {
		onDelta(-sentThisAttempt)
	}
	sentThisAttempt = 0
	if !sleepWithJitter(ctx, 250*time.Millisecond) {
		return "", false, ctx.Err()
	}
	_, _ = c.Connect(ctx, 1)
	return c.uploadSingleFile(ctx, localFile, remoteFile, size, conflict, wrappedDelta)
}

func (c *Client) uploadSingleFile(
	ctx context.Context,
	localFile string,
	remoteFile string,
	size int64,
	conflict string,
	onDelta func(int64),
) (string, bool, error) {
	hc, err := c.streamHTTPClient(ctx)
	if err != nil {
		return "", false, err
	}

	f, err := os.Open(localFile)
	if err != nil {
		return "", false, err
	}
	defer f.Close()

	hasher := sha256.New()
	pr := &progressReader{
		r:       io.TeeReader(f, hasher),
		onDelta: onDelta,
	}

	vals := url.Values{}
	vals.Set("path", remoteFile)
	if conflict == "fail" {
		vals.Set("overwrite", "false")
	} else {
		norm := config.NormalizeConflictPolicy(conflict)
		vals.Set("overwrite", strconv.FormatBool(norm == config.ConflictOverwrite))
		vals.Set("conflict", norm)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://riglink.peer/api/v1/fs/upload?"+vals.Encode(), pr)
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Authorization", "Bearer "+c.peer.Token)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.ContentLength = size

	resp, err := hc.Do(req)
	if err != nil {
		return "", false, err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var ae protocol.APIError
		if json.Unmarshal(raw, &ae) == nil && ae.Error != "" {
			return "", false, &RemoteAPIError{Status: resp.StatusCode, Code: ae.Code, Message: ae.Error}
		}
		return "", false, fmt.Errorf("upload failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var out struct {
		Bytes   int64  `json:"bytes"`
		SHA256  string `json:"sha256"`
		Skipped bool   `json:"skipped"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", false, fmt.Errorf("decode upload response: %w", err)
	}
	if out.Skipped {
		return "", true, nil
	}
	localSHA := hex.EncodeToString(hasher.Sum(nil))
	if out.SHA256 != "" && !strings.EqualFold(out.SHA256, localSHA) {
		return "", false, fmt.Errorf("upload SHA-256 verification failed: local=%s remote=%s", localSHA, out.SHA256)
	}
	return localSHA, false, nil
}

// DownloadPath streams a remote file or directory recursively to the local machine.
func (c *Client) DownloadPath(
	ctx context.Context,
	remotePath string,
	localPath string,
	overwrite bool,
	onProgress TransferProgressFunc,
) (protocol.FSTransferResponse, error) {
	conflict := config.ConflictOverwrite
	if !overwrite {
		conflict = "fail"
	}
	return c.DownloadPathWithOptions(ctx, remotePath, localPath, TransferOptions{
		Conflict:   conflict,
		OnProgress: onProgress,
	})
}

// DownloadPathWithOptions streams a remote file or directory recursively with
// offset-based pause/resume, conflict policies, and multi-worker directory downloads.
func (c *Client) DownloadPathWithOptions(
	ctx context.Context,
	remotePath string,
	localPath string,
	opts TransferOptions,
) (protocol.FSTransferResponse, error) {
	remotePath = strings.TrimSpace(remotePath)
	localPath = strings.TrimSpace(localPath)
	if remotePath == "" || localPath == "" {
		return protocol.FSTransferResponse{}, errors.New("remote_path and local_path are required")
	}

	listResp, err := c.FSList(ctx, protocol.FSListRequest{
		Path:          remotePath,
		Depth:         1,
		IncludeHidden: true,
	})
	if err != nil {
		return protocol.FSTransferResponse{}, err
	}

	type dlJob struct {
		key    string
		remote string
		local  string
		size   int64
	}
	var jobs []dlJob
	var totalBytes int64

	isSingleFile := len(listResp.Entries) == 1 &&
		listResp.Entries[0].Type == "file" &&
		strings.EqualFold(filepath.Clean(listResp.Entries[0].Path), filepath.Clean(listResp.Path))

	if isSingleFile {
		jobs = append(jobs, dlJob{
			key:    filepath.Base(localPath),
			remote: listResp.Entries[0].Path,
			local:  localPath,
			size:   listResp.Entries[0].Size,
		})
		totalBytes = listResp.Entries[0].Size
	} else {
		var walkRemote func(rDir, lDir, relPrefix string) error
		walkRemote = func(rDir, lDir, relPrefix string) error {
			lr, err := c.FSList(ctx, protocol.FSListRequest{Path: rDir, Depth: 1, IncludeHidden: true})
			if err != nil {
				return err
			}
			for _, e := range lr.Entries {
				dstLocal := filepath.Join(lDir, e.Name)
				relKey := e.Name
				if relPrefix != "" {
					relKey = relPrefix + "/" + e.Name
				}
				if e.Type == "dir" {
					if err := walkRemote(e.Path, dstLocal, relKey); err != nil {
						return err
					}
				} else if e.Type == "file" {
					jobs = append(jobs, dlJob{key: relKey, remote: e.Path, local: dstLocal, size: e.Size})
					totalBytes += e.Size
				}
			}
			return nil
		}
		if err := walkRemote(listResp.Path, localPath, ""); err != nil {
			return protocol.FSTransferResponse{}, err
		}
		if len(jobs) == 0 {
			if err := os.MkdirAll(localPath, 0o755); err != nil {
				return protocol.FSTransferResponse{}, err
			}
			return protocol.FSTransferResponse{
				Direction:  "download",
				LocalPath:  localPath,
				RemotePath: remotePath,
			}, nil
		}
	}

	start := time.Now()
	var bytesDone atomic.Int64
	var skippedCount atomic.Int32
	var lastSHA string

	reportDelta := func(fileName string) func(int64) {
		return func(delta int64) {
			cur := bytesDone.Add(delta)
			if cur < 0 {
				cur = 0
			}
			if opts.OnProgress != nil {
				opts.OnProgress(cur, totalBytes, fileName)
			}
		}
	}

	runJob := func(jctx context.Context, j dlJob) (string, error) {
		if opts.CompletedFiles != nil && opts.CompletedFiles[j.key] {
			reportDelta(filepath.Base(j.local))(j.size)
			return "", nil
		}
		sha, skipped, err := c.downloadSingleFileWithRetry(jctx, j.remote, j.local, j.size, opts, reportDelta(filepath.Base(j.local)))
		if err != nil {
			return "", err
		}
		if skipped {
			skippedCount.Add(1)
		}
		if opts.OnFileCompleted != nil {
			opts.OnFileCompleted(j.key)
		}
		return sha, nil
	}

	if len(jobs) == 1 {
		sha, err := runJob(ctx, jobs[0])
		if err != nil {
			return protocol.FSTransferResponse{}, err
		}
		lastSHA = sha
	} else {
		workers := transferDirConcurrency
		if len(jobs) < workers {
			workers = len(jobs)
		}
		workCtx, cancelWork := context.WithCancel(ctx)
		defer cancelWork()

		jobCh := make(chan dlJob)
		var (
			wg       sync.WaitGroup
			errOnce  sync.Once
			firstErr error
		)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range jobCh {
					if workCtx.Err() != nil {
						return
					}
					if _, err := runJob(workCtx, j); err != nil {
						errOnce.Do(func() {
							firstErr = err
							cancelWork()
						})
						return
					}
				}
			}()
		}
	enqueueDownloadLoop:
		for _, j := range jobs {
			select {
			case <-workCtx.Done():
				break enqueueDownloadLoop
			case jobCh <- j:
			}
		}
		close(jobCh)
		wg.Wait()
		if firstErr != nil {
			return protocol.FSTransferResponse{}, firstErr
		}
		if ctx.Err() != nil {
			return protocol.FSTransferResponse{}, ctx.Err()
		}
	}

	done := bytesDone.Load()
	elapsed := time.Since(start)
	bps := calcBytesPerSec(done, elapsed)
	return protocol.FSTransferResponse{
		Direction:        "download",
		LocalPath:        localPath,
		RemotePath:       remotePath,
		FilesTransferred: len(jobs) - int(skippedCount.Load()),
		FilesSkipped:     int(skippedCount.Load()),
		BytesTransferred: done,
		DurationMS:       elapsed.Milliseconds(),
		SpeedMBPS:        calcSpeedMBPS(done, elapsed),
		SpeedBytesPerSec: bps,
		SHA256:           singleOrEmpty(len(jobs), lastSHA),
	}, nil
}

func (c *Client) downloadSingleFileWithRetry(
	ctx context.Context,
	remoteFile string,
	localFile string,
	knownSize int64,
	opts TransferOptions,
	onDelta func(int64),
) (string, bool, error) {
	var recvThisAttempt int64
	wrappedDelta := func(delta int64) {
		recvThisAttempt += delta
		if onDelta != nil {
			onDelta(delta)
		}
	}
	sha, skipped, err := c.downloadSingleFile(ctx, remoteFile, localFile, knownSize, opts, wrappedDelta)
	if err == nil || !isRetryableTransferErr(ctx, err) {
		return sha, skipped, err
	}
	if recvThisAttempt > 0 && onDelta != nil {
		onDelta(-recvThisAttempt)
	}
	recvThisAttempt = 0
	if !sleepWithJitter(ctx, 250*time.Millisecond) {
		return "", false, ctx.Err()
	}
	_, _ = c.Connect(ctx, 1)
	return c.downloadSingleFile(ctx, remoteFile, localFile, knownSize, opts, wrappedDelta)
}

func (c *Client) downloadSingleFile(
	ctx context.Context,
	remoteFile string,
	localFile string,
	knownSize int64,
	opts TransferOptions,
	onDelta func(int64),
) (string, bool, error) {
	targetLocal := localFile
	if _, err := os.Stat(targetLocal); err == nil {
		switch opts.Conflict {
		case "fail":
			return "", false, fmt.Errorf("local file already exists and overwrite=false: %s", targetLocal)
		case config.ConflictSkip:
			if knownSize > 0 && onDelta != nil {
				onDelta(knownSize)
			}
			return "", true, nil
		case config.ConflictRename:
			targetLocal = uniqueLocalPath(targetLocal)
		}
	}

	parent := filepath.Dir(targetLocal)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return "", false, err
	}

	var partPath string
	var resumeOffset int64
	keepPart := opts.TaskID != ""
	if opts.TaskID != "" {
		partPath = filepath.Join(parent, ".riglink-dl-"+stableTransferID(opts.TaskID, remoteFile)+".part")
		if opts.OnPartFile != nil {
			opts.OnPartFile(partPath)
		}
		if fi, err := os.Stat(partPath); err == nil && !fi.IsDir() && fi.Size() > 0 {
			if knownSize <= 0 || fi.Size() < knownSize {
				resumeOffset = fi.Size()
			} else if knownSize > 0 && fi.Size() > knownSize {
				_ = os.Remove(partPath)
			}
		}
	}

	hc, err := c.streamHTTPClient(ctx)
	if err != nil {
		return "", false, err
	}

	vals := url.Values{}
	vals.Set("path", remoteFile)
	if resumeOffset > 0 {
		vals.Set("offset", strconv.FormatInt(resumeOffset, 10))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://riglink.peer/api/v1/fs/download?"+vals.Encode(), nil)
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Authorization", "Bearer "+c.peer.Token)

	resp, err := hc.Do(req)
	if err != nil {
		return "", false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && resumeOffset > 0 {
		_ = os.Remove(partPath)
		return "", false, errors.New("resume offset invalidated; retrying from byte 0")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var ae protocol.APIError
		if json.Unmarshal(raw, &ae) == nil && ae.Error != "" {
			return "", false, &RemoteAPIError{Status: resp.StatusCode, Code: ae.Code, Message: ae.Error}
		}
		return "", false, fmt.Errorf("download failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	expectedTotal := int64(-1)
	if szStr := strings.TrimSpace(resp.Header.Get("X-File-Size")); szStr != "" {
		if parsed, parseErr := strconv.ParseInt(szStr, 10, 64); parseErr == nil && parsed >= 0 {
			expectedTotal = parsed
		}
	} else if resp.ContentLength >= 0 {
		expectedTotal = resp.ContentLength
	}

	// Verify whether the host honored our requested offset (backward compatible with v0.1.0 hosts).
	appliedOffset := int64(0)
	if offStr := strings.TrimSpace(resp.Header.Get("X-File-Offset")); offStr != "" {
		if parsed, pErr := strconv.ParseInt(offStr, 10, 64); pErr == nil && parsed == resumeOffset && parsed > 0 {
			appliedOffset = parsed
		}
	}

	var tmp *os.File
	if keepPart {
		flags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		if appliedOffset > 0 {
			flags = os.O_WRONLY | os.O_APPEND
		}
		tmp, err = os.OpenFile(partPath, flags, 0o644)
		if err != nil {
			return "", false, err
		}
	} else {
		tmp, err = os.CreateTemp(parent, ".riglink-dl-*")
		if err != nil {
			return "", false, err
		}
		partPath = tmp.Name()
	}

	cleanup := !keepPart
	defer func() {
		if cleanup && partPath != "" {
			_ = os.Remove(partPath)
		}
	}()

	if appliedOffset > 0 && onDelta != nil {
		onDelta(appliedOffset)
	}

	hasher := sha256.New()
	pr := &progressReader{r: resp.Body, onDelta: onDelta}
	written, err := io.Copy(io.MultiWriter(tmp, hasher), pr)
	if err != nil {
		_ = tmp.Sync()
		_ = tmp.Close()
		return "", false, err
	}

	totalReceived := appliedOffset + written
	if expectedTotal >= 0 && totalReceived != expectedTotal {
		_ = tmp.Sync()
		_ = tmp.Close()
		return "", false, fmt.Errorf("download truncated: received %d bytes, expected %d", totalReceived, expectedTotal)
	}

	streamSHA := hex.EncodeToString(hasher.Sum(nil))
	if appliedOffset == 0 {
		remoteSHA := strings.TrimSpace(resp.Trailer.Get("X-Content-SHA256"))
		if remoteSHA == "" {
			remoteSHA = strings.TrimSpace(resp.Header.Get("X-Content-SHA256"))
		}
		if remoteSHA != "" && !strings.EqualFold(remoteSHA, streamSHA) {
			_ = tmp.Close()
			_ = os.Remove(partPath)
			return "", false, fmt.Errorf("download SHA-256 verification failed: local=%s remote=%s", streamSHA, remoteSHA)
		}
	} else {
		rangeSHA := strings.TrimSpace(resp.Trailer.Get("X-Range-SHA256"))
		if rangeSHA != "" && !strings.EqualFold(rangeSHA, streamSHA) {
			_ = tmp.Close()
			_ = os.Remove(partPath)
			return "", false, fmt.Errorf("resumed range SHA-256 verification failed: local=%s remote=%s", streamSHA, rangeSHA)
		}
	}

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", false, err
	}
	if err := tmp.Close(); err != nil {
		return "", false, err
	}
	if err := config.RenameOverwrite(partPath, targetLocal); err != nil {
		return "", false, err
	}
	cleanup = false

	if appliedOffset > 0 {
		if full, hErr := hashLocalFileSHA256(targetLocal); hErr == nil {
			return full, false, nil
		}
	}
	return streamSHA, false, nil
}

func isRetryableTransferErr(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	var apiErr *RemoteAPIError
	if errors.As(err, &apiErr) ||
		errors.Is(err, security.ErrCertFingerprintMismatch) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, os.ErrPermission) {
		return false
	}
	return true
}

func sleepWithJitter(ctx context.Context, base time.Duration) bool {
	wait := base + time.Duration(rand.Int63n(int64(base/2+1)))
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

type progressReader struct {
	r       io.Reader
	onDelta func(int64)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 && p.onDelta != nil {
		p.onDelta(int64(n))
	}
	return n, err
}

func joinRemotePath(base, rel string) string {
	base = strings.TrimRight(base, `\/`)
	rel = strings.ReplaceAll(rel, "/", `\`)
	return base + `\` + strings.TrimLeft(rel, `\`)
}

func stableTransferID(taskID, targetPath string) string {
	sum := sha256.Sum256([]byte(taskID + "|" + strings.ToLower(strings.TrimSpace(targetPath))))
	return hex.EncodeToString(sum[:12])
}

func hashLocalFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func uniqueLocalPath(path string) string {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	for i := 1; i < 1000; i++ {
		cand := filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
		if _, err := os.Stat(cand); os.IsNotExist(err) {
			return cand
		}
	}
	return filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, time.Now().Unix(), ext))
}

func calcBytesPerSec(bytes int64, d time.Duration) float64 {
	secs := d.Seconds()
	if secs <= 0.0001 || bytes <= 0 {
		return 0
	}
	return math.Round((float64(bytes)/secs)*100) / 100
}

func calcSpeedMBPS(bytes int64, d time.Duration) float64 {
	secs := d.Seconds()
	if secs <= 0.0001 || bytes <= 0 {
		return 0
	}
	mb := float64(bytes) / (1024.0 * 1024.0)
	return math.Round((mb/secs)*100) / 100
}

func singleOrEmpty(count int, sha string) string {
	if count == 1 {
		return sha
	}
	return ""
}
