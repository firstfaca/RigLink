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

	"riglink/internal/protocol"
	"riglink/internal/security"
)

const transferDirConcurrency = 4

// TransferProgressFunc reports live streaming transfer progress.
type TransferProgressFunc func(bytesDone, bytesTotal int64, currentFile string)

// FSTransfer implements the unified fs_transfer MCP tool (upload / download)
// using raw binary HTTP streaming with SHA-256 verification and zero base64 overhead.
func (c *Client) FSTransfer(ctx context.Context, req protocol.FSTransferRequest) (protocol.FSTransferResponse, error) {
	overwrite := true
	if req.Overwrite != nil {
		overwrite = *req.Overwrite
	}
	dir := strings.ToLower(strings.TrimSpace(req.Direction))
	switch dir {
	case "upload":
		return c.UploadPath(ctx, req.LocalPath, req.RemotePath, overwrite, nil)
	case "download":
		return c.DownloadPath(ctx, req.RemotePath, req.LocalPath, overwrite, nil)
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
		local  string
		remote string
		size   int64
	}
	var jobs []fileJob
	var totalBytes int64

	if !info.IsDir() {
		jobs = append(jobs, fileJob{local: localPath, remote: remotePath, size: info.Size()})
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
			// Remote host is Windows; join cleanly with backslashes.
			dst := joinRemotePath(remotePath, rel)
			jobs = append(jobs, fileJob{local: p, remote: dst, size: fi.Size()})
			totalBytes += fi.Size()
			return nil
		})
		if walkErr != nil {
			return protocol.FSTransferResponse{}, walkErr
		}
		if len(jobs) == 0 {
			// Empty directory: create it remotely.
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
	var lastSHA string

	reportDelta := func(fileName string) func(int64) {
		return func(delta int64) {
			cur := bytesDone.Add(delta)
			if cur < 0 {
				cur = 0
			}
			if onProgress != nil {
				onProgress(cur, totalBytes, fileName)
			}
		}
	}

	if len(jobs) == 1 {
		j := jobs[0]
		sha, err := c.uploadSingleFileWithRetry(ctx, j.local, j.remote, j.size, overwrite, reportDelta(filepath.Base(j.local)))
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
					if _, err := c.uploadSingleFileWithRetry(workCtx, j.local, j.remote, j.size, overwrite, reportDelta(filepath.Base(j.local))); err != nil {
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
	return protocol.FSTransferResponse{
		Direction:        "upload",
		LocalPath:        localPath,
		RemotePath:       remotePath,
		FilesTransferred: len(jobs),
		BytesTransferred: done,
		DurationMS:       elapsed.Milliseconds(),
		SpeedMBPS:        calcSpeedMBPS(done, elapsed),
		SHA256:           singleOrEmpty(len(jobs), lastSHA),
	}, nil
}

func (c *Client) uploadSingleFileWithRetry(
	ctx context.Context,
	localFile string,
	remoteFile string,
	size int64,
	overwrite bool,
	onDelta func(int64),
) (string, error) {
	var sentThisAttempt int64
	wrappedDelta := func(delta int64) {
		sentThisAttempt += delta
		if onDelta != nil {
			onDelta(delta)
		}
	}
	sha, err := c.uploadSingleFile(ctx, localFile, remoteFile, size, overwrite, wrappedDelta)
	if err == nil || !isRetryableTransferErr(ctx, err) {
		return sha, err
	}
	// Roll back partial progress before reconnecting and retrying once.
	if sentThisAttempt > 0 && onDelta != nil {
		onDelta(-sentThisAttempt)
	}
	sentThisAttempt = 0
	if !sleepWithJitter(ctx, 250*time.Millisecond) {
		return "", ctx.Err()
	}
	_, _ = c.Connect(ctx, 1)
	return c.uploadSingleFile(ctx, localFile, remoteFile, size, overwrite, wrappedDelta)
}

func (c *Client) uploadSingleFile(
	ctx context.Context,
	localFile string,
	remoteFile string,
	size int64,
	overwrite bool,
	onDelta func(int64),
) (string, error) {
	hc, err := c.streamHTTPClient(ctx)
	if err != nil {
		return "", err
	}

	f, err := os.Open(localFile)
	if err != nil {
		return "", err
	}
	defer f.Close()

	hasher := sha256.New()
	pr := &progressReader{
		r:       io.TeeReader(f, hasher),
		onDelta: onDelta,
	}

	vals := url.Values{}
	vals.Set("path", remoteFile)
	vals.Set("overwrite", strconv.FormatBool(overwrite))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://riglink.peer/api/v1/fs/upload?"+vals.Encode(), pr)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.peer.Token)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.ContentLength = size

	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var ae protocol.APIError
		if json.Unmarshal(raw, &ae) == nil && ae.Error != "" {
			return "", &RemoteAPIError{Status: resp.StatusCode, Code: ae.Code, Message: ae.Error}
		}
		return "", fmt.Errorf("upload failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var out struct {
		Bytes  int64  `json:"bytes"`
		SHA256 string `json:"sha256"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("decode upload response: %w", err)
	}
	localSHA := hex.EncodeToString(hasher.Sum(nil))
	if out.SHA256 != "" && !strings.EqualFold(out.SHA256, localSHA) {
		return "", fmt.Errorf("upload SHA-256 verification failed: local=%s remote=%s", localSHA, out.SHA256)
	}
	return localSHA, nil
}

// DownloadPath streams a remote file or directory recursively to the local machine.
func (c *Client) DownloadPath(
	ctx context.Context,
	remotePath string,
	localPath string,
	overwrite bool,
	onProgress TransferProgressFunc,
) (protocol.FSTransferResponse, error) {
	remotePath = strings.TrimSpace(remotePath)
	localPath = strings.TrimSpace(localPath)
	if remotePath == "" || localPath == "" {
		return protocol.FSTransferResponse{}, errors.New("remote_path and local_path are required")
	}

	// Inspect remote path to see if it is a single file or a directory.
	listResp, err := c.FSList(ctx, protocol.FSListRequest{
		Path:          remotePath,
		Depth:         1,
		IncludeHidden: true,
	})
	if err != nil {
		return protocol.FSTransferResponse{}, err
	}

	type dlJob struct {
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
			remote: listResp.Entries[0].Path,
			local:  localPath,
			size:   listResp.Entries[0].Size,
		})
		totalBytes = listResp.Entries[0].Size
	} else {
		// Recursively collect files in remote directory.
		var walkRemote func(rDir, lDir string) error
		walkRemote = func(rDir, lDir string) error {
			lr, err := c.FSList(ctx, protocol.FSListRequest{Path: rDir, Depth: 1, IncludeHidden: true})
			if err != nil {
				return err
			}
			for _, e := range lr.Entries {
				dstLocal := filepath.Join(lDir, e.Name)
				if e.Type == "dir" {
					if err := walkRemote(e.Path, dstLocal); err != nil {
						return err
					}
				} else if e.Type == "file" {
					jobs = append(jobs, dlJob{remote: e.Path, local: dstLocal, size: e.Size})
					totalBytes += e.Size
				}
			}
			return nil
		}
		if err := walkRemote(listResp.Path, localPath); err != nil {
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
	var lastSHA string

	reportDelta := func(fileName string) func(int64) {
		return func(delta int64) {
			cur := bytesDone.Add(delta)
			if cur < 0 {
				cur = 0
			}
			if onProgress != nil {
				onProgress(cur, totalBytes, fileName)
			}
		}
	}

	if len(jobs) == 1 {
		j := jobs[0]
		sha, err := c.downloadSingleFileWithRetry(ctx, j.remote, j.local, overwrite, reportDelta(filepath.Base(j.local)))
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
					if _, err := c.downloadSingleFileWithRetry(workCtx, j.remote, j.local, overwrite, reportDelta(filepath.Base(j.local))); err != nil {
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
	return protocol.FSTransferResponse{
		Direction:        "download",
		LocalPath:        localPath,
		RemotePath:       remotePath,
		FilesTransferred: len(jobs),
		BytesTransferred: done,
		DurationMS:       elapsed.Milliseconds(),
		SpeedMBPS:        calcSpeedMBPS(done, elapsed),
		SHA256:           singleOrEmpty(len(jobs), lastSHA),
	}, nil
}

func (c *Client) downloadSingleFileWithRetry(
	ctx context.Context,
	remoteFile string,
	localFile string,
	overwrite bool,
	onDelta func(int64),
) (string, error) {
	var recvThisAttempt int64
	wrappedDelta := func(delta int64) {
		recvThisAttempt += delta
		if onDelta != nil {
			onDelta(delta)
		}
	}
	sha, err := c.downloadSingleFile(ctx, remoteFile, localFile, overwrite, wrappedDelta)
	if err == nil || !isRetryableTransferErr(ctx, err) {
		return sha, err
	}
	if recvThisAttempt > 0 && onDelta != nil {
		onDelta(-recvThisAttempt)
	}
	recvThisAttempt = 0
	if !sleepWithJitter(ctx, 250*time.Millisecond) {
		return "", ctx.Err()
	}
	_, _ = c.Connect(ctx, 1)
	return c.downloadSingleFile(ctx, remoteFile, localFile, overwrite, wrappedDelta)
}

func (c *Client) downloadSingleFile(
	ctx context.Context,
	remoteFile string,
	localFile string,
	overwrite bool,
	onDelta func(int64),
) (string, error) {
	if !overwrite {
		if _, err := os.Stat(localFile); err == nil {
			return "", fmt.Errorf("local file already exists and overwrite=false: %s", localFile)
		}
	}
	hc, err := c.streamHTTPClient(ctx)
	if err != nil {
		return "", err
	}

	vals := url.Values{}
	vals.Set("path", remoteFile)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://riglink.peer/api/v1/fs/download?"+vals.Encode(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.peer.Token)

	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var ae protocol.APIError
		if json.Unmarshal(raw, &ae) == nil && ae.Error != "" {
			return "", &RemoteAPIError{Status: resp.StatusCode, Code: ae.Code, Message: ae.Error}
		}
		return "", fmt.Errorf("download failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	parent := filepath.Dir(localFile)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(parent, ".riglink-dl-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	expectedSize := int64(-1)
	if szStr := strings.TrimSpace(resp.Header.Get("X-File-Size")); szStr != "" {
		if parsed, parseErr := strconv.ParseInt(szStr, 10, 64); parseErr == nil && parsed >= 0 {
			expectedSize = parsed
		}
	} else if resp.ContentLength >= 0 {
		expectedSize = resp.ContentLength
	}

	hasher := sha256.New()
	pr := &progressReader{r: resp.Body, onDelta: onDelta}
	written, err := io.Copy(io.MultiWriter(tmp, hasher), pr)
	if err != nil {
		_ = tmp.Close()
		return "", err
	}
	if expectedSize >= 0 && written != expectedSize {
		_ = tmp.Close()
		return "", fmt.Errorf("download truncated: received %d bytes, expected %d", written, expectedSize)
	}

	localSHA := hex.EncodeToString(hasher.Sum(nil))
	remoteSHA := strings.TrimSpace(resp.Trailer.Get("X-Content-SHA256"))
	if remoteSHA == "" {
		remoteSHA = strings.TrimSpace(resp.Header.Get("X-Content-SHA256"))
	}
	if remoteSHA != "" && !strings.EqualFold(remoteSHA, localSHA) {
		_ = tmp.Close()
		return "", fmt.Errorf("download SHA-256 verification failed: local=%s remote=%s", localSHA, remoteSHA)
	}

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, localFile); err != nil {
		return "", err
	}
	cleanup = false
	return localSHA, nil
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
