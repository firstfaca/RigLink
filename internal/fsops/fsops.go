package fsops

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"riglink/internal/config"
	"riglink/internal/protocol"
)

const (
	maxListEntries     = 2000
	maxSearchFileSize  = 2 * 1024 * 1024  // 2 MB search guard
	maxWriteFileBytes  = 8 * 1024 * 1024  // 8 MB single text write/edit guard
	maxBackupFileSize  = 4 * 1024 * 1024  // skip backup for files > 4 MB
	maxBackupDirBytes  = 20 * 1024 * 1024 // 20 MB cap per local .riglink_bak directory
	maxBackupRootBytes = 50 * 1024 * 1024 // 50 MB total cap for centralized RigLink backups/
	maxBackupsPerFile  = 3                // keep at most 3 recent copies per file
	backupDirName      = ".riglink_bak"
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

var searchSkippedDirs = map[string]bool{
	".git":          true,
	"node_modules":  true,
	"__pycache__":   true,
	".venv":         true,
	"venv":          true,
	".pytest_cache": true,
	".mypy_cache":   true,
	".ruff_cache":   true,
	backupDirName:   true,
}

var searchSkippedExts = map[string]bool{
	".pt":          true,
	".pth":         true,
	".safetensors": true,
	".ckpt":        true,
	".onnx":        true,
	".bin":         true,
	".exe":         true,
	".dll":         true,
	".so":          true,
	".pyd":         true,
	".whl":         true,
	".gguf":        true,
	".npy":         true,
	".npz":         true,
	".parquet":     true,
	".h5":          true,
	".hdf5":        true,
	".zip":         true,
	".tar":         true,
	".gz":          true,
	".7z":          true,
	".rar":         true,
	".png":         true,
	".jpg":         true,
	".jpeg":        true,
	".webp":        true,
	".mp4":         true,
	".mkv":         true,
	".avi":         true,
	".wav":         true,
	".mp3":         true,
	".pdf":         true,
}

// Service provides safe remote filesystem operations governed by Policy.
// When BackupRoot is configured (e.g. <RigLink BaseDir>/backups), single-step
// edit/write backups are stored centrally so user Git repositories and Desktop
// folders are never polluted with .riglink_bak directories.
type Service struct {
	Policy     *Policy
	BackupRoot string
}

func NewService(policy *Policy) *Service {
	return &Service{Policy: policy}
}

// SetBackupRoot configures a centralized directory for fs_write/fs_edit backups.
func (s *Service) SetBackupRoot(dir string) {
	s.BackupRoot = strings.TrimSpace(dir)
}

// List implements fs_list.
func (s *Service) List(req protocol.FSListRequest) (protocol.FSListResponse, error) {
	resolved, err := s.Policy.ResolvePath(req.Path, true)
	if err != nil {
		return protocol.FSListResponse{}, err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return protocol.FSListResponse{}, err
	}
	if !info.IsDir() {
		return protocol.FSListResponse{
			Path: resolved,
			Entries: []protocol.FSEntry{{
				Path:    resolved,
				Name:    info.Name(),
				Type:    "file",
				Size:    info.Size(),
				ModTime: info.ModTime().UTC(),
			}},
		}, nil
	}

	depth := req.Depth
	if depth <= 0 {
		depth = 1
	}
	if depth > 4 {
		depth = 4
	}

	var entries []protocol.FSEntry
	truncated := false

	var walk func(dir string, curDepth int) error
	walk = func(dir string, curDepth int) error {
		dirEntries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, de := range dirEntries {
			if len(entries) >= maxListEntries {
				truncated = true
				return nil
			}
			// Hide internal .riglink_bak backup dir from normal listings unless explicitly targeted as req.Path.
			lowerName := strings.ToLower(de.Name())
			if de.IsDir() && lowerName == backupDirName && !strings.EqualFold(filepath.Base(resolved), backupDirName) {
				continue
			}
			// Context hygiene: skip noisy dependency/cache/VCS directories unless include_hidden is true.
			if de.IsDir() && !req.IncludeHidden && (searchSkippedDirs[lowerName] || lowerName == ".webview2") && !strings.EqualFold(filepath.Base(resolved), de.Name()) {
				continue
			}
			fullPath := filepath.Join(dir, de.Name())
			entryType := "file"
			isLink := de.Type()&os.ModeSymlink != 0
			if isLink {
				entryType = "symlink"
				if _, err := s.Policy.ResolvePath(fullPath, false); err != nil {
					continue
				}
			} else if de.IsDir() {
				entryType = "dir"
			}

			fi, err := de.Info()
			if err != nil {
				continue
			}

			matched := true
			if req.Glob != "" {
				matched = matchGlob(req.Glob, de.Name())
			}
			if matched {
				entries = append(entries, protocol.FSEntry{
					Path:    fullPath,
					Name:    de.Name(),
					Type:    entryType,
					Size:    fi.Size(),
					ModTime: fi.ModTime().UTC(),
					Hidden:  isEntryHidden(fullPath, de.Name()),
				})
			}

			if de.IsDir() && !isLink && curDepth < depth {
				if err := walk(fullPath, curDepth+1); err != nil {
					continue
				}
			}
		}
		return nil
	}

	if err := walk(resolved, 1); err != nil {
		return protocol.FSListResponse{}, err
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	return protocol.FSListResponse{
		Path:      resolved,
		Entries:   entries,
		Truncated: truncated,
	}, nil
}

// Read implements fs_read with line numbers, binary detection, UTF-8 BOM handling, and byte cap.
func (s *Service) Read(req protocol.FSReadRequest) (protocol.FSReadResponse, error) {
	resolved, err := s.Policy.ResolvePath(req.Path, true)
	if err != nil {
		return protocol.FSReadResponse{}, err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return protocol.FSReadResponse{}, err
	}
	if info.IsDir() {
		return protocol.FSReadResponse{}, fmt.Errorf("path is a directory, not a file: %s", resolved)
	}

	f, err := os.Open(resolved)
	if err != nil {
		return protocol.FSReadResponse{}, err
	}
	defer f.Close()

	sample := make([]byte, 8192)
	n, err := f.Read(sample)
	if err != nil && !errors.Is(err, io.EOF) {
		return protocol.FSReadResponse{}, err
	}
	sample = sample[:n]
	if isBinaryData(sample) {
		ctype := http.DetectContentType(sample)
		ext := strings.ToLower(filepath.Ext(resolved))
		isInspectableMedia := strings.HasPrefix(ctype, "image/") || ctype == "application/pdf" ||
			ext == ".png" || ext == ".jpg" || ext == ".jpeg" || ext == ".webp" || ext == ".gif" || ext == ".bmp" || ext == ".pdf"
		if isInspectableMedia {
			return protocol.FSReadResponse{}, fmt.Errorf(
				"refusing to read binary image/document %q (%d bytes, detected %s) directly into text context; call fs_transfer(direction=\"download\") to pull it to the local machine, then inspect it with local read_file",
				resolved, info.Size(), ctype)
		}
		return protocol.FSReadResponse{}, fmt.Errorf(
			"refusing to read binary file %q (%d bytes, detected %s); use fs_transfer(direction=\"download\") to pull it locally or run a script on the remote host via exec_cmd",
			resolved, info.Size(), ctype)
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return protocol.FSReadResponse{}, err
	}

	const maxScanBytes = 16 * 1024 * 1024
	rawBytes, err := io.ReadAll(io.LimitReader(f, maxScanBytes+1))
	if err != nil {
		return protocol.FSReadResponse{}, err
	}
	fileScanTruncated := false
	if len(rawBytes) > maxScanBytes {
		rawBytes = rawBytes[:maxScanBytes]
		fileScanTruncated = true
	}

	hasBOM := bytes.HasPrefix(rawBytes, utf8BOM)
	if hasBOM {
		rawBytes = rawBytes[len(utf8BOM):]
	}

	text := strings.ReplaceAll(string(rawBytes), "\r\n", "\n")
	var allLines []string
	if text == "" {
		allLines = []string{}
	} else {
		trimmed := strings.TrimSuffix(text, "\n")
		allLines = strings.Split(trimmed, "\n")
	}
	totalLines := len(allLines)

	start := req.StartLine
	if start <= 0 {
		start = 1
	}
	end := req.EndLine
	if end <= 0 || end > totalLines {
		end = totalLines
	}

	if totalLines == 0 || start > totalLines {
		return protocol.FSReadResponse{
			Path:       resolved,
			StartLine:  start,
			EndLine:    start - 1,
			TotalLines: totalLines,
			SizeBytes:  info.Size(),
			HasBOM:     hasBOM,
			Truncated:  fileScanTruncated,
			Content:    "",
		}, nil
	}
	if end < start {
		return protocol.FSReadResponse{}, fmt.Errorf("end_line (%d) must be >= start_line (%d)", end, start)
	}

	maxBytes := s.Policy.MaxReadBytes
	var sb strings.Builder
	truncated := fileScanTruncated
	actualEnd := start - 1

	for lineNum := start; lineNum <= end; lineNum++ {
		formatted := fmt.Sprintf("%d: %s\n", lineNum, allLines[lineNum-1])
		if sb.Len()+len(formatted) > maxBytes {
			truncated = true
			if sb.Len() == 0 {
				avail := maxBytes
				if avail > len(formatted) {
					avail = len(formatted)
				}
				cut := formatted[:avail]
				for len(cut) > 0 && !utf8.ValidString(cut) {
					cut = cut[:len(cut)-1]
				}
				sb.WriteString(cut)
				actualEnd = lineNum
			}
			break
		}
		sb.WriteString(formatted)
		actualEnd = lineNum
	}

	return protocol.FSReadResponse{
		Path:       resolved,
		StartLine:  start,
		EndLine:    actualEnd,
		TotalLines: totalLines,
		SizeBytes:  info.Size(),
		HasBOM:     hasBOM,
		Truncated:  truncated,
		Content:    sb.String(),
	}, nil
}

// Write implements fs_write with atomic persistence, lightweight backup of
// overwritten files in .riglink_bak/, and preservation of existing UTF-8 BOM
// and CRLF/LF line endings when overwriting an existing text file.
func (s *Service) Write(req protocol.FSWriteRequest) (protocol.FSWriteResponse, error) {
	if len(req.Content) > maxWriteFileBytes {
		return protocol.FSWriteResponse{}, fmt.Errorf("content size %d bytes exceeds single write limit (%d bytes)", len(req.Content), maxWriteFileBytes)
	}
	resolved, err := s.Policy.ResolvePath(req.Path, false)
	if err != nil {
		return protocol.FSWriteResponse{}, err
	}

	var existingRaw []byte
	var existingMode os.FileMode = 0o644
	var existed bool
	if info, err := os.Stat(resolved); err == nil {
		if info.IsDir() {
			return protocol.FSWriteResponse{}, fmt.Errorf("target path is an existing directory: %s", resolved)
		}
		existed = true
		existingMode = info.Mode().Perm()
		if info.Size() <= maxWriteFileBytes {
			if raw, rErr := os.ReadFile(resolved); rErr == nil {
				existingRaw = raw
			}
		}
	}

	createDirs := true
	if req.CreateDirs != nil {
		createDirs = *req.CreateDirs
	}
	parentDir := filepath.Dir(resolved)
	if createDirs {
		if err := os.MkdirAll(parentDir, 0o755); err != nil {
			return protocol.FSWriteResponse{}, fmt.Errorf("create parent directories: %w", err)
		}
		if _, err := s.Policy.ResolvePath(req.Path, false); err != nil {
			return protocol.FSWriteResponse{}, err
		}
	} else {
		if _, err := os.Stat(parentDir); err != nil {
			return protocol.FSWriteResponse{}, fmt.Errorf("parent directory does not exist: %s", parentDir)
		}
	}

	content := req.Content
	hasBOM := strings.HasPrefix(content, string(utf8BOM))
	useCRLF := detectCRLF([]byte(content))
	var backupPath string

	if existed && len(existingRaw) > 0 {
		sample := existingRaw
		if len(sample) > 8192 {
			sample = sample[:8192]
		}
		if !isBinaryData(sample) {
			origHasBOM := bytes.HasPrefix(existingRaw, utf8BOM)
			origCRLF := detectCRLF(existingRaw)
			if origHasBOM && !hasBOM {
				hasBOM = true
				content = string(utf8BOM) + content
			}
			// Preserve existing file's CRLF/LF convention when overwriting text files.
			body := content
			if strings.HasPrefix(body, string(utf8BOM)) {
				body = body[len(utf8BOM):]
			}
			norm := strings.ReplaceAll(body, "\r\n", "\n")
			if origCRLF {
				norm = strings.ReplaceAll(norm, "\n", "\r\n")
				useCRLF = true
			} else if bytes.Contains(existingRaw, []byte("\n")) {
				useCRLF = false
			}
			if hasBOM {
				content = string(utf8BOM) + norm
			} else {
				content = norm
			}
		}
		backupPath = s.createLightweightBackup(resolved, existingRaw)
	}

	data := []byte(content)
	if err := config.WriteFileAtomic(resolved, data, existingMode); err != nil {
		return protocol.FSWriteResponse{}, err
	}

	lineEnding := "LF"
	if useCRLF {
		lineEnding = "CRLF"
	}
	return protocol.FSWriteResponse{
		Path:         resolved,
		BytesWritten: len(data),
		LineEnding:   lineEnding,
		HasBOM:       hasBOM,
		BackupPath:   backupPath,
	}, nil
}

// Edit implements fs_edit via one unified atomic path supporting both single
// (old_text/new_text) and multi-hunk (edits[]) exact string replacements.
// All targets are validated against the original file content before writing,
// rejecting overlaps and preserving UTF-8 BOM, CRLF/LF, and a .riglink_bak/ backup.
func (s *Service) Edit(req protocol.FSEditRequest) (protocol.FSEditResponse, error) {
	var ops []protocol.FSEditOp
	if len(req.Edits) > 0 {
		if req.OldText != "" || req.NewText != "" {
			return protocol.FSEditResponse{}, errors.New("provide either old_text/new_text OR edits[], not both")
		}
		ops = req.Edits
	} else {
		if req.OldText == "" {
			return protocol.FSEditResponse{}, errors.New("old_text or edits[] must not be empty")
		}
		ops = []protocol.FSEditOp{{
			OldText:    req.OldText,
			NewText:    req.NewText,
			ReplaceAll: req.ReplaceAll,
		}}
	}

	resolved, err := s.Policy.ResolvePath(req.Path, true)
	if err != nil {
		return protocol.FSEditResponse{}, err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return protocol.FSEditResponse{}, err
	}
	if info.IsDir() {
		return protocol.FSEditResponse{}, fmt.Errorf("cannot edit directory: %s", resolved)
	}
	if info.Size() > maxWriteFileBytes {
		return protocol.FSEditResponse{}, fmt.Errorf("file size %d bytes exceeds single edit limit (%d bytes)", info.Size(), maxWriteFileBytes)
	}

	raw, err := os.ReadFile(resolved)
	if err != nil {
		return protocol.FSEditResponse{}, err
	}
	sample := raw
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	if isBinaryData(sample) {
		return protocol.FSEditResponse{}, fmt.Errorf("refusing to edit binary file: %s", resolved)
	}

	hasBOM := bytes.HasPrefix(raw, utf8BOM)
	bodyBytes := raw
	if hasBOM {
		bodyBytes = raw[len(utf8BOM):]
	}

	useCRLF := detectCRLF(bodyBytes)
	normContent := strings.ReplaceAll(string(bodyBytes), "\r\n", "\n")

	type editSpan struct {
		start int
		end   int
		rep   string
		opIdx int
	}
	var spans []editSpan
	var errs []string

	for i, op := range ops {
		prefix := ""
		if len(ops) > 1 {
			prefix = fmt.Sprintf("edit[%d]: ", i)
		}
		if op.OldText == "" {
			errs = append(errs, prefix+"old_text must not be empty")
			continue
		}
		normOld := strings.ReplaceAll(strings.TrimPrefix(op.OldText, string(utf8BOM)), "\r\n", "\n")
		normNew := strings.ReplaceAll(strings.TrimPrefix(op.NewText, string(utf8BOM)), "\r\n", "\n")

		var positions []int
		searchFrom := 0
		for {
			idx := strings.Index(normContent[searchFrom:], normOld)
			if idx < 0 {
				break
			}
			absIdx := searchFrom + idx
			positions = append(positions, absIdx)
			searchFrom = absIdx + len(normOld)
		}

		if len(positions) == 0 {
			errs = append(errs, prefix+"old_text not found in file; use fs_read to verify exact text and whitespace")
			continue
		}
		if len(positions) > 1 && !op.ReplaceAll {
			errs = append(errs, fmt.Sprintf(
				"%sold_text matched %d locations (must be unique when replace_all is false); provide more surrounding context or set replace_all=true",
				prefix, len(positions)))
			continue
		}
		for _, pos := range positions {
			spans = append(spans, editSpan{
				start: pos,
				end:   pos + len(normOld),
				rep:   normNew,
				opIdx: i,
			})
		}
	}

	if len(errs) > 0 {
		return protocol.FSEditResponse{}, errors.New(strings.Join(errs, "; "))
	}

	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end < spans[j].end
	})
	for i := 1; i < len(spans); i++ {
		if spans[i].start < spans[i-1].end {
			return protocol.FSEditResponse{}, fmt.Errorf(
				"edits overlap in file (edit[%d] and edit[%d]); merge overlapping changes into a single edit",
				spans[i-1].opIdx, spans[i].opIdx)
		}
	}

	var b strings.Builder
	cursor := 0
	for _, sp := range spans {
		b.WriteString(normContent[cursor:sp.start])
		b.WriteString(sp.rep)
		cursor = sp.end
	}
	b.WriteString(normContent[cursor:])
	updated := b.String()
	replacements := len(spans)

	lineEnding := "LF"
	if useCRLF {
		updated = strings.ReplaceAll(updated, "\n", "\r\n")
		lineEnding = "CRLF"
	}

	outBytes := []byte(updated)
	if hasBOM {
		outBytes = append(append([]byte(nil), utf8BOM...), outBytes...)
	}
	if len(outBytes) > maxWriteFileBytes {
		return protocol.FSEditResponse{}, fmt.Errorf("edited file size %d exceeds limit (%d bytes)", len(outBytes), maxWriteFileBytes)
	}

	backupPath := s.createLightweightBackup(resolved, raw)

	if err := config.WriteFileAtomic(resolved, outBytes, info.Mode().Perm()); err != nil {
		return protocol.FSEditResponse{}, err
	}
	return protocol.FSEditResponse{
		Path:         resolved,
		Replacements: replacements,
		LineEnding:   lineEnding,
		HasBOM:       hasBOM,
		BackupPath:   backupPath,
	}, nil
}

// Search implements fs_search with strict noise-dir, 2 MB file size, and
// binary/model-weight extension guards.
func (s *Service) Search(req protocol.FSSearchRequest) (protocol.FSSearchResponse, error) {
	if req.Pattern == "" {
		return protocol.FSSearchResponse{}, errors.New("pattern must not be empty")
	}
	resolvedRoot, err := s.Policy.ResolvePath(req.Root, true)
	if err != nil {
		return protocol.FSSearchResponse{}, err
	}
	maxResults := req.MaxResults
	if maxResults <= 0 {
		maxResults = 100
	}
	if maxResults > 500 {
		maxResults = 500
	}

	var re *regexp.Regexp
	if req.IsRegex {
		re, err = regexp.Compile(req.Pattern)
		if err != nil {
			return protocol.FSSearchResponse{}, fmt.Errorf("invalid regex pattern: %w", err)
		}
	}

	var matches []protocol.FSSearchMatch
	truncated := false
	errStop := errors.New("stop walk")

	walkErr := filepath.WalkDir(resolvedRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			name := strings.ToLower(d.Name())
			if path != resolvedRoot && searchSkippedDirs[name] {
				return filepath.SkipDir
			}
			return nil
		}
		// Skip known binary / ML model weight extensions before opening file.
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if searchSkippedExts[ext] {
			return nil
		}
		if req.FileGlob != "" && !matchGlob(req.FileGlob, d.Name()) {
			return nil
		}
		if _, err := s.Policy.ResolvePath(path, true); err != nil {
			return nil
		}
		fi, err := d.Info()
		if err != nil || fi.Size() > maxSearchFileSize || fi.Size() == 0 {
			return nil
		}

		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer f.Close()

		sample := make([]byte, 2048)
		n, _ := f.Read(sample)
		if isBinaryData(sample[:n]) {
			return nil
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil
		}

		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		lineNo := 0
		for scanner.Scan() {
			lineNo++
			line := scanner.Text()
			hit := false
			if re != nil {
				hit = re.MatchString(line)
			} else {
				hit = strings.Contains(line, req.Pattern)
			}
			if hit {
				displayLine := line
				if len(displayLine) > 400 {
					displayLine = displayLine[:400] + "..."
				}
				matches = append(matches, protocol.FSSearchMatch{
					Path: path,
					Line: lineNo,
					Text: displayLine,
				})
				if len(matches) >= maxResults {
					truncated = true
					return errStop
				}
			}
		}
		return nil
	})

	if walkErr != nil && !errors.Is(walkErr, errStop) {
		return protocol.FSSearchResponse{}, walkErr
	}
	if matches == nil {
		matches = []protocol.FSSearchMatch{}
	}
	return protocol.FSSearchResponse{
		Root:      resolvedRoot,
		Matches:   matches,
		Truncated: truncated,
	}, nil
}

// Manage implements fs_manage (mkdir | move | copy | delete).
func (s *Service) Manage(req protocol.FSManageRequest) (protocol.FSManageResponse, error) {
	op := strings.ToLower(strings.TrimSpace(req.Op))
	switch op {
	case "mkdir":
		resolved, err := s.Policy.ResolvePath(req.Src, false)
		if err != nil {
			return protocol.FSManageResponse{}, err
		}
		if err := os.MkdirAll(resolved, 0o755); err != nil {
			return protocol.FSManageResponse{}, err
		}
		return protocol.FSManageResponse{Op: op, Src: resolved, Message: "directory created"}, nil

	case "move":
		if strings.TrimSpace(req.Dst) == "" {
			return protocol.FSManageResponse{}, errors.New("move requires dst")
		}
		src, err := s.Policy.ResolvePath(req.Src, true)
		if err != nil {
			return protocol.FSManageResponse{}, err
		}
		if err := s.Policy.CheckDeleteTarget(src); err != nil {
			return protocol.FSManageResponse{}, err
		}
		dst, err := s.Policy.ResolvePath(req.Dst, false)
		if err != nil {
			return protocol.FSManageResponse{}, err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return protocol.FSManageResponse{}, err
		}
		if err := config.RenameOverwrite(src, dst); err != nil {
			if errCopy := s.copyPath(src, dst, true); errCopy != nil {
				return protocol.FSManageResponse{}, fmt.Errorf("move failed (%v; cross-volume fallback failed: %w)", err, errCopy)
			}
			if errRm := os.RemoveAll(src); errRm != nil {
				return protocol.FSManageResponse{}, fmt.Errorf("moved copy succeeded but source cleanup failed: %w", errRm)
			}
		}
		return protocol.FSManageResponse{Op: op, Src: src, Dst: dst, Message: "moved"}, nil

	case "copy":
		if strings.TrimSpace(req.Dst) == "" {
			return protocol.FSManageResponse{}, errors.New("copy requires dst")
		}
		src, err := s.Policy.ResolvePath(req.Src, true)
		if err != nil {
			return protocol.FSManageResponse{}, err
		}
		dst, err := s.Policy.ResolvePath(req.Dst, false)
		if err != nil {
			return protocol.FSManageResponse{}, err
		}
		if err := s.copyPath(src, dst, req.Recursive); err != nil {
			return protocol.FSManageResponse{}, err
		}
		return protocol.FSManageResponse{Op: op, Src: src, Dst: dst, Message: "copied"}, nil

	case "delete":
		src, err := s.Policy.ResolvePath(req.Src, true)
		if err != nil {
			return protocol.FSManageResponse{}, err
		}
		if err := s.Policy.CheckDeleteTarget(src); err != nil {
			return protocol.FSManageResponse{}, err
		}
		fi, err := os.Lstat(src)
		if err != nil {
			return protocol.FSManageResponse{}, err
		}
		if fi.IsDir() && !req.Recursive {
			entries, readErr := os.ReadDir(src)
			if readErr != nil {
				return protocol.FSManageResponse{}, readErr
			}
			if len(entries) > 0 {
				return protocol.FSManageResponse{}, errors.New("directory not empty (set recursive=true for non-empty directories)")
			}
		}
		recycled, err := deleteToRecycleBin(src)
		if err != nil {
			return protocol.FSManageResponse{}, err
		}
		msg := "deleted"
		if recycled {
			msg = "moved to Windows Recycle Bin"
		}
		return protocol.FSManageResponse{Op: op, Src: src, Recycled: recycled, Message: msg}, nil

	default:
		return protocol.FSManageResponse{}, fmt.Errorf("unsupported fs_manage op %q (must be mkdir, move, copy, or delete)", req.Op)
	}
}

// createLightweightBackup writes a single-step backup copy before overwriting
// an existing file. When s.BackupRoot is set, backups are stored centrally
// under <BackupRoot>/<dir-hash>/ so user Git repos and Desktop directories are
// never polluted with .riglink_bak folders.
func (s *Service) createLightweightBackup(targetPath string, oldData []byte) string {
	if len(oldData) == 0 || len(oldData) > maxBackupFileSize {
		return ""
	}
	dir := filepath.Dir(targetPath)
	base := filepath.Base(targetPath)
	// Avoid recursive backups inside backup folders themselves.
	if strings.EqualFold(filepath.Base(dir), backupDirName) {
		return ""
	}

	var bakDir string
	centralized := false
	if root := strings.TrimSpace(s.BackupRoot); root != "" {
		cleanRoot := filepath.Clean(root)
		if isSubPath(cleanRoot, targetPath) {
			return ""
		}
		sum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(dir))))
		bakDir = filepath.Join(cleanRoot, hex.EncodeToString(sum[:6]))
		centralized = true
	} else {
		bakDir = filepath.Join(dir, backupDirName)
	}
	if err := os.MkdirAll(bakDir, 0o755); err != nil {
		return ""
	}

	ts := time.Now().UTC().Format("20060102-150405.000000")
	bakPath := filepath.Join(bakDir, fmt.Sprintf("%s.%s.bak", base, ts))
	if err := config.WriteFileAtomic(bakPath, oldData, 0o600); err != nil {
		return ""
	}

	pruneBackupDir(bakDir, base)
	if centralized {
		pruneBackupRoot(filepath.Clean(s.BackupRoot), maxBackupRootBytes)
	}
	return bakPath
}

func pruneBackupRoot(rootDir string, maxBytes int64) {
	type bakFile struct {
		path    string
		size    int64
		modTime time.Time
	}
	var all []bakFile
	var total int64
	_ = filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		fi, infoErr := d.Info()
		if infoErr != nil {
			return nil
		}
		all = append(all, bakFile{path: p, size: fi.Size(), modTime: fi.ModTime()})
		total += fi.Size()
		return nil
	})
	if total <= maxBytes {
		return
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].modTime.Before(all[j].modTime)
	})
	for _, old := range all {
		if total <= maxBytes {
			break
		}
		if os.Remove(old.path) == nil {
			total -= old.size
		}
	}
}

func pruneBackupDir(bakDir, targetBase string) {
	entries, err := os.ReadDir(bakDir)
	if err != nil {
		return
	}
	type bakItem struct {
		path    string
		name    string
		size    int64
		modTime time.Time
	}
	var all []bakItem
	var forTarget []bakItem
	prefix := targetBase + "."

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		item := bakItem{
			path:    filepath.Join(bakDir, e.Name()),
			name:    e.Name(),
			size:    fi.Size(),
			modTime: fi.ModTime(),
		}
		all = append(all, item)
		if strings.HasPrefix(e.Name(), prefix) {
			forTarget = append(forTarget, item)
		}
	}

	// 1. Keep at most maxBackupsPerFile newest backups for this specific file.
	if len(forTarget) > maxBackupsPerFile {
		sort.Slice(forTarget, func(i, j int) bool {
			if forTarget[i].modTime.Equal(forTarget[j].modTime) {
				return forTarget[i].name > forTarget[j].name
			}
			return forTarget[i].modTime.After(forTarget[j].modTime)
		})
		for _, old := range forTarget[maxBackupsPerFile:] {
			_ = os.Remove(old.path)
		}
	}

	// 2. Enforce total directory byte budget by deleting oldest backups first.
	var total int64
	var remaining []bakItem
	for _, it := range all {
		if fi, err := os.Stat(it.path); err == nil {
			it.size = fi.Size()
			total += it.size
			remaining = append(remaining, it)
		}
	}
	if total > maxBackupDirBytes {
		sort.Slice(remaining, func(i, j int) bool {
			return remaining[i].modTime.Before(remaining[j].modTime)
		})
		for _, old := range remaining {
			if total <= maxBackupDirBytes {
				break
			}
			if os.Remove(old.path) == nil {
				total -= old.size
			}
		}
	}
}

func (s *Service) copyPath(src, dst string, recursive bool) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return copyFile(src, dst, info.Mode().Perm())
	}
	if !recursive {
		return errors.New("source is a directory; set recursive=true to copy directories")
	}
	if isSubPath(src, dst) {
		return errors.New("destination cannot be inside source directory")
	}
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			if _, pErr := s.Policy.ResolvePath(path, true); pErr != nil {
				return pErr
			}
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if _, pErr := s.Policy.ResolvePath(target, false); pErr != nil {
			return pErr
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		return copyFile(path, target, fi.Mode().Perm())
	})
}

func copyFile(src, dst string, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil && runtime.GOOS == "windows" {
		if fi, statErr := os.Stat(dst); statErr == nil && !fi.IsDir() {
			_ = os.Chmod(dst, 0o666)
			out, err = os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
		}
	}
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func detectCRLF(raw []byte) bool {
	crlf := bytes.Count(raw, []byte("\r\n"))
	if crlf == 0 {
		return false
	}
	totalLF := bytes.Count(raw, []byte("\n"))
	lfOnly := totalLF - crlf
	return crlf >= lfOnly
}

func isBinaryData(sample []byte) bool {
	if len(sample) == 0 {
		return false
	}
	check := sample
	for i := 0; i < 3 && len(check) > 0 && !utf8.Valid(check); i++ {
		if (check[len(check)-1] & 0xC0) == 0x80 || (check[len(check)-1] >= 0xC0) {
			check = check[:len(check)-1]
		} else {
			break
		}
	}
	controlCount := 0
	for _, b := range check {
		if b == 0 {
			return true
		}
		if b < 0x20 && b != '\t' && b != '\n' && b != '\r' && b != '\f' && b != '\b' && b != 0x1b {
			controlCount++
		}
	}
	if float64(controlCount)/float64(len(check)) > 0.10 {
		return true
	}
	if !utf8.Valid(check) {
		invalid := 0
		for i := 0; i < len(check); {
			r, size := utf8.DecodeRune(check[i:])
			if r == utf8.RuneError && size == 1 {
				invalid++
			}
			i += size
		}
		if float64(invalid)/float64(len(check)) > 0.15 {
			return true
		}
	}
	return false
}

func matchGlob(pattern, name string) bool {
	if runtime.GOOS == "windows" {
		pattern = strings.ToLower(pattern)
		name = strings.ToLower(name)
	}
	ok, err := filepath.Match(pattern, name)
	return err == nil && ok
}
