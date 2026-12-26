package fsops

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"riglink/internal/config"
	"riglink/internal/protocol"
)

func TestScopedPathTraversalPrefixAndWindowsBypassChecks(t *testing.T) {
	base := t.TempDir()
	allowed := filepath.Join(base, "Work")
	outside := filepath.Join(base, "Secret")
	siblingWorker := filepath.Join(base, "Worker") // C:\Work vs C:\Worker trap!

	for _, d := range []string{allowed, outside, siblingWorker} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	outsideFile := filepath.Join(outside, "private.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	workerFile := filepath.Join(siblingWorker, "trap.txt")
	if err := os.WriteFile(workerFile, []byte("worker-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	okFile := filepath.Join(allowed, "ok.txt")
	if err := os.WriteFile(okFile, []byte("allowed"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultServerConfig()
	cfg.AccessMode = config.AccessModeScoped
	cfg.AllowedRoots = []string{allowed}
	svc := NewService(NewPolicy(cfg))

	// 1. Direct outside path & C:\Work vs C:\Worker prefix trap (including different case)
	for _, p := range []string{
		outsideFile,
		workerFile,
		strings.ToLower(workerFile),
		strings.ToUpper(workerFile),
	} {
		if _, err := svc.Read(protocol.FSReadRequest{Path: p}); !errors.Is(err, ErrPathDenied) {
			t.Fatalf("expected ErrPathDenied for %q, got: %v", p, err)
		}
	}

	// 2. Classic unnormalized `..` traversal blocked (even if cleaned path stays inside or escapes)
	for _, p := range []string{
		filepath.Join(allowed, "..", "Secret", "private.txt"),
		allowed + `\..\Secret\private.txt`,
		allowed + `\sub\..\ok.txt`,
	} {
		if _, err := svc.Read(protocol.FSReadRequest{Path: p}); !errors.Is(err, ErrPathDenied) {
			t.Fatalf("expected ErrPathDenied for unnormalized '..' path %q, got: %v", p, err)
		}
	}

	// 3. Windows NTFS Alternate Data Streams (`:`), trailing space/dot, reserved device names, and unsafe \\?\ prefixes
	ntfsBypassCases := []string{
		filepath.Join(allowed, "ok.txt:hidden"),
		filepath.Join(allowed, "ok.txt:stream:$DATA"),
		filepath.Join(allowed, "trail.txt "),
		filepath.Join(allowed, "trail.txt."),
		filepath.Join(allowed, "dir. ", "a.txt"),
		filepath.Join(allowed, "CON"),
		filepath.Join(allowed, "nul.txt"),
		filepath.Join(allowed, "PRN.log"),
		filepath.Join(allowed, "AUX"),
		filepath.Join(allowed, "COM1"),
		filepath.Join(allowed, "LPT9.py"),
		`\\.\PhysicalDrive0`,
		`\\?\Volume{00000000-0000-0000-0000-000000000000}\secret.txt`,
		`\\?\UNC\127.0.0.1\C$\secret.txt`,
		`\\?\GLOBALROOT\Device\HarddiskVolume1\secret.txt`,
		`\\?\` + outsideFile,
	}
	for _, bad := range ntfsBypassCases {
		if _, err := svc.Write(protocol.FSWriteRequest{Path: bad, Content: "x"}); !errors.Is(err, ErrPathDenied) {
			t.Fatalf("expected ErrPathDenied for Windows bypass path %q, got: %v", bad, err)
		}
	}

	// Safe `\\?\X:\...` extended drive path that normalizes cleanly inside allowed_roots is accepted on Windows.
	if runtime.GOOS == "windows" {
		if res, err := svc.Read(protocol.FSReadRequest{Path: `\\?\` + okFile}); err != nil || !strings.Contains(res.Content, "allowed") {
			t.Fatalf("expected safe \\\\?\\ drive path inside allowed_roots to succeed, got res=%+v err=%v", res, err)
		}
		// Case-insensitive match against allowed_roots must also succeed.
		if res, err := svc.Read(protocol.FSReadRequest{Path: strings.ToLower(okFile)}); err != nil || !strings.Contains(res.Content, "allowed") {
			t.Fatalf("expected case-insensitive allowed path to succeed, got res=%+v err=%v", res, err)
		}
	}

	// 4. Real OS symlink / NTFS junction escape check (when OS/sandbox allows link creation)
	escapeLink := filepath.Join(allowed, "escape_link")
	createdLink := false
	if err := os.Symlink(outside, escapeLink); err == nil {
		createdLink = true
	} else if runtime.GOOS == "windows" {
		if _, jErr := exec.Command("cmd.exe", "/C", "mklink", "/J", escapeLink, outside).CombinedOutput(); jErr == nil {
			createdLink = true
		}
	}
	if createdLink {
		if _, err := svc.Read(protocol.FSReadRequest{Path: filepath.Join(escapeLink, "private.txt")}); !errors.Is(err, ErrPathDenied) {
			t.Fatalf("expected ErrPathDenied when reading through OS link/junction, got: %v", err)
		}
		if _, err := svc.Write(protocol.FSWriteRequest{Path: filepath.Join(escapeLink, "deep", "new.txt"), Content: "escape"}); !errors.Is(err, ErrPathDenied) {
			t.Fatalf("expected ErrPathDenied when creating new file through OS link/junction, got: %v", err)
		}
	}

	// 5. Deterministic nearest-existing-ancestor EvalSymlinks escape test (new file & nested dirs under junction)
	fakeJunctionDir := filepath.Join(allowed, "linked_outside")
	if err := os.MkdirAll(fakeJunctionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeLinkedFile := filepath.Join(fakeJunctionDir, "private.txt")
	if err := os.WriteFile(fakeLinkedFile, []byte("placeholder"), 0o644); err != nil {
		t.Fatal(err)
	}

	policyWithHook := NewPolicy(cfg)
	policyWithHook.evalSymlinksFn = func(p string) (string, error) {
		if samePath(p, fakeLinkedFile) {
			return outsideFile, nil
		}
		if samePath(p, fakeJunctionDir) {
			return outside, nil
		}
		return filepath.EvalSymlinks(p)
	}
	hookedSvc := NewService(policyWithHook)

	if _, err := hookedSvc.Read(protocol.FSReadRequest{Path: fakeLinkedFile}); !errors.Is(err, ErrPathDenied) {
		t.Fatalf("expected ErrPathDenied when EvalSymlinks resolves file outside allowed_roots, got: %v", err)
	}
	// Non-existent nested file under escaping parent directory (nearest existing ancestor is fakeJunctionDir)
	if _, err := hookedSvc.Write(protocol.FSWriteRequest{
		Path:    filepath.Join(fakeJunctionDir, "nonexistent_sub", "brand_new.txt"),
		Content: "escaped",
	}); !errors.Is(err, ErrPathDenied) {
		t.Fatalf("expected ErrPathDenied when creating new nested file under escaping junction ancestor, got: %v", err)
	}
}

func TestFSEditAndWritePreserveUTF8BOMLineEndingsAndBackup(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultServerConfig()
	cfg.AccessMode = config.AccessModeScoped
	cfg.AllowedRoots = []string{dir}
	svc := NewService(NewPolicy(cfg))

	// 1. UTF-8 BOM + CRLF file edited with LF inputs must preserve BOTH UTF-8 BOM and CRLF!
	bomCRLFFile := filepath.Join(dir, "win_bom.py")
	origBOMCRLF := append([]byte(nil), utf8BOM...)
	origBOMCRLF = append(origBOMCRLF, []byte("line1\r\nfoo = 1\r\nbar = 2\r\nfoo = 1\r\n")...)
	if err := os.WriteFile(bomCRLFFile, origBOMCRLF, 0o644); err != nil {
		t.Fatal(err)
	}

	// fs_read strips invisible BOM from display line 1 and reports HasBOM=true
	readBefore, err := svc.Read(protocol.FSReadRequest{Path: bomCRLFFile})
	if err != nil {
		t.Fatal(err)
	}
	if !readBefore.HasBOM || !strings.HasPrefix(readBefore.Content, "1: line1\n") {
		t.Fatalf("expected HasBOM=true and clean line 1, got %+v", readBefore)
	}

	// Non-unique match must fail when replace_all=false
	_, err = svc.Edit(protocol.FSEditRequest{
		Path:       bomCRLFFile,
		OldText:    "foo = 1",
		NewText:    "foo = 42",
		ReplaceAll: false,
	})
	if err == nil || !strings.Contains(err.Error(), "matched 2 locations") {
		t.Fatalf("expected unique-match error, got: %v", err)
	}

	// Unique multi-line match using LF against BOM+CRLF file succeeds, keeps BOM+CRLF, and writes backup!
	resp, err := svc.Edit(protocol.FSEditRequest{
		Path:       bomCRLFFile,
		OldText:    "line1\nfoo = 1",
		NewText:    "line1\nfoo = 99",
		ReplaceAll: false,
	})
	if err != nil {
		t.Fatalf("expected unique edit success, got: %v", err)
	}
	if resp.Replacements != 1 || resp.LineEnding != "CRLF" || !resp.HasBOM || resp.BackupPath == "" {
		t.Fatalf("unexpected edit response: %+v", resp)
	}
	gotBOMCRLF, err := os.ReadFile(bomCRLFFile)
	if err != nil {
		t.Fatal(err)
	}
	wantBOMCRLF := append(append([]byte(nil), utf8BOM...), []byte("line1\r\nfoo = 99\r\nbar = 2\r\nfoo = 1\r\n")...)
	if !bytes.Equal(gotBOMCRLF, wantBOMCRLF) {
		t.Fatalf("BOM+CRLF preservation failed.\ngot:  %q\nwant: %q", string(gotBOMCRLF), string(wantBOMCRLF))
	}
	// Verify backup contains exact original file bytes!
	bakBytes, err := os.ReadFile(resp.BackupPath)
	if err != nil || !bytes.Equal(bakBytes, origBOMCRLF) {
		t.Fatalf("backup file mismatch (path=%s err=%v)", resp.BackupPath, err)
	}

	// 2. fs_write overwriting BOM+CRLF file with LF string preserves BOM + CRLF and creates backup!
	time.Sleep(2 * time.Millisecond)
	writeResp, err := svc.Write(protocol.FSWriteRequest{
		Path:    bomCRLFFile,
		Content: "rewritten1\nrewritten2\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !writeResp.HasBOM || writeResp.LineEnding != "CRLF" || writeResp.BackupPath == "" {
		t.Fatalf("unexpected fs_write BOM+CRLF response: %+v", writeResp)
	}
	gotAfterWrite, _ := os.ReadFile(bomCRLFFile)
	wantAfterWrite := append(append([]byte(nil), utf8BOM...), []byte("rewritten1\r\nrewritten2\r\n")...)
	if !bytes.Equal(gotAfterWrite, wantAfterWrite) {
		t.Fatalf("fs_write failed to preserve BOM+CRLF: got %q want %q", string(gotAfterWrite), string(wantAfterWrite))
	}

	// 3. Overwrite 4 more times and verify backup retention caps at maxBackupsPerFile (3)
	for i := 0; i < 4; i++ {
		time.Sleep(2 * time.Millisecond)
		if _, err := svc.Write(protocol.FSWriteRequest{Path: bomCRLFFile, Content: "v" + string(rune('0'+i)) + "\n"}); err != nil {
			t.Fatal(err)
		}
	}
	bakEntries, err := os.ReadDir(filepath.Join(dir, backupDirName))
	if err != nil {
		t.Fatal(err)
	}
	if len(bakEntries) > maxBackupsPerFile {
		t.Fatalf("expected at most %d backups retained, got %d", maxBackupsPerFile, len(bakEntries))
	}

	// 4. Plain LF file edited with CRLF inputs must preserve LF without adding BOM!
	lfFile := filepath.Join(dir, "unix.txt")
	if err := os.WriteFile(lfFile, []byte("alpha\nbeta\nbeta\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resp2, err := svc.Edit(protocol.FSEditRequest{
		Path:       lfFile,
		OldText:    "beta\r\nbeta",
		NewText:    "gamma\r\ndelta",
		ReplaceAll: false,
	})
	if err != nil {
		t.Fatalf("LF edit failed: %v", err)
	}
	if resp2.LineEnding != "LF" || resp2.HasBOM {
		t.Fatalf("expected LF without BOM, got %+v", resp2)
	}
	gotLF, _ := os.ReadFile(lfFile)
	if bytes.HasPrefix(gotLF, utf8BOM) || bytes.Contains(gotLF, []byte("\r\n")) || string(gotLF) != "alpha\ngamma\ndelta\n" {
		t.Fatalf("unexpected LF content: %q", string(gotLF))
	}
}

func TestFSReadBinaryRejectionAndSearchGuards(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultServerConfig()
	cfg.AccessMode = config.AccessModeScoped
	cfg.AllowedRoots = []string{dir}
	cfg.MaxReadBytes = 64
	svc := NewService(NewPolicy(cfg))

	binFile := filepath.Join(dir, "weights.bin")
	if err := os.WriteFile(binFile, []byte{0x89, 'P', 'N', 'G', 0x00, 0x01, 0x02, 0x00}, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Read(protocol.FSReadRequest{Path: binFile}); err == nil || !strings.Contains(err.Error(), "binary") {
		t.Fatalf("expected binary file rejection, got: %v", err)
	}

	txtFile := filepath.Join(dir, "notes.txt")
	lines := strings.Repeat("hello world from riglink\n", 10)
	if err := os.WriteFile(txtFile, []byte(lines), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := svc.Read(protocol.FSReadRequest{Path: txtFile})
	if err != nil {
		t.Fatalf("read text failed: %v", err)
	}
	if !res.Truncated || res.TotalLines != 10 {
		t.Fatalf("expected truncated=true and total_lines=10, got %+v", res)
	}
	if !strings.HasPrefix(res.Content, "1: hello world from riglink\n") {
		t.Fatalf("expected line-numbered output, got: %q", res.Content)
	}

	// Verify fs_search skips .pytest_cache, >2MB text files, and ML weight extensions (.safetensors, .pt, .onnx)
	if err := os.MkdirAll(filepath.Join(dir, ".pytest_cache"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, ".pytest_cache", "cache.txt"), []byte("NEEDLE_TOKEN"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "model.safetensors"), []byte("NEEDLE_TOKEN"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "checkpoint.pt"), []byte("NEEDLE_TOKEN"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "huge.log"), append([]byte("NEEDLE_TOKEN\n"), bytes.Repeat([]byte("a"), 2*1024*1024+10)...), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "code.py"), []byte("x = 'NEEDLE_TOKEN'\n"), 0o644)

	sr, err := svc.Search(protocol.FSSearchRequest{Root: dir, Pattern: "NEEDLE_TOKEN"})
	if err != nil {
		t.Fatal(err)
	}
	if len(sr.Matches) != 1 || filepath.Base(sr.Matches[0].Path) != "code.py" {
		t.Fatalf("expected fs_search to match ONLY code.py (skipping noise dirs, >2MB, and weights), got: %+v", sr.Matches)
	}

	// Verify fs_list skips noisy dirs (.pytest_cache, __pycache__) by default, and includes them when include_hidden=true.
	_ = os.MkdirAll(filepath.Join(dir, "__pycache__"), 0o755)
	listDefault, err := svc.List(protocol.FSListRequest{Path: dir, Depth: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range listDefault.Entries {
		if e.Name == ".pytest_cache" || e.Name == "__pycache__" {
			t.Fatalf("expected fs_list default to skip noisy dir %q", e.Name)
		}
	}
	listAll, err := svc.List(protocol.FSListRequest{Path: dir, Depth: 1, IncludeHidden: true})
	if err != nil {
		t.Fatal(err)
	}
	foundCache := false
	for _, e := range listAll.Entries {
		if e.Name == "__pycache__" {
			foundCache = true
		}
	}
	if !foundCache {
		t.Fatal("expected fs_list with include_hidden=true to include __pycache__")
	}
}

func TestFullHostCriticalSystemPathPreCheck(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows critical system path test")
	}
	cfg := config.DefaultServerConfig()
	cfg.AccessMode = config.AccessModeFullHost
	policy := NewPolicy(cfg)

	_, err := policy.ResolvePath(`C:\Windows\System32\config\SAM`, true)
	if !errors.Is(err, ErrPathDenied) {
		t.Fatalf("expected ErrPathDenied policy block for SAM before OS EvalSymlinks, got: %v", err)
	}
}

func TestFSEditBatchAtomicOverlapAndRecycleBinAndImageHint(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultServerConfig()
	cfg.AccessMode = config.AccessModeScoped
	cfg.AllowedRoots = []string{dir}
	svc := NewService(NewPolicy(cfg))

	// 1. Multi-hunk atomic edits[] on UTF-8 BOM + CRLF file
	fPath := filepath.Join(dir, "train.py")
	orig := append(append([]byte(nil), utf8BOM...), []byte("lr = 1e-3\r\nepochs = 10\r\nbatch = 16\r\n")...)
	if err := os.WriteFile(fPath, orig, 0o644); err != nil {
		t.Fatal(err)
	}

	// Mixing single old_text and edits[] must be rejected cleanly.
	if _, err := svc.Edit(protocol.FSEditRequest{
		Path:    fPath,
		OldText: "lr = 1e-3",
		NewText: "lr = 5e-4",
		Edits:   []protocol.FSEditOp{{OldText: "epochs = 10", NewText: "epochs = 20"}},
	}); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("expected conflict error when mixing old_text and edits[], got: %v", err)
	}

	// Overlapping edits must fail atomically WITHOUT modifying the file!
	if _, err := svc.Edit(protocol.FSEditRequest{
		Path: fPath,
		Edits: []protocol.FSEditOp{
			{OldText: "lr = 1e-3\nepochs = 10", NewText: "A"},
			{OldText: "epochs = 10\nbatch = 16", NewText: "B"},
		},
	}); err == nil || !strings.Contains(err.Error(), "overlap") {
		t.Fatalf("expected overlap rejection, got: %v", err)
	}
	afterOverlap, _ := os.ReadFile(fPath)
	if !bytes.Equal(afterOverlap, orig) {
		t.Fatal("file must remain untouched after overlap error")
	}

	// One failing edit in a batch must leave file completely untouched (all-or-nothing)!
	if _, err := svc.Edit(protocol.FSEditRequest{
		Path: fPath,
		Edits: []protocol.FSEditOp{
			{OldText: "lr = 1e-3", NewText: "lr = 2e-4"},
			{OldText: "nonexistent = 99", NewText: "x = 1"},
		},
	}); err == nil || !strings.Contains(err.Error(), "edit[1]") {
		t.Fatalf("expected edit[1] not found error, got: %v", err)
	}
	afterPartialFail, _ := os.ReadFile(fPath)
	if !bytes.Equal(afterPartialFail, orig) {
		t.Fatal("file must remain untouched when any edit in edits[] fails")
	}

	// Valid multi-hunk batch applies atomically, preserves BOM + CRLF, and creates 1 backup!
	res, err := svc.Edit(protocol.FSEditRequest{
		Path: fPath,
		Edits: []protocol.FSEditOp{
			{OldText: "batch = 16", NewText: "batch = 32"},
			{OldText: "lr = 1e-3", NewText: "lr = 3e-4"},
		},
	})
	if err != nil {
		t.Fatalf("batch fs_edit failed: %v", err)
	}
	if res.Replacements != 2 || res.LineEnding != "CRLF" || !res.HasBOM || res.BackupPath == "" {
		t.Fatalf("unexpected batch fs_edit response: %+v", res)
	}
	gotBatch, _ := os.ReadFile(fPath)
	wantBatch := append(append([]byte(nil), utf8BOM...), []byte("lr = 3e-4\r\nepochs = 10\r\nbatch = 32\r\n")...)
	if !bytes.Equal(gotBatch, wantBatch) {
		t.Fatalf("batch edit mismatch:\ngot:  %q\nwant: %q", string(gotBatch), string(wantBatch))
	}

	// 2. fs_read binary image rejection includes self-healing fs_transfer(download) hint!
	imgPath := filepath.Join(dir, "loss_curve.png")
	if err := os.WriteFile(imgPath, []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D}, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Read(protocol.FSReadRequest{Path: imgPath}); err == nil || !strings.Contains(err.Error(), "fs_transfer") {
		t.Fatalf("expected fs_read on PNG to hint fs_transfer(download), got: %v", err)
	}

	// 3. fs_manage(delete) enforces recursive guard on non-empty dirs & moves to Windows Recycle Bin!
	subDir := filepath.Join(dir, "to_recycle")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "item.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Manage(protocol.FSManageRequest{Op: "delete", Src: subDir, Recursive: false}); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("expected non-empty dir error when recursive=false, got: %v", err)
	}
	delResp, err := svc.Manage(protocol.FSManageRequest{Op: "delete", Src: subDir, Recursive: true})
	if err != nil {
		t.Fatalf("fs_manage delete failed: %v", err)
	}
	if _, statErr := os.Stat(subDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected deleted directory to be gone, statErr=%v", statErr)
	}
	if runtime.GOOS == "windows" && !delResp.Recycled {
		t.Fatalf("expected Recycled=true on Windows, got %+v", delResp)
	}
}

func TestCentralizedBackupRootZeroRepoPollution(t *testing.T) {
	base := t.TempDir()
	repoDir := filepath.Join(base, "my_git_repo")
	backupRoot := filepath.Join(base, "riglink_backups")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(repoDir, "train.py")
	if err := os.WriteFile(target, []byte("lr = 1e-3\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultServerConfig()
	cfg.AccessMode = config.AccessModeScoped
	cfg.AllowedRoots = []string{repoDir}
	svc := NewService(NewPolicy(cfg))
	svc.SetBackupRoot(backupRoot)

	res, err := svc.Edit(protocol.FSEditRequest{
		Path:    target,
		OldText: "lr = 1e-3",
		NewText: "lr = 3e-4",
	})
	if err != nil {
		t.Fatalf("centralized backup edit failed: %v", err)
	}
	if res.BackupPath == "" || !strings.HasPrefix(strings.ToLower(res.BackupPath), strings.ToLower(backupRoot)) {
		t.Fatalf("expected backup stored under centralized BackupRoot %q, got %q", backupRoot, res.BackupPath)
	}
	if _, err := os.Stat(filepath.Join(repoDir, backupDirName)); !os.IsNotExist(err) {
		t.Fatalf("expected ZERO .riglink_bak directory inside user repo %q, got stat err=%v", repoDir, err)
	}
	if raw, err := os.ReadFile(res.BackupPath); err != nil || string(raw) != "lr = 1e-3\n" {
		t.Fatalf("centralized backup content mismatch: raw=%q err=%v", string(raw), err)
	}

	// Overwriting a ReadOnly destination file via fs_write, fs_manage(move), and fs_manage(copy) succeeds on Windows.
	roFile := filepath.Join(repoDir, "readonly_obj")
	if err := os.WriteFile(roFile, []byte("v1"), 0o444); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(roFile, 0o444)
	if _, err := svc.Write(protocol.FSWriteRequest{Path: roFile, Content: "v2"}); err != nil {
		t.Fatalf("fs_write overwrite onto ReadOnly file failed: %v", err)
	}
	_ = os.Chmod(roFile, 0o444)
	srcCopy := filepath.Join(repoDir, "src_copy")
	if err := os.WriteFile(srcCopy, []byte("v3"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Manage(protocol.FSManageRequest{Op: "copy", Src: srcCopy, Dst: roFile}); err != nil {
		t.Fatalf("fs_manage copy onto ReadOnly file failed: %v", err)
	}
	_ = os.Chmod(roFile, 0o444)
	if _, err := svc.Manage(protocol.FSManageRequest{Op: "move", Src: srcCopy, Dst: roFile}); err != nil {
		t.Fatalf("fs_manage move onto ReadOnly file failed: %v", err)
	}
}
