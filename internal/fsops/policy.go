package fsops

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"riglink/internal/config"
)

var (
	ErrPathDenied = errors.New("path access denied by security policy")
)

var windowsReservedNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

// Policy enforces access boundaries (scoped vs full_host) and read limits.
type Policy struct {
	AccessMode     string
	AllowedRoots   []string
	MaxReadBytes   int
	evalSymlinksFn func(string) (string, error)
}

func (p *Policy) evalSymlinks(path string) (string, error) {
	if p.evalSymlinksFn != nil {
		return p.evalSymlinksFn(path)
	}
	return filepath.EvalSymlinks(path)
}

// NewPolicy builds a normalized Policy from ServerConfig.
func NewPolicy(cfg config.ServerConfig) *Policy {
	maxRead := cfg.MaxReadBytes
	if maxRead <= 0 {
		maxRead = config.DefaultMaxReadBytes
	}
	mode := cfg.AccessMode
	if mode == "" {
		mode = config.AccessModeScoped
	}
	roots := make([]string, 0, len(cfg.AllowedRoots))
	for _, r := range cfg.AllowedRoots {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if abs, err := filepath.Abs(r); err == nil {
			r = abs
		}
		roots = append(roots, filepath.Clean(r))
	}
	return &Policy{
		AccessMode:   mode,
		AllowedRoots: roots,
		MaxReadBytes: maxRead,
	}
}

// ResolvePath validates rawPath against the active access_mode and returns the
// canonical absolute path on disk. It defends against:
//   - unnormalized `..` traversal segments
//   - Windows NTFS Alternate Data Streams (`file.txt:stream`)
//   - trailing spaces or trailing dots on Windows path components
//   - Windows reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9)
//   - special device prefixes (`\\.\`, `\\?\Volume`, `\\?\UNC`, `\\?\GLOBALROOT`),
//     only allowing `\\?\X:\...` after stripping and full boundary validation
//   - symlinks and NTFS directory junctions escaping allowed_roots (both existing
//     targets and non-existent new files via nearest-existing-ancestor EvalSymlinks)
func (p *Policy) ResolvePath(rawPath string, mustExist bool) (string, error) {
	// Do NOT TrimSpace before checking trailing spaces on Windows path segments!
	if rawPath == "" || strings.TrimSpace(rawPath) == "" {
		return "", fmt.Errorf("%w: empty path", ErrPathDenied)
	}
	if strings.ContainsRune(rawPath, 0) {
		return "", fmt.Errorf("%w: NUL byte in path", ErrPathDenied)
	}

	normalizedInput, err := validateAndNormalizeWindowsInput(rawPath, p.AccessMode == config.AccessModeScoped)
	if err != nil {
		return "", err
	}

	absPath, err := filepath.Abs(normalizedInput)
	if err != nil {
		return "", fmt.Errorf("resolve path %q: %w", rawPath, err)
	}
	absPath = filepath.Clean(absPath)

	// Re-validate cleaned components on Windows (e.g. relative input combined with cwd).
	if runtime.GOOS == "windows" {
		if err := validateWindowsComponents(absPath, false); err != nil {
			return "", err
		}
	}

	// Pre-check critical OS directories in full_host mode before probing the
	// filesystem via EvalSymlinks so locked system hives return a clear policy
	// denial instead of a raw OS "Access is denied" error.
	if p.AccessMode == config.AccessModeFullHost && isCriticalSystemPath(absPath) {
		return "", fmt.Errorf("%w: %q is a protected OS critical path even in full_host mode", ErrPathDenied, absPath)
	}

	// Resolve existing path or nearest existing ancestor via EvalSymlinks so
	// symlinks and NTFS directory junctions cannot escape the sandbox even when
	// creating new files or subdirectories.
	resolved, exists, err := p.resolveWithNearestAncestor(absPath)
	if err != nil {
		return "", fmt.Errorf("evaluate path %q: %w", rawPath, err)
	}
	if mustExist && !exists {
		return "", fmt.Errorf("path does not exist: %s", absPath)
	}

	switch p.AccessMode {
	case config.AccessModeScoped:
		if len(p.AllowedRoots) == 0 {
			return "", fmt.Errorf("%w: scoped mode has no allowed_roots configured", ErrPathDenied)
		}
		if !p.isWithinAllowedRoots(resolved) {
			return "", fmt.Errorf("%w: %q (resolved: %q) is outside allowed_roots %v",
				ErrPathDenied, rawPath, resolved, p.AllowedRoots)
		}
		return resolved, nil

	case config.AccessModeFullHost:
		if isCriticalSystemPath(resolved) {
			return "", fmt.Errorf("%w: %q is a protected OS critical path even in full_host mode", ErrPathDenied, resolved)
		}
		return resolved, nil

	default:
		return "", fmt.Errorf("%w: unknown access_mode %q", ErrPathDenied, p.AccessMode)
	}
}

// validateAndNormalizeWindowsInput enforces Windows/NTFS path hardening rules
// before filepath.Abs/Clean strips subtle bypass artifacts.
func validateAndNormalizeWindowsInput(rawPath string, rejectDotDot bool) (string, error) {
	// Trim only leading whitespace; trailing whitespace on a path component is
	// explicitly checked as a Windows bypass attempt.
	s := strings.TrimLeft(rawPath, " \t\r\n")
	if strings.ContainsAny(s, "\r\n") {
		return "", fmt.Errorf("%w: control newline in path", ErrPathDenied)
	}

	slashNorm := strings.ReplaceAll(s, "/", `\`)
	lower := strings.ToLower(slashNorm)

	// Block device namespaces unconditionally.
	if strings.HasPrefix(lower, `\\.\`) ||
		strings.HasPrefix(lower, `\\?\globalroot`) ||
		strings.HasPrefix(lower, `\\?\volume`) ||
		strings.HasPrefix(lower, `\\?\unc\`) ||
		strings.HasPrefix(lower, `\??\`) ||
		strings.Contains(lower, `physicaldrive`) {
		return "", fmt.Errorf("%w: special device or extended non-drive prefix is forbidden (%q)", ErrPathDenied, rawPath)
	}

	// Only allow `\\?\X:\...` extended drive prefix by stripping `\\?\` and
	// validating the remaining standard drive path strictly (no `..` allowed).
	if strings.HasPrefix(slashNorm, `\\?\`) {
		rest := slashNorm[4:]
		if !isDrivePrefix(rest) {
			return "", fmt.Errorf("%w: unsupported \\\\?\\ prefix (%q)", ErrPathDenied, rawPath)
		}
		rejectDotDot = true
		slashNorm = rest
		s = rest
	}

	if err := validateWindowsComponents(slashNorm, rejectDotDot); err != nil {
		return "", err
	}
	return s, nil
}

func validateWindowsComponents(slashNorm string, rejectDotDot bool) error {
	rest := slashNorm
	if isDrivePrefix(rest) {
		// Consume valid drive specifier `X:` (the ONLY legal colon position on Windows).
		rest = rest[2:]
	}

	// Reject NTFS Alternate Data Streams (`file.txt:stream`) or any non-drive `:`.
	if strings.ContainsRune(rest, ':') {
		return fmt.Errorf("%w: NTFS alternate data stream or unexpected ':' in path", ErrPathDenied)
	}

	parts := strings.Split(rest, `\`)
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		if seg == ".." {
			if rejectDotDot {
				return fmt.Errorf("%w: unnormalized '..' traversal segment is forbidden", ErrPathDenied)
			}
			continue
		}
		if seg == "." {
			continue
		}

		// Windows Win32 silently strips trailing spaces and dots, which can bypass
		// filename/extension checks or match unintended targets.
		if strings.HasSuffix(seg, " ") || strings.HasSuffix(seg, ".") {
			return fmt.Errorf("%w: trailing space or dot in Windows path segment %q is forbidden", ErrPathDenied, seg)
		}

		// Reject Windows reserved DOS device names (with or without extensions, e.g. NUL, nul.txt, COM1.log).
		base := seg
		if dot := strings.IndexByte(base, '.'); dot >= 0 {
			base = base[:dot]
		}
		if windowsReservedNames[strings.ToUpper(base)] {
			return fmt.Errorf("%w: Windows reserved device name %q is forbidden", ErrPathDenied, seg)
		}
	}
	return nil
}

func isDrivePrefix(p string) bool {
	if len(p) < 2 || p[1] != ':' {
		return false
	}
	c := p[0]
	isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
	if !isLetter {
		return false
	}
	// Accept `C:\...`, `C:/...`, or bare `C:`.
	return len(p) == 2 || p[2] == '\\' || p[2] == '/'
}

// CheckDeleteTarget adds extra safety against deleting root boundaries or system roots.
func (p *Policy) CheckDeleteTarget(resolvedPath string) error {
	clean := filepath.Clean(resolvedPath)
	if isDriveOrFilesystemRoot(clean) {
		return fmt.Errorf("%w: refusing to delete filesystem root %q", ErrPathDenied, clean)
	}
	if p.AccessMode == config.AccessModeScoped {
		for _, root := range p.effectiveAllowedRoots() {
			if samePath(clean, root) {
				return fmt.Errorf("%w: refusing to delete allowed_root itself (%q)", ErrPathDenied, root)
			}
		}
	}
	if runtime.GOOS == "windows" {
		low := strings.ToLower(clean)
		sysRoot := strings.ToLower(filepath.Clean(os.Getenv("SystemRoot")))
		if sysRoot != "" && (low == sysRoot || strings.HasPrefix(low, sysRoot+`\system32`)) {
			return fmt.Errorf("%w: refusing to delete Windows system directory %q", ErrPathDenied, clean)
		}
	}
	return nil
}

func (p *Policy) effectiveAllowedRoots() []string {
	out := make([]string, 0, len(p.AllowedRoots))
	for _, root := range p.AllowedRoots {
		if resolved, _, err := p.resolveWithNearestAncestor(root); err == nil {
			out = append(out, resolved)
		} else {
			out = append(out, filepath.Clean(root))
		}
	}
	return out
}

func (p *Policy) isWithinAllowedRoots(resolvedPath string) bool {
	for _, root := range p.effectiveAllowedRoots() {
		if isSubPath(root, resolvedPath) {
			return true
		}
	}
	return false
}

// resolveWithNearestAncestor evaluates symlinks/junctions for absPath if it exists,
// or evaluates the deepest existing ancestor and rejoins the remaining cleaned segments.
func (p *Policy) resolveWithNearestAncestor(absPath string) (resolved string, exists bool, err error) {
	if _, statErr := os.Lstat(absPath); statErr == nil {
		eval, evalErr := p.evalSymlinks(absPath)
		if evalErr != nil {
			if linkTarget, readErr := os.Readlink(absPath); readErr == nil {
				if !filepath.IsAbs(linkTarget) {
					linkTarget = filepath.Join(filepath.Dir(absPath), linkTarget)
				}
				rTarget, _, rErr := p.resolveWithNearestAncestor(filepath.Clean(linkTarget))
				if rErr == nil {
					return rTarget, false, nil
				}
			}
			return "", false, evalErr
		}
		return filepath.Clean(eval), true, nil
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return "", false, statErr
	}

	cur := absPath
	var tail []string
	for {
		parent := filepath.Dir(cur)
		base := filepath.Base(cur)
		if parent == cur {
			return filepath.Clean(absPath), false, nil
		}
		tail = append([]string{base}, tail...)
		cur = parent

		if _, statErr := os.Lstat(cur); statErr == nil {
			evalAncestor, evalErr := p.evalSymlinks(cur)
			if evalErr != nil {
				return "", false, evalErr
			}
			parts := append([]string{evalAncestor}, tail...)
			return filepath.Clean(filepath.Join(parts...)), false, nil
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return "", false, statErr
		}
	}
}

func isSubPath(root, target string) bool {
	rootClean := filepath.Clean(root)
	targetClean := filepath.Clean(target)
	if runtime.GOOS == "windows" {
		rootClean = strings.ToLower(rootClean)
		targetClean = strings.ToLower(targetClean)
	}
	if targetClean == rootClean {
		return true
	}
	sep := string(filepath.Separator)
	if !strings.HasSuffix(rootClean, sep) {
		rootClean += sep
	}
	return strings.HasPrefix(targetClean, rootClean)
}

func samePath(a, b string) bool {
	a = filepath.Clean(a)
	b = filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func isDriveOrFilesystemRoot(clean string) bool {
	return filepath.Dir(clean) == clean
}

func isCriticalSystemPath(resolved string) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	low := strings.ToLower(filepath.Clean(resolved))
	withoutDrive := low
	if len(low) >= 2 && low[1] == ':' {
		withoutDrive = low[2:]
	}
	blockedPrefixes := []string{
		`\windows\system32\config`,
		`\windows\ntds`,
		`\system volume information`,
		`\$recycle.bin`,
		`\recovery`,
	}
	for _, bp := range blockedPrefixes {
		if withoutDrive == bp || strings.HasPrefix(withoutDrive, bp+`\`) {
			return true
		}
	}
	return false
}
