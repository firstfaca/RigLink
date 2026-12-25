package logclean

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	ModeTail  = "tail"
	ModeHead  = "head"
	ModeRange = "range"

	DefaultHeadRatio = 0.25
)

var (
	// ANSI CSI sequences: ESC [ ... final byte in 0x40-0x7E
	ansiCSI = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	// ANSI OSC sequences: ESC ] ... BEL or ESC \
	ansiOSC = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	// Other 2-byte ESC sequences
	ansiEsc = regexp.MustCompile(`\x1b[@-Z\\-_]`)
)

// Options controls ANSI/progress cleaning, line-window selection, and character truncation.
type Options struct {
	Mode       string  // "tail" (default), "head", or "range"
	Lines      int     // line cap for tail/head (0 = unlimited)
	OffsetLine int     // 1-based starting line for range mode (default 1)
	LimitLines int     // max lines for range mode (defaults to Lines if 0)
	MaxChars   int     // max rune budget (0 = unlimited)
	HeadRatio  float64 // fraction kept at head when truncating (default 0.25 -> 25% head + 75% tail)
}

// Result contains the cleaned, AI-context-safe log text and paging coordinates.
type Result struct {
	Text          string
	Mode          string
	TotalLines    int
	StartLine     int
	EndLine       int
	LinesReturned int
	Truncated     bool
}

// StripANSI removes ANSI terminal escape codes (CSI, OSC, simple ESC).
func StripANSI(s string) string {
	s = ansiOSC.ReplaceAllString(s, "")
	s = ansiCSI.ReplaceAllString(s, "")
	s = ansiEsc.ReplaceAllString(s, "")
	return s
}

// FoldCarriageReturns simulates terminal carriage-return (\r) overwrites so
// tqdm/download progress bars collapse into their final state per line instead
// of flooding AI context.
func FoldCarriageReturns(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")

	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if !strings.ContainsRune(line, '\r') {
			out = append(out, line)
			continue
		}
		parts := strings.Split(line, "\r")
		chosen := ""
		for i := len(parts) - 1; i >= 0; i-- {
			if parts[i] != "" {
				chosen = parts[i]
				break
			}
		}
		out = append(out, chosen)
	}
	return strings.Join(out, "\n")
}

// Clean prepares raw command/job logs using default tail windowing and head+tail
// character truncation (25% head + 75% tail).
func Clean(raw string, maxLines int, maxChars int) Result {
	return CleanWithOptions(raw, Options{
		Mode:      ModeTail,
		Lines:     maxLines,
		MaxChars:  maxChars,
		HeadRatio: DefaultHeadRatio,
	})
}

// CleanWithOptions strips ANSI escapes, folds \r progress bars, applies line windowing
// (tail | head | range), and applies UTF-8-safe head+tail truncation with an explicit
// omitted lines/bytes marker.
func CleanWithOptions(raw string, opts Options) Result {
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	switch mode {
	case "", ModeTail:
		mode = ModeTail
	case ModeHead, ModeRange:
	default:
		mode = ModeTail
	}

	headRatio := opts.HeadRatio
	if headRatio <= 0 || headRatio >= 1 {
		headRatio = DefaultHeadRatio
	}

	cleaned := FoldCarriageReturns(StripANSI(raw))
	hasTrailingNL := strings.HasSuffix(cleaned, "\n")
	trimmed := strings.TrimSuffix(cleaned, "\n")

	var allLines []string
	if trimmed != "" {
		allLines = strings.Split(trimmed, "\n")
	}
	totalLines := len(allLines)

	if totalLines == 0 {
		return Result{
			Text:       "",
			Mode:       mode,
			TotalLines: 0,
		}
	}

	startIdx := 0 // 0-based inclusive
	endIdx := totalLines
	lineTruncated := false

	switch mode {
	case ModeTail:
		if opts.Lines > 0 && totalLines > opts.Lines {
			startIdx = totalLines - opts.Lines
			lineTruncated = true
		}
	case ModeHead:
		if opts.Lines > 0 && totalLines > opts.Lines {
			endIdx = opts.Lines
			lineTruncated = true
		}
	case ModeRange:
		start := opts.OffsetLine
		if start <= 0 {
			start = 1
		}
		limit := opts.LimitLines
		if limit <= 0 {
			limit = opts.Lines
		}
		if start > totalLines {
			return Result{
				Text:       "",
				Mode:       mode,
				TotalLines: totalLines,
				StartLine:  start,
				EndLine:    start - 1,
				Truncated:  false,
			}
		}
		startIdx = start - 1
		if limit > 0 && startIdx+limit < totalLines {
			endIdx = startIdx + limit
			lineTruncated = true
		} else if startIdx > 0 {
			lineTruncated = true
		}
	}

	selected := allLines[startIdx:endIdx]
	text := strings.Join(selected, "\n")
	if hasTrailingNL && len(selected) > 0 && endIdx == totalLines {
		text += "\n"
	}

	truncated := lineTruncated
	if opts.MaxChars > 0 {
		var charTrunc bool
		text, charTrunc = truncateHeadTailUTF8(text, opts.MaxChars, headRatio)
		if charTrunc {
			truncated = true
		}
	}

	linesReturned := 0
	if text != "" {
		linesReturned = strings.Count(strings.TrimSuffix(text, "\n"), "\n") + 1
	}
	return Result{
		Text:          text,
		Mode:          mode,
		TotalLines:    totalLines,
		StartLine:     startIdx + 1,
		EndLine:       endIdx,
		LinesReturned: linesReturned,
		Truncated:     truncated,
	}
}

// truncateHeadTailUTF8 preserves approximately headRatio (default 25%) of the
// beginning and (1-headRatio) (default 75%) of the end, inserting an explicit
// marker stating omitted lines and UTF-8 bytes. Slicing operates strictly on
// runes so multi-byte UTF-8 characters are never split.
func truncateHeadTailUTF8(text string, maxChars int, headRatio float64) (string, bool) {
	runes := []rune(text)
	if len(runes) <= maxChars {
		return text, false
	}

	// Estimate marker overhead conservatively so final rune length <= maxChars.
	const markerReserve = 64
	if maxChars <= markerReserve {
		// Tiny budget fallback: keep pure UTF-8 tail.
		out := string(runes[len(runes)-maxChars:])
		return out, true
	}

	avail := maxChars - markerReserve
	headBudget := int(float64(avail) * headRatio)
	if headBudget < 16 {
		headBudget = 16
	}
	if headBudget > avail-16 {
		headBudget = avail / 4
	}
	tailBudget := avail - headBudget

	headEnd := headBudget
	tailStart := len(runes) - tailBudget
	if tailStart <= headEnd {
		return text, false
	}

	// Snap headEnd backward to a newline if one is close (within last 20% of head),
	// keeping output lines clean without discarding much head context.
	headSnapMin := headEnd - headBudget/5
	for i := headEnd - 1; i >= headSnapMin && i > 0; i-- {
		if runes[i] == '\n' {
			headEnd = i + 1
			break
		}
	}

	// Snap tailStart forward to a newline if one is close (within first 15% of tail),
	// keeping trailing lines (e.g. Traceback) aligned on full lines.
	tailSnapMax := tailStart + tailBudget/6
	for i := tailStart; i < tailSnapMax && i < len(runes)-1; i++ {
		if runes[i] == '\n' {
			tailStart = i + 1
			break
		}
	}

	if tailStart <= headEnd {
		// Edge case: snapping converged; fall back to un-snapped rune cut.
		headEnd = headBudget
		tailStart = len(runes) - tailBudget
	}

	omittedRunes := runes[headEnd:tailStart]
	omittedStr := string(omittedRunes)
	omittedBytes := len(omittedStr)
	omittedLines := strings.Count(omittedStr, "\n")
	if omittedLines == 0 && len(omittedRunes) > 0 {
		omittedLines = 1
	}

	headStr := string(runes[:headEnd])
	tailStr := string(runes[tailStart:])

	prefixNL := ""
	if headStr != "" && !strings.HasSuffix(headStr, "\n") {
		prefixNL = "\n"
	}
	suffixNL := ""
	if tailStr != "" && !strings.HasPrefix(tailStr, "\n") {
		suffixNL = "\n"
	}

	marker := fmt.Sprintf("%s...[omitted %d lines / %d bytes]...%s", prefixNL, omittedLines, omittedBytes, suffixNL)
	combined := headStr + marker + tailStr

	// Guarantee strict compliance with maxChars rune cap without splitting UTF-8.
	combRunes := []rune(combined)
	if len(combRunes) > maxChars {
		over := len(combRunes) - maxChars
		// Trim excess from the head slice first so the trailing traceback stays intact.
		if headEnd > over {
			headEnd -= over
		} else {
			headEnd = 0
		}
		omittedStr = string(runes[headEnd:tailStart])
		omittedBytes = len(omittedStr)
		omittedLines = strings.Count(omittedStr, "\n")
		if omittedLines == 0 && tailStart > headEnd {
			omittedLines = 1
		}
		headStr = string(runes[:headEnd])
		prefixNL = ""
		if headStr != "" && !strings.HasSuffix(headStr, "\n") {
			prefixNL = "\n"
		}
		marker = fmt.Sprintf("%s...[omitted %d lines / %d bytes]...%s", prefixNL, omittedLines, omittedBytes, suffixNL)
		combined = headStr + marker + tailStr
		if r2 := []rune(combined); len(r2) > maxChars {
			combined = string(r2[len(r2)-maxChars:])
		}
	}

	// Sanity check (always valid since we sliced on []rune).
	if !utf8.ValidString(combined) {
		combined = strings.ToValidUTF8(combined, "")
	}
	return combined, true
}
