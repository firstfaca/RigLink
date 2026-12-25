package logclean

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestLogCleanANSIAndProgressFoldingAndHeadTailTruncation(t *testing.T) {
	headHeader := "CMD: python train.py --lr 3e-4 --batch 16\n" +
		"INIT: loading dataset from D:\\Data\\train.jsonl\n"
	middle := strings.Repeat("info: step ok loss=0.4215\n", 120)
	tailTraceback := "\x1b[31mTraceback (most recent call last):\n" +
		"  File \"train.py\", line 42, in <module>\n" +
		"RuntimeError: CUDA out of memory\x1b[0m\n"

	raw := "\x1b[32m" + headHeader + "\x1b[0m" +
		"\x1b]0;WindowTitle\x07" +
		"Training:  10%|#         | 10/100\r" +
		"Training:  50%|#####     | 50/100\r" +
		"Training: 100%|##########| 100/100\r\n" +
		middle +
		tailTraceback

	// 1. ANSI stripping + \r tqdm folding without truncation
	full := Clean(raw, 500, 100000)
	if strings.Contains(full.Text, "\x1b[") || strings.Contains(full.Text, "WindowTitle") {
		t.Fatalf("ANSI escapes were not stripped: %q", full.Text)
	}
	if strings.Contains(full.Text, "10/100") || strings.Contains(full.Text, "50/100") {
		t.Fatalf("tqdm \\r progress lines were not folded: %q", full.Text)
	}
	if !strings.Contains(full.Text, "Training: 100%|##########| 100/100") {
		t.Fatalf("final tqdm bar missing: %q", full.Text)
	}

	// 2. Head + Tail truncation (25% head + 75% tail) preserves BOTH opening args AND trailing traceback,
	// with explicit `...[omitted X lines / Y bytes]...` marker!
	capped := Clean(raw, 500, 420)
	if !capped.Truncated {
		t.Fatalf("expected truncated=true")
	}
	if len([]rune(capped.Text)) > 420 {
		t.Fatalf("cleaned log exceeded maxChars=420: got %d runes", len([]rune(capped.Text)))
	}
	if !strings.Contains(capped.Text, "CMD: python train.py --lr 3e-4") {
		t.Fatalf("head startup context lost during head+tail truncation:\n%s", capped.Text)
	}
	if !strings.Contains(capped.Text, "Traceback (most recent call last):") ||
		!strings.Contains(capped.Text, "RuntimeError: CUDA out of memory") {
		t.Fatalf("trailing traceback lost during head+tail truncation:\n%s", capped.Text)
	}
	markerRe := regexp.MustCompile(`\.\.\.\[omitted \d+ lines / \d+ bytes\]\.\.\.`)
	if !markerRe.MatchString(capped.Text) {
		t.Fatalf("missing explicit omitted lines/bytes marker:\n%s", capped.Text)
	}
}

func TestLogCleanMultiByteUTF8NeverSplitAndRangePaging(t *testing.T) {
	// Multi-byte Chinese lines without ASCII breaks to stress rune-boundary slicing.
	var sb strings.Builder
	sb.WriteString("启动参数：模型训练开始_第一行标识\n")
	for i := 1; i <= 40; i++ {
		sb.WriteString(fmt.Sprintf("进度日志第%02d行：正在处理中文样本数据与显存分配状态检查\n", i))
	}
	sb.WriteString("最终错误栈：显存不足导致张量分配失败_末尾标识\n")

	res := Clean(sb.String(), 0, 180)
	if !res.Truncated {
		t.Fatal("expected truncation on multi-byte Chinese log")
	}
	if !utf8.ValidString(res.Text) {
		t.Fatalf("truncated Chinese output contains invalid UTF-8 bytes!")
	}
	if strings.ContainsRune(res.Text, utf8.RuneError) {
		t.Fatalf("truncated Chinese output contains replacement rune U+FFFD: %q", res.Text)
	}
	if len([]rune(res.Text)) > 180 {
		t.Fatalf("rune length %d exceeded cap 180", len([]rune(res.Text)))
	}
	if !strings.Contains(res.Text, "启动参数") || !strings.Contains(res.Text, "末尾标识") {
		t.Fatalf("expected both Chinese head and tail preserved:\n%s", res.Text)
	}

	// Head, Tail, and Range paging modes
	headRes := CleanWithOptions(sb.String(), Options{Mode: ModeHead, Lines: 3, MaxChars: 8000})
	if headRes.StartLine != 1 || headRes.EndLine != 3 || headRes.TotalLines != 42 {
		t.Fatalf("unexpected head paging metadata: %+v", headRes)
	}
	if !strings.Contains(headRes.Text, "启动参数") || strings.Contains(headRes.Text, "第05行") {
		t.Fatalf("unexpected head content: %q", headRes.Text)
	}

	rangeRes := CleanWithOptions(sb.String(), Options{Mode: ModeRange, OffsetLine: 11, LimitLines: 5, MaxChars: 8000})
	if rangeRes.StartLine != 11 || rangeRes.EndLine != 15 || rangeRes.LinesReturned != 5 {
		t.Fatalf("unexpected range paging metadata: %+v", rangeRes)
	}
	if !strings.Contains(rangeRes.Text, "第10行") || !strings.Contains(rangeRes.Text, "第14行") || strings.Contains(rangeRes.Text, "第15行") {
		t.Fatalf("unexpected range content:\n%s", rangeRes.Text)
	}
}
