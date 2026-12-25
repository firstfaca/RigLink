//go:build windows

package execengine

import (
	"bytes"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

var (
	procMultiByteToWideChar = kernel32.NewProc("MultiByteToWideChar")
)

const (
	cpACP   = 0
	cpOEMCP = 1
)

// DecodeConsoleOutput converts raw command output to UTF-8.
// Any line that is already valid UTF-8 is preserved verbatim; lines emitted in
// the Windows OEM/ANSI code page (such as GBK CP936 from cmd.exe or legacy tools
// like ping/ipconfig/dir) are decoded cleanly via kernel32 MultiByteToWideChar.
func DecodeConsoleOutput(raw []byte) string {
	if len(raw) == 0 || utf8.Valid(raw) {
		return string(raw)
	}
	lines := bytes.SplitAfter(raw, []byte("\n"))
	var out bytes.Buffer
	out.Grow(len(raw))
	for _, line := range lines {
		if len(line) == 0 || utf8.Valid(line) {
			out.Write(line)
			continue
		}
		if decoded, ok := multiByteToUTF8(cpOEMCP, line); ok {
			out.WriteString(decoded)
		} else if decoded, ok := multiByteToUTF8(cpACP, line); ok {
			out.WriteString(decoded)
		} else {
			out.Write(line)
		}
	}
	return out.String()
}

func multiByteToUTF8(codePage uint32, src []byte) (string, bool) {
	if len(src) == 0 {
		return "", true
	}
	n, _, _ := procMultiByteToWideChar.Call(
		uintptr(codePage),
		0,
		uintptr(unsafe.Pointer(&src[0])),
		uintptr(len(src)),
		0,
		0,
	)
	if n == 0 {
		return "", false
	}
	buf := make([]uint16, n)
	r, _, _ := procMultiByteToWideChar.Call(
		uintptr(codePage),
		0,
		uintptr(unsafe.Pointer(&src[0])),
		uintptr(len(src)),
		uintptr(unsafe.Pointer(&buf[0])),
		n,
	)
	if r == 0 {
		return "", false
	}
	return syscall.UTF16ToString(buf[:r]), true
}
