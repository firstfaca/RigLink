//go:build !windows

package execengine

// DecodeConsoleOutput returns raw bytes as a UTF-8 string on non-Windows platforms.
func DecodeConsoleOutput(raw []byte) string {
	return string(raw)
}
