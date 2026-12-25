//go:build windows

package updater

import (
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"unsafe"
)

var (
	advapi32            = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW   = advapi32.NewProc("RegOpenKeyExW")
	procRegQueryValExW  = advapi32.NewProc("RegQueryValueExW")
	procRegCloseKeyProc = advapi32.NewProc("RegCloseKey")
)

const (
	hkeyCurrentUser  = 0x80000001
	keyRead          = 0x20019
	regDWORD         = 4
	inetSettingsPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
)

func systemProxyForRequest(req *http.Request) (*url.URL, error) {
	enabled, server, override := readWindowsSystemProxy()
	if !enabled || strings.TrimSpace(server) == "" {
		return nil, nil
	}
	if matchesProxyOverride(req.URL.Hostname(), override) {
		return nil, nil
	}
	return parseWindowsProxyServer(server, req.URL.Scheme)
}

func readWindowsSystemProxy() (enabled bool, proxyServer, proxyOverride string) {
	subKey, err := syscall.UTF16PtrFromString(inetSettingsPath)
	if err != nil {
		return false, "", ""
	}
	var hKey uintptr
	r, _, _ := procRegOpenKeyExW.Call(
		uintptr(hkeyCurrentUser),
		uintptr(unsafe.Pointer(subKey)),
		0,
		uintptr(keyRead),
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r != 0 {
		return false, "", ""
	}
	defer procRegCloseKeyProc.Call(hKey)

	if v, ok := queryRegDWORD(hKey, "ProxyEnable"); !ok || v == 0 {
		return false, "", ""
	}
	server, _ := queryRegString(hKey, "ProxyServer")
	override, _ := queryRegString(hKey, "ProxyOverride")
	return server != "", server, override
}

func queryRegDWORD(hKey uintptr, name string) (uint32, bool) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, false
	}
	var valType uint32
	var val uint32
	size := uint32(unsafe.Sizeof(val))
	r, _, _ := procRegQueryValExW.Call(
		hKey,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&val)),
		uintptr(unsafe.Pointer(&size)),
	)
	if r != 0 || valType != regDWORD {
		return 0, false
	}
	return val, true
}

func queryRegString(hKey uintptr, name string) (string, bool) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", false
	}
	var valType uint32
	var size uint32
	r, _, _ := procRegQueryValExW.Call(
		hKey,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		0,
		uintptr(unsafe.Pointer(&size)),
	)
	if r != 0 || size < 2 || size > 64*1024 {
		return "", false
	}
	buf := make([]uint16, size/2+1)
	r, _, _ = procRegQueryValExW.Call(
		hKey,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r != 0 {
		return "", false
	}
	return strings.TrimSpace(syscall.UTF16ToString(buf)), true
}
