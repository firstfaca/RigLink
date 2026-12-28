//go:build windows

package desktop

import (
	"errors"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/jchv/go-webview2"
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	dwmapi   = syscall.NewLazyDLL("dwmapi.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")

	procSetProcessDpiAwarenessCtx = user32.NewProc("SetProcessDpiAwarenessContext")
	procGetDpiForWindow           = user32.NewProc("GetDpiForWindow")
	procGetDpiForSystem           = user32.NewProc("GetDpiForSystem")
	procSystemParametersInfoW     = user32.NewProc("SystemParametersInfoW")
	procSetWindowPos              = user32.NewProc("SetWindowPos")
	procSetWindowLongPtrW         = user32.NewProc("SetWindowLongPtrW")
	procCallWindowProcW           = user32.NewProc("CallWindowProcW")
	procShowWindow                = user32.NewProc("ShowWindow")
	procSetForegroundWindow       = user32.NewProc("SetForegroundWindow")
	procDestroyWindow             = user32.NewProc("DestroyWindow")
	procSendMessageW              = user32.NewProc("SendMessageW")
	procGetCursorPos              = user32.NewProc("GetCursorPos")
	procCreatePopupMenu           = user32.NewProc("CreatePopupMenu")
	procAppendMenuW               = user32.NewProc("AppendMenuW")
	procTrackPopupMenu            = user32.NewProc("TrackPopupMenu")
	procDestroyMenu               = user32.NewProc("DestroyMenu")
	procPostMessageW              = user32.NewProc("PostMessageW")
	procDwmSetWindowAttribute     = dwmapi.NewProc("DwmSetWindowAttribute")
	procShellNotifyIconW          = shell32.NewProc("Shell_NotifyIconW")
)

const (
	dpiAwarenessPerMonitorV2 = ^uintptr(3) // (DPI_AWARENESS_CONTEXT)-4
	gwlpWndProc              = ^uintptr(3) // -4

	wmClose           = 0x0010
	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016
	wmDestroy         = 0x0002
	wmCommand       = 0x0111
	wmSetIcon       = 0x0080
	wmDpiChanged    = 0x02E0
	wmNull          = 0x0000
	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmTrayCallback  = 0x8000 + 100 // WM_APP + 100 (distinct from go-webview2's WM_APP)

	spiGetWorkArea = 0x0030
	swpNoZOrder    = 0x0004
	swpNoActivate  = 0x0010

	swHide    = 0
	swShow    = 5
	swRestore = 9

	iconSmall = 0
	iconBig   = 1

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004
	nifInfo    = 0x00000010
	niifInfo   = 0x00000001

	mfString      = 0x00000000
	mfSeparator   = 0x00000800
	tpmRightAlign = 0x0008
	tpmBottomAlign = 0x0020

	cmdTrayShow = 1001
	cmdTrayQuit = 1002
)

type point struct {
	X int32
	Y int32
}

type rect struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

type guid struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type notifyIconDataW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         guid
	HBalloonIcon     uintptr
}

type trayController struct {
	hwnd          uintptr
	origWndProc   uintptr
	hIcon         uintptr
	activateMsg   uintptr
	baseDir       string
	isHostRunning func() bool
	closeAction   func() string
	language      func() string
	forceExit     bool
	balloonShown  bool
	trayAdded     bool
}

var (
	trayMu          sync.Mutex
	activeTrays     = map[uintptr]*trayController{}
	subclassProcPtr = syscall.NewCallback(trayWndProc)
)

// Options configures the native Windows 11 WebView2 standalone app window.
type Options struct {
	Title         string
	URL           string
	BaseDir       string // WebView2 cache stays strictly portable inside BaseDir/.webview2
	Width         uint
	Height        uint
	StartHidden   bool
	IsHostRunning func() bool
	CloseAction   func() string // returns "tray" | "exit"
	Language      func() string // returns "zh-CN" | "en"
}

// Run launches a native Win32/WebView2 standalone desktop window with dark titlebar
// and Windows system tray integration, blocking until the user exits the app.
func Run(opts Options) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Enable crisp Per-Monitor V2 DPI scaling on high-DPI laptops.
	_, _, _ = procSetProcessDpiAwarenessCtx.Call(dpiAwarenessPerMonitorV2)

	if opts.Title == "" {
		opts.Title = "RigLink"
	}
	if opts.Width == 0 {
		opts.Width = 1040
	}
	if opts.Height == 0 {
		opts.Height = 660
	}

	// Scale logical DIPs to physical pixels using current system DPI so high-DPI
	// laptops (150%/175%/200%) open at exact intended CSS viewport proportions!
	sysDPI := getSystemDPI()
	initW, initH := scaleAndClampWindowSize(int(opts.Width), int(opts.Height), sysDPI)

	dataPath := filepath.Join(opts.BaseDir, ".webview2")

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  dataPath,
		WindowOptions: webview2.WindowOptions{
			Title:  opts.Title,
			Width:  uint(initW),
			Height: uint(initH),
			Center: true,
		},
	})
	if w == nil {
		return errors.New("无法初始化 Windows WebView2 窗口（请确认系统已安装 Microsoft Edge WebView2 Runtime）")
	}
	defer w.Destroy()

	hwnd := uintptr(w.Window())
	enableLightTitleBar(hwnd)

	hIcon := createAppIcon()
	if hIcon != 0 {
		_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconBig, hIcon)
		_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconSmall, hIcon)
	}

	tc := installTray(hwnd, hIcon, opts.BaseDir, opts.IsHostRunning, opts.CloseAction, opts.Language)
	defer tc.cleanup()
	writeWindowHint(opts.BaseDir, hwnd)
	defer removeWindowHint(opts.BaseDir)

	// Refine with per-window monitor DPI, set DPI-aware min size, and center in work area.
	winDPI := getWindowDPI(hwnd)
	physW, physH := scaleAndClampWindowSize(int(opts.Width), int(opts.Height), winDPI)
	minW := (880 * winDPI) / 96
	minH := (540 * winDPI) / 96
	w.SetSize(minW, minH, webview2.HintMin)
	w.SetSize(physW, physH, webview2.HintNone)
	centerWindowInWorkArea(hwnd, physW, physH)

	w.Navigate(opts.URL)
	if opts.StartHidden {
		_, _, _ = procShowWindow.Call(hwnd, swHide)
	}
	w.Run()
	return nil
}

func getSystemDPI() int {
	if procGetDpiForSystem.Find() == nil {
		if dpi, _, _ := procGetDpiForSystem.Call(); dpi >= 96 && dpi <= 480 {
			return int(dpi)
		}
	}
	return 96
}

func getWindowDPI(hwnd uintptr) int {
	if hwnd != 0 && procGetDpiForWindow.Find() == nil {
		if dpi, _, _ := procGetDpiForWindow.Call(hwnd); dpi >= 96 && dpi <= 480 {
			return int(dpi)
		}
	}
	return getSystemDPI()
}

func scaleAndClampWindowSize(logicalW, logicalH, dpi int) (int, int) {
	physW := (logicalW * dpi) / 96
	physH := (logicalH * dpi) / 96
	var wa rect
	if r, _, _ := procSystemParametersInfoW.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&wa)), 0); r != 0 {
		maxW := int(float64(wa.Right-wa.Left) * 0.92)
		maxH := int(float64(wa.Bottom-wa.Top) * 0.92)
		if maxW > 0 && physW > maxW {
			physW = maxW
		}
		if maxH > 0 && physH > maxH {
			physH = maxH
		}
	}
	return physW, physH
}

func centerWindowInWorkArea(hwnd uintptr, physW, physH int) {
	var wa rect
	if r, _, _ := procSystemParametersInfoW.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&wa)), 0); r == 0 {
		return
	}
	x := int(wa.Left) + (int(wa.Right-wa.Left)-physW)/2
	y := int(wa.Top) + (int(wa.Bottom-wa.Top)-physH)/2
	if x < int(wa.Left) {
		x = int(wa.Left)
	}
	if y < int(wa.Top) {
		y = int(wa.Top)
	}
	_, _, _ = procSetWindowPos.Call(hwnd, 0, uintptr(x), uintptr(y), uintptr(physW), uintptr(physH), swpNoZOrder|swpNoActivate)
}

func enableLightTitleBar(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	// Blend the Windows 11 native titlebar seamlessly into the #fbf8f3 soft warm cream header.
	var dark uint32 = 0
	_, _, _ = procDwmSetWindowAttribute.Call(hwnd, 20, uintptr(unsafe.Pointer(&dark)), unsafe.Sizeof(dark))
	// Attribute 35: DWMWA_CAPTION_COLOR (Win11 22H2+): #fbf8f3 -> COLORREF 0x00F3F8FB (BGR).
	var captionColor uint32 = 0x00F3F8FB
	_, _, _ = procDwmSetWindowAttribute.Call(hwnd, 35, uintptr(unsafe.Pointer(&captionColor)), unsafe.Sizeof(captionColor))
	// Attribute 36: DWMWA_TEXT_COLOR: soft warm cocoa #382c24 -> COLORREF 0x00242C38 (BGR).
	var textColor uint32 = 0x00242C38
	_, _, _ = procDwmSetWindowAttribute.Call(hwnd, 36, uintptr(unsafe.Pointer(&textColor)), unsafe.Sizeof(textColor))
}

func installTray(hwnd, hIcon uintptr, baseDir string, isHostRunning func() bool, closeAction func() string, language func() string) *trayController {
	tc := &trayController{
		hwnd:          hwnd,
		hIcon:         hIcon,
		activateMsg:   registerActivateMessage(baseDir),
		baseDir:       baseDir,
		isHostRunning: isHostRunning,
		closeAction:   closeAction,
		language:      language,
	}
	orig, _, _ := procSetWindowLongPtrW.Call(hwnd, gwlpWndProc, subclassProcPtr)
	tc.origWndProc = orig

	trayMu.Lock()
	activeTrays[hwnd] = tc
	trayMu.Unlock()

	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = hwnd
	nid.UID = 1
	nid.UFlags = nifMessage | nifIcon | nifTip
	nid.UCallbackMessage = wmTrayCallback
	nid.HIcon = hIcon
	copyUTF16(nid.SzTip[:], "RigLink")
	if r, _, _ := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid))); r != 0 {
		tc.trayAdded = true
	}
	return tc
}

func (tc *trayController) isEnglish() bool {
	return tc.language != nil && tc.language() == "en"
}

func (tc *trayController) showBackgroundBalloon() {
	if !tc.trayAdded || tc.balloonShown {
		return
	}
	tc.balloonShown = true
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = tc.hwnd
	nid.UID = 1
	nid.UFlags = nifInfo
	nid.DwInfoFlags = niifInfo
	if tc.isEnglish() {
		copyUTF16(nid.SzInfoTitle[:], "RigLink minimized to system tray")
		copyUTF16(nid.SzInfo[:], "Click the tray icon to reopen, or right-click to exit.")
	} else {
		copyUTF16(nid.SzInfoTitle[:], "RigLink 已最小化到系统托盘")
		copyUTF16(nid.SzInfo[:], "点击右下角托盘图标可重新打开，右键可彻底退出程序。")
	}
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (tc *trayController) removeTray() {
	if !tc.trayAdded {
		return
	}
	tc.trayAdded = false
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = tc.hwnd
	nid.UID = 1
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func (tc *trayController) cleanup() {
	tc.removeTray()
	trayMu.Lock()
	delete(activeTrays, tc.hwnd)
	trayMu.Unlock()
	if tc.hIcon != 0 {
		_, _, _ = procDestroyIcon.Call(tc.hIcon)
		tc.hIcon = 0
	}
}

func (tc *trayController) restoreWindow() {
	_, _, _ = procShowWindow.Call(tc.hwnd, swShow)
	_, _, _ = procShowWindow.Call(tc.hwnd, swRestore)
	_, _, _ = procSetForegroundWindow.Call(tc.hwnd)
}

func (tc *trayController) showContextMenu() {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	showLabel := "显示 RigLink 窗口"
	quitLabel := "退出 RigLink"
	if tc.isEnglish() {
		showLabel = "Open RigLink"
		quitLabel = "Exit RigLink"
	}
	showText, _ := syscall.UTF16PtrFromString(showLabel)
	quitText, _ := syscall.UTF16PtrFromString(quitLabel)
	_, _, _ = procAppendMenuW.Call(hMenu, mfString, cmdTrayShow, uintptr(unsafe.Pointer(showText)))
	_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	_, _, _ = procAppendMenuW.Call(hMenu, mfString, cmdTrayQuit, uintptr(unsafe.Pointer(quitText)))

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(tc.hwnd)
	_, _, _ = procTrackPopupMenu.Call(hMenu, tpmRightAlign|tpmBottomAlign, uintptr(pt.X), uintptr(pt.Y), 0, tc.hwnd, 0)
	_, _, _ = procPostMessageW.Call(tc.hwnd, wmNull, 0, 0)
}

func trayWndProc(hwnd, msg, wp, lp uintptr) uintptr {
	trayMu.Lock()
	tc := activeTrays[hwnd]
	trayMu.Unlock()
	if tc == nil {
		return 0
	}

	if tc.activateMsg != 0 && msg == tc.activateMsg {
		tc.restoreWindow()
		return 0
	}

	switch msg {
	case wmQueryEndSession:
		return 1

	case wmEndSession:
		if wp != 0 {
			tc.forceExit = true
			tc.removeTray()
			_, _, _ = procDestroyWindow.Call(hwnd)
		}
		return 0

	case wmClose:
		// Honor user's Settings -> Close Window Behavior ("tray" vs "exit").
		if !tc.forceExit {
			shouldTray := false
			if tc.closeAction != nil {
				shouldTray = tc.closeAction() == "tray"
			} else if tc.isHostRunning != nil && tc.isHostRunning() {
				shouldTray = true
			}
			if shouldTray {
				_, _, _ = procShowWindow.Call(hwnd, swHide)
				tc.showBackgroundBalloon()
				return 0
			}
		}
		tc.removeTray()

	case wmTrayCallback:
		switch lp {
		case wmLButtonUp, wmLButtonDblClk:
			tc.restoreWindow()
			return 0
		case wmRButtonUp:
			tc.showContextMenu()
			return 0
		}

	case wmCommand:
		cmdID := wp & 0xFFFF
		switch cmdID {
		case cmdTrayShow:
			tc.restoreWindow()
			return 0
		case cmdTrayQuit:
			tc.forceExit = true
			tc.removeTray()
			_, _, _ = procDestroyWindow.Call(hwnd)
			return 0
		}

	case wmDestroy:
		tc.removeTray()

	case wmDpiChanged:
		newDPI := int(wp & 0xFFFF)
		if newDPI >= 96 && newDPI <= 480 {
			physW, physH := scaleAndClampWindowSize(1040, 660, newDPI)
			_, _, _ = procSetWindowPos.Call(hwnd, 0, 0, 0, uintptr(physW), uintptr(physH), swpNoZOrder|swpNoActivate|0x0002 /* SWP_NOMOVE */)
			return 0
		}
	}

	r, _, _ := procCallWindowProcW.Call(tc.origWndProc, hwnd, msg, wp, lp)
	return r
}

func copyUTF16(dst []uint16, s string) {
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		return
	}
	n := len(u)
	if n > len(dst) {
		n = len(dst)
		u[n-1] = 0
	}
	copy(dst, u[:n])
}
