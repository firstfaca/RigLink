//go:build windows

package desktop

import (
	"syscall"
	"unsafe"
)

var (
	gdi32                  = syscall.NewLazyDLL("gdi32.dll")
	procCreateDIBSection   = gdi32.NewProc("CreateDIBSection")
	procCreateBitmap       = gdi32.NewProc("CreateBitmap")
	procDeleteObject       = gdi32.NewProc("DeleteObject")
	procCreateIconIndirect = user32.NewProc("CreateIconIndirect")
	procDestroyIcon        = user32.NewProc("DestroyIcon")
)

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

type bitmapInfo struct {
	Header bitmapInfoHeader
	Colors [1]uint32
}

type iconInfo struct {
	FIcon    uint32
	XHotspot uint32
	YHotspot uint32
	HbmMask  uintptr
	HbmColor uintptr
}

// createAppIcon renders a crisp 32x32 rounded blue-gradient "RL" HICON in memory
// for the window titlebar, taskbar, and Windows system tray (zero external .ico files).
func createAppIcon() uintptr {
	const size = 32
	var bi bitmapInfo
	bi.Header.Size = uint32(unsafe.Sizeof(bi.Header))
	bi.Header.Width = size
	bi.Header.Height = -size // top-down DIB
	bi.Header.Planes = 1
	bi.Header.BitCount = 32
	bi.Header.Compression = 0 // BI_RGB

	var bits unsafe.Pointer
	hColor, _, _ := procCreateDIBSection.Call(
		0,
		uintptr(unsafe.Pointer(&bi)),
		0,
		uintptr(unsafe.Pointer(&bits)),
		0,
		0,
	)
	if hColor == 0 || bits == nil {
		return 0
	}
	defer procDeleteObject.Call(hColor)

	pixels := unsafe.Slice((*uint32)(bits), size*size)

	// 5x7 crisp bitmap glyphs for "R" and "L" scaled 2x.
	glyphR := []string{
		"11110",
		"10001",
		"10001",
		"11110",
		"10100",
		"10010",
		"10001",
	}
	glyphL := []string{
		"10000",
		"10000",
		"10000",
		"10000",
		"10000",
		"10000",
		"11111",
	}

	isLetterPixel := func(x, y int) bool {
		// Center "R" at x=[5..14], "L" at x=[17..26], y=[9..22]
		if y >= 9 && y < 23 {
			gy := (y - 9) / 2
			if x >= 5 && x < 15 {
				gx := (x - 5) / 2
				return glyphR[gy][gx] == '1'
			}
			if x >= 17 && x < 27 {
				gx := (x - 17) / 2
				return glyphL[gy][gx] == '1'
			}
		}
		return false
	}

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			// Rounded square mask (radius 6)
			dx := 0
			dy := 0
			if x < 6 {
				dx = 6 - x
			} else if x > size-7 {
				dx = x - (size - 7)
			}
			if y < 6 {
				dy = 6 - y
			} else if y > size-7 {
				dy = y - (size - 7)
			}
			if dx*dx+dy*dy > 38 {
				pixels[y*size+x] = 0x00000000
				continue
			}

			if isLetterPixel(x, y) {
				pixels[y*size+x] = 0xFFFFFFFF // pure white
				continue
			}

			// Soft Morandi Terracotta Clay gradient (#cb7452 -> #b45a38)
			t := float64(x+y) / float64((size-1)*2)
			r := uint32(203 + t*(180-203))
			g := uint32(116 + t*(90-116))
			b := uint32(82 + t*(56-82))
			pixels[y*size+x] = (0xFF << 24) | (r << 16) | (g << 8) | b
		}
	}

	// Monochrome mask bitmap (0 = opaque, uses alpha channel from 32-bit DIB)
	maskBuf := make([]byte, (size/8)*size)
	hMask, _, _ := procCreateBitmap.Call(size, size, 1, 1, uintptr(unsafe.Pointer(&maskBuf[0])))
	if hMask == 0 {
		return 0
	}
	defer procDeleteObject.Call(hMask)

	ii := iconInfo{
		FIcon:    1,
		HbmMask:  hMask,
		HbmColor: hColor,
	}
	hIcon, _, _ := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	return hIcon
}
