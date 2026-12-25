//go:build !windows

package desktop

import "errors"

type Options struct {
	Title         string
	URL           string
	BaseDir       string
	Width         uint
	Height        uint
	IsHostRunning func() bool
}

func Run(_ Options) error {
	return errors.New("native WebView2 desktop window is only supported on Windows")
}
