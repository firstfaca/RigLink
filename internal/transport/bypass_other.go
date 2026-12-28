//go:build !windows

package transport

import (
	"net"
	"time"
)

func supportsPhysicalNICBypass() bool { return false }

func newPhysicalNICDialer(_ PhysicalNIC, _ bool, _, _ time.Duration) *net.Dialer {
	return nil
}
