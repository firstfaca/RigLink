//go:build windows

package transport

import (
	"encoding/binary"
	"net"
	"syscall"
	"time"
	"unsafe"
)

var (
	ws2_32         = syscall.NewLazyDLL("ws2_32.dll")
	procSetSockOpt = ws2_32.NewProc("setsockopt")
)

const (
	ipProtoIP     = 0
	ipUnicastIf   = 31 // IP_UNICAST_IF: 4-byte interface index in network byte order
	ipProtoIPv6   = 41
	ipv6UnicastIf = 31 // IPV6_UNICAST_IF: 4-byte interface index in host byte order
)

// supportsPhysicalNICBypass reports whether this OS supports socket-level
// interface pinning to bypass proxy TUN adapters.
func supportsPhysicalNICBypass() bool { return true }

// newPhysicalNICDialer constructs a *net.Dialer pinned at the Winsock2 layer
// (IP_UNICAST_IF / IPV6_UNICAST_IF + matching source IP) to force direct
// campus/LAN traffic out a physical NIC even when a global Fake-IP TUN adapter
// (such as Bettbox / Clash / Mihomo Wintun) intercepts default system routes.
func newPhysicalNICDialer(nic PhysicalNIC, isV6 bool, timeout, keepAlive time.Duration) *net.Dialer {
	var localIP net.IP
	if isV6 {
		localIP = nic.IPv6
	} else {
		localIP = nic.IPv4
	}
	if localIP == nil || nic.Index <= 0 {
		return nil
	}
	ifIndex := nic.Index
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: keepAlive,
		LocalAddr: &net.TCPAddr{IP: localIP},
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				if isV6 {
					idx := uint32(ifIndex)
					r, _, e := procSetSockOpt.Call(
						fd,
						uintptr(ipProtoIPv6),
						uintptr(ipv6UnicastIf),
						uintptr(unsafe.Pointer(&idx)),
						uintptr(unsafe.Sizeof(idx)),
					)
					if r != 0 {
						sockErr = e
					}
				} else {
					var be [4]byte
					binary.BigEndian.PutUint32(be[:], uint32(ifIndex))
					r, _, e := procSetSockOpt.Call(
						fd,
						uintptr(ipProtoIP),
						uintptr(ipUnicastIf),
						uintptr(unsafe.Pointer(&be[0])),
						uintptr(len(be)),
					)
					if r != 0 {
						sockErr = e
					}
				}
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}
}
