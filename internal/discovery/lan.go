package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

const (
	probeMagic    = "RIGLINK_DISCOVER_V1"
	responseMagic = "RIGLINK_ANNOUNCE_V1"
)

// Announcement is sent by a host over LAN UDP in response to discovery probes.
type Announcement struct {
	Magic           string   `json:"magic"`
	DeviceID        string   `json:"device_id"`
	HostName        string   `json:"host_name"`
	Port            int      `json:"port"`
	Endpoints       []string `json:"endpoints"`
	CertSHA256Short string   `json:"cert_sha256_short"`
	AccessMode      string   `json:"access_mode"`
}

// DiscoveredHost combines an Announcement with the observed source IP.
type DiscoveredHost struct {
	Announcement
	SourceIP string
}

// ListenLANResponder responds to LAN UDP discovery broadcasts on udpPort until ctx is cancelled.
func ListenLANResponder(ctx context.Context, udpPort int, info Announcement) error {
	if udpPort <= 0 {
		return nil
	}
	info.Magic = responseMagic
	pc, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", udpPort))
	if err != nil {
		return fmt.Errorf("listen UDP discovery port %d: %w", udpPort, err)
	}
	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()

	buf := make([]byte, 1024)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		if strings.TrimSpace(string(buf[:n])) != probeMagic {
			continue
		}
		// Refresh live local endpoints so DHCP changes are immediately reflected.
		resp := info
		resp.Endpoints = LocalHostEndpoints(info.Port)
		payload, err := json.Marshal(resp)
		if err != nil {
			continue
		}
		_, _ = pc.WriteTo(payload, addr)
	}
}

// DiscoverLAN broadcasts a UDP probe on udpPort and collects responding RigLink hosts.
func DiscoverLAN(ctx context.Context, udpPort int, timeout time.Duration) ([]DiscoveredHost, error) {
	if udpPort <= 0 {
		return nil, nil
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	pc, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return nil, fmt.Errorf("open UDP socket: %w", err)
	}
	defer pc.Close()

	targets := broadcastTargets(udpPort)
	for _, target := range targets {
		_, _ = pc.WriteTo([]byte(probeMagic), target)
	}

	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = pc.SetReadDeadline(deadline)

	seen := make(map[string]DiscoveredHost)
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			break
		}
		var ann Announcement
		if err := json.Unmarshal(buf[:n], &ann); err != nil {
			continue
		}
		if ann.Magic != responseMagic || ann.DeviceID == "" {
			continue
		}
		srcIP := ""
		if ua, ok := addr.(*net.UDPAddr); ok && ua.IP != nil {
			srcIP = ua.IP.String()
		}
		if srcIP != "" && ann.Port > 0 {
			primary := fmt.Sprintf("%s:%d", srcIP, ann.Port)
			ann.Endpoints = prependUnique(ann.Endpoints, primary)
		}
		seen[ann.DeviceID] = DiscoveredHost{
			Announcement: ann,
			SourceIP:     srcIP,
		}
	}

	out := make([]DiscoveredHost, 0, len(seen))
	for _, h := range seen {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].HostName < out[j].HostName
	})
	return out, nil
}

// LocalHostEndpoints enumerates candidate host:port addresses on active non-loopback
// interfaces, including global routable IPv6 addresses (e.g. campus 240x:/2001: IPv6
// for direct cross-subnet lab<->dorm connections) and private IPv4 addresses.
func LocalHostEndpoints(port int) []string {
	if port <= 0 {
		return nil
	}
	portStr := fmt.Sprintf("%d", port)
	var globalV6 []string
	var lanV4 []string
	seen := make(map[string]bool)
	v6PrefixCount := make(map[string]int)
	const maxV6PerPrefix = 3
	const maxTotalV6 = 6

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			if isProxyOrHypervisorIfaceName(iface.Name) {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			// Skip any adapter carrying Fake-IP (198.18.0.0/15) completely so proxy TUN
			// interfaces never leak synthetic IPv4 or IPv6 addresses into host candidates.
			if hasFakeIPAddr(addrs) {
				continue
			}
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP == nil {
					continue
				}
				ip := ipNet.IP
				if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
					continue
				}
				if ip4 := ip.To4(); ip4 != nil {
					// Skip Fake-IP TUN ranges (198.18.0.0/15).
					if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
						continue
					}
					ep := net.JoinHostPort(ip4.String(), portStr)
					if !seen[ep] {
						seen[ep] = true
						lanV4 = append(lanV4, ep)
					}
					continue
				}
				// Global unicast IPv6 (e.g. 2001:.../240x:..., excluding private ULA fc00::/7).
				// Cap per /64 prefix so Windows SLAAC privacy address rotation does not
				// bloat candidate lists with dozens of stale temporary addresses.
				if ip.IsGlobalUnicast() && !ip.IsPrivate() {
					if len(globalV6) >= maxTotalV6 {
						continue
					}
					ip16 := ip.To16()
					prefixKey := ""
					if len(ip16) == 16 {
						prefixKey = fmt.Sprintf("%x:%x:%x:%x",
							uint16(ip16[0])<<8|uint16(ip16[1]),
							uint16(ip16[2])<<8|uint16(ip16[3]),
							uint16(ip16[4])<<8|uint16(ip16[5]),
							uint16(ip16[6])<<8|uint16(ip16[7]),
						)
					}
					if prefixKey != "" && v6PrefixCount[prefixKey] >= maxV6PerPrefix {
						continue
					}
					ep := net.JoinHostPort(ip.String(), portStr)
					if !seen[ep] {
						seen[ep] = true
						if prefixKey != "" {
							v6PrefixCount[prefixKey]++
						}
						globalV6 = append(globalV6, ep)
					}
				}
			}
		}
	}

	// Prioritize LAN IPv4 and Global IPv6 together (clients race all candidates in parallel),
	// keeping 127.0.0.1 as final loopback fallback.
	endpoints := make([]string, 0, len(lanV4)+len(globalV6)+1)
	endpoints = append(endpoints, lanV4...)
	endpoints = append(endpoints, globalV6...)
	lb := net.JoinHostPort("127.0.0.1", portStr)
	if !seen[lb] {
		endpoints = append(endpoints, lb)
	}
	return endpoints
}

func broadcastTargets(port int) []*net.UDPAddr {
	seen := map[string]bool{}
	var targets []*net.UDPAddr
	add := func(ip net.IP) {
		if ip == nil {
			return
		}
		key := ip.String()
		if seen[key] {
			return
		}
		seen[key] = true
		targets = append(targets, &net.UDPAddr{IP: ip, Port: port})
	}

	add(net.IPv4bcast)
	add(net.IPv4(127, 0, 0, 1))

	ifaces, err := net.Interfaces()
	if err != nil {
		return targets
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagBroadcast == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || len(ipNet.Mask) != 4 {
				continue
			}
			bcast := make(net.IP, 4)
			for i := 0; i < 4; i++ {
				bcast[i] = ip4[i] | ^ipNet.Mask[i]
			}
			add(bcast)
		}
	}
	return targets
}

func prependUnique(list []string, item string) []string {
	out := []string{item}
	for _, v := range list {
		if v != item && v != "" {
			out = append(out, v)
		}
	}
	return out
}

func isProxyOrHypervisorIfaceName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return false
	}
	for _, kw := range []string{
		"wintun", "utun", "tun", "tap-windows", "clash", "mihomo",
		"sing-box", "singbox", "bettbox", "v2ray", "nekoray", "flclash",
		"vethernet", "hyper-v", "wsl", "docker", "vmware", "virtualbox",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func hasFakeIPAddr(addrs []net.Addr) bool {
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		if ip4 := ipNet.IP.To4(); ip4 != nil && ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
			return true
		}
	}
	return false
}
