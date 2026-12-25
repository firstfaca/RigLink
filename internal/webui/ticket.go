package webui

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"riglink/internal/security"
)

// Ticket represents a one-click pairing connection URI:
// riglink://pair?ep=192.168.1.50:8787&fp=<64hex>&code=123456&name=DESKTOP
type Ticket struct {
	Endpoints  []string `json:"endpoints"`
	CertSHA256 string   `json:"cert_sha256"`
	CertShort  string   `json:"cert_short"`
	Code       string   `json:"code"`
	HostName   string   `json:"host_name,omitempty"`
	CoordURL   string   `json:"coord_url,omitempty"`
}

// BuildTicket creates a copyable riglink://pair URI bundling non-loopback candidate
// endpoints, full pinned TLS SHA-256 fingerprint, and the active 6-digit pairing code.
func BuildTicket(endpoints []string, certSHA256, code, hostName, coordURL string) string {
	vals := url.Values{}
	added := 0
	for _, ep := range endpoints {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		if strings.HasPrefix(ep, "127.0.0.1:") && len(endpoints) > 1 {
			continue
		}
		vals.Add("ep", ep)
		added++
	}
	if added == 0 && len(endpoints) > 0 {
		vals.Add("ep", endpoints[0])
	}
	vals.Set("fp", security.NormalizeFingerprint(certSHA256))
	if strings.TrimSpace(code) != "" {
		vals.Set("code", strings.TrimSpace(code))
	}
	if strings.TrimSpace(hostName) != "" {
		vals.Set("name", strings.TrimSpace(hostName))
	}
	if strings.TrimSpace(coordURL) != "" {
		vals.Set("coord", strings.TrimSpace(coordURL))
	}
	return "riglink://pair?" + vals.Encode()
}

// ParseTicket decodes and validates a riglink://pair?... ticket string.
func ParseTicket(raw string) (Ticket, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(raw), "riglink://") {
		return Ticket{}, errors.New("口令格式应以 riglink://pair?... 开头")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Ticket{}, fmt.Errorf("无法解析 riglink:// 口令: %w", err)
	}
	q := u.Query()
	var eps []string
	seen := map[string]bool{}
	for _, ep := range q["ep"] {
		ep = normalizeEndpointInput(ep)
		if ep != "" && !seen[ep] {
			seen[ep] = true
			eps = append(eps, ep)
		}
	}
	fp := security.NormalizeFingerprint(q.Get("fp"))
	code := strings.TrimSpace(q.Get("code"))
	coord := strings.TrimSpace(q.Get("coord"))
	if len(eps) == 0 && coord == "" {
		return Ticket{}, errors.New("口令中缺少主机地址 (ep)")
	}
	if len(fp) != 64 {
		return Ticket{}, errors.New("口令中的 TLS 证书指纹 (fp) 无效，必须为 64 位 SHA-256")
	}
	if len(code) != 6 {
		return Ticket{}, errors.New("口令中缺少 6 位配对码 (code)")
	}
	return Ticket{
		Endpoints:  eps,
		CertSHA256: fp,
		CertShort:  security.ShortFingerprint(fp),
		Code:       code,
		HostName:   strings.TrimSpace(q.Get("name")),
		CoordURL:   coord,
	}, nil
}

// LocalIPv4Subnets returns active non-loopback, non-Fake-IP local IPv4 addresses/CIDRs.
func LocalIPv4Subnets() ([]string, []*net.IPNet) {
	var ipStrings []string
	var nets []*net.IPNet
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
				continue
			}
			// Ignore Fake-IP TUN adapters (198.18.0.0/15).
			if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
				continue
			}
			ipStrings = append(ipStrings, ip4.String())
			nets = append(nets, &net.IPNet{IP: ip4.Mask(ipNet.Mask), Mask: ipNet.Mask})
		}
	}
	return ipStrings, nets
}

// LocalGlobalIPv6 returns active global unicast IPv6 addresses (e.g. campus 240x:/2001:).
func LocalGlobalIPv6() []string {
	var out []string
	seen := map[string]bool{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.To4() != nil {
				continue
			}
			ip := ipNet.IP
			if ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() {
				s := ip.String()
				if !seen[s] {
					seen[s] = true
					out = append(out, s)
				}
			}
		}
	}
	return out
}

// DetectSubnetMismatch compares local active IPv4 subnets and global IPv6 against
// target endpoints, returning a plain-language Chinese warning if direct LAN IPv4
// appears disjoint and no mutual global IPv6 path is present.
func DetectSubnetMismatch(endpoints []string) ([]string, string) {
	localIPs, localNets := LocalIPv4Subnets()
	localV6 := LocalGlobalIPv6()
	allLocal := append(append([]string(nil), localIPs...), localV6...)
	if len(endpoints) == 0 {
		return allLocal, ""
	}

	var targetIPv4s []net.IP
	hasTargetGlobalV6 := false
	for _, ep := range endpoints {
		host, _, err := net.SplitHostPort(ep)
		if err != nil {
			host = strings.Trim(ep, "[]")
		}
		ip := net.ParseIP(strings.TrimSpace(host))
		if ip == nil {
			continue
		}
		if ip.IsLoopback() {
			return allLocal, ""
		}
		if ip4 := ip.To4(); ip4 != nil {
			targetIPv4s = append(targetIPv4s, ip4)
		} else if ip.IsGlobalUnicast() && !ip.IsPrivate() {
			hasTargetGlobalV6 = true
		}
	}

	// If both ends have global routable IPv6 (typical in campus lab <-> dorm),
	// they can connect directly over IPv6 even when IPv4 subnets differ!
	if hasTargetGlobalV6 && len(localV6) > 0 {
		return allLocal, ""
	}
	if len(targetIPv4s) == 0 || len(localNets) == 0 {
		return allLocal, ""
	}

	for _, tip := range targetIPv4s {
		for _, ln := range localNets {
			if ln.Contains(tip) {
				return allLocal, ""
			}
		}
	}

	var targetStrs []string
	for _, tip := range targetIPv4s {
		targetStrs = append(targetStrs, tip.String())
	}
	v6Hint := ""
	if len(localV6) > 0 {
		v6Hint = fmt.Sprintf(" 检测到本机已分配校园网公网 IPv6 (%s)，若实验室台式机也有 IPv6，请确保台式机运行最新版 riglink.exe 并直接复制其 riglink:// 口令（会自动附带 [IPv6]:8787 毫秒级直连）！", localV6[0])
	}
	warn := fmt.Sprintf(
		"跨网段/不同局域网提示：本机 IPv4 (%s) 与目标主机 (%s) 不在同一子网，纯 IPv4 直连会超时。%s 若无互通 IPv6，请确保两台电脑在同一 Wi-Fi/路由器，或使用 Tailscale / 自建私有 Coord+Relay。",
		strings.Join(localIPs, ", "),
		strings.Join(targetStrs, ", "),
		v6Hint,
	)
	return allLocal, warn
}

// looksLikePairingCode catches the common user mistake of pasting a 6-digit pairing
// code into the Host IP:port input field.
func looksLikePairingCode(raw string) bool {
	s := strings.TrimSpace(raw)
	if len(s) != 6 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func normalizeEndpointInput(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "https://")
	raw = strings.TrimPrefix(raw, "http://")
	raw = strings.TrimRight(raw, "/")
	if raw == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(raw); err == nil {
		return raw
	}
	if ip := net.ParseIP(strings.Trim(raw, "[]")); ip != nil {
		return net.JoinHostPort(ip.String(), "8787")
	}
	if !strings.Contains(raw, ":") {
		return raw + ":8787"
	}
	return raw
}
