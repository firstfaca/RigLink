package updater

import (
	"net/http"
	"net/url"
	"path"
	"strings"
)

// proxyForRequest resolves the HTTP/HTTPS proxy for GitHub Release downloads:
// 1. Loopback hosts are never proxied.
// 2. Explicit environment variables (HTTPS_PROXY / HTTP_PROXY) take precedence.
// 3. On Windows, falls back to the OS System Proxy (HKCU\...\Internet Settings).
func proxyForRequest(req *http.Request) (*url.URL, error) {
	if req == nil || req.URL == nil {
		return nil, nil
	}
	host := strings.ToLower(strings.TrimSpace(req.URL.Hostname()))
	if host == "127.0.0.1" || host == "localhost" || host == "::1" {
		return nil, nil
	}
	if u, err := http.ProxyFromEnvironment(req); u != nil || err != nil {
		return u, err
	}
	return systemProxyForRequest(req)
}

// parseWindowsProxyServer parses Windows Internet Settings ProxyServer formats:
//   - "127.0.0.1:7888"
//   - "http://127.0.0.1:7888"
//   - "http=127.0.0.1:7888;https=127.0.0.1:7888"
//   - "socks=127.0.0.1:7889"
func parseWindowsProxyServer(rawServer, reqScheme string) (*url.URL, error) {
	rawServer = strings.TrimSpace(rawServer)
	if rawServer == "" {
		return nil, nil
	}
	scheme := strings.ToLower(strings.TrimSpace(reqScheme))
	if scheme == "" {
		scheme = "https"
	}

	chosen := ""
	if strings.Contains(rawServer, "=") {
		byScheme := map[string]string{}
		for _, part := range strings.Split(rawServer, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			k, v, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			k = strings.ToLower(strings.TrimSpace(k))
			v = strings.TrimSpace(v)
			if k != "" && v != "" {
				byScheme[k] = v
			}
		}
		if v, ok := byScheme[scheme]; ok {
			chosen = v
		} else if v, ok := byScheme["https"]; ok {
			chosen = v
		} else if v, ok := byScheme["http"]; ok {
			chosen = v
		} else if v, ok := byScheme["socks"]; ok {
			if !strings.Contains(v, "://") {
				chosen = "socks5://" + v
			} else {
				chosen = v
			}
		}
	} else {
		chosen = rawServer
	}

	if chosen == "" {
		return nil, nil
	}
	if !strings.Contains(chosen, "://") {
		chosen = "http://" + chosen
	}
	return url.Parse(chosen)
}

// matchesProxyOverride checks whether host matches any semicolon-separated
// Windows ProxyOverride rule (e.g. "localhost;*.local;127.*;*zhihu.com").
func matchesProxyOverride(host, override string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || strings.TrimSpace(override) == "" {
		return false
	}
	for _, item := range strings.Split(override, ";") {
		pat := strings.ToLower(strings.TrimSpace(item))
		if pat == "" {
			continue
		}
		if pat == "<local>" {
			if !strings.Contains(host, ".") {
				return true
			}
			continue
		}
		if pat == host {
			return true
		}
		if ok, _ := path.Match(pat, host); ok {
			return true
		}
	}
	return false
}
