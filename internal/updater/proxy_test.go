package updater

import (
	"net/http"
	"testing"
)

func TestParseWindowsProxyServerAndOverride(t *testing.T) {
	cases := []struct {
		raw    string
		scheme string
		want   string
	}{
		{"127.0.0.1:7888", "https", "http://127.0.0.1:7888"},
		{"http://127.0.0.1:7890", "https", "http://127.0.0.1:7890"},
		{"http=127.0.0.1:7888;https=127.0.0.1:7889", "https", "http://127.0.0.1:7889"},
		{"http=127.0.0.1:7888;https=127.0.0.1:7889", "http", "http://127.0.0.1:7888"},
		{"socks=127.0.0.1:1080", "https", "socks5://127.0.0.1:1080"},
	}
	for _, tc := range cases {
		u, err := parseWindowsProxyServer(tc.raw, tc.scheme)
		if err != nil {
			t.Fatalf("parseWindowsProxyServer(%q, %q) err: %v", tc.raw, tc.scheme, err)
		}
		if u == nil || u.String() != tc.want {
			t.Fatalf("parseWindowsProxyServer(%q, %q) = %v, want %q", tc.raw, tc.scheme, u, tc.want)
		}
	}

	if !matchesProxyOverride("www.zhihu.com", "localhost;*.local;*zhihu.com") {
		t.Fatal("expected *zhihu.com to match www.zhihu.com")
	}
	if matchesProxyOverride("github.com", "localhost;*.local;127.*;*zhihu.com") {
		t.Fatal("github.com should not be bypassed by local override list")
	}

	// Loopback requests must never be proxied.
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:12345/release-manifest.json", nil)
	if u, err := proxyForRequest(req); err != nil || u != nil {
		t.Fatalf("expected nil proxy for loopback, got u=%v err=%v", u, err)
	}
}
