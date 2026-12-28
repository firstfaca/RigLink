package transport

import (
	"net"
	"testing"
)

func TestEvaluateRouteWarningsSuppressesFalseAlarms(t *testing.T) {
	// 1. Active Bettbox TUN + Fake-IP present, but connection succeeded cleanly via
	// physical-NIC bypass -> ZERO false-alarm warnings!
	wBypassed := evaluateRouteWarnings(routeDiagInput{
		Connected:       true,
		Endpoint:        "[2001:da8:8000:6085::ff9a]:8787",
		AvgRTTMS:        3.7,
		BypassedTUN:     true,
		EgressInterface: "WLAN",
		TUNAdapters:     []string{"Bettbox"},
		FakeIPFound:     true,
	})
	if len(wBypassed) != 0 {
		t.Fatalf("expected 0 warnings when TUN was bypassed via physical NIC, got %+v", wBypassed)
	}

	// 2. Active Bettbox TUN present, default route exited via physical WLAN at 4 ms -> ZERO false-alarm warnings!
	wHealthy := evaluateRouteWarnings(routeDiagInput{
		Connected:       true,
		Endpoint:        "[2001:da8:8000:6085::ff9a]:8787",
		AvgRTTMS:        4.1,
		BypassedTUN:     false,
		EgressInterface: "WLAN",
		EgressIsTUN:     false,
		TUNAdapters:     []string{"Bettbox"},
		FakeIPFound:     true,
	})
	if len(wHealthy) != 0 {
		t.Fatalf("expected 0 warnings for healthy physical-NIC route, got %+v", wHealthy)
	}

	// 3. Connection FAILED while Bettbox TUN is active -> emits structured tun_active warning!
	wFailed := evaluateRouteWarnings(routeDiagInput{
		Connected:   false,
		TUNAdapters: []string{"Bettbox"},
		FakeIPFound: true,
	})
	if len(wFailed) == 0 || wFailed[0].Code != "tun_active" || !wFailed[0].FakeIP || wFailed[0].Adapters != "Bettbox" {
		t.Fatalf("expected structured tun_active warning on failed connect, got %+v", wFailed)
	}

	// 4. Connected, but traffic actually routed through Bettbox TUN -> emits structured tun_hijack warning!
	wHijack := evaluateRouteWarnings(routeDiagInput{
		Connected:       true,
		Endpoint:        "[2001:da8:8000:6085::ff9a]:8787",
		AvgRTTMS:        45.2,
		EgressInterface: "Bettbox",
		EgressIsTUN:     true,
		TUNAdapters:     []string{"Bettbox"},
		FakeIPFound:     true,
	})
	if len(wHijack) == 0 || wHijack[0].Code != "tun_hijack" || wHijack[0].Egress != "Bettbox" {
		t.Fatalf("expected structured tun_hijack warning when egress is TUN, got %+v", wHijack)
	}

	// 5. Private LAN endpoint with high RTT > 80ms -> emits structured high_rtt warning!
	wHighRTT := evaluateRouteWarnings(routeDiagInput{
		Connected: true,
		Endpoint:  "192.168.1.50:8787",
		AvgRTTMS:  132.4,
	})
	if len(wHighRTT) == 0 || wHighRTT[0].Code != "high_rtt" {
		t.Fatalf("expected high_rtt warning, got %+v", wHighRTT)
	}
}

func TestSelectPhysicalNICAndTUNDetection(t *testing.T) {
	nics := []PhysicalNIC{
		{Index: 5, Name: "Ethernet", IPv4: net.ParseIP("192.168.1.10"), IPv6: net.ParseIP("2403:d400:1000:12::10")},
		{Index: 9, Name: "WLAN", IPv4: net.ParseIP("10.180.117.162"), IPv6: net.ParseIP("2001:da8:8000:6085::10")},
	}

	// Loopback must NEVER trigger physical NIC bypass.
	if got := selectPhysicalNICForTarget("127.0.0.1:8787", nics); got != nil {
		t.Fatalf("expected nil NIC for loopback target, got %+v", got)
	}

	// Matching /32 campus IPv6 prefix prefers WLAN.
	if got := selectPhysicalNICForTarget("[2001:da8:8000:6085::ff9a]:8787", nics); got == nil || got.Name != "WLAN" {
		t.Fatalf("expected WLAN for matching campus IPv6 prefix, got %+v", got)
	}

	// Matching /16 IPv4 prefix prefers Ethernet.
	if got := selectPhysicalNICForTarget("192.168.1.50:8787", nics); got == nil || got.Name != "Ethernet" {
		t.Fatalf("expected Ethernet for matching IPv4 prefix, got %+v", got)
	}

	// TUN detection catches Bettbox by name AND generic adapter carrying 198.18.0.1 Fake-IP.
	isTUN, _ := isTUNOrFakeIPInterface(net.Interface{Name: "Bettbox"}, nil)
	if !isTUN {
		t.Fatal("expected Bettbox adapter recognized as TUN")
	}
	fakeNet := &net.IPNet{IP: net.ParseIP("198.18.0.1"), Mask: net.CIDRMask(15, 32)}
	isTUN2, isFake := isTUNOrFakeIPInterface(net.Interface{Name: "CustomAdapter"}, []net.Addr{fakeNet})
	if !isTUN2 || !isFake {
		t.Fatalf("expected 198.18.0.1 interface recognized as Fake-IP TUN, got isTUN=%v isFake=%v", isTUN2, isFake)
	}
}
