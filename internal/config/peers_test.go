package config

import (
	"path/filepath"
	"testing"
	"time"
)

func TestPeersBookMigrationSwitchRenameRemoveAndPrefs(t *testing.T) {
	dir := t.TempDir()
	legacyPeer := filepath.Join(dir, "peer.json")
	peersFile := filepath.Join(dir, "peers.json")

	// 1. Seed a legacy v0.1.0 peer.json and confirm seamless import into peers.json.
	p1 := PeerConfig{
		DeviceID:   "rig-lab4070",
		HostName:   "LAB-4070TI",
		Endpoints:  []string{"192.168.1.50:8787"},
		CertSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Token:      "token-lab-1",
		PairedAt:   time.Now().UTC(),
	}
	if err := SavePeerConfig(legacyPeer, p1); err != nil {
		t.Fatal(err)
	}

	book, err := LoadPeersBook(peersFile, legacyPeer)
	if err != nil {
		t.Fatal(err)
	}
	if len(book.Peers) != 1 || book.ActiveID != "rig-lab4070" {
		t.Fatalf("expected migrated peer rig-lab4070, got %+v", book)
	}

	// 2. Add second workstation and verify active peer + legacy peer.json sync.
	p2 := PeerConfig{
		DeviceID:   "rig-home4090",
		HostName:   "HOME-4090",
		Endpoints:  []string{"10.0.0.8:8787"},
		CertSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Token:      "token-home-2",
		PairedAt:   time.Now().UTC(),
	}
	book.UpsertPeer(p2, "Home Rig")
	if err := SavePeersBook(peersFile, legacyPeer, book); err != nil {
		t.Fatal(err)
	}

	synced, err := LoadPeerConfig(legacyPeer)
	if err != nil || synced.DeviceID != "rig-home4090" {
		t.Fatalf("expected peer.json synced to rig-home4090, got %+v err=%v", synced, err)
	}

	// 3. Switch back to first workstation, rename alias, then remove second.
	if _, err := book.SetActive("rig-lab4070"); err != nil {
		t.Fatal(err)
	}
	if _, err := book.Rename("rig-lab4070", "Lab 4070Ti"); err != nil {
		t.Fatal(err)
	}
	if err := SavePeersBook(peersFile, legacyPeer, book); err != nil {
		t.Fatal(err)
	}
	synced2, err := LoadPeerConfig(legacyPeer)
	if err != nil || synced2.DeviceID != "rig-lab4070" {
		t.Fatalf("expected peer.json switched back to rig-lab4070, got %+v err=%v", synced2, err)
	}

	if err := book.Remove("rig-home4090"); err != nil {
		t.Fatal(err)
	}
	if len(book.Peers) != 1 || book.Peers[0].DisplayName() != "Lab 4070Ti" {
		t.Fatalf("unexpected book after remove/rename: %+v", book)
	}

	// 4. UIPrefs close_action, launch_at_login, autostart_host, language=auto, and transfer_conflict persistence.
	prefsPath := filepath.Join(dir, "ui-prefs.json")
	prefs := DefaultUIPrefs()
	prefs.Language = "auto"
	prefs.CloseAction = CloseActionExit
	prefs.LaunchAtLogin = true
	prefs.AutoStartHost = true
	prefs.TransferConflict = ConflictRename
	if err := SaveUIPrefs(prefsPath, prefs); err != nil {
		t.Fatal(err)
	}
	loadedPrefs := LoadUIPrefs(prefsPath)
	if loadedPrefs.Language != "auto" || loadedPrefs.CloseAction != CloseActionExit || !loadedPrefs.LaunchAtLogin || !loadedPrefs.AutoStartHost || loadedPrefs.TransferConflict != ConflictRename {
		t.Fatalf("prefs mismatch: %+v", loadedPrefs)
	}

	// 5. Legacy v0.2.x ui-prefs.json with autostart_host=true (no launch_at_login field) migrates cleanly.
	legacyPrefsPath := filepath.Join(dir, "legacy-prefs.json")
	if err := WriteJSONAtomic(legacyPrefsPath, map[string]any{
		"language":       "zh-CN",
		"autostart_host": true,
		"close_action":   "tray",
	}, 0o600); err != nil {
		t.Fatal(err)
	}
	migrated := LoadUIPrefs(legacyPrefsPath)
	if !migrated.LaunchAtLogin || !migrated.AutoStartHost {
		t.Fatalf("expected legacy autostart_host=true to migrate LaunchAtLogin=true, got %+v", migrated)
	}
}

func TestPeersBookResolveTargetSafety(t *testing.T) {
	emptyBook := PeersBook{}
	if _, err := emptyBook.ResolveTarget(""); err == nil {
		t.Fatal("expected error resolving empty peers book")
	}

	book := PeersBook{
		ActiveID: "rig-lab4070",
		Peers: []PeerEntry{
			{ID: "rig-lab4070", DeviceID: "rig-lab4070", HostName: "LAB-4070TI", Alias: "Lab GPU"},
			{ID: "rig-home4090", DeviceID: "rig-home4090", HostName: "HOME-4090", Alias: "Home Rig"},
			{ID: "rig-lab2", DeviceID: "rig-lab2", HostName: "SHARED-HOST", Alias: "Duplicate"},
			{ID: "rig-lab3", DeviceID: "rig-lab3", HostName: "SHARED-HOST", Alias: "Duplicate"},
		},
	}

	// Empty target -> active peer
	got, err := book.ResolveTarget("")
	if err != nil || got.DeviceID != "rig-lab4070" {
		t.Fatalf("empty target expected rig-lab4070, got %+v err=%v", got, err)
	}

	// Case-insensitive DeviceID match
	got, err = book.ResolveTarget("RIG-HOME4090")
	if err != nil || got.DeviceID != "rig-home4090" {
		t.Fatalf("device_id lookup failed: %+v err=%v", got, err)
	}

	// Case-insensitive unique Alias match
	got, err = book.ResolveTarget("lab gpu")
	if err != nil || got.DeviceID != "rig-lab4070" {
		t.Fatalf("alias lookup failed: %+v err=%v", got, err)
	}

	// Case-insensitive unique HostName match
	got, err = book.ResolveTarget("home-4090")
	if err != nil || got.DeviceID != "rig-home4090" {
		t.Fatalf("hostname lookup failed: %+v err=%v", got, err)
	}

	// Wildcard / broadcast targets MUST be refused
	for _, bad := range []string{"*", "all", "ALL", " All "} {
		if _, err := book.ResolveTarget(bad); err == nil {
			t.Fatalf("expected wildcard target %q to be rejected", bad)
		}
	}

	// Ambiguous Alias MUST be refused with both DeviceIDs listed
	if _, err := book.ResolveTarget("Duplicate"); err == nil {
		t.Fatal("expected duplicate alias to fail")
	} else if !containsAll(err.Error(), "ambiguous", "rig-lab2", "rig-lab3") {
		t.Fatalf("unexpected ambiguous alias error: %v", err)
	}

	// Ambiguous HostName MUST be refused with both DeviceIDs listed
	if _, err := book.ResolveTarget("SHARED-HOST"); err == nil {
		t.Fatal("expected duplicate hostname to fail")
	} else if !containsAll(err.Error(), "ambiguous", "rig-lab2", "rig-lab3") {
		t.Fatalf("unexpected ambiguous hostname error: %v", err)
	}

	// Unknown target returns helpful available list
	if _, err := book.ResolveTarget("nonexistent"); err == nil {
		t.Fatal("expected unknown target to fail")
	} else if !containsAll(err.Error(), "not found", "rig-lab4070", "rig-home4090") {
		t.Fatalf("unexpected unknown target error: %v", err)
	}

	// Disabling a workstation blocks BOTH explicit target and default fallback cleanly,
	// shifting ActiveID to the next enabled workstation without deleting credentials.
	if _, err := book.SetEnabled("rig-lab4070", false); err != nil {
		t.Fatal(err)
	}
	if book.ActiveID != "rig-home4090" {
		t.Fatalf("expected ActiveID to shift to rig-home4090 after disabling active peer, got %q", book.ActiveID)
	}
	if _, err := book.ResolveTarget("lab gpu"); err == nil || !containsAll(err.Error(), "disabled", "rig-lab4070") {
		t.Fatalf("expected disabled target to be blocked, got err=%v", err)
	}
	if got, err := book.ResolveTarget(""); err != nil || got.DeviceID != "rig-home4090" {
		t.Fatalf("expected default target to resolve to next enabled peer rig-home4090, got %+v err=%v", got, err)
	}
	// Re-enabling restores access immediately.
	if _, err := book.SetEnabled("rig-lab4070", true); err != nil {
		t.Fatal(err)
	}
	if got, err := book.ResolveTarget("lab gpu"); err != nil || got.DeviceID != "rig-lab4070" {
		t.Fatalf("expected re-enabled target to succeed, got %+v err=%v", got, err)
	}
}

func TestNormalizeEndpointsCapsSLAACAndDropsLoopback(t *testing.T) {
	bloated := []string{
		"[2001:da8:8000:6085::1]:8787",
		"[2001:da8:8000:6085::2]:8787",
		"[2001:da8:8000:6085::3]:8787",
		"[2001:da8:8000:6085::4]:8787",
		"[2001:da8:8000:6085::5]:8787",
		"[2001:da8:8000:6085::6]:8787",
		"[2001:da8:8000:6085::7]:8787",
		"[2001:da8:8000:6085::8]:8787",
		"[2001:da8:8000:6085::9]:8787",
		"192.168.22.161:8787",
		"127.0.0.1:8787",
		"[::1]:8787",
	}
	norm := NormalizeEndpoints(bloated)
	if len(norm) != maxSavedEndpoints {
		t.Fatalf("expected %d normalized endpoints, got %d: %v", maxSavedEndpoints, len(norm), norm)
	}
	hasV4 := false
	for _, ep := range norm {
		if ep == "127.0.0.1:8787" || ep == "[::1]:8787" {
			t.Fatalf("expected loopback stripped when primary endpoint is remote, got %v", norm)
		}
		if ep == "192.168.22.161:8787" {
			hasV4 = true
		}
	}
	if !hasV4 {
		t.Fatalf("expected LAN IPv4 preserved inside capped list, got %v", norm)
	}

	// Single-PC loopback pairing (loopback primary) MUST keep 127.0.0.1 intact.
	lb := NormalizeEndpoints([]string{"127.0.0.1:54321", "192.168.1.5:54321"})
	if len(lb) != 2 || lb[0] != "127.0.0.1:54321" {
		t.Fatalf("expected loopback primary preserved, got %v", lb)
	}
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !containsFold(s, sub) {
			return false
		}
	}
	return true
}

func containsFold(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	ls := make([]byte, len(s))
	for i := range s {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		ls[i] = c
	}
	lsub := make([]byte, len(sub))
	for i := range sub {
		c := sub[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		lsub[i] = c
	}
	return stringContains(string(ls), string(lsub))
}

func stringContains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
