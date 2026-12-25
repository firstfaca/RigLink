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

	// 4. UIPrefs close_action, autostart_host, and transfer_conflict persistence.
	prefsPath := filepath.Join(dir, "ui-prefs.json")
	prefs := DefaultUIPrefs()
	prefs.CloseAction = CloseActionExit
	prefs.AutoStartHost = true
	prefs.TransferConflict = ConflictRename
	if err := SaveUIPrefs(prefsPath, prefs); err != nil {
		t.Fatal(err)
	}
	loadedPrefs := LoadUIPrefs(prefsPath)
	if loadedPrefs.CloseAction != CloseActionExit || !loadedPrefs.AutoStartHost || loadedPrefs.TransferConflict != ConflictRename {
		t.Fatalf("prefs mismatch: %+v", loadedPrefs)
	}
}
