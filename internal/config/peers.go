package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// PeerEntry represents one saved workstation inside peers.json.
type PeerEntry struct {
	ID               string    `json:"id"`
	Alias            string    `json:"alias,omitempty"`
	DeviceID         string    `json:"device_id"`
	HostName         string    `json:"host_name"`
	Endpoints        []string  `json:"endpoints"`
	CoordURL         string    `json:"coord_url,omitempty"`
	CoordSecret      string    `json:"coord_secret,omitempty"`
	RelayURL         string    `json:"relay_url,omitempty"`
	AllowPublicRelay bool      `json:"allow_public_relay"`
	CertSHA256       string    `json:"cert_sha256"`
	Token            string    `json:"token"`
	PairedAt         time.Time `json:"paired_at"`
	LastSeenAt       time.Time `json:"last_seen_at,omitempty"`
}

// ToPeerConfig converts a PeerEntry to the legacy single-peer format used by MCP & CLI.
func (e PeerEntry) ToPeerConfig() PeerConfig {
	return PeerConfig{
		DeviceID:         e.DeviceID,
		HostName:         e.HostName,
		Endpoints:        append([]string(nil), e.Endpoints...),
		CoordURL:         e.CoordURL,
		CoordSecret:      e.CoordSecret,
		RelayURL:         e.RelayURL,
		AllowPublicRelay: false,
		CertSHA256:       e.CertSHA256,
		Token:            e.Token,
		PairedAt:         e.PairedAt,
	}
}

// DisplayName returns the custom alias when set, falling back to HostName or DeviceID.
func (e PeerEntry) DisplayName() string {
	if a := strings.TrimSpace(e.Alias); a != "" {
		return a
	}
	if h := strings.TrimSpace(e.HostName); h != "" {
		return h
	}
	return e.DeviceID
}

// PeerEntryFromConfig converts a legacy PeerConfig into a PeerEntry.
func PeerEntryFromConfig(pc PeerConfig, alias string) PeerEntry {
	id := strings.TrimSpace(pc.DeviceID)
	if id == "" {
		id = strings.TrimSpace(pc.CertSHA256)
		if len(id) > 16 {
			id = "rig-" + id[:12]
		}
	}
	return PeerEntry{
		ID:               id,
		Alias:            strings.TrimSpace(alias),
		DeviceID:         pc.DeviceID,
		HostName:         pc.HostName,
		Endpoints:        append([]string(nil), pc.Endpoints...),
		CoordURL:         pc.CoordURL,
		CoordSecret:      pc.CoordSecret,
		RelayURL:         pc.RelayURL,
		AllowPublicRelay: false,
		CertSHA256:       pc.CertSHA256,
		Token:            pc.Token,
		PairedAt:         pc.PairedAt,
	}
}

// PeersBook holds multiple saved workstations and tracks which one is currently
// active for MCP, CLI status, and the desktop UI.
type PeersBook struct {
	ActiveID string      `json:"active_id"`
	Peers    []PeerEntry `json:"peers"`
}

// Active returns the currently active workstation entry, if any.
func (b PeersBook) Active() (PeerEntry, bool) {
	if len(b.Peers) == 0 {
		return PeerEntry{}, false
	}
	for _, p := range b.Peers {
		if p.ID == b.ActiveID || (b.ActiveID != "" && p.DeviceID == b.ActiveID) {
			return p, true
		}
	}
	return b.Peers[0], true
}

// LoadPeersBook loads peers.json and seamlessly migrates/syncs an existing peer.json
// so upgrading from v0.1.0 never loses the paired workstation.
func LoadPeersBook(peersPath, legacyPeerPath string) (PeersBook, error) {
	book := PeersBook{Peers: []PeerEntry{}}

	raw, err := os.ReadFile(peersPath)
	if err == nil {
		raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
		if jErr := json.Unmarshal(raw, &book); jErr != nil {
			return PeersBook{Peers: []PeerEntry{}}, fmt.Errorf("parse peers.json: %w", jErr)
		}
		if book.Peers == nil {
			book.Peers = []PeerEntry{}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return PeersBook{Peers: []PeerEntry{}}, err
	}

	// If legacy peer.json exists and is not yet present in peers.json (e.g., paired via CLI
	// or upgraded from v0.1.0), import it automatically as the active entry.
	if legacyPeerPath != "" {
		if pc, lErr := LoadPeerConfig(legacyPeerPath); lErr == nil {
			found := false
			for i := range book.Peers {
				if samePeer(book.Peers[i], pc) {
					found = true
					// Keep token/endpoints fresh if peer.json was updated externally by CLI.
					if pc.Token != "" {
						book.Peers[i].Token = pc.Token
					}
					if len(pc.Endpoints) > 0 && len(book.Peers[i].Endpoints) == 0 {
						book.Peers[i].Endpoints = pc.Endpoints
					}
					if book.ActiveID == "" {
						book.ActiveID = book.Peers[i].ID
					}
					break
				}
			}
			if !found {
				entry := PeerEntryFromConfig(pc, "")
				book.Peers = append(book.Peers, entry)
				if book.ActiveID == "" {
					book.ActiveID = entry.ID
				}
				_ = WriteJSONAtomic(peersPath, book, 0o600)
			}
		}
	}

	// Ensure ActiveID always points to an existing peer when list is non-empty.
	if len(book.Peers) > 0 {
		validActive := false
		for _, p := range book.Peers {
			if p.ID == book.ActiveID {
				validActive = true
				break
			}
		}
		if !validActive {
			book.ActiveID = book.Peers[0].ID
		}
	} else {
		book.ActiveID = ""
	}
	return book, nil
}

// SavePeersBook persists peers.json atomically and keeps peer.json synchronized with
// the active workstation so `riglink.exe mcp` and CLI commands always use the active rig.
func SavePeersBook(peersPath, legacyPeerPath string, book PeersBook) error {
	for i := range book.Peers {
		book.Peers[i].AllowPublicRelay = false
	}
	if err := WriteJSONAtomic(peersPath, book, 0o600); err != nil {
		return err
	}
	if legacyPeerPath == "" {
		return nil
	}
	if active, ok := book.Active(); ok {
		return SavePeerConfig(legacyPeerPath, active.ToPeerConfig())
	}
	if err := os.Remove(legacyPeerPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// UpsertPeer inserts or updates a paired workstation and marks it active.
func (b *PeersBook) UpsertPeer(pc PeerConfig, alias string) PeerEntry {
	entry := PeerEntryFromConfig(pc, alias)
	entry.LastSeenAt = time.Now().UTC()
	for i := range b.Peers {
		if samePeer(b.Peers[i], pc) {
			if entry.Alias == "" {
				entry.Alias = b.Peers[i].Alias
			}
			entry.ID = b.Peers[i].ID
			b.Peers[i] = entry
			b.ActiveID = entry.ID
			return entry
		}
	}
	b.Peers = append(b.Peers, entry)
	b.ActiveID = entry.ID
	return entry
}

// SetActive switches the active workstation by ID or DeviceID.
func (b *PeersBook) SetActive(id string) (PeerEntry, error) {
	id = strings.TrimSpace(id)
	for _, p := range b.Peers {
		if p.ID == id || p.DeviceID == id {
			b.ActiveID = p.ID
			return p, nil
		}
	}
	return PeerEntry{}, fmt.Errorf("workstation not found: %s", id)
}

// Rename sets a friendly alias for a saved workstation.
func (b *PeersBook) Rename(id, alias string) (PeerEntry, error) {
	id = strings.TrimSpace(id)
	for i := range b.Peers {
		if b.Peers[i].ID == id || b.Peers[i].DeviceID == id {
			b.Peers[i].Alias = strings.TrimSpace(alias)
			return b.Peers[i], nil
		}
	}
	return PeerEntry{}, fmt.Errorf("workstation not found: %s", id)
}

// Remove deletes a workstation from the book; if it was active, selects the next remaining one.
func (b *PeersBook) Remove(id string) error {
	id = strings.TrimSpace(id)
	idx := -1
	for i, p := range b.Peers {
		if p.ID == id || p.DeviceID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("workstation not found: %s", id)
	}
	wasActive := b.Peers[idx].ID == b.ActiveID
	b.Peers = append(b.Peers[:idx], b.Peers[idx+1:]...)
	if wasActive {
		if len(b.Peers) > 0 {
			b.ActiveID = b.Peers[0].ID
		} else {
			b.ActiveID = ""
		}
	}
	return nil
}

// UpdateEndpoints merges newly discovered reachable endpoints into the matching workstation.
func (b *PeersBook) UpdateEndpoints(id string, endpoints []string) bool {
	for i := range b.Peers {
		if b.Peers[i].ID == id || b.Peers[i].DeviceID == id {
			if len(endpoints) > 0 {
				b.Peers[i].Endpoints = append([]string(nil), endpoints...)
				b.Peers[i].LastSeenAt = time.Now().UTC()
				return true
			}
		}
	}
	return false
}

func samePeer(a PeerEntry, b PeerConfig) bool {
	if a.DeviceID != "" && b.DeviceID != "" && a.DeviceID == b.DeviceID {
		return true
	}
	return a.CertSHA256 != "" && strings.EqualFold(a.CertSHA256, b.CertSHA256)
}
