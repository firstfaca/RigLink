package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

const maxSavedEndpoints = 8

// NormalizeEndpoints deduplicates, prunes loopback addresses when a remote
// non-loopback endpoint is primary, and caps saved endpoints to prevent
// Windows SLAAC IPv6 privacy address bloat while preserving IPv4 diversity.
func NormalizeEndpoints(endpoints []string) []string {
	seen := make(map[string]bool, len(endpoints))
	clean := make([]string, 0, len(endpoints))
	hasNonLoopback := false
	for _, ep := range endpoints {
		ep = strings.TrimSpace(ep)
		if ep == "" || seen[ep] {
			continue
		}
		seen[ep] = true
		clean = append(clean, ep)
		if !isLoopbackEndpoint(ep) {
			hasNonLoopback = true
		}
	}
	if len(clean) == 0 {
		return nil
	}

	// Only strip loopback (127.0.0.1 / ::1) when the primary endpoint is non-loopback,
	// so local single-machine loopback pairing/testing stays intact.
	dropLoopback := hasNonLoopback && !isLoopbackEndpoint(clean[0])
	filtered := make([]string, 0, len(clean))
	for _, ep := range clean {
		if dropLoopback && isLoopbackEndpoint(ep) {
			continue
		}
		filtered = append(filtered, ep)
	}
	if len(filtered) <= maxSavedEndpoints {
		return filtered
	}

	// Keep the top endpoints up to maxSavedEndpoints, reserving 1 slot for the
	// first LAN IPv4 address if all top slots would otherwise be IPv6.
	out := append([]string(nil), filtered[:maxSavedEndpoints]...)
	hasV4 := false
	for _, ep := range out {
		if isIPv4Endpoint(ep) {
			hasV4 = true
			break
		}
	}
	if !hasV4 {
		for _, ep := range filtered[maxSavedEndpoints:] {
			if isIPv4Endpoint(ep) {
				out[len(out)-1] = ep
				break
			}
		}
	}
	return out
}

func isLoopbackEndpoint(ep string) bool {
	host, _, err := net.SplitHostPort(ep)
	if err != nil {
		host = ep
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isIPv4Endpoint(ep string) bool {
	host, _, err := net.SplitHostPort(ep)
	if err != nil {
		host = ep
	}
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]"))
	return ip != nil && ip.To4() != nil
}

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
	Disabled         bool      `json:"disabled,omitempty"`
	PairedAt         time.Time `json:"paired_at"`
	LastSeenAt       time.Time `json:"last_seen_at,omitempty"`
}

// IsEnabled reports whether this saved workstation is currently enabled for UI and MCP access.
func (e PeerEntry) IsEnabled() bool { return !e.Disabled }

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

// Active returns the currently active enabled workstation entry, if any.
func (b PeersBook) Active() (PeerEntry, bool) {
	if len(b.Peers) == 0 {
		return PeerEntry{}, false
	}
	for _, p := range b.Peers {
		if !p.Disabled && (p.ID == b.ActiveID || (b.ActiveID != "" && p.DeviceID == b.ActiveID)) {
			return p, true
		}
	}
	for _, p := range b.Peers {
		if !p.Disabled {
			return p, true
		}
	}
	return PeerEntry{}, false
}

// EnabledCount returns the number of currently enabled workstations.
func (b PeersBook) EnabledCount() int {
	n := 0
	for _, p := range b.Peers {
		if !p.Disabled {
			n++
		}
	}
	return n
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

	// Normalize saved endpoints on load so bloated legacy peers.json files
	// trim stale IPv6 privacy addresses and extraneous 127.0.0.1 entries immediately.
	for i := range book.Peers {
		book.Peers[i].Endpoints = NormalizeEndpoints(book.Peers[i].Endpoints)
	}

	// Ensure ActiveID always points to an existing ENABLED peer when at least one is enabled.
	if active, ok := book.Active(); ok {
		book.ActiveID = active.ID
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
	pc.Endpoints = NormalizeEndpoints(pc.Endpoints)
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

// SetActive switches the default active workstation by ID or DeviceID (auto-enabling it if paused).
func (b *PeersBook) SetActive(id string) (PeerEntry, error) {
	id = strings.TrimSpace(id)
	for i := range b.Peers {
		if b.Peers[i].ID == id || b.Peers[i].DeviceID == id {
			b.Peers[i].Disabled = false
			b.ActiveID = b.Peers[i].ID
			return b.Peers[i], nil
		}
	}
	return PeerEntry{}, fmt.Errorf("workstation not found: %s", id)
}

// SetEnabled enables or disables connection & MCP access for one saved workstation
// without removing its paired credentials or TLS pin.
func (b *PeersBook) SetEnabled(id string, enabled bool) (PeerEntry, error) {
	id = strings.TrimSpace(id)
	for i := range b.Peers {
		if b.Peers[i].ID == id || b.Peers[i].DeviceID == id {
			b.Peers[i].Disabled = !enabled
			if enabled {
				if active, ok := b.Active(); !ok || b.ActiveID == "" {
					b.ActiveID = b.Peers[i].ID
				} else {
					b.ActiveID = active.ID
				}
			} else if b.ActiveID == b.Peers[i].ID {
				if next, ok := b.Active(); ok {
					b.ActiveID = next.ID
				} else {
					b.ActiveID = ""
				}
			}
			return b.Peers[i], nil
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
		if next, ok := b.Active(); ok {
			b.ActiveID = next.ID
		} else {
			b.ActiveID = ""
		}
	}
	return nil
}

// UpdateEndpoints merges newly discovered reachable endpoints into the matching workstation.
func (b *PeersBook) UpdateEndpoints(id string, endpoints []string) bool {
	norm := NormalizeEndpoints(endpoints)
	for i := range b.Peers {
		if b.Peers[i].ID == id || b.Peers[i].DeviceID == id {
			if len(norm) > 0 {
				b.Peers[i].Endpoints = norm
				b.Peers[i].LastSeenAt = time.Now().UTC()
				return true
			}
		}
	}
	return false
}

// ResolveTarget finds a single unambiguous ENABLED workstation matching target (by ID/DeviceID,
// Alias, or HostName). Empty target resolves to the active enabled workstation. Wildcard
// broadcast targets ("*", "all") and disabled workstations are explicitly rejected for safety.
func (b PeersBook) ResolveTarget(target string) (PeerEntry, error) {
	q := strings.TrimSpace(target)
	if len(b.Peers) == 0 {
		return PeerEntry{}, errors.New("no paired workstations found; open RigLink to pair a desktop host first")
	}
	if q == "" {
		active, ok := b.Active()
		if !ok {
			return PeerEntry{}, errors.New("all paired workstations are currently disabled in RigLink; enable one in the Devices tab first")
		}
		return active, nil
	}
	if q == "*" || strings.EqualFold(q, "all") {
		return PeerEntry{}, errors.New("wildcard broadcast target ('*' / 'all') is forbidden for safety; specify each target workstation explicitly")
	}

	checkEnabled := func(p PeerEntry) (PeerEntry, error) {
		if p.Disabled {
			return PeerEntry{}, fmt.Errorf("workstation %q (%s) is disabled in RigLink; enable it in the Devices tab first", p.DisplayName(), p.DeviceID)
		}
		return p, nil
	}

	// 1. Exact ID / DeviceID match (case-insensitive).
	for _, p := range b.Peers {
		if strings.EqualFold(p.ID, q) || strings.EqualFold(p.DeviceID, q) {
			return checkEnabled(p)
		}
	}

	// 2. Alias match (must be unique).
	var aliasHits []PeerEntry
	for _, p := range b.Peers {
		if p.Alias != "" && strings.EqualFold(strings.TrimSpace(p.Alias), q) {
			aliasHits = append(aliasHits, p)
		}
	}
	if len(aliasHits) == 1 {
		return checkEnabled(aliasHits[0])
	}
	if len(aliasHits) > 1 {
		return PeerEntry{}, ambiguousTargetError(q, aliasHits)
	}

	// 3. HostName match (must be unique).
	var hostHits []PeerEntry
	for _, p := range b.Peers {
		if p.HostName != "" && strings.EqualFold(strings.TrimSpace(p.HostName), q) {
			hostHits = append(hostHits, p)
		}
	}
	if len(hostHits) == 1 {
		return checkEnabled(hostHits[0])
	}
	if len(hostHits) > 1 {
		return PeerEntry{}, ambiguousTargetError(q, hostHits)
	}

	avail := make([]string, 0, len(b.Peers))
	for _, p := range b.Peers {
		status := ""
		if p.Disabled {
			status = ", disabled"
		}
		avail = append(avail, fmt.Sprintf("%s (%s%s)", p.DisplayName(), p.DeviceID, status))
	}
	return PeerEntry{}, fmt.Errorf("target workstation %q not found; available workstations: %s", q, strings.Join(avail, ", "))
}

func ambiguousTargetError(query string, hits []PeerEntry) error {
	ids := make([]string, 0, len(hits))
	for _, p := range hits {
		ids = append(ids, fmt.Sprintf("%s [%s]", p.DisplayName(), p.DeviceID))
	}
	return fmt.Errorf("ambiguous target %q matches %d workstations (%s); specify exact device_id to avoid targeting the wrong machine", query, len(hits), strings.Join(ids, ", "))
}

func samePeer(a PeerEntry, b PeerConfig) bool {
	if a.DeviceID != "" && b.DeviceID != "" && a.DeviceID == b.DeviceID {
		return true
	}
	return a.CertSHA256 != "" && strings.EqualFold(a.CertSHA256, b.CertSHA256)
}
