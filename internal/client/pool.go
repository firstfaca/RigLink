package client

import (
	"context"
	"os"
	"strings"
	"sync"
	"time"

	"riglink/internal/config"
	"riglink/internal/security"
	"riglink/internal/transport"
)

// PeerSummary describes a saved workstation for MCP peers_list and desktop UI.
type PeerSummary struct {
	ID          string   `json:"id"`
	DeviceID    string   `json:"device_id"`
	HostName    string   `json:"host_name"`
	Alias       string   `json:"alias,omitempty"`
	DisplayName string   `json:"display_name"`
	Enabled     bool     `json:"enabled"`
	Active      bool     `json:"active"`
	CertShort   string   `json:"cert_short"`
	Endpoints   []string `json:"endpoints,omitempty"`
	Online      *bool    `json:"online,omitempty"`
	RTTMS       float64  `json:"rtt_ms,omitempty"`
	Endpoint    string   `json:"endpoint,omitempty"`
	Error       string   `json:"error,omitempty"`
}

type cachedPeerClient struct {
	sig string
	cli *Client
}

// Pool manages isolated, pinned-TLS Clients for all saved workstations in
// peers.json (with automatic legacy peer.json fallback and hot-reloading whenever
// peers.json/peer.json changes on disk).
type Pool struct {
	peersPath      string
	legacyPeerPath string

	mu          sync.Mutex
	book        config.PeersBook
	loaded      bool
	peersStamp  fileStamp
	legacyStamp fileStamp
	clients     map[string]cachedPeerClient
}

type fileStamp struct {
	exists bool
	size   int64
	mtime  int64
}

func statStamp(path string) fileStamp {
	if path == "" {
		return fileStamp{}
	}
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{
		exists: true,
		size:   fi.Size(),
		mtime:  fi.ModTime().UnixNano(),
	}
}

// NewPool creates a hot-reloading multi-workstation client pool.
func NewPool(peersPath, legacyPeerPath string) *Pool {
	return &Pool{
		peersPath:      peersPath,
		legacyPeerPath: legacyPeerPath,
		clients:        make(map[string]cachedPeerClient),
	}
}

func (p *Pool) ensureBookLocked() (config.PeersBook, error) {
	ps := statStamp(p.peersPath)
	ls := statStamp(p.legacyPeerPath)
	if p.loaded && ps == p.peersStamp && ls == p.legacyStamp {
		return p.book, nil
	}
	book, err := config.LoadPeersBook(p.peersPath, p.legacyPeerPath)
	if err != nil {
		return config.PeersBook{}, err
	}
	p.book = book
	p.loaded = true
	p.peersStamp = ps
	p.legacyStamp = ls
	// Prune cached clients for removed or disabled peers.
	keep := make(map[string]bool, len(book.Peers))
	for _, entry := range book.Peers {
		if entry.IsEnabled() {
			keep[entry.ID] = true
		}
	}
	for id := range p.clients {
		if !keep[id] {
			delete(p.clients, id)
		}
	}
	return book, nil
}

// Invalidate clears cached book metadata and clients so the next lookup reloads fresh state.
func (p *Pool) Invalidate() {
	p.mu.Lock()
	p.loaded = false
	p.clients = make(map[string]cachedPeerClient)
	p.mu.Unlock()
}

// Book returns a hot-reloaded snapshot of the current PeersBook.
func (p *Pool) Book() (config.PeersBook, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ensureBookLocked()
}

// ClientFor resolves target (empty -> active peer, or device_id / alias / host_name)
// and returns the cached isolated pinned-TLS Client, matched PeerEntry, and total saved peer count.
func (p *Pool) ClientFor(target string) (*Client, config.PeerEntry, int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	book, err := p.ensureBookLocked()
	if err != nil {
		return nil, config.PeerEntry{}, 0, err
	}
	entry, err := book.ResolveTarget(target)
	if err != nil {
		return nil, config.PeerEntry{}, len(book.Peers), err
	}
	sig := peerEntrySignature(entry)
	if cached, ok := p.clients[entry.ID]; ok && cached.sig == sig && cached.cli != nil {
		return cached.cli, entry, len(book.Peers), nil
	}

	cli, err := New(entry.ToPeerConfig())
	if err != nil {
		return nil, config.PeerEntry{}, len(book.Peers), err
	}
	entryID := entry.ID
	cli.SetOnEndpointsUpdated(func(endpoints []string) {
		p.mu.Lock()
		defer p.mu.Unlock()
		b, bErr := config.LoadPeersBook(p.peersPath, p.legacyPeerPath)
		if bErr == nil && b.UpdateEndpoints(entryID, endpoints) {
			if config.SavePeersBook(p.peersPath, p.legacyPeerPath, b) == nil {
				p.book = b
				p.peersStamp = statStamp(p.peersPath)
				p.legacyStamp = statStamp(p.legacyPeerPath)
			}
		}
	})

	p.clients[entry.ID] = cachedPeerClient{sig: sig, cli: cli}
	return cli, entry, len(book.Peers), nil
}

// ListPeers returns summaries of all saved workstations; when probe is true, concurrently
// probes reachability and RTT across every saved workstation.
func (p *Pool) ListPeers(ctx context.Context, probe bool) ([]PeerSummary, string, error) {
	book, err := p.Book()
	if err != nil {
		return nil, "", err
	}
	out := make([]PeerSummary, len(book.Peers))
	for i, entry := range book.Peers {
		out[i] = PeerSummary{
			ID:          entry.ID,
			DeviceID:    entry.DeviceID,
			HostName:    entry.HostName,
			Alias:       entry.Alias,
			DisplayName: entry.DisplayName(),
			Enabled:     entry.IsEnabled(),
			Active:      entry.IsEnabled() && entry.ID == book.ActiveID,
			CertShort:   security.ShortFingerprint(entry.CertSHA256),
			Endpoints:   append([]string(nil), entry.Endpoints...),
		}
	}
	if !probe || len(out) == 0 {
		return out, book.ActiveID, nil
	}

	probeCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	for i, entry := range book.Peers {
		if entry.Disabled {
			continue
		}
		wg.Add(1)
		go func(idx int, e config.PeerEntry) {
			defer wg.Done()
			conn := transport.NewConnector(e.ToPeerConfig())
			conn.ProbeWait = 1200 * time.Millisecond
			rt, rErr := conn.Resolve(probeCtx, 1)
			online := rErr == nil
			out[idx].Online = &online
			if online {
				out[idx].RTTMS = rt.AvgRTTMS
				out[idx].Endpoint = rt.Endpoint
			} else {
				out[idx].Error = rErr.Error()
			}
		}(i, entry)
	}
	wg.Wait()
	return out, book.ActiveID, nil
}

func peerEntrySignature(e config.PeerEntry) string {
	return e.DeviceID + "|" + e.CertSHA256 + "|" + e.Token + "|" + strings.Join(e.Endpoints, ",") + "|" + e.CoordURL + "|" + e.CoordSecret + "|" + e.RelayURL
}
