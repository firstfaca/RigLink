package main

import (
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"riglink/internal/transport"
)

// DeviceRecord stores strictly non-sensitive addressing & signaling metadata.
// Coord NEVER stores Bearer tokens, commands, files, or job logs.
type DeviceRecord struct {
	DeviceID        string    `json:"device_id"`
	HostName        string    `json:"host_name"`
	Candidates      []string  `json:"candidates"`
	UDPPort         int       `json:"udp_port,omitempty"`
	ObservedIP      string    `json:"observed_ip,omitempty"`
	CertSHA256Short string    `json:"cert_sha256_short,omitempty"`
	Online          bool      `json:"online"`
	LastSeen        time.Time `json:"last_seen"`
}

// SignalMessage holds ephemeral P2P rendezvous signaling info.
type SignalMessage struct {
	From      string    `json:"from"`
	Kind      string    `json:"kind"`
	UDPAddr   string    `json:"udp_addr,omitempty"`
	Nonce     string    `json:"nonce,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// CoordServer is a lightweight, memory-only private signaling coordinator.
type CoordServer struct {
	secret      string
	deviceTTL   time.Duration
	signalTTL   time.Duration
	enableRelay bool
	nowFn       func() time.Time

	mu      sync.RWMutex
	devices map[string]DeviceRecord
	signals map[string][]SignalMessage
	relay   *transport.RelayServer
}

// NewCoordServer creates a CoordServer protected by secret.
func NewCoordServer(secret string, deviceTTL time.Duration, enableRelay bool) *CoordServer {
	if deviceTTL <= 0 {
		deviceTTL = 90 * time.Second
	}
	cs := &CoordServer{
		secret:      strings.TrimSpace(secret),
		deviceTTL:   deviceTTL,
		signalTTL:   30 * time.Second,
		enableRelay: enableRelay,
		nowFn:       time.Now,
		devices:     make(map[string]DeviceRecord),
		signals:     make(map[string][]SignalMessage),
	}
	if enableRelay {
		cs.relay = transport.NewRelayServer(secret)
	}
	return cs
}

// Handler returns the HTTP handler for CoordServer.
func (s *CoordServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":        "ok",
			"relay_enabled": s.enableRelay,
		})
	})
	mux.HandleFunc("/api/v1/register", s.requireSecret(s.handleUpsert))
	mux.HandleFunc("/api/v1/heartbeat", s.requireSecret(s.handleUpsert))
	mux.HandleFunc("/api/v1/devices", s.requireSecret(s.handleListDevices))
	mux.HandleFunc("/api/v1/device/", s.requireSecret(s.handleGetDevice))
	mux.HandleFunc("/api/v1/signal/", s.requireSecret(s.handleSignal))
	if s.relay != nil {
		s.relay.RegisterRoutes(mux)
	}
	return mux
}

func (s *CoordServer) requireSecret(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.secret == "" {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "COORD_SECRET not configured"})
			return
		}
		got := strings.TrimSpace(r.Header.Get("X-Coord-Secret"))
		if len(got) != len(s.secret) || subtle.ConstantTimeCompare([]byte(got), []byte(s.secret)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or missing X-Coord-Secret"})
			return
		}
		next(w, r)
	}
}

func (s *CoordServer) handleUpsert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req DeviceRecord
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	req.DeviceID = strings.TrimSpace(req.DeviceID)
	if req.DeviceID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "device_id is required"})
		return
	}
	req.ObservedIP = extractClientIP(r)
	req.LastSeen = s.nowFn().UTC()
	req.Online = true

	s.mu.Lock()
	s.devices[req.DeviceID] = req
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, req)
}

func (s *CoordServer) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	id := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v1/device/"))
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing device_id"})
		return
	}

	s.mu.RLock()
	rec, ok := s.devices[id]
	s.mu.RUnlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "device not found"})
		return
	}
	rec.Online = s.nowFn().UTC().Sub(rec.LastSeen) <= s.deviceTTL
	writeJSON(w, http.StatusOK, rec)
}

func (s *CoordServer) handleListDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	now := s.nowFn().UTC()
	s.mu.RLock()
	out := make([]DeviceRecord, 0, len(s.devices))
	for _, rec := range s.devices {
		rec.Online = now.Sub(rec.LastSeen) <= s.deviceTTL
		out = append(out, rec)
	}
	s.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool { return out[i].HostName < out[j].HostName })
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

func (s *CoordServer) handleSignal(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v1/signal/"))
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing device_id"})
		return
	}
	now := s.nowFn().UTC()

	switch r.Method {
	case http.MethodPost:
		var msg SignalMessage
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&msg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid signal JSON"})
			return
		}
		msg.CreatedAt = now
		s.mu.Lock()
		// Prune expired messages and bound mailbox length.
		kept := s.pruneSignalsLocked(id, now)
		if len(kept) >= 32 {
			kept = kept[len(kept)-31:]
		}
		s.signals[id] = append(kept, msg)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{"status": "queued"})

	case http.MethodGet:
		s.mu.Lock()
		msgs := s.pruneSignalsLocked(id, now)
		delete(s.signals, id)
		s.mu.Unlock()
		if msgs == nil {
			msgs = []SignalMessage{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"messages": msgs})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET or POST required"})
	}
}

func (s *CoordServer) pruneSignalsLocked(id string, now time.Time) []SignalMessage {
	cur := s.signals[id]
	var kept []SignalMessage
	for _, m := range cur {
		if now.Sub(m.CreatedAt) <= s.signalTTL {
			kept = append(kept, m)
		}
	}
	return kept
}

func extractClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if net.ParseIP(first) != nil {
			return first
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if net.ParseIP(xri) != nil {
			return xri
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
