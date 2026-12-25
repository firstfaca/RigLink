package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxInMemoryEntries = 300
	maxFileBytes       = 512 * 1024 // auto-compact audit.jsonl once > 512 KB
	compactKeepEntries = 200
)

// Entry captures one security-relevant host action (MCP tools, file writes/deletes,
// transfers, commands, pairing, and device auth failures).
type Entry struct {
	Time       time.Time `json:"time"`
	ClientID   string    `json:"client_id,omitempty"`
	ClientName string    `json:"client_name,omitempty"`
	RemoteAddr string    `json:"remote_addr,omitempty"`
	Action     string    `json:"action"`
	Target     string    `json:"target,omitempty"`
	OK         bool      `json:"ok"`
	Detail     string    `json:"detail,omitempty"`
}

// Logger maintains a bounded in-memory ring buffer backed by an append-only
// JSONL file (audit.jsonl) beside riglink.exe.
type Logger struct {
	mu      sync.Mutex
	path    string
	entries []Entry
}

// NewLogger creates an audit Logger and loads recent entries from path if present.
func NewLogger(path string) *Logger {
	l := &Logger{
		path:    path,
		entries: make([]Entry, 0, 64),
	}
	l.loadExisting()
	return l
}

func (l *Logger) loadExisting() {
	if l.path == "" {
		return
	}
	f, err := os.Open(l.path)
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 256*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e Entry
		if json.Unmarshal([]byte(line), &e) == nil && e.Action != "" {
			l.entries = append(l.entries, e)
		}
	}
	if len(l.entries) > maxInMemoryEntries {
		l.entries = append([]Entry(nil), l.entries[len(l.entries)-maxInMemoryEntries:]...)
	}
}

// Record appends one audit entry in memory and persists it to audit.jsonl.
func (l *Logger) Record(e Entry) {
	if l == nil {
		return
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if len(e.Target) > 240 {
		e.Target = e.Target[:240] + "..."
	}
	if len(e.Detail) > 240 {
		e.Detail = e.Detail[:240] + "..."
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	l.entries = append(l.entries, e)
	if len(l.entries) > maxInMemoryEntries {
		l.entries = append([]Entry(nil), l.entries[len(l.entries)-maxInMemoryEntries:]...)
	}

	if l.path == "" {
		return
	}
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	line = append(line, '\n')

	_ = os.MkdirAll(filepath.Dir(l.path), 0o755)
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err == nil {
		_, _ = f.Write(line)
		fi, statErr := f.Stat()
		_ = f.Close()
		if statErr == nil && fi.Size() > maxFileBytes {
			l.compactLocked()
		}
	}
}

func (l *Logger) compactLocked() {
	keep := l.entries
	if len(keep) > compactKeepEntries {
		keep = keep[len(keep)-compactKeepEntries:]
	}
	tmp, err := os.CreateTemp(filepath.Dir(l.path), ".riglink-audit-*")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	for _, e := range keep {
		if b, err := json.Marshal(e); err == nil {
			_, _ = tmp.Write(append(b, '\n'))
		}
	}
	_ = tmp.Sync()
	_ = tmp.Close()
	if err := os.Rename(tmpPath, l.path); err != nil {
		_ = os.Remove(tmpPath)
	}
}

// List returns the most recent audit entries (newest first).
func (l *Logger) List(limit int) []Entry {
	if l == nil {
		return []Entry{}
	}
	if limit <= 0 || limit > maxInMemoryEntries {
		limit = 100
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	n := len(l.entries)
	if n == 0 {
		return []Entry{}
	}
	if limit > n {
		limit = n
	}
	out := make([]Entry, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, l.entries[i])
	}
	return out
}

// Clear removes all recorded audit entries from memory and disk.
func (l *Logger) Clear() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = l.entries[:0]
	if l.path != "" {
		if err := os.Remove(l.path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
