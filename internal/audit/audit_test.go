package audit

import (
	"path/filepath"
	"testing"
)

func TestAuditLoggerPersistReloadAndClear(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")

	l := NewLogger(logPath)
	l.Record(Entry{ClientID: "cli-1", ClientName: "Laptop", Action: "exec_cmd", Target: "nvidia-smi", OK: true, Detail: "exit=0"})
	l.Record(Entry{ClientID: "cli-2", ClientName: "OldPC", Action: "auth_blocked", Target: "/api/v1/ping", OK: false, Detail: "suspended"})

	list := l.List(10)
	if len(list) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(list))
	}
	if list[0].Action != "auth_blocked" || list[1].Action != "exec_cmd" {
		t.Fatalf("expected newest-first order, got %+v", list)
	}

	// Reload from disk into a fresh Logger instance.
	l2 := NewLogger(logPath)
	reloaded := l2.List(10)
	if len(reloaded) != 2 || reloaded[0].ClientName != "OldPC" {
		t.Fatalf("reload mismatch: %+v", reloaded)
	}

	if err := l2.Clear(); err != nil {
		t.Fatalf("clear failed: %v", err)
	}
	if got := len(l2.List(10)); got != 0 {
		t.Fatalf("expected empty after clear, got %d", got)
	}
}
