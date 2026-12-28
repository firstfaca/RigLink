//go:build windows

package desktop

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSingleInstanceMutexPerBaseDir(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()

	// 1. First instance for dirA acquires the lock cleanly.
	lockA1, alreadyA1, err := AcquireSingleInstance(dirA, false)
	if err != nil || alreadyA1 || lockA1 == nil {
		t.Fatalf("first AcquireSingleInstance(dirA) failed: lock=%v already=%v err=%v", lockA1, alreadyA1, err)
	}
	defer lockA1.Release()

	// 2. Second launch in the same dirA detects the running instance and does not create a duplicate.
	lockA2, alreadyA2, err := AcquireSingleInstance(dirA, false)
	if err != nil || !alreadyA2 || lockA2 != nil {
		t.Fatalf("second AcquireSingleInstance(dirA) expected alreadyRunning=true, got lock=%v already=%v err=%v", lockA2, alreadyA2, err)
	}

	// 3. A different portable directory dirB can still run independently (e.g. local loopback testing).
	lockB, alreadyB, err := AcquireSingleInstance(dirB, false)
	if err != nil || alreadyB || lockB == nil {
		t.Fatalf("AcquireSingleInstance(dirB) should be isolated from dirA: lock=%v already=%v err=%v", lockB, alreadyB, err)
	}
	lockB.Release()

	// 4. Releasing lockA1 (e.g. on exit or before auto-update relaunch) allows clean re-acquisition
	// and cleans up the hidden .riglink-ui.hwnd hint file.
	writeWindowHint(dirA, 12345)
	if _, statErr := os.Stat(filepath.Join(dirA, hwndFileName)); statErr != nil {
		t.Fatalf("expected hwnd hint file created: %v", statErr)
	}
	lockA1.Release()
	if _, statErr := os.Stat(filepath.Join(dirA, hwndFileName)); !os.IsNotExist(statErr) {
		t.Fatalf("expected hwnd hint file removed on Release, statErr=%v", statErr)
	}

	lockA3, alreadyA3, err := AcquireSingleInstance(dirA, false)
	if err != nil || alreadyA3 || lockA3 == nil {
		t.Fatalf("re-AcquireSingleInstance(dirA) after Release failed: lock=%v already=%v err=%v", lockA3, alreadyA3, err)
	}
	lockA3.Release()
}
