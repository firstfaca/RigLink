//go:build !windows

package desktop

// InstanceLock is a no-op outside Windows.
type InstanceLock struct{}

func AcquireSingleInstance(_ string, _ bool) (*InstanceLock, bool, error) {
	return &InstanceLock{}, false, nil
}

func (l *InstanceLock) Release() {}

func CleanupActiveTrays() {}
