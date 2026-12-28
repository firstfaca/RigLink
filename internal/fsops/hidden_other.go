//go:build !windows

package fsops

import "strings"

func isEntryHidden(_, name string) bool {
	return strings.HasPrefix(name, ".")
}
