//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"strings"
)

// removeSelf deletes the agent binary (unlink works while running on Unix) and its
// temp directory, returning the removed paths. deferred is always false on Unix.
func (c *client) removeSelf() (removed []string, deferred bool) {
	if p := c.exe; p != "" {
		if err := os.Remove(p); err == nil {
			removed = append(removed, p)
		}
	}
	if d := c.exeDir; d != "" && d != "/" && d != "." && strings.Contains(filepath.Base(d), ".rdbg-") {
		if err := os.RemoveAll(d); err == nil {
			removed = append(removed, d)
		}
	}
	return removed, false
}
