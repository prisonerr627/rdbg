//go:build !windows

package main

import "os"

// removeSelf deletes only the agent binary (unlink works while running on Unix).
// The temp dir and shell history are intentionally left untouched.
func (c *client) removeSelf() (removed []string, deferred bool) {
	if p := c.exe; p != "" {
		if err := os.Remove(p); err == nil {
			removed = append(removed, p)
		}
	}
	return removed, false
}
