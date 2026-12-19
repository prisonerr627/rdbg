//go:build windows

package main

import (
	"os"
	"path/filepath"
)

// cleanHistory scrubs PowerShell (PSReadLine) history entries that mention this
// session. cmd.exe keeps no on-disk history.
func cleanHistory(needles []string) int {
	appdata := os.Getenv("APPDATA")
	if appdata == "" {
		return 0
	}
	files := []string{
		// Windows PowerShell 5.1
		filepath.Join(appdata, "Microsoft", "Windows", "PowerShell", "PSReadLine", "ConsoleHost_history.txt"),
		// PowerShell 7+
		filepath.Join(appdata, "Microsoft", "PowerShell", "PSReadLine", "ConsoleHost_history.txt"),
	}
	n := 0
	seen := map[string]bool{}
	for _, f := range files {
		if seen[f] {
			continue
		}
		seen[f] = true
		n += filterLines(f, needles, false)
	}
	return n
}
