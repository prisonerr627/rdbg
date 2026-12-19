//go:build !windows

package main

import (
	"os"
	"path/filepath"
)

// cleanHistory scrubs shell history entries that mention this session
// (token, tunnel hostname, rdbg) from bash/zsh/history and fish files.
func cleanHistory(needles []string) int {
	home, _ := os.UserHomeDir()
	var plain []string
	if hf := os.Getenv("HISTFILE"); hf != "" {
		plain = append(plain, hf)
	}
	for _, base := range []string{home, "/root"} {
		if base == "" {
			continue
		}
		plain = append(plain,
			filepath.Join(base, ".bash_history"),
			filepath.Join(base, ".zsh_history"),
			filepath.Join(base, ".history"),
		)
		if matches, _ := filepath.Glob(filepath.Join(base, ".zsh_sessions", "*.history")); len(matches) > 0 {
			plain = append(plain, matches...)
		}
	}
	var fish []string
	if home != "" {
		fish = []string{
			filepath.Join(home, ".local", "share", "fish", "fish_history"),
			filepath.Join(home, ".config", "fish", "fish_history"),
		}
	}
	n := 0
	seen := map[string]bool{}
	for _, f := range plain {
		if seen[f] {
			continue
		}
		seen[f] = true
		n += filterLines(f, needles, false)
	}
	for _, f := range fish {
		if seen[f] {
			continue
		}
		seen[f] = true
		n += filterLines(f, needles, true)
	}
	return n
}
