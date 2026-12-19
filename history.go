package main

import (
	"os"
	"strings"
	"unicode/utf16"
)

func containsAny(s string, needles []string) bool {
	for _, n := range needles {
		if n != "" && strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// filterLines removes lines (or, for fish history, "- cmd:" blocks) that contain
// any needle. Returns the number of removed lines/entries.
func filterLines(path string, needles []string, fishBlocks bool) int {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return 0
	}
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}

	// PowerShell history may be UTF-16LE with a BOM.
	utf16Mode := len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE
	content := string(b)
	if utf16Mode {
		content = decodeUTF16LE(b[2:])
	}

	lines := strings.SplitAfter(content, "\n")
	var out strings.Builder
	removed := 0
	if fishBlocks {
		var block strings.Builder
		flush := func() {
			if block.Len() == 0 {
				return
			}
			s := block.String()
			if containsAny(s, needles) {
				removed++
			} else {
				out.WriteString(s)
			}
			block.Reset()
		}
		for _, ln := range lines {
			if strings.HasPrefix(ln, "- cmd:") {
				flush()
			}
			block.WriteString(ln)
		}
		flush()
	} else {
		for _, ln := range lines {
			if containsAny(ln, needles) {
				removed++
				continue
			}
			out.WriteString(ln)
		}
	}
	if removed == 0 {
		return 0
	}
	data := []byte(out.String())
	if utf16Mode {
		data = append([]byte{0xFF, 0xFE}, encodeUTF16LE(string(data))...)
	}
	tmp := path + ".rdbg-tmp"
	if err := os.WriteFile(tmp, data, fi.Mode().Perm()); err != nil {
		return 0
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return 0
	}
	return removed
}

func decodeUTF16LE(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
	}
	return string(utf16.Decode(u))
}

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(u)*2)
	for _, c := range u {
		out = append(out, byte(c), byte(c>>8))
	}
	return out
}
