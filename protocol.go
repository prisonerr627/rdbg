package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
)

// Msg is the single JSON envelope used on both WebSockets (client <-> relay <-> controller).
type Msg struct {
	Type       string   `json:"type"`
	ID         string   `json:"id,omitempty"`
	Token      string   `json:"token,omitempty"`
	Session    string   `json:"session,omitempty"`
	OS         string   `json:"os,omitempty"`
	Arch       string   `json:"arch,omitempty"`
	Hostname   string   `json:"hostname,omitempty"`
	User       string   `json:"user,omitempty"`
	Version    string   `json:"version,omitempty"`
	PID        int      `json:"pid,omitempty"`
	Exe        string   `json:"exe,omitempty"`
	Shell      string   `json:"shell,omitempty"`
	Cmd        string   `json:"cmd,omitempty"`
	Cwd        string   `json:"cwd,omitempty"`
	TimeoutMS  int      `json:"timeout_ms,omitempty"`
	Stdin      string   `json:"stdin,omitempty"` // base64
	Data       string   `json:"data,omitempty"`  // base64
	Code       int      `json:"code,omitempty"`
	OK         *bool    `json:"ok,omitempty"`
	Error      string   `json:"error,omitempty"`
	Cols       int      `json:"cols,omitempty"`
	Rows       int      `json:"rows,omitempty"`
	Path       string   `json:"path,omitempty"`
	Size       int64    `json:"size,omitempty"`
	Message    string   `json:"message,omitempty"`
	DurationMS int64    `json:"duration_ms,omitempty"`
	Removed    []string `json:"removed,omitempty"`
	Killed     []int    `json:"killed,omitempty"`
	History    int      `json:"history_lines,omitempty"`
	Info       *SysInfo `json:"info,omitempty"`
}

type SysInfo struct {
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Hostname string `json:"hostname"`
	User     string `json:"user"`
	Home     string `json:"home,omitempty"`
	Kernel   string `json:"kernel,omitempty"`
	Shell    string `json:"shell,omitempty"`
	PID      int    `json:"pid"`
	Exe      string `json:"exe,omitempty"`
	Root     bool   `json:"root"`
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// randomB64 returns n random bytes as unpadded URL-safe base64 (16 bytes -> 22 chars,
// no characters that need quoting in URLs, sh, or PowerShell single quotes).
func randomB64(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

const keyAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// randomShort returns n uniformly random URL-safe characters (6 chars = 36 bits).
func randomShort(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	for i := range b {
		b[i] = keyAlphabet[b[i]&63]
	}
	return string(b)
}

// defaultKeyChars is the length of generated per-target keys. 6 chars keeps the
// one-liner tiny (36-bit key); set RDBG_KEY_CHARS=22 (128-bit) when the E2E
// strength matters more than brevity.
const defaultKeyChars = 6

func newTargetKey() string {
	n := defaultKeyChars
	if v := os.Getenv("RDBG_KEY_CHARS"); v != "" {
		if i, err := strconv.Atoi(v); err == nil && i >= 6 && i <= 64 {
			n = i
		}
	}
	return randomShort(n)
}

func b64enc(b []byte) string      { return base64.StdEncoding.EncodeToString(b) }
func b64dec(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
func b64encStr(s string) string   { return b64enc([]byte(s)) }
func boolPtr(b bool) *bool        { return &b }

// mergedEnv returns the current environment with extra keys overriding existing ones.
func mergedEnv(extra map[string]string) []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+len(extra))
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if _, replaced := extra[k]; replaced {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range extra {
		out = append(out, k+"="+v)
	}
	return out
}
