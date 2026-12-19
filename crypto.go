package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

// deriveToken returns the public target id used in the client WebSocket query and
// shown in `rdbg token ls`. It is derived one-way from the target psk so that the
// pasted one-liner only needs the psk: anyone who sees the derived id (URLs, logs)
// cannot recover the psk.
func deriveToken(psk string) string {
	mac := hmac.New(sha256.New, []byte(psk))
	mac.Write([]byte("rdbg-token-v1"))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:8]) // 11 chars
}

// hkdfSHA256 implements RFC 5869 HKDF (extract + expand) with SHA-256.
func hkdfSHA256(ikm, salt, info []byte, n int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	prk := mac.Sum(nil)

	out := make([]byte, 0, n)
	var t []byte
	for ctr := byte(1); len(out) < n; ctr++ {
		mac = hmac.New(sha256.New, prk)
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{ctr})
		t = mac.Sum(nil)
		out = append(out, t...)
	}
	return out[:n]
}

// deriveFrameKey derives the AES-256 key for one target from its per-target
// pre-shared key (psk, delivered only via the pasted one-liner and never sent
// through Cloudflare) with the session token as salt.
func deriveFrameKey(psk, token string) []byte {
	return hkdfSHA256([]byte(psk), []byte(token), []byte("rdbg-e2e-v1"), 32)
}

func newAEAD(psk, token string) (cipher.AEAD, error) {
	if psk == "" {
		return nil, errors.New("missing encryption key")
	}
	blk, err := aes.NewCipher(deriveFrameKey(psk, token))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// sealFrame encrypts a payload as nonce(12) || ciphertext || tag.
func sealFrame(aead cipher.AEAD, plain []byte) ([]byte, error) {
	ns := aead.NonceSize()
	frame := make([]byte, ns+len(plain)+aead.Overhead())
	if _, err := rand.Read(frame[:ns]); err != nil {
		return nil, err
	}
	return aead.Seal(frame[:ns], frame[:ns], plain, nil), nil
}

func openFrame(aead cipher.AEAD, frame []byte) ([]byte, error) {
	ns := aead.NonceSize()
	if len(frame) < ns+aead.Overhead() {
		return nil, errors.New("short frame")
	}
	return aead.Open(nil, frame[:ns], frame[ns:], nil)
}
