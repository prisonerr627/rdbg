package main

import (
	"crypto/cipher"
	"encoding/json"
	"errors"

	"github.com/gorilla/websocket"
)

// frameConn wraps a WebSocket with optional AES-256-GCM payload encryption.
//
// When aead != nil every application message is sent as a binary frame
// (nonce || ciphertext) and incoming text frames — or frames that fail to
// decrypt — are rejected. The key comes from a per-target secret (psk) that is
// only ever passed to the agent by the pasted one-liner, so neither the
// Cloudflare edge nor anyone holding just the URL token can read or alter the
// session traffic.
type frameConn struct {
	ws   *wsConn
	aead cipher.AEAD
}

func newFrameConn(ws *websocket.Conn, aead cipher.AEAD) *frameConn {
	return &frameConn{ws: &wsConn{ws: ws}, aead: aead}
}

func (f *frameConn) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return f.sendRaw(b)
}

func (f *frameConn) sendRaw(plain []byte) error {
	if f.aead == nil {
		return f.ws.raw(plain)
	}
	frame, err := sealFrame(f.aead, plain)
	if err != nil {
		return err
	}
	return f.ws.rawBinary(frame)
}

// read returns the plaintext JSON payload of the next application message.
func (f *frameConn) read() ([]byte, error) {
	mt, data, err := f.ws.ws.ReadMessage()
	if err != nil {
		return nil, err
	}
	if f.aead == nil {
		if mt != websocket.TextMessage && mt != websocket.BinaryMessage {
			return nil, errors.New("unexpected frame type")
		}
		return data, nil
	}
	if mt != websocket.BinaryMessage {
		return nil, errors.New("unencrypted frame rejected")
	}
	plain, err := openFrame(f.aead, data)
	if err != nil {
		return nil, errors.New("frame decryption failed")
	}
	return plain, nil
}
