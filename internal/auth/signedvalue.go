package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// SignValue produces a tamper-evident, base64url-encoded token for an
// arbitrary payload: "base64url(payload).hex(hmac)". The purpose string is
// mixed into the MAC so a token minted for one use can never be replayed in
// another (domain separation). Used for short-lived handshake state stored in
// client-side cookies, such as the WebAuthn ceremony session, which must not
// be trusted verbatim from the browser.
func (sm *SessionManager) SignValue(purpose string, payload []byte) string {
	mac := hmac.New(sha256.New, sm.secret)
	mac.Write([]byte(purpose))
	mac.Write([]byte{0})
	mac.Write(payload)
	sig := hex.EncodeToString(mac.Sum(nil))
	return base64.RawURLEncoding.EncodeToString(payload) + "." + sig
}

// VerifyValue validates a token produced by SignValue and returns the original
// payload. It fails closed on any structural, encoding, or MAC mismatch.
func (sm *SessionManager) VerifyValue(purpose, token string) ([]byte, error) {
	dot := strings.LastIndex(token, ".")
	if dot <= 0 || dot == len(token)-1 {
		return nil, fmt.Errorf("signed value: malformed token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(token[:dot])
	if err != nil {
		return nil, fmt.Errorf("signed value: bad payload encoding: %w", err)
	}
	got, err := hex.DecodeString(token[dot+1:])
	if err != nil {
		return nil, fmt.Errorf("signed value: bad signature encoding: %w", err)
	}
	mac := hmac.New(sha256.New, sm.secret)
	mac.Write([]byte(purpose))
	mac.Write([]byte{0})
	mac.Write(payload)
	if !hmac.Equal(mac.Sum(nil), got) {
		return nil, fmt.Errorf("signed value: signature mismatch")
	}
	return payload, nil
}
