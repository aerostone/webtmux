package auth

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestSignValueRoundTrip(t *testing.T) {
	sm := NewSessionManager("test-secret")
	payload := []byte(`{"challenge":"abc123","expires":"2030-01-01T00:00:00Z"}`)

	token := sm.SignValue("purpose-a", payload)
	got, err := sm.VerifyValue("purpose-a", token)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("payload = %q, want %q", got, payload)
	}
}

func TestVerifyValueRejectsTamperedPayload(t *testing.T) {
	sm := NewSessionManager("test-secret")
	token := sm.SignValue("purpose-a", []byte("original"))

	// Flip the encoded payload but keep the original signature.
	dot := strings.LastIndex(token, ".")
	forged := base64.RawURLEncoding.EncodeToString([]byte("original2"))
	tampered := forged + token[dot:]
	if _, err := sm.VerifyValue("purpose-a", tampered); err == nil {
		t.Fatal("tampered payload must fail verification")
	}
}

func TestVerifyValueRejectsWrongPurpose(t *testing.T) {
	sm := NewSessionManager("test-secret")
	token := sm.SignValue("webauthn_session", []byte("state"))

	// A token minted for one purpose must not verify under another.
	if _, err := sm.VerifyValue("session", token); err == nil {
		t.Fatal("token must not verify under a different purpose")
	}
}

func TestVerifyValueRejectsWrongSecret(t *testing.T) {
	token := NewSessionManager("secret-1").SignValue("p", []byte("state"))
	if _, err := NewSessionManager("secret-2").VerifyValue("p", token); err == nil {
		t.Fatal("token must not verify under a different secret")
	}
}

func TestVerifyValueRejectsMalformed(t *testing.T) {
	sm := NewSessionManager("test-secret")
	for _, bad := range []string{"", "nodot", "a.", ".b", "!!!.!!!", "a.b.c"} {
		if _, err := sm.VerifyValue("p", bad); err == nil {
			t.Errorf("malformed token %q must fail verification", bad)
		}
	}
}

// TestVerifyValueRejectsZeroExpiresForge models the concrete attack the signing
// fix prevents: an attacker edits the ceremony state to blank out Expires,
// which the webauthn library would otherwise treat as "never expires".
func TestVerifyValueRejectsZeroExpiresForge(t *testing.T) {
	sm := NewSessionManager("test-secret")
	original := []byte(`{"challenge":"abc","expires":"2030-01-01T00:00:00Z"}`)
	token := sm.SignValue("webauthn_session", original)

	// Forge a payload with a zero expiry and try to reuse the original MAC.
	forged := []byte(`{"challenge":"abc","expires":"0001-01-01T00:00:00Z"}`)
	dot := strings.LastIndex(token, ".")
	crafted := base64.RawURLEncoding.EncodeToString(forged) + token[dot:]

	if _, err := sm.VerifyValue("webauthn_session", crafted); err == nil {
		t.Fatal("forged zero-Expires cookie must not verify")
	}
}
