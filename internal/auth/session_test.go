package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSessionSetAndValidate(t *testing.T) {
	sm := NewSessionManager("test-secret-key")

	w := httptest.NewRecorder()
	sm.SetCookie(w, false)

	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}
	if cookies[0].Name != cookieName {
		t.Errorf("expected cookie name %q, got %q", cookieName, cookies[0].Name)
	}
	if !cookies[0].HttpOnly {
		t.Error("cookie should be HttpOnly")
	}

	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(cookies[0])
	if !sm.Validate(r) {
		t.Error("valid cookie should pass validation")
	}
}

func TestSessionCookieUsesConfiguredBasePath(t *testing.T) {
	sm := NewSessionManager("test-secret")
	w := httptest.NewRecorder()
	sm.SetCookieWithPath(w, false, "/webtmux")
	cookie := w.Result().Cookies()[0]
	if cookie.Path != "/webtmux/" {
		t.Fatalf("cookie path = %q, want /webtmux/", cookie.Path)
	}

	clear := httptest.NewRecorder()
	sm.ClearCookieWithPath(clear, "/webtmux")
	if got := clear.Result().Cookies()[0].Path; got != "/webtmux/" {
		t.Fatalf("cleared cookie path = %q, want /webtmux/", got)
	}
}

func TestSessionRejectsInvalid(t *testing.T) {
	sm := NewSessionManager("test-secret-key")

	r := httptest.NewRequest("GET", "/", nil)
	if sm.Validate(r) {
		t.Error("no cookie should fail validation")
	}
}

func TestSessionRejectsTampered(t *testing.T) {
	sm := NewSessionManager("test-secret-key")

	w := httptest.NewRecorder()
	sm.SetCookie(w, false)
	cookie := w.Result().Cookies()[0]

	cookie.Value = cookie.Value[:len(cookie.Value)-2] + "ff"
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(cookie)
	if sm.Validate(r) {
		t.Error("tampered cookie should fail validation")
	}
}

func TestSessionDifferentSecrets(t *testing.T) {
	sm1 := NewSessionManager("secret-1")
	sm2 := NewSessionManager("secret-2")

	w := httptest.NewRecorder()
	sm1.SetCookie(w, false)
	cookie := w.Result().Cookies()[0]

	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(cookie)
	if sm2.Validate(r) {
		t.Error("cookie from different secret should fail")
	}
}

func TestSessionClearCookie(t *testing.T) {
	sm := NewSessionManager("test-secret")

	w := httptest.NewRecorder()
	sm.ClearCookie(w)

	cookie := w.Result().Cookies()[0]
	if cookie.MaxAge != -1 {
		t.Errorf("expected MaxAge=-1, got %d", cookie.MaxAge)
	}
}

// TestSessionRejectsFutureTimestamp guards the forgery window where an attacker
// mints (or replays) a token whose timestamp is far in the future: age is then
// negative and the SessionTimeout check would never expire it.
func TestSessionRejectsFutureTimestamp(t *testing.T) {
	sm := NewSessionManager("test-secret-key")

	future := time.Now().Add(24 * time.Hour).Unix()
	token := sm.signAt(future)

	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: token})
	if sm.Validate(r) {
		t.Fatal("token with a far-future timestamp must be rejected")
	}
}

// TestSessionAllowsSmallFutureSkew documents the tolerated clock drift.
func TestSessionAllowsSmallFutureSkew(t *testing.T) {
	sm := NewSessionManager("test-secret-key")

	skewed := time.Now().Add(clockSkewAllowance / 2).Unix()
	token := sm.signAt(skewed)

	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: token})
	if !sm.Validate(r) {
		t.Fatal("token within clock skew allowance should be accepted")
	}
}

func TestSessionRevocationAndExpiry(t *testing.T) {
	sm := NewSessionManager("test-secret")
	w := httptest.NewRecorder()
	sm.SetCookie(w, false)
	r := httptest.NewRequest("GET", "/ws", nil)
	r.AddCookie(w.Result().Cookies()[0])
	expires, ok := sm.ExpiresAt(r)
	if !ok || !expires.After(time.Now()) {
		t.Fatal("valid session lacks expiry")
	}
	sm.RevokeAll()
	if sm.Validate(r) {
		t.Fatal("revoked cookie remains valid")
	}
	fresh := httptest.NewRecorder()
	sm.SetCookie(fresh, false)
	nr := httptest.NewRequest("GET", "/ws", nil)
	nr.AddCookie(fresh.Result().Cookies()[0])
	if !sm.Validate(nr) {
		t.Fatal("fresh cookie rejected after revocation")
	}
}
