package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerostone/webtmux/internal/config"
)

func relayLocalTestConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{AuthPass: "test", MaxLoginAttempts: 5, LoginWindowSec: 300, LoginLockoutSec: 900}
}
func authenticatedRequest(t *testing.T, s *http.Server, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	login := httptest.NewRecorder()
	s.Handler.ServeHTTP(login, httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"password":"test"}`)))
	if login.Code != 200 {
		t.Fatalf("login: %d", login.Code)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	for _, c := range login.Result().Cookies() {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	s.Handler.ServeHTTP(w, req)
	return w
}
func TestHostListAndPublicConfig(t *testing.T) {
	s := New(relayLocalTestConfig(t))
	public := httptest.NewRecorder()
	s.Handler.ServeHTTP(public, httptest.NewRequest("GET", "/api/hosts", nil))
	if public.Code != 401 {
		t.Fatalf("public host list: %d", public.Code)
	}
	w := authenticatedRequest(t, s, "GET", "/api/hosts", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"id":"local"`) {
		t.Fatalf("hosts: %d %s", w.Code, w.Body)
	}
	unknown := authenticatedRequest(t, s, "GET", "/api/hosts/missing/sessions", "")
	if unknown.Code != 404 {
		t.Fatalf("unknown host: %d", unknown.Code)
	}
}
func TestHostSessionValidationBeforeExecution(t *testing.T) {
	s := New(relayLocalTestConfig(t))
	for _, body := range []string{`{"name":"a;sh"}`, `{"name":""}`, `{"name":"bad\nname"}`} {
		w := authenticatedRequest(t, s, "POST", "/api/hosts/local/sessions/create", body)
		if w.Code != 400 {
			t.Fatalf("invalid create: %d %s", w.Code, w.Body)
		}
	}
	w := authenticatedRequest(t, s, "POST", "/api/hosts/local/sessions/kill", `{"session_id":"name;sh"}`)
	if w.Code != 400 {
		t.Fatalf("invalid kill: %d", w.Code)
	}
}
