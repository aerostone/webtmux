package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerostone/webtmux/internal/config"
	"github.com/aerostone/webtmux/internal/tmux"
)

// TestSessionsReportsTmuxUnreachable is a regression test for a silent-failure
// bug: when the tmux backend could not be reached (socket gone, mismatched
// client that returns no rows), /api/sessions answered 200 with an empty array.
// That made a broken backend indistinguishable from "you have no sessions",
// which is the symptom operators actually hit. The endpoint must now signal
// the failure while still returning a JSON array so the UI can load.
func TestSessionsReportsTmuxUnreachable(t *testing.T) {
	cfg := &config.Config{
		ListenAddr:       ":0",
		AuthPass:         "test",
		MaxLoginAttempts: 5,
		LoginWindowSec:   300,
		LoginLockoutSec:  900,
		// A socket name that cannot exist, so every tmux call fails fast.
		TmuxSocket: "webtmux-no-such-socket-regression-test",
	}
	srv := New(cfg)

	// Log in so the request passes auth and reaches handleSessions.
	loginReq := httptest.NewRequest(http.MethodPost, "/api/login",
		strings.NewReader(`{"password":"test"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginW := httptest.NewRecorder()
	srv.Handler.ServeHTTP(loginW, loginReq)
	if loginW.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginW.Code, loginW.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/api/sessions", nil)
	for _, c := range loginW.Result().Cookies() {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	srv.Handler.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d (tmux unreachable must not look like success)",
			w.Code, http.StatusServiceUnavailable)
	}
	if got := w.Header().Get("X-Webtmux-Warning"); !strings.HasPrefix(got, "tmux-unreachable") {
		t.Fatalf("X-Webtmux-Warning = %q, want tmux-unreachable prefix", got)
	}

	// The body must stay a JSON array so the client can still parse it.
	var body []tmux.Session
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("body is not a JSON array: %v (body=%s)", err, w.Body.String())
	}
	if len(body) != 0 {
		t.Fatalf("expected empty array, got %d entries", len(body))
	}
}
