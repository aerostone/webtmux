package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aerostone/webtmux/internal/relay"
)

func TestConnectionLogLifecycleBoundAndConcurrency(t *testing.T) {
	l := newConnectionLog()
	host := relay.Host{ID: "remote-a", Name: "开发机", Type: "ssh"}
	t1 := l.begin(host, "$0")
	t1.ready()
	t1.input.Add(12)
	t1.output.Add(64)
	t1.finish("disconnected", "REPLACED", "已替换")
	// A late ready or finish must neither resurrect an old connection nor add
	// duplicate close events during logout/replacement races.
	t1.ready()
	t1.finish("failed", "FAIL", "迟到事件")
	if len(l.active) != 0 || len(l.events) != 3 {
		t.Fatalf("unexpected lifecycle: active=%d events=%d", len(l.active), len(l.events))
	}
	end := l.events[2]
	if end.InputBytes != 12 || end.OutputBytes != 64 || end.Code != "REPLACED" {
		t.Fatalf("bad final counters: %+v", end)
	}
	var workers sync.WaitGroup
	for i := 0; i < 300; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			c := l.begin(host, "$1")
			c.ready()
			c.output.Add(1)
			c.finish("disconnected", "CLOSED", "关闭")
		}()
	}
	workers.Wait()
	if len(l.active) != 0 || len(l.events) != connectionEventLimit {
		t.Fatalf("unbounded log: active=%d events=%d", len(l.active), len(l.events))
	}
}

func TestConnectionsRequiresAuthAndSupportsFiltering(t *testing.T) {
	cfg := relayLocalTestConfig(t)
	srv := New(cfg)
	w := httptest.NewRecorder()
	srv.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/connections", nil))
	if w.Code != 401 {
		t.Fatalf("public connection logs: %d", w.Code)
	}
	w = authenticatedRequest(t, srv, http.MethodGet, "/api/connections", "")
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"active":[]`) {
		t.Fatalf("empty logs: %d %s", w.Code, w.Body)
	}
	w = authenticatedRequest(t, srv, http.MethodPost, "/api/connections", "")
	if w.Code != 405 {
		t.Fatal("unsafe method", w.Code)
	}
	w = authenticatedRequest(t, srv, http.MethodGet, "/api/connections?host=missing", "")
	if w.Code != 404 {
		t.Fatal("unknown host accepted", w.Code)
	}
}

func TestConnectionFailureRedactionAndDeduplication(t *testing.T) {
	registry, err := relay.NewRegistry(relayLocalTestConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{hosts: registry, connections: newConnectionLog()}
	secret := "PRIVATE_KEY password /home/secret/private_key terminal content"
	for i := 0; i < 6; i++ {
		s.recordConnectionFailure("local", "", "sessions", &relay.Error{Code: "SSH_AUTH_FAILED", Message: secret})
	}
	s.recordConnectionFailure("local", "", "options", errors.New(secret))
	s.recordConnectionFailure("local", "", "create", &relay.Error{Code: secret, Message: secret})
	if len(s.connections.events) != 3 || s.connections.events[0].Count != 6 {
		t.Fatalf("duplicate poll failures: %+v", s.connections.events)
	}
	w := httptest.NewRecorder()
	s.handleConnections(w, httptest.NewRequest("GET", "/api/connections?host=local", nil))
	if strings.Contains(w.Body.String(), secret) || strings.Contains(w.Body.String(), "/home/secret") {
		t.Fatal("secret leaked to connection metadata")
	}
	var response struct {
		Events []ConnectionEvent `json:"events"`
		Active []ConnectionEvent `json:"active"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Events) != 3 {
		t.Fatalf("events: %+v", response)
	}
	for _, event := range response.Events {
		if event.HostID != "local" || event.HostName != "本机" {
			t.Fatal("missing host metadata", fmt.Sprint(event))
		}
	}
}

func TestRemotePreflightFailuresAppearInConnectionLog(t *testing.T) {
	s, key := secureRelayFixture(t)
	login := httptest.NewRecorder()
	s.Handler.ServeHTTP(login, secureRequest("POST", "/api/login", `{"password":"test"}`, "https://terminal.example.com"))
	if login.Code != 200 {
		t.Fatal("login", login.Code)
	}
	request := func(path string) *httptest.ResponseRecorder {
		r := secureRequest("GET", path, "", "https://terminal.example.com")
		for _, cookie := range login.Result().Cookies() {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		s.Handler.ServeHTTP(w, r)
		return w
	}
	for i := 0; i < 2; i++ {
		w := request("/api/hosts/offline/sessions")
		if w.Code != http.StatusBadGateway {
			t.Fatalf("offline SSH unexpectedly succeeded: %d", w.Code)
		}
	}
	w := request("/api/connections?host=offline")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"host_id":"offline"`) || !strings.Contains(w.Body.String(), `"count":2`) {
		t.Fatalf("failed preflight missing: %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), key) || strings.Contains(w.Body.String(), "127.0.0.1") {
		t.Fatal("transport details leaked")
	}
	w = request("/api/connections?host=local")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"events":[]`) {
		t.Fatalf("host filter ignored: %d %s", w.Code, w.Body)
	}
}
