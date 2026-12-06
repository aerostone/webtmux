package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerostone/webtmux/internal/config"
	"golang.org/x/crypto/ssh"
)

func secureRelayFixture(t *testing.T) (*http.Server, string) {
	t.Helper()
	cfg := relayLocalTestConfig(t)
	root := t.TempDir()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(key, "")
	kp := filepath.Join(root, "key")
	kh := filepath.Join(root, "known_hosts")
	if err := os.WriteFile(kp, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kh, nil, 0600); err != nil {
		t.Fatal(err)
	}
	cfg.FileRoots = []string{root}
	cfg.TrustedProxyCIDRs = []string{"127.0.0.1/32"}
	cfg.Relay = config.RelayConfig{Enabled: true, AllowedOrigins: []string{"https://terminal.example.com"}, KnownHostsFile: kh, Credentials: []config.SSHCredential{{ID: "key", PrivateKeyFile: kp}}, Hosts: []config.SSHHost{{ID: "offline", Address: "127.0.0.1", Port: 1, User: "test", CredentialID: "key", AllowedIPs: []string{"127.0.0.1/32"}}}}
	server, err := NewChecked(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return server, kp
}
func secureRequest(method, path, body, origin string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.TLS = &tls.ConnectionState{}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	return r
}
func TestRelayBrowserBoundaryAndLogoutRevocation(t *testing.T) {
	s, key := secureRelayFixture(t)
	for _, origin := range []string{"", "https://evil.example.com", "http://terminal.example.com", "https://terminal.example.com:444"} {
		w := httptest.NewRecorder()
		s.Handler.ServeHTTP(w, secureRequest("POST", "/api/login", `{"password":"test"}`, origin))
		if w.Code != 403 {
			t.Fatalf("origin %q accepted: %d", origin, w.Code)
		}
	}
	plain := httptest.NewRecorder()
	s.Handler.ServeHTTP(plain, httptest.NewRequest("GET", "/", nil))
	if plain.Code != 403 {
		t.Fatal("plaintext accepted")
	}
	login := httptest.NewRecorder()
	s.Handler.ServeHTTP(login, secureRequest("POST", "/api/login", `{"password":"test"}`, "https://terminal.example.com"))
	if login.Code != 200 {
		t.Fatalf("login: %d", login.Code)
	}
	cookies := login.Result().Cookies()
	request := func(method, path, body string) *httptest.ResponseRecorder {
		r := secureRequest(method, path, body, "https://terminal.example.com")
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		s.Handler.ServeHTTP(w, r)
		return w
	}
	w := request("GET", "/api/hosts", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "credential") || strings.Contains(w.Body.String(), "127.0.0.1") {
		t.Fatalf("unsafe hosts response: %d %s", w.Code, w.Body)
	}
	w = request("GET", "/api/files?action=download&path="+key, "")
	if w.Code != 403 {
		t.Fatalf("private key exposed: %d", w.Code)
	}
	w = request("POST", "/api/logout", "")
	if w.Code != 200 {
		t.Fatalf("logout: %d", w.Code)
	}
	w = request("GET", "/api/hosts", "")
	if w.Code != 401 {
		t.Fatalf("revoked cookie accepted: %d", w.Code)
	}
}
