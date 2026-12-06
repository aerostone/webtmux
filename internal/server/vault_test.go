package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerostone/webtmux/internal/config"
	"golang.org/x/crypto/ssh"
)

func vaultHTTPFixture(t *testing.T) (*http.Server, *config.Config, func(string, string, any) *httptest.ResponseRecorder) {
	t.Helper()
	root := t.TempDir()
	vaultDir := filepath.Join(root, "vault")
	if err := os.Mkdir(vaultDir, 0700); err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(key, "", []byte("ssh secret"))
	if err != nil {
		t.Fatal(err)
	}
	kp, kh := filepath.Join(root, "key"), filepath.Join(root, "known_hosts")
	if err := os.WriteFile(kp, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kh, nil, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := relayLocalTestConfig(t)
	cfg.BasePath = "/tm"
	// Keep these HTTP credential tests independent of the asynchronous activity
	// writer, which otherwise races t.TempDir cleanup after the final logout.
	cfg.WebAuthnDir = ""
	cfg.FileRoots = []string{root}
	cfg.TrustedProxyCIDRs = []string{"127.0.0.1/32"}
	cfg.Relay = config.RelayConfig{Enabled: true, AllowedOrigins: []string{"https://terminal.example.com"}, KnownHostsFile: kh, VaultFile: filepath.Join(vaultDir, "vault.age"), Credentials: []config.SSHCredential{{ID: "key", PrivateKeyFile: kp}}, Hosts: []config.SSHHost{{ID: "remote", Address: "127.0.0.1", Port: 1, User: "test", CredentialID: "key", AllowedIPs: []string{"127.0.0.1/32"}}}}
	s, err := NewChecked(cfg)
	if err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	s.Handler.ServeHTTP(login, secureRequest("POST", "/tm/api/login", `{"password":"test"}`, "https://terminal.example.com"))
	if login.Code != 200 {
		t.Fatal("login", login.Code)
	}
	cookies := login.Result().Cookies()
	request := func(method, path string, body any) *httptest.ResponseRecorder {
		data, _ := json.Marshal(body)
		r := secureRequest(method, "/tm"+path, string(data), "https://terminal.example.com")
		r.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		s.Handler.ServeHTTP(w, r)
		return w
	}
	t.Cleanup(func() { request("POST", "/api/logout", nil) })
	return s, cfg, request
}

func TestVaultHTTPWorkflowAndFileProtection(t *testing.T) {
	_, cfg, request := vaultHTTPFixture(t)
	master := "test master password"
	if w := request("GET", "/api/hosts/remote/sessions", nil); w.Code != 423 {
		t.Fatalf("locked remote: %d %s", w.Code, w.Body)
	}
	if w := request("GET", "/api/vault", nil); w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"locked":true`) {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	if w := request("POST", "/api/vault/initialize", map[string]string{"master_password": master}); w.Code != 200 {
		t.Fatalf("initialize: %d %s", w.Code, w.Body)
	}
	if w := request("POST", "/api/vault/credential", map[string]string{"credential_id": "key", "passphrase": "wrong"}); w.Code != 400 {
		t.Fatalf("wrong SSH password: %d %s", w.Code, w.Body)
	}
	if w := request("POST", "/api/vault/credential", map[string]string{"credential_id": "key", "passphrase": "ssh secret"}); w.Code != 200 || strings.Contains(w.Body.String(), "ssh secret") || !strings.Contains(w.Body.String(), `"configured":true`) {
		t.Fatalf("credential: %d %s", w.Code, w.Body)
	}
	backup := request("GET", "/api/vault/backup", nil)
	if backup.Code != 200 || !bytes.HasPrefix(backup.Body.Bytes(), []byte("age-encryption.org/v1")) || bytes.Contains(backup.Body.Bytes(), []byte("ssh secret")) || bytes.Contains(backup.Body.Bytes(), []byte(master)) {
		t.Fatal("invalid backup", backup.Code)
	}
	for _, path := range []string{cfg.Relay.VaultFile, filepath.Dir(cfg.Relay.VaultFile)} {
		if w := request("GET", "/api/files?action=download&path="+url.QueryEscape(path), nil); w.Code != 403 {
			t.Fatalf("vault file exposed: %d", w.Code)
		}
	}
	deleteDir := request("POST", "/api/files?action=delete-dir", map[string]string{"path": filepath.Dir(cfg.Relay.VaultFile)})
	if deleteDir.Code != 403 {
		t.Fatal("vault directory deletion allowed", deleteDir.Code, deleteDir.Body)
	}
	alias := filepath.Join(cfg.FileRoots[0], "alias")
	os.Symlink(cfg.Relay.VaultFile, alias)
	if w := request("GET", "/api/files?action=download&path="+url.QueryEscape(alias), nil); w.Code != 403 {
		t.Fatal("vault symlink exposed", w.Code)
	}
	if w := request("POST", "/api/vault/lock", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"locked":true`) {
		t.Fatal("lock", w.Code)
	}
	if w := request("POST", "/api/vault/unlock", map[string]string{"master_password": "wrong"}); w.Code != 403 {
		t.Fatal("wrong master", w.Code)
	}
	if w := request("POST", "/api/vault/unlock", map[string]string{"master_password": master}); w.Code != 200 {
		t.Fatalf("unlock: %d %s", w.Code, w.Body)
	}
	if w := request("POST", "/api/vault/password", map[string]string{"current_password": master, "new_password": "new master password"}); w.Code != 200 {
		t.Fatalf("rotate: %d %s", w.Code, w.Body)
	}
	if w := request("POST", "/api/logout", nil); w.Code != 200 {
		t.Fatal("logout", w.Code)
	}
	if w := request("GET", "/api/vault", nil); w.Code != 401 {
		t.Fatal("vault remained authenticated", w.Code)
	}
	// A fresh server sees ciphertext only and starts locked after a restart/logout.
	s2, err := NewChecked(cfg)
	if err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	s2.Handler.ServeHTTP(login, secureRequest("POST", "/tm/api/login", `{"password":"test"}`, "https://terminal.example.com"))
	r := secureRequest("GET", "/tm/api/vault", "", "https://terminal.example.com")
	for _, c := range login.Result().Cookies() {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	s2.Handler.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"locked":true`) {
		t.Fatal("restart unlocked", w.Code, w.Body)
	}
}

func TestVaultHTTPAuthenticationOriginAndRateLimit(t *testing.T) {
	s, _, request := vaultHTTPFixture(t)
	for _, path := range []string{"/api/vault", "/api/vault/backup", "/api/vault/unlock"} {
		r := secureRequest("GET", "/tm"+path, "", "https://terminal.example.com")
		w := httptest.NewRecorder()
		s.Handler.ServeHTTP(w, r)
		if w.Code != 401 {
			t.Fatal("public vault route", path, w.Code)
		}
	}
	for _, origin := range []string{"", "https://evil.example.com"} {
		w := httptest.NewRecorder()
		s.Handler.ServeHTTP(w, secureRequest("POST", "/tm/api/vault/unlock", `{}`, origin))
		if w.Code != 403 {
			t.Fatal("foreign origin", w.Code)
		}
	}
	if w := request("GET", "/api/vault/lock", nil); w.Code != 405 {
		t.Fatal("unsafe method", w.Code)
	}
	if w := request("POST", "/api/vault/initialize", map[string]string{"master_password": "test master password"}); w.Code != 200 {
		t.Fatal("initialize", w.Code)
	}
	request("POST", "/api/vault/lock", nil)
	for i := 0; i < 5; i++ {
		if w := request("POST", "/api/vault/unlock", map[string]string{"master_password": "wrong"}); w.Code != 403 {
			t.Fatal("bad password response", i, w.Code)
		}
	}
	if w := request("POST", "/api/vault/unlock", map[string]string{"master_password": "test master password"}); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatal("missing vault rate limit", w.Code)
	}
	if w := request("GET", "/api/vault", nil); w.Code != 200 {
		t.Fatal("status must remain available", w.Code)
	}
}
