package server

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/aerostone/webtmux/internal/relay"
	"github.com/aerostone/webtmux/internal/vault"
)

func (s *Server) vaultStatus(w http.ResponseWriter) {
	if s.hosts.Vault == nil {
		writeJSON(w, 200, map[string]any{"enabled": false})
		return
	}
	st := s.hosts.Vault.Status()
	configured := map[string]bool{}
	for _, id := range st.CredentialIDs {
		configured[id] = true
	}
	creds := []map[string]any{}
	for _, cred := range s.cfg.Relay.Credentials {
		creds = append(creds, map[string]any{"id": cred.ID, "configured": configured[cred.ID]})
	}
	writeJSON(w, 200, map[string]any{"enabled": true, "initialized": st.Initialized, "locked": st.Locked, "credentials": creds})
}

func vaultError(w http.ResponseWriter, err error) {
	code, message, status := "VAULT_IO", "Vault 文件操作失败，请检查服务用户权限和可用磁盘空间", 500
	switch {
	case errors.Is(err, vault.ErrLocked):
		code, message, status = "VAULT_LOCKED", "请先解锁 Vault", 423
	case errors.Is(err, vault.ErrPassword):
		code, message, status = "VAULT_PASSWORD", "主密码错误或凭据库已损坏", 403
	case errors.Is(err, vault.ErrPolicy):
		code, message, status = "VAULT_PASSWORD_POLICY", "主密码至少 12 个字符，最多 1024 字节", 400
	case errors.Is(err, vault.ErrExists):
		code, message, status = "VAULT_EXISTS", "Vault 已创建，不能覆盖", 409
	case errors.Is(err, vault.ErrMissing):
		code, message, status = "VAULT_MISSING", "请先创建 Vault", 409
	case errors.Is(err, vault.ErrInvalid):
		code, message, status = "INVALID_CREDENTIAL", "无效的凭据内容或凭据数量超限", 400
	default:
		var re *relay.Error
		if errors.As(err, &re) {
			relayError(w, err)
			return
		}
	}
	writeJSON(w, status, map[string]any{"error": &relay.Error{Code: code, Message: message, Retryable: false}})
}

// Authentication, HTTPS, and exact Origin validation are applied by the existing
// server middleware. No handler ever returns a decrypted credential.
func (s *Server) handleVault(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	op := strings.TrimPrefix(r.URL.Path, "/api/vault")
	if op == "" && r.Method == http.MethodGet {
		s.vaultStatus(w)
		return
	}
	if s.hosts.Vault == nil {
		http.NotFound(w, r)
		return
	}
	if op == "/backup" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			w.WriteHeader(405)
			return
		}
		data, err := s.hosts.Vault.Backup()
		if err != nil {
			vaultError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="webtmux-vault.age"`)
		w.Write(data)
		return
	}
	switch op {
	case "/initialize", "/unlock", "/lock", "/credential", "/password":
	default:
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	if !s.vaultBusy.TryLock() {
		writeJSON(w, 429, map[string]any{"error": &relay.Error{Code: "VAULT_BUSY", Message: "Vault 正在处理其他操作，请稍后重试", Retryable: false}})
		return
	}
	defer s.vaultBusy.Unlock()
	if op == "/lock" {
		s.hosts.Vault.Lock()
		s.vaultStatus(w)
		return
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/json" {
		vaultError(w, vault.ErrInvalid)
		return
	}
	var req struct {
		MasterPassword  string `json:"master_password"`
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
		CredentialID    string `json:"credential_id"`
		Passphrase      string `json:"passphrase"`
		Remove          bool   `json:"remove"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
		vaultError(w, vault.ErrInvalid)
		return
	}
	master, current, next, pass := []byte(req.MasterPassword), []byte(req.CurrentPassword), []byte(req.NewPassword), []byte(req.Passphrase)
	req.MasterPassword = ""
	req.CurrentPassword = ""
	req.NewPassword = ""
	req.Passphrase = ""
	defer func() { clear(master); clear(current); clear(next); clear(pass) }()
	if retry := s.vaultLimit.Attempt("master"); retry > 0 {
		w.Header().Set("Retry-After", "900")
		writeJSON(w, 429, map[string]any{"error": &relay.Error{Code: "VAULT_RATE_LIMIT", Message: "Vault 尝试次数过多，请稍后重试", Retryable: false}})
		return
	}
	var err error
	switch op {
	case "/initialize":
		err = s.hosts.Vault.Initialize(master)
	case "/unlock":
		err = s.hosts.Vault.Unlock(master)
	case "/password":
		err = s.hosts.Vault.ChangePassword(current, next)
	case "/credential":
		err = s.hosts.SetPassphrase(req.CredentialID, pass, req.Remove)
	}
	if err != nil {
		vaultError(w, err)
		return
	}
	// Logout can revoke the Cookie while a password KDF is in flight. Never
	// publish an unlocked state for a session that has already been revoked.
	if !s.session.Validate(r) {
		s.hosts.Vault.Lock()
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}
	s.vaultLimit.Reset("master")
	s.vaultStatus(w)
}
