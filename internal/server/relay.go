package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	authpkg "github.com/aerostone/webtmux/internal/auth"
	"github.com/aerostone/webtmux/internal/config"
	"github.com/aerostone/webtmux/internal/relay"
)

func allowedOrigin(cfg *config.Config, r *http.Request) bool {
	origin := r.Header.Get("Origin")
	for _, allowed := range cfg.Relay.AllowedOrigins {
		if origin == allowed {
			return true
		}
	}
	return false
}

// Protect all side-effect APIs, including legacy local file and auth APIs.
// TLS is enforced on the browser leg; only configured proxies may assert it.
func (s *Server) relaySecurity(next http.Handler) http.Handler {
	if !s.cfg.Relay.Enabled {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !authpkg.RequestIsHTTPS(r, s.trustedProxies) {
			http.Error(w, "HTTPS required", http.StatusForbidden)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, s.cfg.BasePath)
		write := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
		if path == "/api/logout" || strings.HasPrefix(path, "/api/webauthn/register/") || path == "/api/webauthn/remove" {
			write = true
		}
		if write && !allowedOrigin(s.cfg, r) {
			http.Error(w, "untrusted origin", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func relayError(w http.ResponseWriter, err error) {
	e := &relay.Error{Code: "INTERNAL", Message: "操作失败", Retryable: false}
	var known *relay.Error
	if errors.As(err, &known) {
		e = known
	}
	status := http.StatusBadGateway
	switch e.Code {
	case "INVALID_SESSION", "INVALID_NAME", "INVALID_SIZE", "INVALID_REQUEST", "INVALID_CREDENTIAL", "SSH_CREDENTIAL_INVALID":
		status = http.StatusBadRequest
	case "VAULT_LOCKED", "VAULT_CREDENTIAL_MISSING":
		status = http.StatusLocked
	case "HOST_NOT_FOUND", "SESSION_NOT_FOUND":
		status = http.StatusNotFound
	case "CAPACITY":
		status = http.StatusTooManyRequests
	case "SSH_TIMEOUT", "SSH_CANCELLED":
		status = http.StatusGatewayTimeout
	case "TMUX_UNAVAILABLE":
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, map[string]any{"error": e})
}
func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET required", 405)
		return
	}
	writeJSON(w, 200, map[string]any{"hosts": s.hosts.Hosts()})
}
func (s *Server) handleHostOperation(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/hosts/"), "/")
	if len(parts) < 2 {
		http.NotFound(w, r)
		return
	}
	hostID := parts[0]
	b, ok := s.hosts.Backend(hostID)
	if !ok {
		relayError(w, &relay.Error{Code: "HOST_NOT_FOUND", Message: "未配置的主机"})
		return
	}
	op := strings.Join(parts[1:], "/")
	switch op {
	case "sessions":
		if r.Method != "GET" {
			http.Error(w, "GET required", 405)
			return
		}
		sessions, err := b.List(r.Context())
		if err != nil {
			s.recordConnectionFailure(hostID, "", "sessions", err)
			relayError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"host_id": hostID, "sessions": sessions})
	case "tmux-options":
		if r.Method != "GET" {
			http.Error(w, "GET required", 405)
			return
		}
		mode, err := b.Options(r.Context())
		if err != nil {
			s.recordConnectionFailure(hostID, "", "options", err)
			relayError(w, err)
			return
		}
		writeJSON(w, 200, map[string]string{"tmux_mode_keys": mode})
	case "sessions/create", "sessions/kill":
		if r.Method != "POST" {
			http.Error(w, "POST required", 405)
			return
		}
		var req struct {
			Name      string `json:"name"`
			SessionID string `json:"session_id"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			relayError(w, &relay.Error{Code: "INVALID_REQUEST", Message: "无效的请求"})
			return
		}
		if op == "sessions/create" {
			session, err := b.Create(r.Context(), req.Name)
			if err != nil {
				s.recordConnectionFailure(hostID, "", "create", err)
				relayError(w, err)
				return
			}
			writeJSON(w, 201, session)
		} else {
			if err := b.Kill(r.Context(), req.SessionID); err != nil {
				sessionID := req.SessionID
				if !relay.ValidateSessionID(sessionID) {
					sessionID = ""
				}
				s.recordConnectionFailure(hostID, sessionID, "kill", err)
				relayError(w, err)
				return
			}
			writeJSON(w, 200, map[string]string{"status": "killed"})
		}
	default:
		http.NotFound(w, r)
	}
}
