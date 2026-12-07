package server

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/gorilla/websocket"

	"github.com/aerostone/webtmux/internal/logger"

	authpkg "github.com/aerostone/webtmux/internal/auth"
	"github.com/aerostone/webtmux/internal/config"
	"github.com/aerostone/webtmux/internal/relay"
	"github.com/aerostone/webtmux/internal/tmux"
)

//go:embed web
var webFS embed.FS

type Server struct {
	hosts          *relay.Registry
	protectedPaths []string
	cfg            *config.Config
	mux            *http.ServeMux
	tmux           *tmux.Manager
	filter         *authpkg.IPFilter
	trustedProxies *authpkg.IPFilter
	session        *authpkg.SessionManager
	rateLimit      *authpkg.RateLimiter
	vaultLimit     *authpkg.RateLimiter
	vaultBusy      sync.Mutex
	upgrade        websocket.Upgrader
	credStore      *authpkg.CredentialStore
	webAuthn       *webauthn.WebAuthn // fallback when origin not detected
	waCache        map[string]*webauthn.WebAuthn
	waMu           sync.RWMutex
	wsConns        map[sessionKey]*wsConnState // host + tmux ID → active WS state
	wsConnMu       sync.Mutex
	activities     *ActivityStore
	connections    *ConnectionLog
}

type loginRequest struct {
	Password string `json:"password"`
	TOTPCode string `json:"totp_code,omitempty"`
}

type createSessionReq struct {
	Name string `json:"name"`
}

func New(cfg *config.Config) *http.Server {
	srv, err := NewChecked(cfg)
	if err != nil {
		panic(err)
	}
	return srv
}

// NewChecked fails before serving requests if relay credentials are invalid.
func NewChecked(cfg *config.Config) (*http.Server, error) {
	hosts, err := relay.NewRegistry(cfg)
	if err != nil {
		return nil, err
	}

	filter, _ := authpkg.NewIPFilter(cfg.IPWhitelist)
	var trustedProxies *authpkg.IPFilter
	if len(cfg.TrustedProxyCIDRs) > 0 {
		trustedProxies, _ = authpkg.NewIPFilter(cfg.TrustedProxyCIDRs)
	}
	session := authpkg.NewSessionManager(cfg.SessionSecret)

	// Set session timeout from config
	if cfg.SessionTimeoutSec > 0 {
		authpkg.SessionTimeout = time.Duration(cfg.SessionTimeoutSec) * time.Second
	}
	rateLimit := authpkg.NewRateLimiter(
		cfg.MaxLoginAttempts,
		time.Duration(cfg.LoginWindowSec)*time.Second,
		time.Duration(cfg.LoginLockoutSec)*time.Second,
	)

	// WebAuthn setup
	credStore, err := authpkg.NewCredentialStore(cfg.WebAuthnDir)
	if err != nil {
		logger.Warnf("webauthn.*store error: %v (fingerprint disabled)", err)
	}
	wa, err := authpkg.NewWebAuthn(cfg.WebAuthnRPID, cfg.WebAuthnOrigin)
	if err != nil {
		logger.Warnf("webauthn.*init error: %v (fingerprint disabled)", err)
	}

	// Activity store setup
	actStore, err := NewActivityStore(cfg.WebAuthnDir)
	if err != nil {
		logger.Warnf("activity.*store error: %v (activity disabled)", err)
	}

	s := &Server{
		cfg:            cfg,
		hosts:          hosts,
		mux:            http.NewServeMux(),
		tmux:           tmux.NewManager(cfg.TmuxSocket),
		filter:         filter,
		trustedProxies: trustedProxies,
		session:        session,
		rateLimit:      rateLimit,
		vaultLimit:     authpkg.NewRateLimiter(5, 5*time.Minute, 15*time.Minute),
		credStore:      credStore,
		webAuthn:       wa,
		wsConns:        make(map[sessionKey]*wsConnState),
		activities:     actStore,
		connections:    newConnectionLog(),
		upgrade: websocket.Upgrader{
			Subprotocols: []string{"webtmux.v2"},
			CheckOrigin: func(r *http.Request) bool {
				if cfg.AllowAllOrigins {
					return true
				}
				origin := r.Header.Get("Origin")
				if origin == "" {
					return !cfg.Relay.Enabled
				}
				originURL, err := url.Parse(origin)
				if err != nil {
					return false
				}
				if cfg.Relay.Enabled {
					return allowedOrigin(cfg, r)
				}
				return originURL.Host == r.Host
			},
		},
	}
	if cfg.Relay.Enabled {
		s.protectedPaths = append(s.protectedPaths, hosts.ProtectedPaths...)
		s.protectedPaths = append(s.protectedPaths, cfg.SourceFile, cfg.WebAuthnDir, cfg.TLSKeyFile)
		if cfg.SourceFile != "" {
			s.protectedPaths = append(s.protectedPaths, filepath.Join(filepath.Dir(cfg.SourceFile), "env"), filepath.Join(filepath.Dir(cfg.SourceFile), ".env"))
		}
	}
	s.routes()

	handler := loggingMiddleware(recoveryMiddleware(securityHeaders(
		bodyLimitMiddleware(
			authpkg.Middleware(filter, trustedProxies)(
				authpkg.LoginRequired(&authpkg.AuthConfig{
					Password:       cfg.AuthPass,
					TOTPSecret:     cfg.TOTPSecret,
					TOTPEnabled:    cfg.TOTPEnabled,
					Session:        session,
					RateLimiter:    rateLimit,
					TrustedProxies: trustedProxies,
					BasePath:       cfg.BasePath,
				})(s.mux))))))
	handler = basePathMiddleware(cfg.BasePath, handler)

	logger.Infof("server config: listen=%s ip_whitelist=%v totp=%v",
		cfg.ListenAddr, len(cfg.IPWhitelist) > 0, cfg.TOTPEnabled)

	srv := &http.Server{
		Addr:         cfg.ListenAddr,
		Handler:      s.relaySecurity(handler),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
	srv.RegisterOnShutdown(s.closeAllConns)
	srv.RegisterOnShutdown(func() {
		if hosts.Vault != nil {
			hosts.Vault.Lock()
		}
	})
	return srv, nil
}

// responseWriter wraps http.ResponseWriter to capture status code
// while preserving http.Hijacker (needed for WebSocket upgrades)
type responseWriter struct {
	http.ResponseWriter
	status int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.status = code
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := rw.ResponseWriter.(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, fmt.Errorf("underlying ResponseWriter does not implement http.Hijacker")
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &responseWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r)
		logger.Infof("%s %s %d %s %s",
			r.Method, r.URL.Path, rw.status,
			time.Since(start).Round(time.Millisecond),
			r.RemoteAddr)
	})
}

func recoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				logger.Errorf("PANIC [%s %s]: %v", r.Method, r.URL.Path, err)
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' https://s4.zstatic.net https://gcore.jsdelivr.net; style-src 'self' 'unsafe-inline' https://s4.zstatic.net; connect-src 'self' wss: ws:; img-src 'self' data:;")
		next.ServeHTTP(w, r)
	})
}

const maxRequestBodySize = 50 << 20 // 50MB

// webauthnSessionPurpose domain-separates the HMAC used for the WebAuthn
// ceremony cookie from the session-cookie MAC, so the two cannot be swapped.
const webauthnSessionPurpose = "webauthn_session"

// bodyLimitMiddleware limits request body size to prevent OOM attacks.
// Skips WebSocket upgrades and file upload (which has its own limit).
func bodyLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Skip for WebSocket and file upload (has its own 100MB limit)
		if r.URL.Path == "/ws" || (r.URL.Path == "/api/files" && r.URL.Query().Get("action") == "upload") {
			next.ServeHTTP(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodySize)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) routes() {
	s.mux.HandleFunc("/health", s.handleHealth)
	s.mux.HandleFunc("/api/login", s.handleLogin)
	s.mux.HandleFunc("/api/auth/verify", s.handleAuthVerify)
	s.mux.HandleFunc("/api/logout", s.handleLogout)
	s.mux.HandleFunc("/api/config", s.handleConfig)
	s.mux.HandleFunc("/api/hosts", s.handleHosts)
	s.mux.HandleFunc("/api/hosts/", s.handleHostOperation)
	s.mux.HandleFunc("/api/vault", s.handleVault)
	s.mux.HandleFunc("/api/vault/", s.handleVault)
	s.mux.HandleFunc("/api/sessions", s.handleSessions)
	s.mux.HandleFunc("/api/sessions/create", s.handleCreateSession)
	s.mux.HandleFunc("/api/sessions/kill", s.handleKillSession)
	s.mux.HandleFunc("/api/webauthn/status", s.handleWebAuthnStatus)
	s.mux.HandleFunc("/api/webauthn/register/start", s.handleWebAuthnRegisterStart)
	s.mux.HandleFunc("/api/webauthn/register/finish", s.handleWebAuthnRegisterFinish)
	s.mux.HandleFunc("/api/webauthn/login/start", s.handleWebAuthnLoginStart)
	s.mux.HandleFunc("/api/webauthn/login/finish", s.handleWebAuthnLoginFinish)
	s.mux.HandleFunc("/api/webauthn/remove", s.handleWebAuthnRemove)
	s.mux.HandleFunc("/api/files", s.handleFileManager)
	s.mux.HandleFunc("/api/system", s.handleSystemInfo)
	s.mux.HandleFunc("/api/activities", s.handleActivities)
	s.mux.HandleFunc("/api/connections", s.handleConnections)
	s.mux.HandleFunc("/ws", s.handleWebSocket)

	webContent, _ := fs.Sub(webFS, "web")
	fileServer := http.FileServer(http.FS(webContent))
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			fileServer.ServeHTTP(w, r)
			return
		}
		data, err := fs.ReadFile(webFS, "web/index.html")
		if err != nil {
			http.Error(w, "web application unavailable", http.StatusInternalServerError)
			return
		}
		basePathJSON, _ := json.Marshal(s.cfg.BasePath)
		injection := []byte("<script>window.WEBTMUX_BASE_PATH=" + string(basePathJSON) + ";</script>")
		data = bytes.Replace(data, []byte("</head>"), append(injection, []byte("</head>")...), 1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(data)
	})
}

func basePathMiddleware(basePath string, next http.Handler) http.Handler {
	if basePath == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path == "/" || path == basePath {
			target := basePath + "/"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusPermanentRedirect)
			return
		}
		if !strings.HasPrefix(path, basePath+"/") {
			http.NotFound(w, r)
			return
		}
		clone := r.Clone(r.Context())
		urlCopy := *r.URL
		urlCopy.Path = strings.TrimPrefix(path, basePath)
		if urlCopy.Path == "" {
			urlCopy.Path = "/"
		}
		if urlCopy.RawPath != "" {
			urlCopy.RawPath = strings.TrimPrefix(urlCopy.RawPath, basePath)
		}
		clone.URL = &urlCopy
		next.ServeHTTP(w, clone)
	})
}

// getWebAuthn returns a WebAuthn instance for the request's origin.
// Falls back to the default instance if origin cannot be detected.
func (s *Server) getWebAuthn(r *http.Request) *webauthn.WebAuthn {
	origin := r.Header.Get("Origin")
	if origin == "" {
		scheme := "http"
		if authpkg.RequestIsHTTPS(r, s.trustedProxies) {
			scheme = "https"
		}
		origin = fmt.Sprintf("%s://%s", scheme, r.Host)
	}

	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		if s.webAuthn != nil {
			return s.webAuthn
		}
		return nil
	}

	rpID := strings.Split(u.Host, ":")[0] // strip port
	originKey := u.Scheme + "://" + u.Host

	s.waMu.RLock()
	wa, ok := s.waCache[originKey]
	s.waMu.RUnlock()
	if ok {
		return wa
	}

	wa, err = authpkg.NewWebAuthn(rpID, origin)
	if err != nil {
		logger.Warnf("webauthn.*failed to create instance for %s: %v", origin, err)
		return s.webAuthn
	}

	s.waMu.Lock()
	if s.waCache == nil {
		s.waCache = make(map[string]*webauthn.WebAuthn)
	}
	s.waCache[originKey] = wa
	s.waMu.Unlock()

	logger.Infof("webauthn: created instance for rpID=%s origin=%s", rpID, origin)
	return wa
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("ok"))
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	resp := map[string]interface{}{
		"ws_timeout_sec":      s.cfg.WSTimeoutSec,
		"session_timeout_sec": s.cfg.SessionTimeoutSec,
		"totp_enabled":        s.cfg.TOTPEnabled && s.cfg.TOTPSecret != "",
	}
	// Read-only tmux option the frontend needs to scroll copy-mode history
	// (vi uses g/G, emacs uses M-< / M-> for history top/bottom). Omitted
	// when the tmux server is unreachable — the frontend falls back safely.
	if mk, err := s.tmux.GetGlobalOption("mode-keys"); err == nil {
		resp["tmux_mode_keys"] = mk
	}
	if s.cfg.SentryDSN != "" {
		resp["sentry_dsn"] = s.cfg.SentryDSN
	}
	json.NewEncoder(w).Encode(resp)
}

// Login submissions share one per-client budget. WebAuthn challenge requests
// have a separate budget so that starting and finishing do not count twice.
func (s *Server) allowAuthentication(w http.ResponseWriter, r *http.Request, consume bool) bool {
	key := authpkg.ClientIP(r, s.trustedProxies).String()
	var retry time.Duration
	if consume {
		retry = s.rateLimit.Attempt(key)
	} else {
		retry = s.rateLimit.RetryAfter(key)
		if retry == 0 {
			retry = s.rateLimit.Attempt("webauthn-start:" + key)
		}
	}
	if retry == 0 {
		return true
	}
	seconds := int64(retry / time.Second)
	if retry%time.Second != 0 {
		seconds++
	}
	w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
	http.Error(w, "too many attempts, try later", http.StatusTooManyRequests)
	return false
}

func (s *Server) resetAuthentication(r *http.Request) {
	key := authpkg.ClientIP(r, s.trustedProxies).String()
	s.rateLimit.Reset(key)
	s.rateLimit.Reset("webauthn-start:" + key)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if !s.allowAuthentication(w, r, true) {
		return
	}

	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	if req.Password == "" {
		http.Error(w, "password required", http.StatusBadRequest)
		return
	}

	if subtle.ConstantTimeCompare([]byte(req.Password), []byte(s.cfg.AuthPass)) != 1 {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}

	if s.cfg.TOTPEnabled && s.cfg.TOTPSecret != "" {
		if !authpkg.VerifyTOTP(s.cfg.TOTPSecret, req.TOTPCode) {
			http.Error(w, "invalid TOTP code", http.StatusUnauthorized)
			return
		}
	}

	s.resetAuthentication(r)

	// Close all existing connections on login for clean state
	s.closeAllConns()

	// Log login activity
	if s.activities != nil {
		s.activities.Log(ActivityLogin, "User logged in", WithRemote(r.RemoteAddr))
	}

	secure := authpkg.RequestIsHTTPS(r, s.trustedProxies)
	s.session.SetCookieWithPath(w, secure, s.cfg.BasePath)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"status":"ok"}`))
}

// handleAuthVerify checks credentials for a sensitive confirmation without
// issuing a new login cookie or closing the user's active terminal sessions.
func (s *Server) handleAuthVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.allowAuthentication(w, r, true) {
		return
	}
	var req loginRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.Password == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.Password), []byte(s.cfg.AuthPass)) != 1 {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	if s.cfg.TOTPEnabled && s.cfg.TOTPSecret != "" && !authpkg.VerifyTOTP(s.cfg.TOTPSecret, req.TOTPCode) {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	s.resetAuthentication(r)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if s.hosts.Vault != nil {
		s.hosts.Vault.Lock()
	}
	s.session.RevokeAll()
	// Close all connections on logout
	s.closeAllConns()

	// Log logout activity
	if s.activities != nil {
		s.activities.Log(ActivityLogout, "User logged out", WithRemote(r.RemoteAddr))
	}

	s.session.ClearCookieWithPath(w, s.cfg.BasePath)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	sessions, err := s.tmux.ListSessions()
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		// tmux is unreachable (socket deleted, version-mismatched client that
		// returns no rows, no server running). Returning a bare empty list
		// makes a broken backend indistinguishable from "no sessions", which
		// is exactly the failure mode that costs hours to diagnose. Keep the
		// JSON shape (an array) so the client still loads, but advertise the
		// failure through a warning header and a non-2xx status the client can
		// surface to the user.
		logger.Warnf("list sessions failed (tmux unreachable): %v", err)
		w.Header().Set("X-Webtmux-Warning", "tmux-unreachable: "+err.Error())
		w.WriteHeader(http.StatusServiceUnavailable)
		json.NewEncoder(w).Encode([]tmux.Session{})
		return
	}
	if sessions == nil {
		sessions = []tmux.Session{}
	}
	json.NewEncoder(w).Encode(sessions)
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req createSessionReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		http.Error(w, "name required", http.StatusBadRequest)
		return
	}
	if err := s.tmux.CreateSession(req.Name); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusCreated)
	w.Write([]byte(`{"status":"created"}`))
}

func (s *Server) handleKillSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req createSessionReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		http.Error(w, "name required", http.StatusBadRequest)
		return
	}
	if err := s.tmux.KillSession(req.Name); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Write([]byte(`{"status":"killed"}`))
}

// ─── WebAuthn handlers ───

func (s *Server) handleWebAuthnStatus(w http.ResponseWriter, r *http.Request) {
	wa := s.getWebAuthn(r)
	if wa == nil || s.credStore == nil {
		http.Error(w, "webauthn not available", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{
		"enabled":    true,
		"registered": s.credStore.HasCredentials(),
	})
}

func (s *Server) handleWebAuthnRegisterStart(w http.ResponseWriter, r *http.Request) {
	wa := s.getWebAuthn(r)
	if wa == nil || s.credStore == nil {
		http.Error(w, "webauthn not available", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	user := authpkg.NewWebAuthnUser(s.credStore)
	credCreation, sessionData, err := wa.BeginRegistration(
		user,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			AuthenticatorAttachment: protocol.Platform,
			UserVerification:        protocol.VerificationPreferred,
		}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
	)
	if err != nil {
		logger.Errorf("webauthn.*error: %v", err)
		http.Error(w, "registration failed", http.StatusInternalServerError)
		return
	}

	// Store session data in a temporary, HMAC-signed cookie. The browser holds
	// this value between Begin and Finish, so it must be tamper-evident: an
	// attacker who could edit it freely (e.g. to zero out Expires) would widen
	// the ceremony replay window.
	sessionJSON, _ := json.Marshal(sessionData)
	cookie := &http.Cookie{
		Name:     "webauthn_session",
		Value:    s.session.SignValue(webauthnSessionPurpose, sessionJSON),
		Path:     authpkg.CookiePath(s.cfg.BasePath),
		HttpOnly: true,
		Secure:   authpkg.RequestIsHTTPS(r, s.trustedProxies),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   300,
	}
	http.SetCookie(w, cookie)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(credCreation)
}

func (s *Server) handleWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	wa := s.getWebAuthn(r)
	if wa == nil || s.credStore == nil {
		http.Error(w, "webauthn not available", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Recover session data from the signed cookie.
	sessionCookie, err := r.Cookie("webauthn_session")
	if err != nil {
		http.Error(w, "session expired", http.StatusBadRequest)
		return
	}
	decodedCookie, err := s.session.VerifyValue(webauthnSessionPurpose, sessionCookie.Value)
	if err != nil {
		http.Error(w, "invalid session", http.StatusBadRequest)
		return
	}
	var sessionData webauthn.SessionData
	if err := json.Unmarshal(decodedCookie, &sessionData); err != nil {
		http.Error(w, "invalid session", http.StatusBadRequest)
		return
	}

	user := authpkg.NewWebAuthnUser(s.credStore)
	cred, err := wa.FinishRegistration(user, sessionData, r)
	if err != nil {
		logger.Errorf("webauthn.*error: %v", err)
		http.Error(w, "registration failed", http.StatusBadRequest)
		return
	}

	if err := s.credStore.SaveCredential(cred); err != nil {
		logger.Errorf("webauthn.*error: %v", err)
		http.Error(w, "save failed", http.StatusInternalServerError)
		return
	}

	logger.Infof("webauthn: credential registered")
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"ok"}`))
}

func (s *Server) handleWebAuthnLoginStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.allowAuthentication(w, r, false) {
		return
	}
	wa := s.getWebAuthn(r)
	if wa == nil || s.credStore == nil {
		http.Error(w, "webauthn not available", http.StatusServiceUnavailable)
		return
	}
	if !s.credStore.HasCredentials() {
		http.Error(w, "no credentials registered", http.StatusNotFound)
		return
	}

	user := authpkg.NewWebAuthnUser(s.credStore)
	assertion, sessionData, err := wa.BeginLogin(user)
	if err != nil {
		logger.Errorf("webauthn.*error: %v", err)
		http.Error(w, "login failed", http.StatusInternalServerError)
		return
	}

	sessionJSON, _ := json.Marshal(sessionData)
	cookie := &http.Cookie{
		Name:     "webauthn_session",
		Value:    s.session.SignValue(webauthnSessionPurpose, sessionJSON),
		Path:     authpkg.CookiePath(s.cfg.BasePath),
		HttpOnly: true,
		Secure:   authpkg.RequestIsHTTPS(r, s.trustedProxies),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   300,
	}
	http.SetCookie(w, cookie)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(assertion)
}

func (s *Server) handleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.allowAuthentication(w, r, true) {
		return
	}
	wa := s.getWebAuthn(r)
	if wa == nil || s.credStore == nil {
		http.Error(w, "webauthn not available", http.StatusServiceUnavailable)
		return
	}

	sessionCookie, err := r.Cookie("webauthn_session")
	if err != nil {
		http.Error(w, "session expired", http.StatusBadRequest)
		return
	}
	decodedCookie, err := s.session.VerifyValue(webauthnSessionPurpose, sessionCookie.Value)
	if err != nil {
		http.Error(w, "invalid session", http.StatusBadRequest)
		return
	}
	var sessionData webauthn.SessionData
	if err := json.Unmarshal(decodedCookie, &sessionData); err != nil {
		http.Error(w, "invalid session", http.StatusBadRequest)
		return
	}

	user := authpkg.NewWebAuthnUser(s.credStore)
	cred, err := wa.FinishLogin(user, sessionData, r)
	if err != nil {
		logger.Errorf("webauthn.*error: %v", err)
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}

	// Update sign count
	if cred != nil {
		s.credStore.UpdateSignCount(cred.ID, cred.Authenticator.SignCount)
	}

	// Reset rate limit on success
	s.resetAuthentication(r)

	s.session.SetCookieWithPath(w, authpkg.RequestIsHTTPS(r, s.trustedProxies), s.cfg.BasePath)
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"ok"}`))
}

func (s *Server) handleWebAuthnRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.credStore == nil {
		http.Error(w, "webauthn not available", http.StatusServiceUnavailable)
		return
	}
	if err := s.credStore.Clear(); err != nil {
		http.Error(w, "remove failed", http.StatusInternalServerError)
		return
	}
	logger.Infof("webauthn: all credentials removed")
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"ok"}`))
}
