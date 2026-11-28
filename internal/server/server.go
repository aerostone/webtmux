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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/gorilla/websocket"

	"github.com/aerostone/webtmux/internal/logger"

	authpkg "github.com/aerostone/webtmux/internal/auth"
	"github.com/aerostone/webtmux/internal/config"
	"github.com/aerostone/webtmux/internal/tmux"
)

//go:embed web
var webFS embed.FS

type Server struct {
	cfg            *config.Config
	mux            *http.ServeMux
	tmux           *tmux.Manager
	filter         *authpkg.IPFilter
	trustedProxies *authpkg.IPFilter
	session        *authpkg.SessionManager
	rateLimit      *authpkg.RateLimiter
	upgrade        websocket.Upgrader
	credStore      *authpkg.CredentialStore
	webAuthn       *webauthn.WebAuthn // fallback when origin not detected
	waCache        map[string]*webauthn.WebAuthn
	waMu           sync.RWMutex
	wsConns        map[string]*wsConnState // session name → active WS state
	wsConnMu       sync.Mutex
	activities     *ActivityStore
}

// wsConnState tracks WebSocket connection and its tmux process
// to ensure clean shutdown before accepting new connections
type wsConnState struct {
	conn      *websocket.Conn
	ptmx      tmux.Resizable
	done      chan struct{} // closed when this WS handler fully returns
	writeMu   sync.Mutex    // serializes all writes to conn (gorilla/websocket is not concurrency-safe)
	closeOnce sync.Once     // ensures markDead runs only once across goroutines
}

// writeMessage is the single serialized write path for a WebSocket connection.
// gorilla/websocket forbids concurrent writes; all goroutines (main loop, ping
// ticker, closeAllConns) must go through here to avoid "concurrent write" panics.
func (st *wsConnState) writeMessage(messageType int, data []byte) error {
	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	return st.conn.WriteMessage(messageType, data)
}

// markDead tears down a connection that is no longer usable (half-open pong
// timeout, ping write failure, tmux/pty read error, or ws write error).
//
// It closes the pty first (so the main output pump's ptmx.Read returns and
// the tmux attach child is killed) then closes the WebSocket (so the client
// gets an onclose → red indicator). Without this, a half-open read-loop break
// leaves the main pump blocked in ptmx.Read forever: the conn stays OPEN on
// the client (green logo) but input is silently dropped (read-only feel).
// sync.Once makes concurrent calls from the three goroutines (read loop, ping
// ticker, main pump) safe and idempotent.
func (st *wsConnState) markDead(reason string) {
	st.closeOnce.Do(func() {
		if st.ptmx != nil {
			st.ptmx.Close()
		}
		st.conn.Close()
		logger.Infof("ws conn marked dead: %s", reason)
	})
}

// closeAllConns closes all active WebSocket connections
// Used on login/logout to ensure clean state
func (s *Server) closeAllConns() {
	s.wsConnMu.Lock()
	defer s.wsConnMu.Unlock()

	count := len(s.wsConns)
	if count == 0 {
		return
	}

	logger.Infof("ws closing all connections: count=%d", count)
	for name, state := range s.wsConns {
		state.writeMessage(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, "session ended"))
		state.conn.Close()
		logger.Infof("ws closed connection: session=%s", name)
	}
	s.wsConns = make(map[string]*wsConnState)
}

type loginRequest struct {
	Password string `json:"password"`
	TOTPCode string `json:"totp_code,omitempty"`
}

type createSessionReq struct {
	Name string `json:"name"`
}

func New(cfg *config.Config) *http.Server {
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
		mux:            http.NewServeMux(),
		tmux:           tmux.NewManager(cfg.TmuxSocket),
		filter:         filter,
		trustedProxies: trustedProxies,
		session:        session,
		rateLimit:      rateLimit,
		credStore:      credStore,
		webAuthn:       wa,
		wsConns:        make(map[string]*wsConnState),
		activities:     actStore,
		upgrade: websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool {
				if cfg.AllowAllOrigins {
					return true
				}
				origin := r.Header.Get("Origin")
				if origin == "" {
					return true
				}
				originURL, err := url.Parse(origin)
				if err != nil {
					return false
				}
				return originURL.Host == r.Host
			},
		},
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

	return &http.Server{
		Addr:         cfg.ListenAddr,
		Handler:      handler,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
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
	s.mux.HandleFunc("/api/logout", s.handleLogout)
	s.mux.HandleFunc("/api/config", s.handleConfig)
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

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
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

func (s *Server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	sessionName := r.URL.Query().Get("session")
	if sessionName == "" {
		http.Error(w, "session parameter required", http.StatusBadRequest)
		return
	}

	logger.Infof("ws connect: session=%s remote=%s", sessionName, r.RemoteAddr)

	conn, err := s.upgrade.Upgrade(w, r, nil)
	if err != nil {
		logger.Errorf("ws upgrade failed: %v", err)
		return
	}
	defer conn.Close()

	// Close old connection for same session (exclusive)
	s.wsConnMu.Lock()
	if old, ok := s.wsConns[sessionName]; ok {
		logger.Infof("ws closing old connection: session=%s", sessionName)

		// Bound the Close frame write: a half-open old connection must not
		// wedge wsConnMu (and every new handshake) forever.
		old.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		// Send close message to old WebSocket
		old.writeMessage(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, "replaced by new connection"))
		old.conn.SetWriteDeadline(time.Time{})
		oldConn := old.conn
		oldPtmx := old.ptmx
		oldDone := old.done
		s.wsConnMu.Unlock()

		// Tear down the old connection outside the lock: kill its tmux
		// child (markDead hears from it via markDead) and close the socket
		// so its blocked read/pump loops exit.
		if oldPtmx != nil {
			oldPtmx.Close()
			// Wait for the old tmux child to actually exit and be reaped
			// (max 2 seconds), so the new attach doesn't overlap with the
			// old one on the same tmux session.
			select {
			case <-oldPtmx.Done():
				logger.Infof("ws old process exited: session=%s", sessionName)
			case <-time.After(2 * time.Second):
				logger.Infof("ws old process timeout: session=%s (proceeding anyway)", sessionName)
			}
		}
		oldConn.Close()
		// Wait for the old handler to fully return so no goroutine
		// (ping ticker, read loop) leaks per replacement.
		select {
		case <-oldDone:
		case <-time.After(2 * time.Second):
			logger.Infof("ws old handler timeout: session=%s (proceeding anyway)", sessionName)
		}

		s.wsConnMu.Lock()
		// Another goroutine may have removed/replaced the entry already.
		if cur, ok := s.wsConns[sessionName]; !ok || cur == old {
			delete(s.wsConns, sessionName)
		}
	}

	state := &wsConnState{conn: conn, done: make(chan struct{})}
	s.wsConns[sessionName] = state
	s.wsConnMu.Unlock()

	defer func() {
		close(state.done)
		s.wsConnMu.Lock()
		if s.wsConns[sessionName] == state {
			delete(s.wsConns, sessionName)
		}
		s.wsConnMu.Unlock()
	}()

	// Kill orphaned attach handler for this session (from previous server crash)
	tmux.KillOrphan(sessionName)

	ptmx, err := s.tmux.AttachSession(sessionName)
	if err != nil {
		logger.Errorf("ws attach failed: session=%s err=%v", sessionName, err)
		// Send a real close frame (1011 = internal error) so the client
		// transitions to disconnected (red) instead of lingering green after
		// onopen, and doesn't treat a stray text message as terminal output.
		conn.WriteMessage(websocket.CloseMessage,
			websocket.FormatCloseMessage(1011, "cannot attach to session"))
		return
	}
	state.ptmx = ptmx
	defer ptmx.Close()

	logger.Infof("ws attached: session=%s", sessionName)

	// Log session connection activity
	if s.activities != nil {
		s.activities.Log(ActivitySession, fmt.Sprintf("Connected to session %s", sessionName),
			WithSession(sessionName), WithRemote(r.RemoteAddr))
	}

	// ── Half-open connection detection ──
	// Set an initial read deadline; the pong handler and ping ticker will keep
	// resetting it. If we don't receive a pong within 2× ping interval (60s),
	// the read loop errors out and the connection is torn down — preventing
	// data from accumulating against a dead/half-open TCP connection and
	// flooding the client when the network recovers.
	const pingInterval = 30 * time.Second
	conn.SetReadDeadline(time.Now().Add(2 * pingInterval))
	conn.SetPongHandler(func(string) error {
		conn.SetReadDeadline(time.Now().Add(2 * pingInterval))
		return nil
	})

	// Start ping ticker for keepalive (keep connection alive through proxies).
	// The stop channel guarantees this goroutine exits when the handler
	// returns: Ticker.Stop alone does NOT close the channel, so ranging over
	// pingTicker.C would otherwise leak one goroutine per connection.
	pingTicker := time.NewTicker(pingInterval)
	defer pingTicker.Stop()
	pingStop := make(chan struct{})
	var pingWg sync.WaitGroup
	pingWg.Add(1)
	go func() {
		defer pingWg.Done()
		for {
			select {
			case <-pingStop:
				return
			case t := <-pingTicker.C:
				_ = t
				// Set a write deadline so a half-open TCP write fails fast
				// instead of buffering indefinitely in the OS.
				// IMPORTANT: clear it after the ping so data writes aren't affected.
				conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if err := state.writeMessage(websocket.PingMessage, nil); err != nil {
					logger.Warnf("ws ping failed (half-open detected): session=%s err=%v", sessionName, err)
					state.markDead("ping failed")
					return
				}
				// Clear write deadline so the main data-write loop isn't constrained
				conn.SetWriteDeadline(time.Time{})
			}
		}
	}()
	defer func() { close(pingStop); pingWg.Wait() }()

	// Handle resize messages from client.
	// The read loop exits on any read error (normal close, half-open
	// timeout, ping failure); markDead then tears down pty + socket so the
	// main pump also exits.
	var resizeCount int32
	go func() {
		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				// Distinguish half-open (read deadline / pong timeout) from normal close
				if strings.Contains(err.Error(), "timeout") || strings.Contains(err.Error(), "i/o deadline") {
					logger.Warnf("ws read timeout (pong not received, half-open): session=%s err=%v", sessionName, err)
				} else {
					logger.Errorf("ws read error: session=%s err=%v", sessionName, err)
				}
				// Tear down conn + pty so the main pump exits instead of
				// hanging on ptmx.Read with a green-but-dead client connection.
				state.markDead("read loop exited")
				break
			}
			// Try to parse as resize JSON
			var resizeMsg struct {
				Cols int `json:"cols"`
				Rows int `json:"rows"`
			}
			if json.Unmarshal(msg, &resizeMsg) == nil && resizeMsg.Cols > 0 && resizeMsg.Rows > 0 {
				atomic.AddInt32(&resizeCount, 1)
				if err := ptmx.Resize(resizeMsg.Cols, resizeMsg.Rows); err != nil {
					logger.Errorf("ws resize error: session=%s err=%v", sessionName, err)
				} else {
					logger.Debugf("ws resize: session=%s cols=%d rows=%d", sessionName, resizeMsg.Cols, resizeMsg.Rows)
				}
				continue
			}
			// Regular input
			if _, err := ptmx.Write(msg); err != nil {
				logger.Errorf("ws write error: session=%s err=%v", sessionName, err)
				break
			}
		}
	}()

	// Read from tmux, write to ws.
	//
	// Refresh telemetry: count full-screen redraw markers in the stream so
	// "how hard the TUI is repainting" can be measured without any help from
	// the app. ESC[2J (clear screen) / ESC[3J (clear scrollback) occurrences
	// plus total bytes and the largest 1s byte burst are logged on
	// disconnect. (Approximate: markers in app text could false-positive.)
	var (
		outBytes   int64
		clear2J    int32
		clear3J    int32
		burstBytes int64
		maxBurst   int64
		windowEnd  = time.Now().Add(time.Second)
	)
	var tail [2]byte // carry so a marker split across two reads is not missed
	scanBuf := make([]byte, 4096+2)
	buf := make([]byte, 4096)
	for {
		n, err := ptmx.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			outBytes += int64(n)
			now := time.Now()
			if now.After(windowEnd) {
				if burstBytes > maxBurst {
					maxBurst = burstBytes
				}
				burstBytes = 0
				windowEnd = now.Add(time.Second)
			}
			burstBytes += int64(n)
			scanN := 2 + copy(scanBuf[2:], chunk)
			scan := scanBuf[:scanN]
			clear2J += int32(bytes.Count(scan, []byte("\x1b[2J")))
			clear3J += int32(bytes.Count(scan, []byte("\x1b[3J")))
			copy(tail[:], scan[len(scan)-2:])
			// Slow-client backpressure: if the WebSocket write blocks for
			// more than 2s the browser/network is far behind. Instead of
			// buffering unboundedly (and making the client fast-forward
			// through the whole backlog when the network recovers), tear the
			// connection down: the client auto-reconnects and the fresh tmux
			// attach resends the full screen — one clean frame instead of a
			// catch-up rush.
			state.conn.SetWriteDeadline(now.Add(2 * time.Second))
			werr := state.writeMessage(websocket.BinaryMessage, chunk)
			state.conn.SetWriteDeadline(time.Time{})
			if werr != nil {
				if ne, ok := werr.(net.Error); ok && ne.Timeout() {
					logger.Warnf("ws write timeout (slow client, forcing resync): session=%s", sessionName)
					state.markDead("ws write timeout (slow client)")
				} else {
					logger.Errorf("ws write error: session=%s err=%v", sessionName, werr)
					state.markDead("ws write error")
				}
				break
			}
		}
		if err != nil {
			logger.Errorf("ws tmux read error: session=%s err=%v", sessionName, err)
			state.markDead("tmux read error")
			break
		}
	}

	if burstBytes > maxBurst {
		maxBurst = burstBytes
	}
	logger.Infof("ws disconnect: session=%s out=%dB clear2J=%d clear3J=%d maxBurst1s=%dB resizes=%d",
		sessionName, outBytes, clear2J, clear3J, maxBurst, atomic.LoadInt32(&resizeCount))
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
