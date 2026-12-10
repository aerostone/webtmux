package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/aerostone/webtmux/internal/logger"
	"github.com/aerostone/webtmux/internal/relay"
	"github.com/gorilla/websocket"
)

type sessionKey struct{ host, session string }

const (
	wsWriteWait = 10 * time.Second
	wsPongWait  = 180 * time.Second
	wsPingEvery = 30 * time.Second
)

type wsConnState struct {
	conn       *websocket.Conn
	cancel     context.CancelFunc
	done       chan struct{}
	terminal   relay.Terminal
	terminalMu sync.Mutex
	writeMu    sync.Mutex
	closeOnce  sync.Once
	tracking   *connectionTracker
}

func (st *wsConnState) writeMessage(kind int, data []byte) error {
	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	st.conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
	return st.conn.WriteMessage(kind, data)
}
func (st *wsConnState) event(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return st.writeMessage(websocket.TextMessage, data)
}
func (st *wsConnState) close(code int, reason string) {
	st.closeOnce.Do(func() {
		status, eventCode, message := "disconnected", "CLOSED", "终端连接已关闭"
		switch reason {
		case "replaced by new connection":
			eventCode, message = "REPLACED", "已被同一会话的新连接替换"
		case "session ended":
			eventCode, message = "SESSION_ENDED", "登录退出或服务关闭"
		case "session expired", "session expired or cancelled":
			eventCode, message = "AUTH_EXPIRED", "登录已过期或连接已取消"
		case "client disconnected":
			eventCode, message = "CLIENT_DISCONNECTED", "浏览器已断开连接"
		case "browser hidden":
			eventCode, message = "CLIENT_HIDDEN", "页面长时间位于后台，已释放连接"
		case "client released":
			eventCode, message = "CLIENT_RELEASED", "浏览器主动切换或重连"
		case "client idle timeout":
			eventCode, message = "CLIENT_IDLE_TIMEOUT", "浏览器数据空闲超时"
		case "client render backlog":
			status, eventCode, message = "failed", "CLIENT_RENDER_BACKLOG", "浏览器渲染积压"
		case "client probe timeout":
			status, eventCode, message = "failed", "CLIENT_PROBE_TIMEOUT", "浏览器链路探测超时"
		case "network lost":
			status, eventCode, message = "failed", "WS_NETWORK_LOST", "浏览器网络连接中断"
		case "slow client or network error":
			status, eventCode, message = "failed", "WS_WRITE_FAILED", "客户端网络过慢或连接中断"
		case "ping failed", "pong timeout":
			status, eventCode, message = "failed", "WS_TIMEOUT", "客户端心跳超时"
		case "resize failed", "terminal input failed", "remote terminal stopped":
			status, eventCode, message = "failed", "TERMINAL_STOPPED", "终端连接已中断"
		case "invalid control message", "invalid terminal frame":
			status, eventCode, message = "failed", "WS_PROTOCOL", "无效的终端请求"
		}
		st.tracking.finishClose(status, eventCode, message, code)
		st.cancel()
		st.conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(time.Second))
		st.conn.Close()
		st.terminalMu.Lock()
		terminal := st.terminal
		st.terminalMu.Unlock()
		if terminal != nil {
			terminal.Close()
		}
	})
}

// Preserve only known client intents. Peer close text and raw network errors
// are untrusted and must not be copied into diagnostic logs.
func wsReadClose(err error) (int, string) {
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return 1011, "pong timeout"
	}
	var peer *websocket.CloseError
	if errors.As(err, &peer) {
		if peer.Code == 1000 || peer.Code == 1001 || peer.Code == 4000 {
			switch peer.Text {
			case "hidden":
				return peer.Code, "browser hidden"
			case "release", "reconnect":
				return peer.Code, "client released"
			case "timeout":
				return peer.Code, "client idle timeout"
			case "render backlog":
				return peer.Code, "client render backlog"
			case "probe timeout", "connect timeout":
				return peer.Code, "client probe timeout"
			}
			return peer.Code, "client disconnected"
		}
	}
	return 1011, "network lost"
}
func (s *Server) closeAllConns() {
	s.wsConnMu.Lock()
	states := make([]*wsConnState, 0, len(s.wsConns))
	for _, state := range s.wsConns {
		states = append(states, state)
	}
	s.wsConns = make(map[sessionKey]*wsConnState)
	s.wsConnMu.Unlock()
	for _, state := range states {
		state.close(websocket.CloseNormalClosure, "session ended")
	}
}

func (s *Server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	expires, ok := s.session.ExpiresAt(r)
	if !ok {
		http.Error(w, "session expired", 401)
		return
	}
	v2 := false
	for _, p := range websocket.Subprotocols(r) {
		if p == "webtmux.v2" {
			v2 = true
		}
	}
	host := r.URL.Query().Get("host")
	if host == "" {
		host = "local"
	}
	b, ok := s.hosts.Backend(host)
	if !ok {
		relayError(w, &relay.Error{Code: "HOST_NOT_FOUND", Message: "未配置的主机"})
		return
	}
	id := r.URL.Query().Get("session_id")
	size := relay.Size{Cols: 80, Rows: 24}
	if raw := r.URL.Query().Get("cols"); raw != "" {
		size.Cols, _ = strconv.Atoi(raw)
	}
	if raw := r.URL.Query().Get("rows"); raw != "" {
		size.Rows, _ = strconv.Atoi(raw)
	}
	if !size.Valid() {
		relayError(w, &relay.Error{Code: "INVALID_SIZE", Message: "无效的终端尺寸"})
		return
	}
	if !v2 {
		if host != "local" || id != "" {
			http.Error(w, "webtmux.v2 required", 400)
			return
		}
		name := r.URL.Query().Get("session")
		if name == "" {
			http.Error(w, "session required", 400)
			return
		}
		sessions, err := b.List(r.Context())
		if err != nil {
			relayError(w, err)
			return
		}
		for _, session := range sessions {
			if session.Name == name {
				id = session.ID
				break
			}
		}
		if id == "" {
			relayError(w, &relay.Error{Code: "SESSION_NOT_FOUND", Message: "会话不存在"})
			return
		}
	}
	if !relay.ValidateSessionID(id) {
		relayError(w, &relay.Error{Code: "INVALID_SESSION", Message: "无效的会话 ID"})
		return
	}
	conn, err := s.upgrade.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(64 << 10)
	// Let the single close path classify the peer's intent before replying.
	conn.SetCloseHandler(func(code int, text string) error {
		return &websocket.CloseError{Code: code, Text: text}
	})
	ctx, cancel := context.WithDeadline(r.Context(), expires)
	state := &wsConnState{conn: conn, cancel: cancel, done: make(chan struct{})}
	key := sessionKey{host, id}
	s.wsConnMu.Lock()
	// Handshakes racing with logout must not resurrect a revoked login.
	if !s.session.Validate(r) {
		s.wsConnMu.Unlock()
		state.close(1008, "session expired")
		return
	}
	old := s.wsConns[key]
	if s.connections != nil {
		state.tracking = s.connections.begin(s.connectionHost(host), id)
	}
	s.wsConns[key] = state
	s.wsConnMu.Unlock()
	defer func() {
		state.close(1000, "terminal closed")
		s.wsConnMu.Lock()
		if s.wsConns[key] == state {
			delete(s.wsConns, key)
		}
		s.wsConnMu.Unlock()
		close(state.done)
	}()
	if old != nil {
		old.close(1000, "replaced by new connection")
		select {
		case <-old.done:
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
	stopClose := context.AfterFunc(ctx, func() { state.close(1008, "session expired or cancelled") })
	defer stopClose()
	if v2 {
		if err := state.event(map[string]string{"type": "connecting", "connection_id": state.tracking.event.ID}); err != nil {
			state.close(1011, "slow client or network error")
			return
		}
	}
	terminal, err := b.Attach(ctx, id, size)
	if err != nil {
		code, message := connectionError(err)
		state.tracking.finishClose("failed", code, message, 1011)
		if v2 {
			e := &relay.Error{Code: "TMUX_ATTACH_FAILED", Message: "无法连接会话", Retryable: true}
			var known *relay.Error
			if errors.As(err, &known) {
				e = known
			}
			state.event(map[string]any{"type": "error", "error": e})
		}
		state.close(1011, "cannot attach to session")
		return
	}
	state.terminalMu.Lock()
	state.terminal = terminal
	state.terminalMu.Unlock()
	if ctx.Err() != nil {
		terminal.Close()
		return
	}
	defer func() {
		terminal.Close()
		select {
		case <-terminal.Done():
		case <-time.After(2 * time.Second):
		}
	}()
	logger.Infof("ws attached: connection_id=%s host=%q session=%q", state.tracking.event.ID, host, id)
	conn.SetReadDeadline(time.Now().Add(wsPongWait))
	conn.SetPongHandler(func(string) error { return conn.SetReadDeadline(time.Now().Add(wsPongWait)) })
	var workers sync.WaitGroup
	workers.Add(2)
	defer func() { state.close(1000, "terminal closed"); workers.Wait() }()
	go func() {
		defer workers.Done()
		ticker := time.NewTicker(wsPingEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(wsWriteWait)); err != nil {
					state.close(1011, "ping failed")
					return
				}
			}
		}
	}()
	go func() {
		defer workers.Done()
		for {
			kind, data, err := conn.ReadMessage()
			if err != nil {
				code, reason := wsReadClose(err)
				state.close(code, reason)
				return
			}
			if ctx.Err() != nil {
				return
			}
			if kind == websocket.TextMessage {
				var resize struct {
					Type string `json:"type"`
					ID   int64  `json:"id"`
					Cols int    `json:"cols"`
					Rows int    `json:"rows"`
				}
				valid := json.Unmarshal(data, &resize) == nil
				if valid && v2 && resize.Type == "ping" {
					if state.event(map[string]any{"type": "pong", "id": resize.ID}) != nil {
						state.close(1011, "slow client or network error")
						return
					}
					continue
				}
				if valid && (!v2 || resize.Type == "resize") && (relay.Size{Cols: resize.Cols, Rows: resize.Rows}).Valid() {
					if terminal.Resize(resize.Cols, resize.Rows) != nil {
						state.close(1011, "resize failed")
						return
					}
					continue
				}
				if v2 {
					state.close(1008, "invalid control message")
					return
				}
			}
			if kind != websocket.BinaryMessage && kind != websocket.TextMessage {
				state.close(1008, "invalid terminal frame")
				return
			}
			n, err := terminal.Write(data)
			if state.tracking != nil {
				state.tracking.input.Add(int64(n))
			}
			if err != nil {
				state.close(1011, "terminal input failed")
				return
			}
		}
	}()
	ready := false
	buf := make([]byte, 4096)
	var total int64
	for {
		n, err := terminal.Read(buf)
		if n > 0 {
			if !ready {
				if v2 && state.event(map[string]string{"type": "ready", "connection_id": state.tracking.event.ID}) != nil {
					state.close(1011, "slow client or network error")
					return
				}
				ready = true
				state.tracking.ready()
				if s.activities != nil {
					s.activities.Log(ActivitySession, fmt.Sprintf("Connected to %s / %s", host, id), WithSession(id), WithHost(host), WithRemote(r.RemoteAddr))
				}
			}
			total += int64(n)
			if state.writeMessage(websocket.BinaryMessage, buf[:n]) != nil {
				state.close(1011, "slow client or network error")
				return
			}
			if state.tracking != nil {
				state.tracking.output.Add(int64(n))
			}
		}
		if err != nil {
			if remote, ok := terminal.(interface{ ExitError() error }); ok {
				select {
				case <-terminal.Done():
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
					state.close(1011, "remote terminal stopped")
					return
				}
				if exitErr := remote.ExitError(); exitErr != nil {
					code, message := connectionError(exitErr)
					state.tracking.finishClose("failed", code, message, 1011)
					if v2 {
						state.event(map[string]any{"type": "error", "error": exitErr})
					}
					state.close(1011, "remote terminal stopped")
				}
			}
			break
		}
	}
	logger.Infof("ws disconnect: host=%s session=%s output_bytes=%d", host, id, total)
}
