package server

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerostone/webtmux/internal/logger"
	"github.com/aerostone/webtmux/internal/relay"
)

const connectionEventLimit = 200

// ConnectionEvent contains connection metadata only. Never add raw errors,
// transport addresses, terminal bytes, or credential fields to this contract.
type ConnectionEvent struct {
	ID          string    `json:"id"`
	HostID      string    `json:"host_id"`
	HostName    string    `json:"host_name"`
	HostType    string    `json:"host_type"`
	SessionID   string    `json:"session_id,omitempty"`
	Operation   string    `json:"operation"`
	Status      string    `json:"status"`
	Code        string    `json:"code,omitempty"`
	Message     string    `json:"message"`
	Timestamp   time.Time `json:"timestamp"`
	StartedAt   time.Time `json:"started_at"`
	DurationMS  int64     `json:"duration_ms"`
	ReadyMS     int64     `json:"ready_ms,omitempty"`
	CloseCode   int       `json:"close_code,omitempty"`
	InputBytes  int64     `json:"input_bytes"`
	OutputBytes int64     `json:"output_bytes"`
	Count       int       `json:"count"`
}

type ConnectionLog struct {
	mu     sync.Mutex
	next   uint64
	events []ConnectionEvent
	active map[string]*connectionTracker
}

type connectionTracker struct {
	log    *ConnectionLog
	event  ConnectionEvent // protected by log.mu
	input  atomic.Int64
	output atomic.Int64
}

func newConnectionLog() *ConnectionLog {
	return &ConnectionLog{active: map[string]*connectionTracker{}}
}

func (l *ConnectionLog) append(event ConnectionEvent) {
	if len(l.events) == connectionEventLimit {
		copy(l.events, l.events[1:])
		l.events[len(l.events)-1] = event
	} else {
		l.events = append(l.events, event)
	}
}

func (l *ConnectionLog) begin(host relay.Host, session string) *connectionTracker {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.next++
	now := time.Now()
	t := &connectionTracker{log: l, event: ConnectionEvent{ID: strconv.FormatUint(l.next, 10), HostID: host.ID, HostName: host.Name, HostType: host.Type, SessionID: session, Operation: "terminal", Status: "connecting", Message: "正在建立终端连接", Timestamp: now, StartedAt: now, Count: 1}}
	l.active[t.event.ID] = t
	l.append(t.event)
	return t
}

func (t *connectionTracker) ready() {
	if t == nil {
		return
	}
	l := t.log
	l.mu.Lock()
	if l.active[t.event.ID] != t {
		l.mu.Unlock()
		return
	}
	t.event.Status = "connected"
	t.event.Message = "终端已就绪"
	t.event.Timestamp = time.Now()
	t.event.ReadyMS = t.event.Timestamp.Sub(t.event.StartedAt).Milliseconds()
	l.append(t.snapshot(t.event.Timestamp))
	event := t.event
	l.mu.Unlock()
	logger.Infof("ws ready: connection_id=%s host=%q session=%q ready_ms=%d", event.ID, event.HostID, event.SessionID, event.ReadyMS)
}

func (t *connectionTracker) snapshot(now time.Time) ConnectionEvent {
	e := t.event
	e.DurationMS = now.Sub(e.StartedAt).Milliseconds()
	e.InputBytes = t.input.Load()
	e.OutputBytes = t.output.Load()
	return e
}

func (t *connectionTracker) finish(status, code, message string) {
	t.finishClose(status, code, message, 0)
}

func (t *connectionTracker) finishClose(status, code, message string, closeCode int) {
	if t == nil {
		return
	}
	l := t.log
	l.mu.Lock()
	if l.active[t.event.ID] != t {
		l.mu.Unlock()
		return
	}
	delete(l.active, t.event.ID)
	t.event.Status = status
	t.event.Code = code
	t.event.Message = message
	t.event.CloseCode = closeCode
	t.event.Timestamp = time.Now()
	event := t.snapshot(t.event.Timestamp)
	l.append(event)
	l.mu.Unlock()
	if event.Operation == "terminal" {
		logger.Infof("ws closed: connection_id=%s host=%q session=%q status=%s reason=%s close_code=%d duration_ms=%d ready_ms=%d input_bytes=%d output_bytes=%d",
			event.ID, event.HostID, event.SessionID, status, code, closeCode, event.DurationMS, event.ReadyMS, event.InputBytes, event.OutputBytes)
	}
}

func (s *Server) connectionHost(id string) relay.Host {
	for _, host := range s.hosts.Hosts() {
		if host.ID == id {
			return host
		}
	}
	return relay.Host{ID: id, Name: id, Type: "ssh"}
}

// Messages come from application-owned error mappings, never error.Error().
func connectionError(err error) (string, string) {
	var e *relay.Error
	if errors.As(err, &e) {
		messages := map[string]string{
			"SSH_TIMEOUT": "SSH 连接超时或已取消", "SSH_CANCELLED": "SSH 操作已取消", "SSH_UNAVAILABLE": "远端 SSH 不可达或连接中断",
			"SSH_DNS": "远端主机解析失败", "SSH_AUTH_FAILED": "远端 SSH 认证失败", "SSH_HOST_KEY_UNKNOWN": "远端主机密钥尚未受信任",
			"SSH_HOST_KEY_CHANGED": "远端主机密钥与可信记录不符", "SSH_DESTINATION_DENIED": "远端地址不在批准范围内", "SSH_CREDENTIAL_INVALID": "SSH 私钥或口令不可用",
			"SSH_PTY_FAILED": "远端拒绝终端请求", "VAULT_LOCKED": "Vault 已锁定，请重新解锁", "VAULT_CREDENTIAL_MISSING": "Vault 中尚未保存所需口令",
			"TMUX_UNAVAILABLE": "tmux 不可用或已退出", "TMUX_PROTOCOL": "tmux 响应无效", "TMUX_ATTACH_FAILED": "无法连接 tmux 会话",
			"TMUX_CREATE_FAILED": "创建 tmux 会话失败", "SESSION_NOT_FOUND": "目标会话已不存在", "CAPACITY": "SSH 连接数已达上限",
			"INVALID_SESSION": "无效的会话 ID", "INVALID_NAME": "无效的会话名称",
		}
		if message, ok := messages[e.Code]; ok {
			return e.Code, message
		}
	}
	return "CONNECTION_FAILED", "连接操作失败，请检查配置和网络"
}

func (s *Server) recordConnectionFailure(host, session, operation string, err error) {
	if s.connections == nil {
		return
	}
	code, message := connectionError(err)
	h := s.connectionHost(host)
	now := time.Now()
	l := s.connections
	l.mu.Lock()
	defer l.mu.Unlock()
	// Merge repeated background polling errors within 30 seconds.
	for i := len(l.events) - 1; i >= 0; i-- {
		e := &l.events[i]
		if now.Sub(e.Timestamp) > 30*time.Second {
			continue
		}
		if e.Status == "failed" && e.HostID == host && e.Operation == operation && e.Code == code && e.SessionID == session {
			e.Count++
			e.Timestamp = now
			return
		}
	}
	l.next++
	l.append(ConnectionEvent{ID: strconv.FormatUint(l.next, 10), HostID: h.ID, HostName: h.Name, HostType: h.Type, SessionID: session, Operation: operation, Status: "failed", Code: code, Message: message, Timestamp: now, StartedAt: now, Count: 1})
}

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	host := r.URL.Query().Get("host")
	if host != "" {
		if _, ok := s.hosts.Backend(host); !ok {
			relayError(w, &relay.Error{Code: "HOST_NOT_FOUND", Message: "未配置的主机"})
			return
		}
	}
	active, events := []ConnectionEvent{}, []ConnectionEvent{}
	l := s.connections
	now := time.Now()
	if l != nil {
		l.mu.Lock()
		for _, t := range l.active {
			if host == "" || t.event.HostID == host {
				active = append(active, t.snapshot(now))
			}
		}
		for i := len(l.events) - 1; i >= 0; i-- {
			if host == "" || l.events[i].HostID == host {
				events = append(events, l.events[i])
			}
		}
		l.mu.Unlock()
	}
	sort.Slice(active, func(i, j int) bool { return active[i].StartedAt.After(active[j].StartedAt) })
	sort.SliceStable(events, func(i, j int) bool { return events[i].Timestamp.After(events[j].Timestamp) })
	writeJSON(w, 200, map[string]any{"active": active, "events": events, "limit": connectionEventLimit, "server_time": now})
}
