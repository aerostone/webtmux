package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aerostone/webtmux/internal/tmux"
	"github.com/gorilla/websocket"
)

func TestWSReadCloseClassification(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		code   int
		reason string
	}{
		{"hidden", &websocket.CloseError{Code: 1000, Text: "hidden"}, 1000, "browser hidden"},
		{"release", &websocket.CloseError{Code: 1000, Text: "release"}, 1000, "client released"},
		{"render", &websocket.CloseError{Code: 4000, Text: "render backlog"}, 4000, "client render backlog"},
		{"probe", &websocket.CloseError{Code: 4000, Text: "probe timeout"}, 4000, "client probe timeout"},
		{"idle", &websocket.CloseError{Code: 4000, Text: "timeout"}, 4000, "client idle timeout"},
		{"untrusted text", &websocket.CloseError{Code: 1000, Text: "password\nterminal output"}, 1000, "client disconnected"},
		{"eof", &websocket.CloseError{Code: 1006}, 1011, "network lost"},
		{"raw error", errors.New("secret transport address"), 1011, "network lost"},
		{"timeout", &net.DNSError{IsTimeout: true}, 1011, "pong timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, reason := wsReadClose(tc.err)
			if code != tc.code || reason != tc.reason {
				t.Fatalf("got %d %q, want %d %q", code, reason, tc.code, tc.reason)
			}
		})
	}
}

func TestV2LocalTerminalAndReplacement(t *testing.T) {
	cfg := relayLocalTestConfig(t)
	cfg.TmuxSocket = fmt.Sprintf("relay-v2-%d", time.Now().UnixNano())
	manager := tmux.NewManager(cfg.TmuxSocket)
	if err := manager.CreateSession("work"); err != nil {
		t.Fatal(err)
	}
	defer manager.KillSession("work")
	srv := httptest.NewServer(New(cfg).Handler)
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	resp, err := client.Post(srv.URL+"/api/login", "application/json", strings.NewReader(`{"password":"test"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = client.Get(srv.URL + "/api/hosts/local/sessions")
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Sessions []struct {
			ID string `json:"id"`
		}
	}
	err = json.NewDecoder(resp.Body).Decode(&list)
	resp.Body.Close()
	if err != nil || len(list.Sessions) != 1 {
		t.Fatalf("sessions: %+v %v", list, err)
	}
	endpoint := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws?host=local&session_id=" + url.QueryEscape(list.Sessions[0].ID)
	dialer := websocket.Dialer{Jar: jar, HandshakeTimeout: time.Second, Subprotocols: []string{"webtmux.v2"}}
	first, _, err := dialer.Dial(endpoint, http.Header{"Origin": []string{srv.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if first.Subprotocol() != "webtmux.v2" {
		t.Fatal("v2 not negotiated")
	}
	first.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		kind, data, err := first.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if kind == websocket.BinaryMessage && len(data) > 0 {
			break
		}
	}
	readConnections := func() struct {
		Active []ConnectionEvent `json:"active"`
		Events []ConnectionEvent `json:"events"`
	} {
		t.Helper()
		res, err := client.Get(srv.URL + "/api/connections")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var result struct {
			Active []ConnectionEvent `json:"active"`
			Events []ConnectionEvent `json:"events"`
		}
		if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	logs := readConnections()
	if len(logs.Active) != 1 || logs.Active[0].Status != "connected" || logs.Active[0].HostID != "local" {
		t.Fatalf("ready connection missing from logs: %+v", logs)
	}
	if err := first.WriteJSON(map[string]any{"type": "ping", "id": 73}); err != nil {
		t.Fatal(err)
	}
	for {
		kind, data, err := first.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if kind == websocket.TextMessage {
			var event struct {
				Type string `json:"type"`
				ID   int    `json:"id"`
			}
			if json.Unmarshal(data, &event) == nil && event.Type == "pong" {
				if event.ID != 73 {
					t.Fatal("mismatched probe response", event)
				}
				break
			}
		}
	}
	second, _, err := dialer.Dial(endpoint, http.Header{"Origin": []string{srv.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	verifyBad, err := client.Post(srv.URL+"/api/auth/verify", "application/json", strings.NewReader(`{"password":"wrong"}`))
	if err != nil {
		t.Fatal(err)
	}
	verifyBad.Body.Close()
	if verifyBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad credential verification status=%d, want 401", verifyBad.StatusCode)
	}
	verify, err := client.Post(srv.URL+"/api/auth/verify", "application/json", strings.NewReader(`{"password":"test"}`))
	if err != nil {
		t.Fatal(err)
	}
	verify.Body.Close()
	if verify.StatusCode != http.StatusOK || len(verify.Cookies()) != 0 {
		t.Fatalf("credential verification status=%d cookies=%v", verify.StatusCode, verify.Cookies())
	}
	for {
		_, _, err := first.ReadMessage()
		if err != nil {
			if !websocket.IsCloseError(err, 1000) {
				t.Fatalf("unexpected replacement: %v", err)
			}
			break
		}
	}
	second.SetReadDeadline(time.Now().Add(3 * time.Second))
	second.WriteJSON(map[string]any{"type": "resize", "cols": 100, "rows": 30})
	second.WriteMessage(websocket.BinaryMessage, []byte("printf 'relay_marker_123\\n'\r"))
	var text strings.Builder
	for {
		kind, data, err := second.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if kind == websocket.BinaryMessage {
			text.Write(data)
		}
		if strings.Contains(text.String(), "relay_marker_123") {
			break
		}
	}
	logs = readConnections()
	replaced := false
	for _, event := range logs.Events {
		if event.Code == "REPLACED" {
			if event.CloseCode != 1000 {
				t.Fatalf("missing close code: %+v", event)
			}
			replaced = true
		}
	}
	if !replaced || len(logs.Active) != 1 {
		t.Fatalf("replacement logs wrong: %+v", logs)
	}
}

func TestV2AbruptDisconnectAndReconnect(t *testing.T) {
	cfg := relayLocalTestConfig(t)
	cfg.TmuxSocket = fmt.Sprintf("ws-recover-%d", time.Now().UnixNano())
	manager := tmux.NewManager(cfg.TmuxSocket)
	if err := manager.CreateSession("work"); err != nil {
		t.Fatal(err)
	}
	defer manager.KillSession("work")
	srv := httptest.NewServer(New(cfg).Handler)
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 3 * time.Second}
	resp, err := client.Post(srv.URL+"/api/login", "application/json", strings.NewReader(`{"password":"test"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	dialer := websocket.Dialer{Jar: jar, HandshakeTimeout: time.Second, Subprotocols: []string{"webtmux.v2"}}
	connect := func() (*websocket.Conn, string) {
		t.Helper()
		c, _, err := dialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/ws?host=local&session_id=%240", http.Header{"Origin": []string{srv.URL}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		id := ""
		for {
			kind, data, err := c.ReadMessage()
			if err != nil {
				t.Fatal(err)
			}
			if kind == websocket.TextMessage {
				var event map[string]string
				json.Unmarshal(data, &event)
				if event["type"] == "ready" {
					id = event["connection_id"]
				}
			}
			if kind == websocket.BinaryMessage && len(data) > 0 {
				if id == "" {
					t.Fatal("missing diagnostic connection ID")
				}
				return c, id
			}
		}
	}
	first, firstID := connect()
	first.UnderlyingConn().Close() // Drop TCP without a WS close handshake.
	second, secondID := connect()
	if firstID == secondID {
		t.Fatal("connection IDs reused")
	}
	if err := second.WriteMessage(websocket.BinaryMessage, []byte("printf 'recover_marker\\n'\r")); err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	for !strings.Contains(output.String(), "recover_marker") {
		kind, data, err := second.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if kind == websocket.BinaryMessage {
			output.Write(data)
		}
	}
	resp, err = client.Get(srv.URL + "/api/connections")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var logs struct {
		Active []ConnectionEvent `json:"active"`
		Events []ConnectionEvent `json:"events"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&logs); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range logs.Events {
		if event.ID == firstID && event.Code != "" {
			// An immediate reconnect may win the close race; both outcomes are
			// explicit and must leave exactly one usable attach.
			if event.Code != "WS_NETWORK_LOST" && event.Code != "REPLACED" {
				t.Fatalf("lost close cause: %+v", event)
			}
			if event.CloseCode == 0 || event.OutputBytes == 0 {
				t.Fatalf("missing close evidence: %+v", event)
			}
			found = true
		}
	}
	if !found || len(logs.Active) != 1 || logs.Active[0].ID != secondID {
		t.Fatalf("bad recovered connections: %+v", logs)
	}
	if err := second.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(1000, "hidden"), time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for {
		_, _, err := second.ReadMessage()
		if err != nil {
			if !websocket.IsCloseError(err, 1000) {
				t.Fatalf("hidden close handshake: %v", err)
			}
			break
		}
	}
	resp, err = client.Get(srv.URL + "/api/connections")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(&logs); err != nil {
		t.Fatal(err)
	}
	found = false
	for _, event := range logs.Events {
		if event.ID == secondID && event.Code == "CLIENT_HIDDEN" && event.CloseCode == 1000 {
			found = true
		}
	}
	if !found || len(logs.Active) != 0 {
		t.Fatalf("hidden intent lost: %+v", logs)
	}
}
