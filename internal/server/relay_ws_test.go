package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerostone/webtmux/internal/config"
	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestRemoteHostsWithSameSessionStayIndependent(t *testing.T) {
	_, user, _ := ed25519.GenerateKey(rand.Reader)
	userSigner, _ := ssh.NewSignerFromKey(user)
	_, host, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(host)
	sc := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if string(k.Marshal()) != string(userSigner.PublicKey().Marshal()) {
			return nil, io.EOF
		}
		return nil, nil
	}}
	sc.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var connections []net.Conn
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			connections = append(connections, raw)
			mu.Unlock()
			go func() {
				defer raw.Close()
				_, channels, requests, err := ssh.NewServerConn(raw, sc)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(requests)
				for request := range channels {
					ch, reqs, err := request.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for req := range reqs {
							switch req.Type {
							case "pty-req", "window-change":
								req.Reply(true, nil)
							case "exec":
								var payload struct{ Command string }
								ssh.Unmarshal(req.Payload, &payload)
								req.Reply(true, nil)
								if strings.Contains(payload.Command, "'list-sessions'") {
									io.WriteString(ch, "$0|0|1|work\n")
									ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
									return
								}
								io.WriteString(ch, "ready\r\n")
								io.Copy(ch, ch)
								return
							default:
								req.Reply(false, nil)
							}
						}
					}()
				}
			}()
		}
	}()
	defer func() {
		ln.Close()
		<-stopped
		mu.Lock()
		defer mu.Unlock()
		for _, c := range connections {
			c.Close()
		}
	}()
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	known := filepath.Join(dir, "known_hosts")
	block, _ := ssh.MarshalPrivateKey(user, "")
	os.WriteFile(key, pem.EncodeToMemory(block), 0600)
	os.WriteFile(known, []byte(knownhosts.Line([]string{ln.Addr().String()}, hostSigner.PublicKey())+"\n"), 0600)
	cfg := relayLocalTestConfig(t)
	cfg.TLSEnabled = true
	cfg.TLSCertFile = "fixture"
	cfg.TLSKeyFile = "fixture"
	cfg.Relay = config.RelayConfig{Enabled: true, AllowedOrigins: []string{"https://placeholder.invalid"}, KnownHostsFile: known, Credentials: []config.SSHCredential{{ID: "key", PrivateKeyFile: key}}}
	for _, id := range []string{"a", "b"} {
		cfg.Relay.Hosts = append(cfg.Relay.Hosts, config.SSHHost{ID: id, Address: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, User: "test", CredentialID: "key", AllowedIPs: []string{"127.0.0.1/32"}})
	}
	server, err := NewChecked(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(server.Handler)
	defer srv.Close()
	cfg.Relay.AllowedOrigins = []string{srv.URL}
	jar, _ := cookiejar.New(nil)
	client := srv.Client()
	client.Jar = jar
	req, _ := http.NewRequest("POST", srv.URL+"/api/login", strings.NewReader(`{"password":"test"}`))
	req.Header.Set("Origin", srv.URL)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("login: %d", resp.StatusCode)
	}
	dialer := websocket.Dialer{Jar: jar, TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig, Subprotocols: []string{"webtmux.v2"}, HandshakeTimeout: 2 * time.Second}
	connect := func(host string) *websocket.Conn {
		t.Helper()
		c, _, err := dialer.Dial("wss"+strings.TrimPrefix(srv.URL, "https")+"/ws?host="+host+"&session_id=%240", http.Header{"Origin": []string{srv.URL}})
		if err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			kind, _, err := c.ReadMessage()
			if err != nil {
				t.Fatal(err)
			}
			if kind == websocket.BinaryMessage {
				break
			}
		}
		return c
	}
	a := connect("a")
	defer a.Close()
	b := connect("b")
	defer b.Close()
	echo := func(c *websocket.Conn, marker string) {
		t.Helper()
		if err := c.WriteMessage(websocket.BinaryMessage, []byte(marker)); err != nil {
			t.Fatal(err)
		}
		for {
			kind, data, err := c.ReadMessage()
			if err != nil {
				t.Fatal(err)
			}
			if kind == websocket.BinaryMessage && strings.Contains(string(data), marker) {
				return
			}
		}
	}
	echo(a, "host-a-"+strconv.Itoa(1))
	echo(b, "host-b")
	replacement := connect("a")
	defer replacement.Close()
	for {
		_, _, err := a.ReadMessage()
		if err != nil {
			if !websocket.IsCloseError(err, 1000) {
				t.Fatalf("replacement close: %v", err)
			}
			break
		}
	}
	echo(b, "host-b-still-live")
	echo(replacement, "host-a-replaced")
	// A missing/foreign Origin cannot open even an authenticated terminal.
	for _, origin := range []string{"", "https://evil.invalid"} {
		bad, resp, err := dialer.Dial("wss"+strings.TrimPrefix(srv.URL, "https")+"/ws?host=b&session_id=%240", http.Header{"Origin": []string{origin}})
		if bad != nil {
			bad.Close()
		}
		if err == nil || resp == nil || resp.StatusCode != 403 {
			t.Fatalf("origin %q accepted", origin)
		}
	}
}
