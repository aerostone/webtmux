package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerostone/webtmux/internal/config"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func newSSHFixture(t *testing.T, output string, passphrase ...string) (*Registry, config.Config, func()) {
	t.Helper()
	secret := ""
	if len(passphrase) > 0 {
		secret = passphrase[0]
	}
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	user, _ := ssh.NewSignerFromKey(private)
	_, hostPrivate, _ := ed25519.GenerateKey(rand.Reader)
	hostKey, _ := ssh.NewSignerFromKey(hostPrivate)
	serverConfig := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if string(key.Marshal()) != string(user.PublicKey().Marshal()) {
			return nil, io.EOF
		}
		return nil, nil
	}}
	serverConfig.AddHostKey(hostKey)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			go func() {
				defer conn.Close()
				_, channels, requests, err := ssh.NewServerConn(conn, serverConfig)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(requests)
				for ch := range channels {
					if ch.ChannelType() != "session" {
						ch.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					c, reqs, err := ch.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer c.Close()
						if output == "EXEC_TMUX" {
							serveTmuxChannel(c, reqs)
							return
						}
						for req := range reqs {
							switch req.Type {
							case "pty-req", "window-change":
								req.Reply(true, nil)
							case "exec":
								req.Reply(true, nil)
								if output == "BLOCK" {
									for range reqs {
									}
									return
								}
								io.WriteString(c, output)
								c.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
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
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key")
	var block *pem.Block
	if secret != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte(secret))
	} else {
		block, err = ssh.MarshalPrivateKey(private, "")
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	kh := filepath.Join(dir, "known_hosts")
	line := knownhosts.Line([]string{ln.Addr().String()}, hostKey.PublicKey()) + "\n"
	if err := os.WriteFile(kh, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	cfg := config.Config{MaxLoginAttempts: 5, LoginWindowSec: 300, LoginLockoutSec: 900, TrustedProxyCIDRs: []string{"127.0.0.1/32"}, Relay: config.RelayConfig{Enabled: true, AllowedOrigins: []string{"https://terminal.example.com"}, KnownHostsFile: kh, ConnectTimeoutSec: 1, CommandTimeoutSec: 1, Credentials: []config.SSHCredential{{ID: "key", PrivateKeyFile: keyPath}}, Hosts: []config.SSHHost{{ID: "remote", Address: "127.0.0.1", Port: port, User: "test", CredentialID: "key", AllowedIPs: []string{"127.0.0.1/32"}, TmuxBinary: "/usr/bin/tmux"}}}}
	if secret != "" {
		vaultDir := filepath.Join(dir, "vault")
		if err := os.Mkdir(vaultDir, 0700); err != nil {
			t.Fatal(err)
		}
		cfg.Relay.VaultFile = filepath.Join(vaultDir, "credentials.age")
	}
	if output == "EXEC_TMUX" {
		cfg.Relay.Hosts[0].TmuxBinary, _ = exec.LookPath("tmux")
		cfg.Relay.Hosts[0].TmuxSocket = "webtmux-ssh-test-" + strconv.FormatInt(time.Now().UnixNano(), 10)
		cfg.Relay.CommandTimeoutSec = 3
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	registry, err := NewRegistry(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	if secret != "" {
		if err := registry.Vault.Initialize([]byte("fixture master password")); err != nil {
			t.Fatal(err)
		}
		if err := registry.SetPassphrase("key", []byte(secret), false); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(registry.Vault.Lock)
	}
	cleanup := func() {
		ln.Close()
		<-done
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	}
	t.Cleanup(cleanup)
	return registry, cfg, cleanup
}

func TestSSHVerifiedList(t *testing.T) {
	r, _, _ := newSSHFixture(t, "$3|1|2|work\n")
	b, ok := r.Backend("remote")
	if !ok {
		t.Fatal("remote missing")
	}
	sessions, err := b.List(context.Background())
	if err != nil || len(sessions) != 1 || sessions[0].ID != "$3" {
		t.Fatalf("sessions=%+v err=%v", sessions, err)
	}
}
func TestSSHOptionsLegacyTmuxEmptyOutputFallsBackToVi(t *testing.T) {
	// 旧版 tmux（如 1.8）对从未显式设置的 mode-keys 输出空串且退出码 0。
	r, _, _ := newSSHFixture(t, "")
	b, ok := r.Backend("remote")
	if !ok {
		t.Fatal("remote missing")
	}
	mode, err := b.Options(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if mode != "vi" {
		t.Fatalf("mode=%q, want vi (tmux 默认值)", mode)
	}
}
func TestSSHOptionsRejectsUnknownModeKeys(t *testing.T) {
	r, _, _ := newSSHFixture(t, "nannkak\n")
	b, _ := r.Backend("remote")
	if _, err := b.Options(context.Background()); err == nil {
		t.Fatal("expected TMUX_PROTOCOL error for unknown mode-keys")
	}
}
func TestSSHChangedKeyIsRejected(t *testing.T) {
	_, cfg, _ := newSSHFixture(t, "")
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(private)
	h := cfg.Relay.Hosts[0]
	addr := net.JoinHostPort(h.Address, strconv.Itoa(h.Port))
	os.WriteFile(cfg.Relay.KnownHostsFile, []byte(knownhosts.Line([]string{addr}, s.PublicKey())+"\n"), 0600)
	r, err := NewRegistry(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := r.Backend("remote")
	_, err = b.List(context.Background())
	e, ok := err.(*Error)
	if !ok || e.Code != "SSH_HOST_KEY_CHANGED" {
		t.Fatalf("expected host key error, got %v", err)
	}
}
func TestSSHCommandCancellationAndCapacity(t *testing.T) {
	r, _, _ := newSSHFixture(t, "BLOCK")
	b, _ := r.Backend("remote")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := b.List(ctx)
	if err == nil || time.Since(started) > time.Second || time.Since(started) < 30*time.Millisecond {
		t.Fatalf("cancellation failed: %v", err)
	}
	// Repeated cancellation must release the connection budget.
	for i := 0; i < 6; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := b.List(ctx); err == nil || strings.Contains(err.Error(), "CAPACITY") {
			t.Fatalf("budget leaked: %v", err)
		}
	}
}

func TestSSHAttachResizeAndClose(t *testing.T) {
	r, _, _ := newSSHFixture(t, "$3|1|2|work\n")
	b, _ := r.Backend("remote")
	c, err := b.Attach(context.Background(), "$3", Size{120, 40})
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		t.Fatal("missing terminal output")
	}
	c.Close()
	c.Close()
	select {
	case <-c.Done():
	case <-time.After(time.Second):
		t.Fatal("terminal was not reaped")
	}
	r.mu.Lock()
	active := r.total
	r.mu.Unlock()
	if active != 0 {
		t.Fatalf("transport quota leaked: %d", active)
	}
}

func TestSSHUnknownKeyAndPrivateFileReject(t *testing.T) {
	_, cfg, _ := newSSHFixture(t, "")
	os.WriteFile(cfg.Relay.KnownHostsFile, nil, 0600)
	r, err := NewRegistry(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := r.Backend("remote")
	_, err = b.List(context.Background())
	e, ok := err.(*Error)
	if !ok || e.Code != "SSH_HOST_KEY_UNKNOWN" {
		t.Fatalf("unknown key accepted: %v", err)
	}
	os.Chmod(cfg.Relay.Credentials[0].PrivateKeyFile, 0644)
	if _, err := NewRegistry(&cfg); err == nil {
		t.Fatal("world-readable key accepted")
	}
}

func TestSSHHandshakeCancellation(t *testing.T) {
	_, cfg, _ := newSSHFixture(t, "")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	cfg.Relay.Hosts[0].Port = ln.Addr().(*net.TCPAddr).Port
	r, err := NewRegistry(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := r.Backend("remote")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err = b.List(ctx)
	if err == nil || time.Since(started) > time.Second {
		t.Fatalf("handshake not cancelled: %v", err)
	}
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(time.Second):
		t.Fatal("connection was not attempted")
	}
	r.mu.Lock()
	total := r.total
	r.mu.Unlock()
	if total != 0 {
		t.Fatalf("quota leaked: %d", total)
	}
}

func TestSSHEncryptedCredential(t *testing.T) {
	_, cfg, _ := newSSHFixture(t, "")
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte("test-only"))
	if err != nil {
		t.Fatal(err)
	}
	path := cfg.Relay.Credentials[0].PrivateKeyFile
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	vaultDir := t.TempDir()
	os.Chmod(vaultDir, 0700)
	cfg.Relay.VaultFile = filepath.Join(vaultDir, "vault.age")
	r, err := NewRegistry(&cfg)
	if err != nil {
		t.Fatalf("encrypted credential rejected: %v", err)
	}
	defer r.Vault.Lock()
	if err := r.Vault.Initialize([]byte("test master password")); err != nil {
		t.Fatal(err)
	}
	if err := r.SetPassphrase("key", []byte("test-only"), false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.signer("key"); err != nil {
		t.Fatal(err)
	}
	if err := r.SetPassphrase("key", []byte("wrong"), false); err == nil {
		t.Fatal("wrong private key passphrase accepted")
	}
	if err := r.SetPassphrase("missing", []byte("test-only"), false); err == nil {
		t.Fatal("arbitrary credential accepted")
	}
	r.Vault.Lock()
	if _, _, err := r.signer("key"); err == nil {
		t.Fatal("locked signer retained")
	}
}

func TestSSHEncryptedVaultCredentialConnectsAndLockBlocks(t *testing.T) {
	r, _, _ := newSSHFixture(t, "$3|1|2|work\n", "vault-only-secret")
	b, _ := r.Backend("remote")
	if rows, err := b.List(context.Background()); err != nil || len(rows) != 1 {
		t.Fatal("encrypted SSH credential did not connect", err)
	}
	r.Vault.Lock()
	if _, err := b.List(context.Background()); err == nil {
		t.Fatal("encrypted credential used while locked")
	}
	if err := r.Vault.Unlock([]byte("fixture master password")); err != nil {
		t.Fatal(err)
	}
	if rows, err := b.List(context.Background()); err != nil || len(rows) != 1 {
		t.Fatal("SSH did not reconnect after unlock", err)
	}
}
