package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aerostone/webtmux/internal/config"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type sshBackend struct {
	host      config.SSHHost
	config    config.RelayConfig
	sshConfig *ssh.ClientConfig
	registry  *Registry
	resolver  *net.Resolver
}

type transport struct {
	client  *ssh.Client
	raw     net.Conn
	once    sync.Once
	release func()
	lease   context.Context
}

func (t *transport) close() { t.once.Do(func() { t.raw.Close(); t.client.Close(); t.release() }) }

func (b *sshBackend) connect(ctx context.Context) (*transport, error) {
	if err := ctx.Err(); err != nil {
		return nil, failure("SSH_CANCELLED", "SSH 操作已取消", true)
	}
	sshConfig := *b.sshConfig
	var lease context.Context
	if b.registry.Vault != nil {
		signer, epoch, err := b.registry.signer(b.host.CredentialID)
		if err != nil {
			return nil, err
		}
		lease = epoch
		sshConfig.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	}
	ctx, cancelLife := context.WithCancel(ctx)
	stopVault := func() bool { return true }
	if lease != nil {
		stopVault = context.AfterFunc(lease, cancelLife)
	}
	success := false
	defer func() {
		if !success {
			stopVault()
			cancelLife()
		}
	}()
	release, err := b.registry.acquire(b.host.ID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !success {
			release()
		}
	}()
	dialCtx, cancel := context.WithTimeout(ctx, time.Duration(b.config.ConnectTimeoutSec)*time.Second)
	defer cancel()
	addr, err := destination(dialCtx, b.host, b.resolver)
	if err != nil {
		return nil, err
	}
	raw, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, classifySSH(dialCtx, err)
	}
	stopLife := context.AfterFunc(ctx, func() { raw.Close() })
	defer func() {
		if !success {
			stopLife()
		}
	}()
	deadline, _ := dialCtx.Deadline()
	raw.SetDeadline(deadline)
	stop := context.AfterFunc(dialCtx, func() { raw.Close() })
	logical := net.JoinHostPort(b.host.Address, strconv.Itoa(b.host.Port))
	c, ch, reqs, err := ssh.NewClientConn(raw, logical, &sshConfig)
	stopped := stop()
	if err != nil || !stopped || dialCtx.Err() != nil {
		raw.Close()
		return nil, classifySSH(dialCtx, err)
	}
	raw.SetDeadline(time.Time{})
	success = true
	return &transport{client: ssh.NewClient(c, ch, reqs), raw: raw, lease: lease, release: func() { stopLife(); stopVault(); cancelLife(); release() }}, nil
}
func classifySSH(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return failure("SSH_TIMEOUT", "SSH 操作超时或已取消", true)
	}
	var ke *knownhosts.KeyError
	if errors.As(err, &ke) {
		if len(ke.Want) == 0 {
			return failure("SSH_HOST_KEY_UNKNOWN", "远端主机尚未加入可信记录", false)
		}
		return failure("SSH_HOST_KEY_CHANGED", "远端主机密钥与可信记录不符，请核实后更新", false)
	}
	if err != nil && strings.Contains(err.Error(), "unable to authenticate") {
		return failure("SSH_AUTH_FAILED", "远端 SSH 认证失败", false)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return failure("SSH_TIMEOUT", "远端 SSH 连接超时", true)
	}
	return failure("SSH_UNAVAILABLE", "远端 SSH 连接不可用", true)
}

func (b *sshBackend) run(ctx context.Context, args ...string) ([]byte, error) {
	t, err := b.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer t.close()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(b.config.CommandTimeoutSec)*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, t.close)
	defer stop()
	s, err := t.client.NewSession()
	if err != nil {
		return nil, classifySSH(ctx, err)
	}
	defer s.Close()
	out := &limitedBuffer{limit: 1 << 20}
	stderr := &limitedBuffer{limit: 16 << 10}
	s.Stdout = out
	s.Stderr = stderr
	err = s.Run(command(b.host, args...))
	if ctx.Err() != nil {
		return nil, classifySSH(ctx, ctx.Err())
	}
	if err != nil {
		return nil, failure("TMUX_UNAVAILABLE", "远端 tmux 操作失败，请确认已安装 tmux、socket 可用且会话存在", false)
	}
	return out.data, nil
}
func (b *sshBackend) List(ctx context.Context) ([]Session, error) {
	out, err := b.run(ctx, "list-sessions", "-F", sessionFormat)
	if err != nil {
		return nil, err
	}
	return parseSessions(string(out))
}
func (b *sshBackend) Create(ctx context.Context, name string) (Session, error) {
	if err := requireName(name); err != nil {
		return Session{}, err
	}
	out, err := b.run(ctx, "new-session", "-d", "-P", "-F", sessionFormat, "-s", name)
	if err != nil {
		return Session{}, err
	}
	rows, err := parseSessions(string(out))
	if err != nil {
		return Session{}, err
	}
	if len(rows) != 1 {
		return Session{}, failure("TMUX_PROTOCOL", "创建会话响应异常，请刷新列表确认", false)
	}
	return rows[0], nil
}
func (b *sshBackend) Kill(ctx context.Context, id string) error {
	if err := checkSession(ctx, b, id); err != nil {
		return err
	}
	_, err := b.run(ctx, "kill-session", "-t", id)
	return err
}
func (b *sshBackend) Options(ctx context.Context) (string, error) {
	out, err := b.run(ctx, "show-options", "-g", "-v", "mode-keys")
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(out))
	if v == "" {
		// 旧版 tmux(如 1.8)对从未显式设置的选项不输出内容(mode-keys 默认 vi)。
		return "vi", nil
	}
	if v != "vi" && v != "emacs" {
		return "", failure("TMUX_PROTOCOL", "远端 mode-keys 无效", false)
	}
	return v, nil
}

func (b *sshBackend) Attach(ctx context.Context, id string, size Size) (Terminal, error) {
	if !size.Valid() {
		return nil, failure("INVALID_SIZE", "无效的终端尺寸", false)
	}
	if err := checkSession(ctx, b, id); err != nil {
		return nil, err
	}
	t, err := b.connect(ctx)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			t.close()
		}
	}()
	setupCtx, cancel := context.WithTimeout(ctx, time.Duration(b.config.CommandTimeoutSec)*time.Second)
	defer cancel()
	stop := context.AfterFunc(setupCtx, t.close)
	defer stop()
	s, err := t.client.NewSession()
	if err != nil {
		return nil, classifySSH(setupCtx, err)
	}
	stdin, err := s.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := s.StdoutPipe()
	if err != nil {
		return nil, err
	}
	s.Stderr = io.Discard
	if err = s.RequestPty("xterm-256color", size.Rows, size.Cols, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		return nil, failure("SSH_PTY_FAILED", "远端拒绝终端 PTY 请求", false)
	}
	if err = s.Start(command(b.host, "attach-session", "-t", id)); err != nil {
		return nil, classifySSH(setupCtx, err)
	}
	if !stop() || setupCtx.Err() != nil {
		return nil, classifySSH(setupCtx, setupCtx.Err())
	}
	c := &sshTerminal{transport: t, session: s, input: stdin, output: stdout, done: make(chan struct{}), stop: make(chan struct{})}
	success = true
	go c.wait(ctx, b.config)
	return c, nil
}

type sshTerminal struct {
	transport *transport
	session   *ssh.Session
	input     io.WriteCloser
	output    io.Reader
	done      chan struct{}
	stop      chan struct{}
	closeOnce sync.Once
	exitMu    sync.Mutex
	exitErr   error
}

func (c *sshTerminal) Read(p []byte) (int, error)  { return c.output.Read(p) }
func (c *sshTerminal) Write(p []byte) (int, error) { return c.input.Write(p) }
func (c *sshTerminal) Resize(cols, rows int) error {
	if !(Size{cols, rows}).Valid() {
		return failure("INVALID_SIZE", "无效的终端尺寸", false)
	}
	return c.session.WindowChange(rows, cols)
}
func (c *sshTerminal) Done() <-chan struct{} { return c.done }
func (c *sshTerminal) Close() error {
	c.closeOnce.Do(func() { close(c.stop); c.transport.close() })
	return nil
}
func (c *sshTerminal) wait(ctx context.Context, cfg config.RelayConfig) {
	defer close(c.done)
	reaped := make(chan struct{})
	go func() {
		err := c.session.Wait()
		if err != nil {
			var exit *ssh.ExitError
			c.exitMu.Lock()
			if errors.As(err, &exit) {
				c.exitErr = failure("TMUX_UNAVAILABLE", "远端 tmux 已退出，请刷新会话列表", false)
			} else {
				c.exitErr = failure("SSH_UNAVAILABLE", "远端 SSH 连接中断", true)
			}
			c.exitMu.Unlock()
		}
		close(reaped)
	}()
	defer func() { c.Close(); <-reaped }()
	ticker := time.NewTicker(time.Duration(cfg.KeepaliveIntervalSec) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.stop:
			return
		case <-reaped:
			return
		case <-ticker.C:
			// Close the transport to unblock SendRequest on timeout. At most one
			// keepalive goroutine exists and is joined before starting another.
			response := make(chan error, 1)
			go func() {
				_, _, err := c.transport.client.SendRequest("keepalive@openssh.com", true, nil)
				response <- err
			}()
			timer := time.NewTimer(time.Duration(cfg.KeepaliveIntervalSec*cfg.KeepaliveFailures) * time.Second)
			select {
			case err := <-response:
				if !timer.Stop() {
					<-timer.C
				}
				if err != nil {
					return
				}
			case <-timer.C:
				c.Close()
				<-response
				return
			case <-ctx.Done():
				timer.Stop()
				c.Close()
				<-response
				return
			case <-c.stop:
				timer.Stop()
				c.Close()
				<-response
				return
			}
		}
	}
}

// ExitError is available after Done closes and distinguishes a clean tmux
// detach from loss of the SSH transport.
func (c *sshTerminal) ExitError() error {
	if c.transport.lease != nil && c.transport.lease.Err() != nil {
		return vaultLocked()
	}
	c.exitMu.Lock()
	defer c.exitMu.Unlock()
	return c.exitErr
}
