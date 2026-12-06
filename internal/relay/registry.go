package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"time"

	"github.com/aerostone/webtmux/internal/config"
	"github.com/aerostone/webtmux/internal/tmux"
	"github.com/aerostone/webtmux/internal/vault"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type Registry struct {
	hosts          []Host
	backends       map[string]Backend
	mu             sync.Mutex
	total          int
	active         map[string]int
	max, perHost   int
	ProtectedPaths []string
	Vault          *vault.Store
	credentials    map[string]config.SSHCredential
}

func NewRegistry(c *config.Config) (*Registry, error) {
	r := &Registry{hosts: []Host{{"local", "本机", "local", []string{"tmux", "files", "system"}}}, backends: map[string]Backend{}, active: map[string]int{}}
	r.backends["local"] = &localBackend{tmux.NewManager(c.TmuxSocket)}
	if !c.Relay.Enabled {
		return r, nil
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	cfg := c.Relay
	r.max = cfg.MaxConnections
	r.perHost = cfg.MaxConnectionsPerHost
	if cfg.VaultFile != "" {
		var err error
		r.Vault, err = vault.Open(cfg.VaultFile)
		if err != nil {
			return nil, fmt.Errorf("relay vault: %w", err)
		}
		r.ProtectedPaths = append(r.ProtectedPaths, filepath.Dir(cfg.VaultFile))
	}
	before, err := readProtected(cfg.KnownHostsFile, false)
	if err != nil {
		return nil, fmt.Errorf("relay known_hosts: %w", err)
	}
	callback, err := knownhosts.New(cfg.KnownHostsFile)
	if err != nil {
		return nil, fmt.Errorf("relay known_hosts: %w", err)
	}
	after, err := readProtected(cfg.KnownHostsFile, false)
	if err != nil || !bytes.Equal(before, after) {
		return nil, fmt.Errorf("relay known_hosts changed during loading")
	}
	r.ProtectedPaths = append(r.ProtectedPaths, cfg.KnownHostsFile)
	signers := map[string]ssh.Signer{}
	r.credentials = map[string]config.SSHCredential{}
	for _, cred := range cfg.Credentials {
		data, err := readProtected(cred.PrivateKeyFile, true)
		if err != nil {
			return nil, fmt.Errorf("relay credential %s: %w", cred.ID, err)
		}
		signer, parseErr := ssh.ParsePrivateKey(data)
		clear(data)
		var encrypted *ssh.PassphraseMissingError
		if parseErr != nil && !(r.Vault != nil && errors.As(parseErr, &encrypted)) {
			return nil, fmt.Errorf("relay credential %s cannot be parsed; encrypted keys require relay.vault_file", cred.ID)
		}
		// Never cache a decrypted signer outside the Vault lifecycle.
		if r.Vault == nil {
			signers[cred.ID] = signer
		}
		r.credentials[cred.ID] = cred
		r.ProtectedPaths = append(r.ProtectedPaths, cred.PrivateKeyFile)
	}
	for _, h := range cfg.Hosts {
		r.hosts = append(r.hosts, Host{h.ID, h.Name, "ssh", []string{"tmux"}})
		sshConfig := &ssh.ClientConfig{User: h.User, HostKeyCallback: callback, Timeout: time.Duration(cfg.ConnectTimeoutSec) * time.Second}
		if r.Vault == nil {
			sshConfig.Auth = []ssh.AuthMethod{ssh.PublicKeys(signers[h.CredentialID])}
		}
		r.backends[h.ID] = &sshBackend{host: h, registry: r, config: cfg, sshConfig: sshConfig, resolver: net.DefaultResolver}
	}
	return r, nil
}

func vaultLocked() error {
	return failure("VAULT_LOCKED", "请先在 Vault 中解锁 SSH 凭据", false)
}

func (r *Registry) signer(id string) (ssh.Signer, context.Context, error) {
	pass, lease, err := r.Vault.Secret(id)
	if err != nil {
		return nil, nil, vaultLocked()
	}
	defer clear(pass)
	signer, err := r.parseCredential(id, pass)
	if lease.Err() != nil {
		return nil, nil, vaultLocked()
	}
	return signer, lease, err
}

func (r *Registry) parseCredential(id string, pass []byte) (ssh.Signer, error) {
	cred, ok := r.credentials[id]
	if !ok {
		return nil, failure("INVALID_CREDENTIAL", "未配置的 SSH 凭据", false)
	}
	data, err := readProtected(cred.PrivateKeyFile, true)
	if err != nil {
		return nil, failure("SSH_CREDENTIAL_INVALID", "SSH 私钥文件不可用，请检查权限", false)
	}
	defer clear(data)
	signer, err := ssh.ParsePrivateKey(data)
	if err == nil {
		if len(pass) != 0 {
			return nil, failure("INVALID_CREDENTIAL", "该 SSH 私钥未启用口令，无需保存私钥口令", false)
		}
		return signer, nil
	}
	if len(pass) == 0 {
		return nil, failure("VAULT_CREDENTIAL_MISSING", "请在 Vault 中设置该 SSH 凭据的口令", false)
	}
	signer, err = ssh.ParsePrivateKeyWithPassphrase(data, pass)
	if err != nil {
		return nil, failure("SSH_CREDENTIAL_INVALID", "SSH 私钥口令不正确或私钥格式无效", false)
	}
	return signer, nil
}

func (r *Registry) SetPassphrase(id string, pass []byte, remove bool) error {
	if r.Vault == nil {
		return failure("VAULT_DISABLED", "未配置 Vault", false)
	}
	if r.Vault.Status().Locked {
		return vaultLocked()
	}
	if _, ok := r.credentials[id]; !ok {
		return failure("INVALID_CREDENTIAL", "未配置的 SSH 凭据", false)
	}
	if !remove {
		if len(pass) == 0 || len(pass) > 4096 {
			return failure("INVALID_CREDENTIAL", "SSH 口令须为 1–4096 字节", false)
		}
		if _, err := r.parseCredential(id, pass); err != nil {
			return err
		}
	} else {
		pass = nil
	}
	return r.Vault.Set(id, pass)
}
func (r *Registry) Hosts() []Host {
	result := make([]Host, len(r.hosts))
	copy(result, r.hosts)
	return result
}
func (r *Registry) Backend(id string) (Backend, bool) { b, ok := r.backends[id]; return b, ok }
func (r *Registry) acquire(id string) (func(), error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.total >= r.max || r.active[id] >= r.perHost {
		return nil, failure("CAPACITY", "SSH 连接数已达上限，请稍后重试", true)
	}
	r.total++
	r.active[id]++
	var once sync.Once
	return func() { once.Do(func() { r.mu.Lock(); r.total--; r.active[id]--; r.mu.Unlock() }) }, nil
}
