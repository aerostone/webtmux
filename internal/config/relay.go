package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type RelayConfig struct {
	Enabled               bool            `json:"enabled" yaml:"enabled"`
	AllowedOrigins        []string        `json:"allowed_origins" yaml:"allowed_origins"`
	KnownHostsFile        string          `json:"-" yaml:"known_hosts_file"`
	VaultFile             string          `json:"-" yaml:"vault_file"`
	ConnectTimeoutSec     int             `json:"connect_timeout_sec" yaml:"connect_timeout_sec"`
	CommandTimeoutSec     int             `json:"command_timeout_sec" yaml:"command_timeout_sec"`
	KeepaliveIntervalSec  int             `json:"keepalive_interval_sec" yaml:"keepalive_interval_sec"`
	KeepaliveFailures     int             `json:"keepalive_failures" yaml:"keepalive_failures"`
	MaxConnections        int             `json:"max_connections" yaml:"max_connections"`
	MaxConnectionsPerHost int             `json:"max_connections_per_host" yaml:"max_connections_per_host"`
	Credentials           []SSHCredential `json:"-" yaml:"credentials"`
	Hosts                 []SSHHost       `json:"-" yaml:"hosts"`
}

type SSHCredential struct {
	ID             string `json:"id" yaml:"id"`
	PrivateKeyFile string `json:"-" yaml:"private_key_file"`
	PassphraseFile string `json:"-" yaml:"passphrase_file"`
}

type SSHHost struct {
	ID           string   `json:"id" yaml:"id"`
	Name         string   `json:"name" yaml:"name"`
	Address      string   `json:"-" yaml:"address"`
	Port         int      `json:"-" yaml:"port"`
	User         string   `json:"-" yaml:"user"`
	CredentialID string   `json:"-" yaml:"credential_id"`
	AllowedIPs   []string `json:"-" yaml:"allowed_ips"`
	TmuxBinary   string   `json:"-" yaml:"tmux_binary"`
	TmuxSocket   string   `json:"-" yaml:"tmux_socket"`
}

var relayID = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$`)

func (c *Config) validateRelay() error {
	r := &c.Relay
	if !r.Enabled {
		return nil
	}
	if c.AllowAllOrigins {
		return fmt.Errorf("relay cannot use allow_all_origins")
	}
	if !c.TLSEnabled && len(c.TrustedProxyCIDRs) == 0 {
		return fmt.Errorf("relay requires TLS or a trusted HTTPS reverse proxy")
	}
	if len(r.AllowedOrigins) == 0 {
		return fmt.Errorf("relay.allowed_origins is required")
	}
	for _, origin := range r.AllowedOrigins {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(u.Host, "*\\\t\r\n ") {
			return fmt.Errorf("relay origin must be an explicit HTTPS origin without a path")
		}
		if u.Port() != "" {
			if port, err := strconv.Atoi(u.Port()); err != nil || port < 1 || port > 65535 {
				return fmt.Errorf("invalid relay origin port")
			}
		}
	}
	for name, pair := range map[string]struct {
		p   *int
		def int
	}{
		"connect_timeout_sec": {&r.ConnectTimeoutSec, 10}, "command_timeout_sec": {&r.CommandTimeoutSec, 5},
		"keepalive_interval_sec": {&r.KeepaliveIntervalSec, 15}, "keepalive_failures": {&r.KeepaliveFailures, 3},
		"max_connections": {&r.MaxConnections, 16}, "max_connections_per_host": {&r.MaxConnectionsPerHost, 4},
	} {
		if *pair.p == 0 {
			*pair.p = pair.def
		}
		if *pair.p < 1 || *pair.p > 86400 {
			return fmt.Errorf("relay.%s must be between 1 and 86400", name)
		}
	}
	r.KnownHostsFile = expandHome(r.KnownHostsFile)
	if !filepath.IsAbs(r.KnownHostsFile) {
		return fmt.Errorf("relay.known_hosts_file must be absolute")
	}
	r.VaultFile = expandHome(r.VaultFile)
	if r.VaultFile != "" && (!filepath.IsAbs(r.VaultFile) || filepath.Clean(r.VaultFile) == string(filepath.Separator)) {
		return fmt.Errorf("relay.vault_file must be an absolute file path")
	}
	creds := map[string]bool{}
	for i := range r.Credentials {
		v := &r.Credentials[i]
		if !relayID.MatchString(v.ID) || creds[v.ID] {
			return fmt.Errorf("invalid or duplicate SSH credential ID")
		}
		creds[v.ID] = true
		v.PrivateKeyFile = expandHome(v.PrivateKeyFile)
		if v.PassphraseFile != "" {
			return fmt.Errorf("passphrase_file is no longer supported; configure relay.vault_file and enter the SSH passphrase in Vault")
		}
		if !filepath.IsAbs(v.PrivateKeyFile) {
			return fmt.Errorf("SSH credential files must be absolute")
		}
	}
	hosts := map[string]bool{}
	for i := range r.Hosts {
		h := &r.Hosts[i]
		if !relayID.MatchString(h.ID) || h.ID == "local" || hosts[h.ID] {
			return fmt.Errorf("invalid, reserved or duplicate SSH host ID")
		}
		hosts[h.ID] = true
		if h.Name == "" {
			h.Name = h.ID
		}
		if len(h.Name) > 256 || strings.ContainsAny(h.Name, "\r\n\x00") {
			return fmt.Errorf("invalid SSH host name")
		}
		if h.Address == "" || strings.ContainsAny(h.Address, "/\\@\x00\r\n\t ") {
			return fmt.Errorf("invalid SSH address")
		}
		if h.Port == 0 {
			h.Port = 22
		}
		if h.Port < 1 || h.Port > 65535 {
			return fmt.Errorf("invalid SSH port")
		}
		if h.User == "" || len(h.User) > 128 || strings.ContainsAny(h.User, "\x00\r\n") {
			return fmt.Errorf("invalid SSH user")
		}
		if !creds[h.CredentialID] {
			return fmt.Errorf("unknown SSH credential for host %s", h.ID)
		}
		if h.TmuxBinary == "" {
			h.TmuxBinary = "/usr/bin/tmux"
		}
		if !filepath.IsAbs(h.TmuxBinary) || strings.ContainsAny(h.TmuxBinary, "\x00\r\n") {
			return fmt.Errorf("tmux_binary must be an absolute executable path")
		}
		if len(h.TmuxSocket) > 128 || strings.ContainsAny(h.TmuxSocket, "/\x00\r\n") {
			return fmt.Errorf("invalid tmux socket name")
		}
		if len(h.AllowedIPs) == 0 {
			return fmt.Errorf("allowed_ips required for host %s", h.ID)
		}
		for _, raw := range h.AllowedIPs {
			if _, err := netip.ParsePrefix(raw); err != nil {
				return fmt.Errorf("invalid SSH allowed_ips CIDR")
			}
		}
	}
	return nil
}
