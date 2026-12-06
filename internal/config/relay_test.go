package config

import (
	"strings"
	"testing"
)

func validRelayConfig() Config {
	return Config{MaxLoginAttempts: 5, LoginWindowSec: 300, LoginLockoutSec: 900, TrustedProxyCIDRs: []string{"127.0.0.1/32"}, Relay: RelayConfig{
		Enabled: true, AllowedOrigins: []string{"https://terminal.example.com"}, KnownHostsFile: "/etc/webtmux/known_hosts",
		Credentials: []SSHCredential{{ID: "dev-key", PrivateKeyFile: "/etc/webtmux/dev_key"}},
		Hosts:       []SSHHost{{ID: "dev", Name: "开发机", Address: "10.0.0.2", Port: 22, User: "alice", CredentialID: "dev-key", AllowedIPs: []string{"10.0.0.2/32"}, TmuxBinary: "/usr/bin/tmux"}},
	}}
}

func TestRelayValidation(t *testing.T) {
	c := validRelayConfig()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Relay.ConnectTimeoutSec != 10 || c.Relay.MaxConnections != 16 {
		t.Fatalf("missing defaults: %+v", c.Relay)
	}
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"untrusted browser origins", func(c *Config) { c.Relay.AllowedOrigins = []string{"https://*.example.com"} }},
		{"plaintext browser", func(c *Config) { c.Relay.AllowedOrigins = []string{"http://terminal.example.com"} }},
		{"allow all origins", func(c *Config) { c.AllowAllOrigins = true }},
		{"missing trusted transport", func(c *Config) { c.TrustedProxyCIDRs = nil }},
		{"reserved ID", func(c *Config) { c.Relay.Hosts[0].ID = "local" }},
		{"unknown credential", func(c *Config) { c.Relay.Hosts[0].CredentialID = "missing" }},
		{"arbitrary command", func(c *Config) { c.Relay.Hosts[0].TmuxBinary = "tmux; sh" }},
		{"missing IP approval", func(c *Config) { c.Relay.Hosts[0].AllowedIPs = nil }},
		{"invalid port", func(c *Config) { c.Relay.Hosts[0].Port = -1 }},
		{"invalid duration", func(c *Config) { c.Relay.ConnectTimeoutSec = -1 }},
		{"plaintext passphrase file", func(c *Config) { c.Relay.Credentials[0].PassphraseFile = "/tmp/passphrase" }},
		{"relative vault", func(c *Config) { c.Relay.VaultFile = "vault.age" }},
		{"duplicate host", func(c *Config) { c.Relay.Hosts = append(c.Relay.Hosts, c.Relay.Hosts[0]) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validRelayConfig()
			tc.mutate(&c)
			if c.Validate() == nil {
				t.Fatal("expected relay configuration rejection")
			}
		})
	}
}

func TestRelayDisabledRemainsCompatible(t *testing.T) {
	c := Config{MaxLoginAttempts: 5, LoginWindowSec: 300, LoginLockoutSec: 900}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRelayRejectsInvalidOriginShape(t *testing.T) {
	for _, origin := range []string{"https://example.com/path", "https://u:p@example.com", "https://example.com?x=1", "null"} {
		c := validRelayConfig()
		c.Relay.AllowedOrigins = []string{origin}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "origin") {
			t.Errorf("origin %q accepted or unexpected error: %v", origin, err)
		}
	}
}
