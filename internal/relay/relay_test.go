package relay

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerostone/webtmux/internal/config"
)

func TestApprovedDestination(t *testing.T) {
	approved := []string{"10.0.0.2/32", "2001:db8::1/128"}
	for _, raw := range []string{"10.0.0.2", "::ffff:10.0.0.2", "2001:db8::1"} {
		if !approvedIP(netip.MustParseAddr(raw), approved) {
			t.Errorf("approved IP rejected: %s", raw)
		}
	}
	for _, raw := range []string{"127.0.0.1", "192.0.2.99", "10.0.0.3", "::1"} {
		if approvedIP(netip.MustParseAddr(raw), approved) {
			t.Errorf("unapproved IP accepted: %s", raw)
		}
	}
	h := config.SSHHost{Address: "127.0.0.1", Port: 22, AllowedIPs: approved}
	if _, err := destination(context.Background(), h, net.DefaultResolver); err == nil {
		t.Fatal("unapproved destination allowed")
	}
}

func TestRemoteCommandIsData(t *testing.T) {
	h := config.SSHHost{TmuxBinary: "/usr/bin/tmux", TmuxSocket: "dev' ; touch /tmp/not-executed"}
	cmd := command(h, "attach-session", "-t", "$3")
	if !strings.Contains(cmd, `'dev'"'"' ; touch /tmp/not-executed'`) || !strings.Contains(cmd, "'$3'") {
		t.Fatalf("unquoted parameters: %s", cmd)
	}
	if validSessionID("work;sh") || validSessionID("$1;sh") || !validSessionID("$123") {
		t.Fatal("bad session ID validation")
	}
	if validName("a;sh") || validName("a\nb") || !validName("my_work-1") {
		t.Fatal("bad session name validation")
	}
}

func TestSessionParsingPreservesName(t *testing.T) {
	sessions, err := parseSessions("$3|1|2|work|one\n$4|0|1|other\tname\n")
	if err != nil || len(sessions) != 2 || sessions[0].Name != "work|one" || sessions[1].Name != "other\tname" {
		t.Fatalf("sessions=%+v error=%v", sessions, err)
	}
	if _, err := parseSessions("garbage\n"); err == nil {
		t.Fatal("ambiguous output accepted")
	}
}

func TestCredentialPermissions(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "key")
	if err := os.WriteFile(p, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readProtected(p, true); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readProtected(p, true); err == nil {
		t.Fatal("world-readable private key accepted")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readProtected(link, false); err == nil {
		t.Fatal("symlink accepted")
	}
}
