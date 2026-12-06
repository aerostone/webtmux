package relay

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/aerostone/webtmux/internal/config"
)

func approvedIP(ip netip.Addr, allowed []string) bool {
	ip = ip.Unmap()
	for _, raw := range allowed {
		p, err := netip.ParsePrefix(raw)
		if err == nil && p.Contains(ip) {
			return true
		}
	}
	return false
}
func destination(ctx context.Context, h config.SSHHost, resolver *net.Resolver) (string, error) {
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(h.Address); err == nil {
		ips = []netip.Addr{ip}
	} else {
		var err error
		ips, err = resolver.LookupNetIP(ctx, "ip", h.Address)
		if err != nil || len(ips) == 0 {
			return "", failure("SSH_DNS", "远端主机解析失败", true)
		}
	}
	for _, ip := range ips {
		if ip.Zone() != "" || !approvedIP(ip, h.AllowedIPs) {
			return "", failure("SSH_DESTINATION_DENIED", "远端地址不在批准的 IP 范围内", false)
		}
	}
	return net.JoinHostPort(ips[0].Unmap().String(), strconv.Itoa(h.Port)), nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'" }
func command(h config.SSHHost, args ...string) string {
	parts := []string{h.TmuxBinary}
	if h.TmuxSocket != "" {
		parts = append(parts, "-L", h.TmuxSocket)
	}
	parts = append(parts, args...)
	for i := range parts {
		parts[i] = shellQuote(parts[i])
	}
	return "unset TMUX TMUX_PANE; exec " + strings.Join(parts, " ")
}

// Protected configuration is read once, verified by inode, and never re-opened
// during a connection. Trusted root-owned sticky ancestors such as /tmp are OK.
func readProtected(path string, private bool) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("credential path must be absolute")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("protected file must be a regular file")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (int(st.Uid) != os.Geteuid() && (private || st.Uid != 0)) {
		return nil, fmt.Errorf("protected file must be owned by service user")
	}
	if (private && info.Mode().Perm()&0077 != 0) || info.Mode().Perm()&0022 != 0 {
		return nil, fmt.Errorf("unsafe protected file permissions")
	}
	if info.Size() > 1<<20 {
		return nil, fmt.Errorf("protected file too large")
	}
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		pi, e := os.Lstat(parent)
		if e != nil {
			return nil, e
		}
		ps, ok := pi.Sys().(*syscall.Stat_t)
		if !ok || !pi.IsDir() || (int(ps.Uid) != os.Geteuid() && ps.Uid != 0) {
			return nil, fmt.Errorf("untrusted protected file directory")
		}
		if pi.Mode().Perm()&0022 != 0 && !(pi.Mode()&os.ModeSticky != 0 && ps.Uid == 0) {
			return nil, fmt.Errorf("writable protected file directory")
		}
		if parent == filepath.Dir(parent) {
			break
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("protected file changed while opening")
	}
	b := &limitedBuffer{limit: 1 << 20}
	if _, err := io.Copy(b, f); err != nil {
		return nil, err
	}
	return b.data, nil
}
