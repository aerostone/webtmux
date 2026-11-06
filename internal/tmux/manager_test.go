package tmux

import (
	"os"
	"testing"
)

func TestListSessions(t *testing.T) {
	mgr := NewManager("")
	sessions, err := mgr.ListSessions()
	if err != nil {
		t.Skipf("tmux not available: %v", err)
	}
	if sessions == nil {
		sessions = []Session{}
	}
	t.Logf("found %d sessions", len(sessions))
}

func TestCreateAndKillSession(t *testing.T) {
	mgr := NewManager("")
	name := "webtmux-test-create-kill"

	err := mgr.CreateSession(name)
	if err != nil {
		t.Skipf("tmux not available: %v", err)
	}
	defer mgr.KillSession(name)

	sessions, err := mgr.ListSessions()
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}

	found := false
	for _, s := range sessions {
		if s.Name == name {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("session %q not found after create", name)
	}
}

func TestKillNonexistentSession(t *testing.T) {
	mgr := NewManager("")
	err := mgr.KillSession("webtmux-does-not-exist-xyz")
	if err == nil {
		t.Error("expected error killing nonexistent session")
	}
}

func TestGetGlobalOption(t *testing.T) {
	mgr := NewManager("")

	// Whitelist: only mode-keys is allowed.
	if _, err := mgr.GetGlobalOption("history-limit"); err == nil {
		t.Error("expected error for option not in allowlist")
	}

	// Happy path against a live tmux server (default is emacs).
	v, err := mgr.GetGlobalOption("mode-keys")
	if err != nil {
		t.Skipf("tmux not available: %v", err)
	}
	if v != "vi" && v != "emacs" {
		t.Errorf("mode-keys = %q, want vi or emacs", v)
	}
}

// TestGetGlobalOptionIgnoresTMUXEnv guards against stale $TMUX leaking into
// tmux client subprocesses. If webtmux runs inside a tmux session, $TMUX
// points at that server; without stripping it, clients would hit the wrong
// server (tmux 3.0x falls back to the $TMUX server on session lookups).
func TestGetGlobalOptionIgnoresTMUXEnv(t *testing.T) {
	mgr := NewManager("")

	bogus := "/nonexistent/webtmux-test-sock,99999999,0"
	old, had := os.LookupEnv("TMUX")
	os.Setenv("TMUX", bogus)
	defer func() {
		if had {
			os.Setenv("TMUX", old)
		} else {
			os.Unsetenv("TMUX")
		}
	}()

	v, err := mgr.GetGlobalOption("mode-keys")
	if err != nil {
		t.Skipf("tmux not available: %v", err)
	}
	if v != "vi" && v != "emacs" {
		t.Errorf("mode-keys = %q, want vi or emacs (stale $TMUX must be ignored)", v)
	}
}

func TestAttachSession(t *testing.T) {
	mgr := NewManager("")
	name := "webtmux-test-attach"

	if err := mgr.CreateSession(name); err != nil {
		t.Skipf("tmux not available: %v", err)
	}
	defer mgr.KillSession(name)

	conn, err := mgr.AttachSession(name)
	if err != nil {
		t.Fatalf("attach failed: %v", err)
	}
	defer conn.Close()

	t.Logf("attached to session %q", name)
}
