package relay

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerostone/webtmux/internal/tmux"
)

func TestLocalAttachCleansOrphanOnlyOnItsTmuxSocket(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux unavailable")
	}
	if _, err := exec.LookPath("pgrep"); err != nil {
		t.Skip("pgrep unavailable")
	}
	socket := fmt.Sprintf("relay-local-%d", time.Now().UnixNano())
	manager := tmux.NewManager(socket)
	if err := manager.CreateSession("work"); err != nil {
		t.Fatal(err)
	}
	defer manager.KillSession("work")
	backend := &localBackend{manager: manager}
	sessions, err := backend.List(context.Background())
	if err != nil || len(sessions) != 1 {
		t.Fatalf("list sessions: %+v %v", sessions, err)
	}

	foreign := spawnLocalOrphanAttach(t, "other-socket", sessions[0].ID)
	defer killLocalTestProcess(foreign)
	target := spawnLocalOrphanAttach(t, socket, sessions[0].ID)
	defer killLocalTestProcess(target)

	terminal, err := backend.Attach(context.Background(), sessions[0].ID, Size{Cols: 80, Rows: 24})
	if err != nil {
		t.Fatal(err)
	}
	terminal.Close()
	select {
	case <-terminal.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("local terminal did not close")
	}

	if !waitLocalTestProcessDead(target, time.Second) {
		t.Fatalf("orphan for socket %q was not cleaned up", socket)
	}
	if !localTestProcessAlive(foreign) {
		t.Fatal("attach on a different tmux socket was killed")
	}
}

func spawnLocalOrphanAttach(t *testing.T, socket, sessionID string) int {
	t.Helper()
	fake := fmt.Sprintf("tmux -L %s attach-session -t %s", socket, sessionID)
	script := `bash -c 'exec -a "$0" sleep 60' "$0" >/dev/null 2>&1 & echo $!`
	out, err := exec.Command("bash", "-c", script, fake).Output()
	if err != nil {
		t.Skipf("cannot spawn orphan attach: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatalf("parse orphan pid: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err == nil {
			if i := strings.LastIndex(string(data), ")"); i >= 0 {
				fields := strings.Fields(string(data)[i+1:])
				if len(fields) > 1 {
					ppid, parseErr := strconv.Atoi(fields[1])
					if parseErr == nil && ppid <= 1 {
						return pid
					}
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	killLocalTestProcess(pid)
	t.Skipf("orphan attach pid %d was not reparented", pid)
	return 0
}

func localTestProcessAlive(pid int) bool {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	i := strings.LastIndex(string(data), ")")
	if i < 0 {
		return false
	}
	fields := strings.Fields(string(data)[i+1:])
	return len(fields) > 0 && fields[0] != "Z" && fields[0] != "X"
}

func waitLocalTestProcessDead(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !localTestProcessAlive(pid) {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return !localTestProcessAlive(pid)
}

func killLocalTestProcess(pid int) {
	if proc, err := os.FindProcess(pid); err == nil {
		proc.Kill()
	}
}
