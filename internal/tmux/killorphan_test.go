package tmux

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParentPID(t *testing.T) {
	ppid, err := parentPID(os.Getpid())
	if err != nil {
		t.Fatalf("parentPID(self): %v", err)
	}
	if ppid <= 0 {
		t.Fatalf("parentPID(self) = %d, want > 0", ppid)
	}
	if want := os.Getppid(); ppid != want {
		t.Errorf("parentPID(self) = %d, want %d", ppid, want)
	}
}

func TestParentPIDMissingProcess(t *testing.T) {
	// PID space on Linux is bounded well below this; the read must fail.
	if _, err := parentPID(1 << 22); err == nil {
		t.Error("parentPID of nonexistent pid should error")
	}
}

func TestProcessAlive(t *testing.T) {
	if !processAlive(os.Getpid()) {
		t.Error("our own process must be alive")
	}
	if processAlive(1 << 22) {
		t.Error("nonexistent pid must not be alive")
	}
}

func TestIsOrphanLive(t *testing.T) {
	// A child of this test process has a living parent -> not an orphan.
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
	}()

	if isOrphan(cmd.Process.Pid) {
		t.Errorf("child of live test process (pid=%d) wrongly treated as orphan", cmd.Process.Pid)
	}
}

func TestIsOrphanParentGone(t *testing.T) {
	// Spawn a shell that backgrounds `sleep` and exits immediately, so the
	// sleep is reparented to init (ppid <= 1) -> genuine orphan shape.
	// Redirect the child's stdout so the pipe closes with the shell and
	// .Output() returns immediately instead of blocking ~30s.
	out, err := exec.Command("sh", "-c", "sleep 30 >/dev/null 2>&1 & echo $!").Output()
	if err != nil {
		t.Fatalf("spawn reparented sleep: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatalf("parse pid: %v", err)
	}
	defer func() {
		if p, err := os.FindProcess(pid); err == nil {
			p.Kill()
		}
	}()

	// Give the shell time to exit and the child to be reparented.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ppid, err := parentPID(pid); err == nil && ppid <= 1 {
			if !isOrphan(pid) {
				t.Fatalf("reparented pid=%d (ppid=%d) must be an orphan", pid, ppid)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Skip("child was never reparented in this environment")
}

// spawnFakeAttach starts a long-lived process whose argv is literally
// "tmux attach-session -t <name>", so KillOrphan's command-line match applies
// while the process stays alive for the duration of the test. A real
// `tmux attach` against a missing session exits instantly, which would make
// these tests vacuous.
func spawnFakeAttach(t *testing.T, name string) *exec.Cmd {
	t.Helper()
	fake := "tmux attach-session -t " + name
	cmd := exec.Command("bash", "-c", `exec -a "$0" sleep 60`, fake)
	if err := cmd.Start(); err != nil {
		t.Fatalf("spawn fake attach: %v", err)
	}
	waitForCommandLine(t, cmd.Process.Pid, "attach-session")
	return cmd
}

// waitForCommandLine waits until /proc/<pid>/cmdline reflects the exec.
func waitForCommandLine(t *testing.T, pid int, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline"); err == nil {
			if strings.Contains(strings.ReplaceAll(string(data), "\x00", " "), want) {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("pid=%d cmdline never contained %q", pid, want)
}

// TestKillOrphanSparesLiveSibling is the regression test for the bug where
// KillOrphan killed every attach-session for a name, including a live sibling
// webtmux handler (dropping the user's connection) and a user's manual attach.
func TestKillOrphanSparesLiveSibling(t *testing.T) {
	live := spawnFakeAttach(t, "killorphan-live-test")
	defer func() {
		live.Process.Kill()
		live.Wait()
	}()

	NewManager("").KillOrphan("killorphan-live-test")

	// The sibling must still be running. (If it were killed it would be a
	// zombie until reaped, so wait briefly and re-check state.)
	time.Sleep(100 * time.Millisecond)
	if !processAlive(live.Process.Pid) {
		t.Fatalf("live attach pid=%d was killed by KillOrphan", live.Process.Pid)
	}
}

// TestKillOrphanKillsRealOrphan is the positive case: a genuine orphan (parent
// gone) matching the session name must still be cleaned up.
func TestKillOrphanKillsRealOrphan(t *testing.T) {
	// Background a fake attach from a shell that exits immediately, so the
	// process is reparented to init and looks exactly like a crash leftover.
	fake := "tmux attach-session -t killorphan-orphan-test"
	script := `bash -c 'exec -a "$0" sleep 60' "$0" >/dev/null 2>&1 & echo $!`
	cmd := exec.Command("bash", "-c", script, fake)
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("cannot spawn orphan attach: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Skipf("parse pid: %v", err)
	}
	waitForCommandLine(t, pid, "attach-session")

	waitReparented(t, pid)

	NewManager("").KillOrphan("killorphan-orphan-test")

	if waitDead(pid, 2*time.Second) {
		return
	}
	t.Fatalf("orphaned attach pid=%d was not killed", pid)
}

func waitReparented(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ppid, err := parentPID(pid); err == nil && ppid <= 1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Skipf("pid=%d never reparented; cannot exercise orphan path here", pid)
}

func waitDead(pid int, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if !processAlive(pid) {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return !processAlive(pid)
}

func TestHasExactSessionArg(t *testing.T) {
	cases := []struct {
		argv []string
		name string
		want bool
	}{
		{[]string{"attach-session", "-t", "dev"}, "dev", true},
		{[]string{"attach-session", "-t", "dev2"}, "dev", false},
		{[]string{"attach-session", "-t=dev"}, "dev", true},
		{[]string{"attach-session", "-tdev"}, "dev", true},
		{[]string{"attach-session", "-t", "dev", "-d"}, "dev", true},
		{[]string{"attach-session"}, "dev", false},
	}
	for _, c := range cases {
		if got := hasExactSessionArg(c.argv, c.name); got != c.want {
			t.Errorf("hasExactSessionArg(%v, %q) = %v, want %v", c.argv, c.name, got, c.want)
		}
	}
}

func TestHasExactTmuxTargetScopesSocket(t *testing.T) {
	cases := []struct {
		argv   []string
		socket string
		name   string
		want   bool
	}{
		{[]string{"attach-session", "-t", "$3"}, "", "$3", true},
		{[]string{"-L", "webtmux-a", "attach-session", "-t", "$3"}, "webtmux-a", "$3", true},
		{[]string{"-Lwebtmux-a", "attach-session", "-t", "$3"}, "webtmux-a", "$3", true},
		{[]string{"-L", "webtmux-b", "attach-session", "-t", "$3"}, "webtmux-a", "$3", false},
		{[]string{"attach-session", "-t", "$3"}, "webtmux-a", "$3", false},
		{[]string{"-S", "/tmp/tmux-1/default", "attach-session", "-t", "$3"}, "", "$3", false},
		{[]string{"-L", "webtmux-a", "attach-session", "-t", "$4"}, "webtmux-a", "$3", false},
	}
	for _, tc := range cases {
		if got := hasExactTmuxTarget(tc.argv, tc.socket, tc.name); got != tc.want {
			t.Errorf("hasExactTmuxTarget(%v, %q, %q) = %v, want %v", tc.argv, tc.socket, tc.name, got, tc.want)
		}
	}
}
