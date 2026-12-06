package tmux

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
)

// Command executes a bounded, argument-based tmux operation for the relay.
// It deliberately shares the local manager's socket and environment rules.
func (m *Manager) Command(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "tmux", m.tmuxArgs(args...)...)
	cmd.Env = m.tmuxEnv()
	out := &commandBuffer{}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("tmux command: %w", err)
	}
	return out.Bytes(), nil
}

type commandBuffer struct{ buffer bytes.Buffer }

func (b *commandBuffer) Bytes() []byte { return b.buffer.Bytes() }

func (b *commandBuffer) Write(p []byte) (int, error) {
	if len(p) > 1<<20-b.buffer.Len() {
		return 0, fmt.Errorf("tmux output too large")
	}
	return b.buffer.Write(p)
}
