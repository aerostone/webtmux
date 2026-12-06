package relay

import (
	"context"
	"strings"

	"github.com/aerostone/webtmux/internal/tmux"
)

type localBackend struct{ manager *tmux.Manager }

func (b *localBackend) List(ctx context.Context) ([]Session, error) {
	out, err := b.manager.Command(ctx, "list-sessions", "-F", sessionFormat)
	if err != nil {
		return nil, failure("TMUX_UNAVAILABLE", "本机 tmux 不可用", true)
	}
	return parseSessions(string(out))
}
func (b *localBackend) Create(ctx context.Context, name string) (Session, error) {
	if err := requireName(name); err != nil {
		return Session{}, err
	}
	out, err := b.manager.Command(ctx, "new-session", "-d", "-P", "-F", sessionFormat, "-s", name)
	if err != nil {
		return Session{}, failure("TMUX_CREATE_FAILED", "无法创建会话，请刷新列表确认名称是否已存在", false)
	}
	list, err := parseSessions(string(out))
	if err != nil {
		return Session{}, err
	}
	if len(list) != 1 {
		return Session{}, failure("TMUX_PROTOCOL", "创建会话响应异常", false)
	}
	return list[0], nil
}
func (b *localBackend) Kill(ctx context.Context, id string) error {
	if err := checkSession(ctx, b, id); err != nil {
		return err
	}
	_, err := b.manager.Command(ctx, "kill-session", "-t", id)
	if err != nil {
		return noSession()
	}
	return nil
}
func (b *localBackend) Attach(ctx context.Context, id string, size Size) (Terminal, error) {
	if !size.Valid() {
		return nil, failure("INVALID_SIZE", "无效的终端尺寸", false)
	}
	if err := checkSession(ctx, b, id); err != nil {
		return nil, err
	}
	// A crashed webtmux process can leave its tmux client attached. Clean up
	// only orphaned clients for this exact session on this manager's socket.
	b.manager.KillOrphan(id)
	c, err := b.manager.AttachSession(id)
	if err != nil {
		return nil, failure("TMUX_ATTACH_FAILED", "无法连接本机会话", true)
	}
	if err := c.Resize(size.Cols, size.Rows); err != nil {
		c.Close()
		return nil, err
	}
	go func() {
		select {
		case <-ctx.Done():
			c.Close()
		case <-c.Done():
		}
	}()
	return c, nil
}
func (b *localBackend) Options(ctx context.Context) (string, error) {
	out, err := b.manager.Command(ctx, "show-options", "-g", "-v", "mode-keys")
	if err != nil {
		return "", failure("TMUX_UNAVAILABLE", "本机 tmux 不可用", true)
	}
	return strings.TrimSpace(string(out)), nil
}
