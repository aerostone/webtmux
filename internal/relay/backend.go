// Package relay routes tmux operations to configured local or SSH backends.
package relay

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

type Host struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	Capabilities []string `json:"capabilities"`
}

type Session struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Attached int    `json:"attached"`
	Windows  int    `json:"windows"`
}

type Size struct{ Cols, Rows int }

func (s Size) Valid() bool { return s.Cols >= 2 && s.Cols <= 1000 && s.Rows >= 1 && s.Rows <= 1000 }

type Terminal interface {
	io.ReadWriteCloser
	Resize(cols, rows int) error
	Done() <-chan struct{}
}

type Backend interface {
	List(context.Context) ([]Session, error)
	Create(context.Context, string) (Session, error)
	Kill(context.Context, string) error
	Attach(context.Context, string, Size) (Terminal, error)
	Options(context.Context) (string, error)
}

type Error struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
}

func (e *Error) Error() string                       { return e.Code + ": " + e.Message }
func failure(code, message string, retry bool) error { return &Error{code, message, retry} }

var sessionIDPattern = regexp.MustCompile(`^\$[0-9]+$`)
var namePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$`)

func validSessionID(s string) bool    { return len(s) <= 32 && sessionIDPattern.MatchString(s) }
func validName(s string) bool         { return namePattern.MatchString(s) }
func ValidateSessionID(s string) bool { return validSessionID(s) }

// Place the unrestricted display name last so embedded tabs and pipes are data.
const sessionFormat = "#{session_id}|#{session_attached}|#{session_windows}|#{session_name}"

func parseSessions(raw string) ([]Session, error) {
	result := make([]Session, 0)
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, "|", 4)
		if len(fields) != 4 || !validSessionID(fields[0]) || strings.ContainsAny(fields[3], "\x00\r") {
			return nil, failure("TMUX_PROTOCOL", "无法解析 tmux 会话列表", false)
		}
		a, e1 := strconv.Atoi(fields[1])
		w, e2 := strconv.Atoi(fields[2])
		if e1 != nil || e2 != nil || a < 0 || w < 0 {
			return nil, failure("TMUX_PROTOCOL", "无法解析 tmux 会话列表", false)
		}
		result = append(result, Session{fields[0], fields[3], a, w})
	}
	return result, nil
}

func requireID(id string) error {
	if !validSessionID(id) {
		return failure("INVALID_SESSION", "无效的会话 ID", false)
	}
	return nil
}
func requireName(name string) error {
	if !validName(name) {
		return failure("INVALID_NAME", "名称须为 1–64 位字母、数字、下划线或连字符，且不能以连字符开头", false)
	}
	return nil
}
func noSession() error {
	return failure("SESSION_NOT_FOUND", "目标会话已不存在，请刷新列表", false)
}
func checkSession(ctx context.Context, b Backend, id string) error {
	if err := requireID(id); err != nil {
		return err
	}
	sessions, err := b.List(ctx)
	if err != nil {
		return err
	}
	for _, s := range sessions {
		if s.ID == id {
			return nil
		}
	}
	return noSession()
}

// A capped writer fails the producer instead of retaining unbounded output.
type limitedBuffer struct {
	data  []byte
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-len(b.data) {
		return 0, fmt.Errorf("command output limit exceeded")
	}
	b.data = append(b.data, p...)
	return len(p), nil
}
