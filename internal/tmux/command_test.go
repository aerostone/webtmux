package tmux

import (
	"io"
	"strings"
	"testing"
)

func TestCommandOutputLimitCannotBeBypassedByCopy(t *testing.T) {
	b := &commandBuffer{}
	n, err := io.Copy(b, strings.NewReader(strings.Repeat("x", (1<<20)+1)))
	if err == nil || n > 1<<20 || len(b.Bytes()) > 1<<20 {
		t.Fatal("command output limit bypassed")
	}
}
