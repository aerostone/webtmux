package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRelayProtectsCredentialsAndAliases(t *testing.T) {
	root := t.TempDir()
	private := filepath.Join(root, "ssh", "key")
	os.Mkdir(filepath.Dir(private), 0700)
	os.WriteFile(private, []byte("secret"), 0600)
	s := &Server{cfg: relayLocalTestConfig(t), protectedPaths: []string{private}}
	s.cfg.FileRoots = []string{root}
	for _, path := range []string{private, filepath.Dir(private)} {
		if path == private {
			if _, err := s.validatePath(path); err == nil {
				t.Fatal("credential download allowed")
			}
		}
	}
	alias := filepath.Join(root, "alias")
	os.Symlink(private, alias)
	if _, err := s.validatePath(alias); err == nil {
		t.Fatal("symlink bypass allowed")
	}
	if !s.protectedPath(root, true) {
		t.Fatal("credential ancestor deletion allowed")
	}
	normal := filepath.Join(root, "normal")
	os.WriteFile(normal, []byte("ok"), 0600)
	if _, err := s.validatePath(normal); err != nil {
		t.Fatal(err)
	}
}
