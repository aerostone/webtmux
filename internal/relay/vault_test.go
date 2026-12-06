package relay

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVaultLockClosesTransportAndAllowsReconnect(t *testing.T) {
	_, cfg, _ := newSSHFixture(t, "$3|0|1|work\n")
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	cfg.Relay.VaultFile = filepath.Join(dir, "vault.age")
	r, err := NewRegistry(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := r.Backend("remote")
	if _, err := b.List(context.Background()); err == nil {
		t.Fatal("SSH used while locked")
	}
	master := []byte("test master password")
	if err := r.Vault.Initialize(master); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Vault.Lock)
	transport, err := b.(*sshBackend).connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer transport.close()
	closed := make(chan struct{})
	go func() { transport.client.Wait(); close(closed) }()
	r.Vault.Lock()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("transport survived lock")
	}
	if _, err := b.List(context.Background()); err == nil {
		t.Fatal("cached signer survived lock")
	}
	if err := r.Vault.Unlock(master); err != nil {
		t.Fatal(err)
	}
	if sessions, err := b.List(context.Background()); err != nil || len(sessions) != 1 {
		t.Fatal("reconnect failed", err)
	}
}

func TestVaultLockCancelsCommandAndReleasesCapacity(t *testing.T) {
	_, cfg, _ := newSSHFixture(t, "BLOCK")
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	cfg.Relay.VaultFile = filepath.Join(dir, "vault.age")
	cfg.Relay.CommandTimeoutSec = 20
	r, err := NewRegistry(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Vault.Initialize([]byte("test master password")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Vault.Lock)
	b, _ := r.Backend("remote")
	result := make(chan error, 1)
	go func() { _, err := b.List(context.Background()); result <- err }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		r.mu.Lock()
		active := r.total
		r.mu.Unlock()
		if active > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("command did not begin")
		}
		time.Sleep(time.Millisecond)
	}
	r.Vault.Lock()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("blocked command succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("lock did not cancel command")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.total != 0 {
		t.Fatal("lock leaked transport capacity")
	}
}
