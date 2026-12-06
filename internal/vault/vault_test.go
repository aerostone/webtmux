package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "credentials.age"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Lock)
	return s
}

func TestVaultRoundTripRotationAndBackup(t *testing.T) {
	s := newTestStore(t)
	master := []byte("test master password")
	next := []byte("next master password")
	if err := s.Initialize(master); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("key", []byte("ssh secret with newline\n")); err != nil {
		t.Fatal(err)
	}
	backup, err := s.Backup()
	if err != nil || bytes.Contains(backup, master) || bytes.Contains(backup, []byte("ssh secret")) {
		t.Fatal("plaintext or invalid backup", err)
	}
	if info, err := os.Stat(s.path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("vault permissions", err)
	}
	reopened, err := Open(s.path)
	if err != nil || !reopened.Status().Locked {
		t.Fatal("restart must be locked", err)
	}
	defer reopened.Lock()
	if err := reopened.Unlock(master); err != nil {
		t.Fatal(err)
	}
	secret, lease, err := reopened.Secret("key")
	if err != nil || string(secret) != "ssh secret with newline\n" {
		t.Fatal("secret round trip", err)
	}
	clear(secret)
	reopened.Lock()
	if lease.Err() == nil {
		t.Fatal("lock did not revoke lease")
	}
	if _, _, err := reopened.Secret("key"); !errors.Is(err, ErrLocked) {
		t.Fatal("locked secret exposed")
	}
	if err := s.ChangePassword([]byte("wrong"), next); !errors.Is(err, ErrPassword) {
		t.Fatal("wrong rotation accepted", err)
	}
	unchanged, _ := s.Backup()
	if !bytes.Equal(backup, unchanged) {
		t.Fatal("failed rotation changed ciphertext")
	}
	if err := s.ChangePassword(master, next); err != nil {
		t.Fatal(err)
	}
	s.Lock()
	if err := s.Unlock(master); !errors.Is(err, ErrPassword) {
		t.Fatal("old master accepted")
	}
	if err := s.Unlock(next); err != nil {
		t.Fatal(err)
	}
	// A backup is an ordinary age file, usable independently of the application.
	identity, _ := age.NewScryptIdentity(string(master))
	if _, err := age.Decrypt(bytes.NewReader(backup), identity); err != nil {
		t.Fatal("backup is not age-compatible", err)
	}
}

func TestVaultTamperingAndFailedWritePreserveState(t *testing.T) {
	s := newTestStore(t)
	master := []byte("test master password")
	if err := s.Initialize(master); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("key", []byte("original")); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("key", []byte("updated")); err != nil {
		t.Fatal(err)
	}
	updated, _, err := s.Secret("key")
	if err != nil || string(updated) != "updated" {
		t.Fatal("updated secret was erased", err)
	}
	clear(updated)
	if err := s.Set("key", []byte("original")); err != nil {
		t.Fatal(err)
	}
	backup, _ := s.Backup()
	if err := s.Initialize(master); !errors.Is(err, ErrExists) {
		t.Fatal("existing vault overwritten")
	}
	_, lease, _ := s.Secret("key")
	if err := os.Chmod(filepath.Dir(s.path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("key", []byte("replacement")); err == nil {
		t.Fatal("unsafe directory accepted")
	}
	os.Chmod(filepath.Dir(s.path), 0700)
	secret, _, _ := s.Secret("key")
	if string(secret) != "original" || lease.Err() != nil {
		t.Fatal("failed write mutated live credentials")
	}
	after, _ := s.Backup()
	if !bytes.Equal(backup, after) {
		t.Fatal("failed write changed ciphertext")
	}
	s.Lock()
	corrupt := bytes.Clone(backup)
	corrupt[len(corrupt)-1] ^= 1
	os.WriteFile(s.path, corrupt, 0600)
	if err := s.Unlock(master); !errors.Is(err, ErrPassword) || !s.Status().Locked {
		t.Fatal("tampered vault unlocked", err)
	}
	os.WriteFile(s.path, backup, 0600)
	if err := s.Unlock(master); err != nil {
		t.Fatal(err)
	}
	_, oldLease, _ := s.Secret("key")
	if err := s.Set("key", nil); err != nil {
		t.Fatal(err)
	}
	if oldLease.Err() == nil {
		t.Fatal("credential removal did not revoke lease")
	}
}

func TestVaultRejectsUnsafePathsAndWeakMaster(t *testing.T) {
	s := newTestStore(t)
	if err := s.Initialize([]byte("short")); !errors.Is(err, ErrPolicy) {
		t.Fatal("weak master accepted")
	}
	target := filepath.Join(t.TempDir(), "target")
	os.WriteFile(target, []byte("untouched"), 0600)
	if err := os.Symlink(target, s.path); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(s.path); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := s.Initialize([]byte("valid master password")); !errors.Is(err, ErrExists) {
		t.Fatal("symlink overwritten", err)
	}
	data, _ := os.ReadFile(target)
	if string(data) != "untouched" {
		t.Fatal("symlink target modified")
	}
}
