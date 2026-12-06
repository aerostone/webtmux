// Package vault stores SSH passphrases in an age scrypt-encrypted file.
// The master password exists only in process memory while unlocked.
package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"
	"sync"
	"unicode/utf8"

	"filippo.io/age"
)

var (
	ErrLocked   = errors.New("vault is locked")
	ErrExists   = errors.New("vault already exists")
	ErrMissing  = errors.New("vault has not been initialized")
	ErrPassword = errors.New("wrong master password or invalid vault")
	ErrPolicy   = errors.New("master password must have at least 12 characters and at most 1024 bytes")
	ErrInvalid  = errors.New("invalid vault credential")
)

const maxFile = 1 << 20
const workFactor = 18 // age's default; also bounds hostile input before scrypt allocation.

type document struct {
	Version int               `json:"version"`
	Secrets map[string][]byte `json:"secrets"`
}

type Status struct {
	Initialized   bool     `json:"initialized"`
	Locked        bool     `json:"locked"`
	CredentialIDs []string `json:"credential_ids"`
}

type Store struct {
	mu          sync.Mutex
	path        string
	initialized bool
	master      []byte
	secrets     map[string][]byte
	epoch       context.Context
	cancel      context.CancelFunc
}

// Open validates the dedicated directory and any existing file without unlocking.
// The directory must already exist and be owned by the service user with 0700.
func Open(path string) (*Store, error) {
	if err := checkDirectory(path); err != nil {
		return nil, err
	}
	s := &Store{path: path}
	b, err := readFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if !bytes.HasPrefix(b, []byte("age-encryption.org/v1\n")) {
			return nil, ErrPassword
		}
		s.initialized = true
	}
	return s, nil
}

func (s *Store) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{Initialized: s.initialized, Locked: s.master == nil, CredentialIDs: []string{}}
	for id := range s.secrets {
		st.CredentialIDs = append(st.CredentialIDs, id)
	}
	sort.Strings(st.CredentialIDs)
	return st
}

func passwordPolicy(password []byte) error {
	if !utf8.Valid(password) || utf8.RuneCount(password) < 12 || len(password) > 1024 {
		return ErrPolicy
	}
	return nil
}

func (s *Store) Initialize(password []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.initialized {
		return ErrExists
	}
	if err := passwordPolicy(password); err != nil {
		return err
	}
	secrets := map[string][]byte{}
	if err := s.save(password, secrets, true); err != nil {
		return err
	}
	s.initialized = true
	s.master = bytes.Clone(password)
	s.secrets = secrets
	s.newEpoch()
	return nil
}

// Unlock always verifies disk ciphertext; failures leave the previous state intact.
func (s *Store) Unlock(password []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initialized {
		return ErrMissing
	}
	secrets, err := s.decrypt(password)
	if err != nil {
		return err
	}
	s.lock()
	s.master = bytes.Clone(password)
	s.secrets = secrets
	s.newEpoch()
	return nil
}

func (s *Store) Lock() { s.mu.Lock(); defer s.mu.Unlock(); s.lock() }
func (s *Store) lock() {
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	clear(s.master)
	s.master = nil
	for _, secret := range s.secrets {
		clear(secret)
	}
	s.secrets = nil
}
func (s *Store) newEpoch() {
	if s.cancel != nil {
		s.cancel()
	}
	s.epoch, s.cancel = context.WithCancel(context.Background())
}

// Secret returns a caller-owned copy and a lease cancelled on lock or mutation.
// A missing entry is allowed for unencrypted keys; encrypted keys require an entry.
func (s *Store) Secret(id string) ([]byte, context.Context, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.master == nil {
		return nil, nil, ErrLocked
	}
	return bytes.Clone(s.secrets[id]), s.epoch, nil
}

func (s *Store) Set(id string, secret []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.master == nil {
		return ErrLocked
	}
	if id == "" || len(id) > 64 || len(secret) > 4096 || (len(s.secrets) >= 128 && s.secrets[id] == nil) {
		return ErrInvalid
	}
	updated := make(map[string][]byte, len(s.secrets)+1)
	for k, v := range s.secrets {
		updated[k] = bytes.Clone(v)
	}
	if secret == nil {
		delete(updated, id)
	} else {
		updated[id] = bytes.Clone(secret)
	}
	if err := s.save(s.master, updated, false); err != nil {
		for _, value := range updated {
			clear(value)
		}
		return err
	}
	for _, old := range s.secrets {
		clear(old)
	}
	s.secrets = updated
	s.newEpoch()
	return nil
}

func (s *Store) ChangePassword(current, next []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.master == nil {
		return ErrLocked
	}
	if err := passwordPolicy(next); err != nil {
		return err
	}
	verified, err := s.decrypt(current)
	if err != nil {
		return err
	}
	for _, v := range verified {
		clear(v)
	}
	if err := s.save(next, s.secrets, false); err != nil {
		return err
	}
	clear(s.master)
	s.master = bytes.Clone(next)
	return nil
}

// Backup returns ciphertext only, including while locked.
func (s *Store) Backup() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initialized {
		return nil, ErrMissing
	}
	return readFile(s.path)
}

func (s *Store) decrypt(password []byte) (map[string][]byte, error) {
	if len(password) == 0 || len(password) > 1024 {
		return nil, ErrPassword
	}
	ciphertext, err := readFile(s.path)
	if err != nil {
		return nil, err
	}
	identity, err := age.NewScryptIdentity(string(password))
	if err != nil {
		return nil, ErrPassword
	}
	identity.SetMaxWorkFactor(workFactor)
	r, err := age.Decrypt(bytes.NewReader(ciphertext), identity)
	if err != nil {
		return nil, ErrPassword
	}
	plain, err := io.ReadAll(io.LimitReader(r, maxFile+1))
	defer clear(plain)
	if err != nil || len(plain) > maxFile {
		return nil, ErrPassword
	}
	var doc document
	if json.Unmarshal(plain, &doc) != nil || doc.Version != 1 || doc.Secrets == nil || len(doc.Secrets) > 128 {
		return nil, ErrPassword
	}
	for id, v := range doc.Secrets {
		if len(id) == 0 || len(id) > 64 || len(v) > 4096 {
			for _, v := range doc.Secrets {
				clear(v)
			}
			return nil, ErrPassword
		}
	}
	return doc.Secrets, nil
}

func (s *Store) save(password []byte, secrets map[string][]byte, create bool) error {
	plain, err := json.Marshal(document{1, secrets})
	if err != nil {
		return err
	}
	defer clear(plain)
	recipient, err := age.NewScryptRecipient(string(password))
	if err != nil {
		return err
	}
	recipient.SetWorkFactor(workFactor)
	var ciphertext bytes.Buffer
	w, err := age.Encrypt(&ciphertext, recipient)
	if err != nil {
		return err
	}
	if _, err = w.Write(plain); err != nil {
		return err
	}
	if err = w.Close(); err != nil {
		return err
	}
	return atomicWrite(s.path, ciphertext.Bytes(), create)
}
