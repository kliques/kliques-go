// Package store provides an encrypted, atomic file implementation of client.ProtectedStore.
package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
	"golang.org/x/crypto/pbkdf2"
)

const iterations = 600000

type diskFile struct {
	Version    int    `json:"version"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// EncryptedFile is serialized in-process and writes replacement files atomically.
type EncryptedFile struct {
	path       string
	passphrase []byte
	gate       chan struct{}
	fileLock   *flock.Flock
	hooks      storeHooks
}

type storeHooks struct {
	chmodCommitted func(string, os.FileMode) error
	syncDirectory  func(string) error
	random         func(int) ([]byte, error)
}

func defaultStoreHooks() storeHooks {
	return storeHooks{chmodCommitted: os.Chmod, random: random, syncDirectory: func(path string) error {
		directory, err := os.Open(path)
		if err != nil {
			return err
		}
		defer directory.Close()
		return directory.Sync()
	}}
}

func NewEncryptedFile(path, passphrase string) (*EncryptedFile, error) {
	if len([]byte(passphrase)) < 32 {
		return nil, errors.New("the protected-store passphrase must contain at least 32 bytes")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	clean := filepath.Clean(absolute)
	gate := make(chan struct{}, 1)
	gate <- struct{}{}
	return &EncryptedFile{path: clean, passphrase: append([]byte(nil), passphrase...), gate: gate, fileLock: flock.New(clean + ".lock"), hooks: defaultStoreHooks()}, nil
}
func (s *EncryptedFile) Get(ctx context.Context, key string) (string, bool, error) {
	if err := validate(key); err != nil {
		return "", false, err
	}
	unlock, err := s.lock(ctx)
	if err != nil {
		return "", false, err
	}
	defer unlock()
	values, err := s.read()
	if err != nil {
		return "", false, err
	}
	value, found := values[key]
	return value, found, nil
}
func (s *EncryptedFile) Set(ctx context.Context, key, value string) error {
	if err := validate(key); err != nil {
		return err
	}
	unlock, err := s.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	values, err := s.read()
	if err != nil {
		return err
	}
	values[key] = value
	_, err = s.write(values, s.passphrase)
	return err
}
func (s *EncryptedFile) CompareAndSet(ctx context.Context, key string, expected *string, value string) (bool, error) {
	if err := validate(key); err != nil {
		return false, err
	}
	unlock, err := s.lock(ctx)
	if err != nil {
		return false, err
	}
	defer unlock()
	values, err := s.read()
	if err != nil {
		return false, err
	}
	current, found := values[key]
	if expected == nil {
		if found {
			return false, nil
		}
	} else if !found || current != *expected {
		return false, nil
	}
	values[key] = value
	committed, err := s.write(values, s.passphrase)
	return committed, err
}

func (s *EncryptedFile) Delete(ctx context.Context, key string) error {
	if err := validate(key); err != nil {
		return err
	}
	unlock, err := s.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	values, err := s.read()
	if err != nil {
		return err
	}
	if _, ok := values[key]; !ok {
		return nil
	}
	delete(values, key)
	_, err = s.write(values, s.passphrase)
	return err
}
func (s *EncryptedFile) RotatePassphrase(ctx context.Context, replacement string) error {
	if len([]byte(replacement)) < 32 {
		return errors.New("the protected-store passphrase must contain at least 32 bytes")
	}
	unlock, err := s.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	values, err := s.read()
	if err != nil {
		return err
	}
	next := []byte(replacement)
	committed, err := s.write(values, next)
	if committed {
		old := s.passphrase
		s.passphrase = append([]byte(nil), next...)
		zero(old)
	}
	return err
}
func (s *EncryptedFile) lock(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	parent := filepath.Dir(s.path)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(parent, 0700); err != nil {
		return nil, err
	}
	select {
	case <-s.gate:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	locked, err := s.fileLock.TryLockContext(ctx, 10*time.Millisecond)
	if err != nil || !locked {
		s.gate <- struct{}{}
		if err != nil {
			return nil, err
		}
		return nil, errors.New("failed to acquire protected-store file lock")
	}
	return func() {
		_ = s.fileLock.Unlock()
		s.gate <- struct{}{}
	}, nil
}

func (s *EncryptedFile) read() (map[string]string, error) {
	empty := map[string]string{}
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return empty, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read protected store: %w", err)
	}
	var stored diskFile
	if err = json.Unmarshal(data, &stored); err != nil || stored.Version != 1 || stored.Iterations != iterations {
		return nil, errors.New("the protected store file is not a supported encrypted format")
	}
	salt, err := decode(stored.Salt, 16)
	if err != nil {
		return nil, errors.New("the protected store could not be decrypted")
	}
	nonce, err := decode(stored.Nonce, 12)
	if err != nil {
		return nil, errors.New("the protected store could not be decrypted")
	}
	ciphertext, err := decode(stored.Ciphertext, -1)
	if err != nil {
		return nil, errors.New("the protected store could not be decrypted")
	}
	key := pbkdf2.Key(s.passphrase, salt, iterations, 32, sha256.New)
	plaintext, err := aesOpen(key, nonce, ciphertext)
	zero(key)
	if err != nil {
		return nil, errors.New("the protected store could not be decrypted")
	}
	defer zero(plaintext)
	if err = json.Unmarshal(plaintext, &empty); err != nil {
		return nil, errors.New("the protected store could not be decrypted")
	}
	return empty, nil
}
func (s *EncryptedFile) write(values map[string]string, password []byte) (committed bool, result error) {
	parent := filepath.Dir(s.path)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return false, err
	}
	if err := os.Chmod(parent, 0700); err != nil {
		return false, err
	}
	plaintext, err := json.Marshal(values)
	if err != nil {
		return false, err
	}
	salt, err := s.hooks.random(16)
	if err != nil {
		return false, fmt.Errorf("generate protected-store salt: %w", err)
	}
	nonce, err := s.hooks.random(12)
	if err != nil {
		return false, fmt.Errorf("generate protected-store nonce: %w", err)
	}
	key := pbkdf2.Key(password, salt, iterations, 32, sha256.New)
	ciphertext, err := aesSeal(key, nonce, plaintext)
	zero(key)
	zero(plaintext)
	if err != nil {
		return false, err
	}
	stored := diskFile{1, iterations, encode(salt), encode(nonce), encode(ciphertext)}
	data, err := json.Marshal(stored)
	if err != nil {
		return false, err
	}
	file, err := os.CreateTemp(parent, "."+filepath.Base(s.path)+".*.tmp")
	if err != nil {
		return false, err
	}
	temporary := file.Name()
	defer func() {
		if !committed {
			_ = file.Close()
			_ = os.Remove(temporary)
		}
	}()
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	if err == nil {
		err = file.Close()
	}
	if err != nil {
		return false, fmt.Errorf("failed to write protected store: %w", err)
	}
	if err = os.Rename(temporary, s.path); err != nil {
		return false, fmt.Errorf("failed to atomically replace protected store: %w", err)
	}
	committed = true
	if err = s.hooks.chmodCommitted(s.path, 0600); err != nil {
		return true, err
	}
	return true, s.hooks.syncDirectory(parent)
}
func aesSeal(key, nonce, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, nil), nil
}
func aesOpen(key, nonce, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, nil)
}
func random(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}
func encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func decode(s string, size int) ([]byte, error) {
	if s == "" {
		return nil, errors.New("invalid base64url")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || encode(b) != s || (size >= 0 && len(b) != size) {
		return nil, errors.New("invalid base64url")
	}
	return b, nil
}
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
func validate(key string) error {
	if key == "" || len(key) > 128 || key[0] < 'a' || key[0] > 'z' {
		return errors.New("protected-store keys must use bounded lowercase identifiers")
	}
	for _, r := range key {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return errors.New("protected-store keys must use bounded lowercase identifiers")
		}
	}
	return nil
}
