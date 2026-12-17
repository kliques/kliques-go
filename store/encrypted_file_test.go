package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestEncryptedFileRoundTripRotationAndPermissions(t *testing.T) {
	dir, err := os.MkdirTemp(".", ".store-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "state.json")
	const first = "0123456789abcdef0123456789abcdef"
	const second = "abcdef0123456789abcdef0123456789"
	s, err := NewEncryptedFile(path, first)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err = s.Set(ctx, "schema4.test", "secret"); err != nil {
		t.Fatal(err)
	}
	if value, found, err := s.Get(ctx, "schema4.test"); err != nil || !found || value != "secret" {
		t.Fatalf("%q %v %v", value, found, err)
	}
	if info, err := os.Stat(path); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	oldBacking := s.passphrase
	if err = s.RotatePassphrase(ctx, second); err != nil {
		t.Fatal(err)
	}
	for _, b := range oldBacking {
		if b != 0 {
			t.Fatal("old passphrase backing array retained secret bytes")
		}
	}
	if &oldBacking[0] == &s.passphrase[0] {
		t.Fatal("rotation reused old passphrase backing array")
	}
	other, err := NewEncryptedFile(path, second)
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := other.Get(ctx, "schema4.test"); err != nil || !found {
		t.Fatalf("rotated store unreadable: %v", err)
	}
	old, _ := NewEncryptedFile(path, first)
	if _, _, err = old.Get(ctx, "schema4.test"); err == nil {
		t.Fatal("old passphrase accepted")
	}
}
func TestEncryptedFileRejectsTamperingAndInvalidKeys(t *testing.T) {
	dir, err := os.MkdirTemp(".", ".store-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "state.json")
	s, _ := NewEncryptedFile(path, "0123456789abcdef0123456789abcdef")
	ctx := context.Background()
	if err = s.Set(ctx, "valid.key", "value"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document diskFile
	if err = json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	chars := []byte(document.Ciphertext)
	if chars[0] == 'A' {
		chars[0] = 'B'
	} else {
		chars[0] = 'A'
	}
	document.Ciphertext = string(chars)
	data, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.Get(ctx, "valid.key"); err == nil {
		t.Fatal("tampering accepted")
	}
	if err = s.Set(ctx, "Upper", "x"); err == nil {
		t.Fatal("invalid key accepted")
	}
}
func TestEncryptedFileCompareAndSet(t *testing.T) {
	dir, err := os.MkdirTemp(".", ".store-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	s, _ := NewEncryptedFile(filepath.Join(dir, "state.json"), "0123456789abcdef0123456789abcdef")
	ctx := context.Background()
	changed, err := s.CompareAndSet(ctx, "atomic.key", nil, "first")
	if err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	changed, err = s.CompareAndSet(ctx, "atomic.key", nil, "second")
	if err != nil || changed {
		t.Fatalf("unexpected replacement: %v %v", changed, err)
	}
	expected := "first"
	changed, err = s.CompareAndSet(ctx, "atomic.key", &expected, "second")
	if err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	value, found, err := s.Get(ctx, "atomic.key")
	if err != nil || !found || value != "second" {
		t.Fatalf("%q %v %v", value, found, err)
	}
}

func TestEncryptedFileCompareAndSetAcrossInstances(t *testing.T) {
	dir, err := os.MkdirTemp(".", ".store-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "state.json")
	const passphrase = "0123456789abcdef0123456789abcdef"
	first, _ := NewEncryptedFile(path, passphrase)
	second, _ := NewEncryptedFile(path, passphrase)
	start := make(chan struct{})
	results := make(chan bool, 2)
	errors := make(chan error, 2)
	for index, instance := range []*EncryptedFile{first, second} {
		go func(index int, instance *EncryptedFile) {
			<-start
			changed, err := instance.CompareAndSet(context.Background(), "cross.instance", nil, []string{"first", "second"}[index])
			results <- changed
			errors <- err
		}(index, instance)
	}
	close(start)
	changed := 0
	for i := 0; i < 2; i++ {
		if <-results {
			changed++
		}
		if err := <-errors; err != nil {
			t.Fatal(err)
		}
	}
	if changed != 1 {
		t.Fatalf("expected exactly one CAS winner, got %d", changed)
	}
}

func TestRotationTracksCommittedFileAfterPostRenameFailure(t *testing.T) {
	dir, err := os.MkdirTemp(".", ".store-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "state.json")
	const first = "0123456789abcdef0123456789abcdef"
	const second = "abcdef0123456789abcdef0123456789"
	s, _ := NewEncryptedFile(path, first)
	ctx := context.Background()
	if err = s.Set(ctx, "rotation.key", "value"); err != nil {
		t.Fatal(err)
	}
	s.hooks.chmodCommitted = func(string, os.FileMode) error { return errors.New("injected post-rename chmod failure") }
	if err = s.RotatePassphrase(ctx, second); err == nil {
		t.Fatal("expected durable post-commit error")
	}
	if value, found, err := s.Get(ctx, "rotation.key"); err != nil || !found || value != "value" {
		t.Fatalf("rotation used stale in-memory passphrase: %q %v %v", value, found, err)
	}
}

func TestEncryptedFileCancellation(t *testing.T) {
	dir, err := os.MkdirTemp(".", ".store-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	s, _ := NewEncryptedFile(filepath.Join(dir, "state.json"), "0123456789abcdef0123456789abcdef")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err = s.Get(ctx, "valid"); err != context.Canceled {
		t.Fatalf("%v", err)
	}
}

func TestRotationTracksCommittedFileAfterDirectorySyncFailure(t *testing.T) {
	dir, err := os.MkdirTemp(".", ".store-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "state.json")
	const first = "0123456789abcdef0123456789abcdef"
	const second = "abcdef0123456789abcdef0123456789"
	s, _ := NewEncryptedFile(path, first)
	ctx := context.Background()
	if err = s.Set(ctx, "rotation.key", "value"); err != nil {
		t.Fatal(err)
	}
	s.hooks.syncDirectory = func(string) error { return errors.New("injected directory sync failure") }
	if err = s.RotatePassphrase(ctx, second); err == nil {
		t.Fatal("expected durable post-commit error")
	}
	if value, found, err := s.Get(ctx, "rotation.key"); err != nil || !found || value != "value" {
		t.Fatalf("rotation used stale in-memory passphrase: %q %v %v", value, found, err)
	}
}

func TestEncryptedFileSameInstanceLockWaitHonorsCancellation(t *testing.T) {
	dir, err := os.MkdirTemp(".", ".store-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	s, _ := NewEncryptedFile(filepath.Join(dir, "state.json"), "0123456789abcdef0123456789abcdef")
	<-s.gate
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, _, err := s.Get(ctx, "blocked.key"); done <- err }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("%v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("same-instance lock cancellation blocked")
	}
	s.gate <- struct{}{}
}

func TestEncryptedFileRandomFailureIsReturned(t *testing.T) {
	dir, err := os.MkdirTemp(".", ".store-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	s, _ := NewEncryptedFile(filepath.Join(dir, "state.json"), "0123456789abcdef0123456789abcdef")
	injected := errors.New("injected random failure")
	s.hooks.random = func(int) ([]byte, error) { return nil, injected }
	if err := s.Set(context.Background(), "random.key", "value"); !errors.Is(err, injected) {
		t.Fatalf("%v", err)
	}
}
