package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Luca388/go-fileshare/internal/security"
)

func TestLocalStoreSaveOpenAndCleanup(t *testing.T) {
	dir := t.TempDir()
	store, err := NewLocalStore(dir, time.Hour, 1<<20, 10)
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}
	defer store.Close()

	payload := []byte("hello go-fileshare!\n")
	meta, err := store.Save(context.Background(), "note.txt", bytes.NewReader(payload), 1024)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}

	if meta.OriginalName != "note.txt" {
		t.Errorf("OriginalName = %q, want note.txt", meta.OriginalName)
	}
	if meta.StoredName == "note.txt" {
		t.Errorf("StoredName must not equal user filename")
	}
	if meta.Size != int64(len(payload)) {
		t.Errorf("Size = %d, want %d", meta.Size, len(payload))
	}

	// Verify file permissions are 0600 (non-executable).
	blobPath := filepath.Join(dir, "blobs", meta.StoredName)
	info, err := os.Stat(blobPath)
	if err != nil {
		t.Fatalf("stat blob: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("blob mode = %o, want 0600", info.Mode().Perm())
	}

	// Open and verify content + download counter increment.
	openedMeta, rc, err := store.Open(meta.ID)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	gotBytes, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Errorf("downloaded bytes mismatch: got %q, want %q", gotBytes, payload)
	}
	if openedMeta.Downloads != 1 {
		t.Errorf("Downloads = %d, want 1", openedMeta.Downloads)
	}
}

func TestLocalStoreRejectsTooLargeAndSpoofed(t *testing.T) {
	store, err := NewLocalStore(t.TempDir(), time.Hour, 1<<20, 10)
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}
	defer store.Close()

	// Exceeds maxBytes
	big := bytes.Repeat([]byte("a"), 200)
	if _, err := store.Save(context.Background(), "big.txt", bytes.NewReader(big), 100); !errors.Is(err, ErrFileTooLarge) {
		t.Errorf("expected ErrFileTooLarge, got %v", err)
	}

	// Spoofed PNG containing HTML
	html := []byte("<html><script>alert(1)</script></html>")
	if _, err := store.Save(context.Background(), "fake.png", bytes.NewReader(html), 1024); !errors.Is(err, security.ErrMIMEMismatch) {
		t.Errorf("expected ErrMIMEMismatch, got %v", err)
	}
}

func TestLocalStoreExpiration(t *testing.T) {
	store, err := NewLocalStore(t.TempDir(), 50*time.Millisecond, 1<<20, 10)
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}
	defer store.Close()

	meta, err := store.Save(context.Background(), "ephemeral.txt", bytes.NewReader([]byte("bye")), 1024)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}

	time.Sleep(80 * time.Millisecond)

	if _, _, err := store.Open(meta.ID); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}

	// Second lookup should be NotFound because expired file was cleaned up.
	if _, err := store.Stat(meta.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after expiry cleanup, got %v", err)
	}
}

func TestLocalStoreQuotaAndDownloadLimit(t *testing.T) {
	// Total storage quota 50 bytes, max 2 downloads per file.
	store, err := NewLocalStore(t.TempDir(), time.Hour, 50, 2)
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}
	defer store.Close()

	m1, err := store.Save(context.Background(), "a.txt", bytes.NewReader(bytes.Repeat([]byte("a"), 30)), 100)
	if err != nil {
		t.Fatalf("first Save failed: %v", err)
	}

	// Second file of 30 bytes exceeds 50-byte total quota.
	if _, err := store.Save(context.Background(), "b.txt", bytes.NewReader(bytes.Repeat([]byte("b"), 30)), 100); !errors.Is(err, ErrStorageQuotaExceeded) {
		t.Fatalf("expected ErrStorageQuotaExceeded, got %v", err)
	}

	// Two downloads succeed, 3rd hits download limit.
	for i := 0; i < 2; i++ {
		_, rc, err := store.Open(m1.ID)
		if err != nil {
			t.Fatalf("Open #%d failed: %v", i+1, err)
		}
		_ = rc.Close()
	}
	if _, _, err := store.Open(m1.ID); !errors.Is(err, ErrDownloadLimitReached) {
		t.Fatalf("3rd Open: expected ErrDownloadLimitReached, got %v", err)
	}

	// Deleting m1 frees quota so a new 30-byte upload succeeds.
	if err := store.Delete(m1.ID); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := store.Save(context.Background(), "c.txt", bytes.NewReader(bytes.Repeat([]byte("c"), 30)), 100); err != nil {
		t.Fatalf("Save after delete failed: %v", err)
	}
}
