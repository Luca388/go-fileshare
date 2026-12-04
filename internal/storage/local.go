package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Luca388/go-fileshare/internal/model"
	"github.com/Luca388/go-fileshare/internal/security"
)

var (
	ErrNotFound             = errors.New("file not found")
	ErrExpired              = errors.New("file link has expired")
	ErrFileTooLarge         = errors.New("file exceeds maximum allowed size")
	ErrStorageQuotaExceeded = errors.New("server storage quota exceeded")
	ErrDownloadLimitReached = errors.New("file download limit reached")
)

// Store defines the persistence contract for uploaded files and metadata.
type Store interface {
	Save(ctx context.Context, rawFilename string, r io.Reader, maxBytes int64) (model.FileMeta, error)
	Open(id string) (model.FileMeta, io.ReadCloser, error)
	Stat(id string) (model.FileMeta, error)
	Delete(id string) error
	CleanupExpired(now time.Time) (int, error)
	Close() error
}

// LocalStore stores uploaded files outside the web root using randomized names,
// strict permissions (0700 dirs, 0600 files), SafeJoin, and os.Root confinement.
type LocalStore struct {
	baseDir         string
	blobsDir        string
	metaDir         string
	blobsRoot       *os.Root
	metaRoot        *os.Root
	ttl             time.Duration
	maxStorageBytes int64
	maxDownloads    int64
	usedBytes       int64
	metaMu          sync.Mutex
}

// NewLocalStore initializes the secure storage directories and opens confined os.Root handles.
func NewLocalStore(baseDir string, ttl time.Duration, maxStorageBytes int64, maxDownloads int64) (*LocalStore, error) {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("resolve storage base dir: %w", err)
	}

	blobsDir, err := security.SafeJoin(absBase, "blobs")
	if err != nil {
		return nil, fmt.Errorf("resolve blobs dir: %w", err)
	}
	metaDir, err := security.SafeJoin(absBase, "meta")
	if err != nil {
		return nil, fmt.Errorf("resolve meta dir: %w", err)
	}

	for _, dir := range []string{absBase, blobsDir, metaDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create storage dir %s: %w", dir, err)
		}
	}

	blobsRoot, err := os.OpenRoot(blobsDir)
	if err != nil {
		return nil, fmt.Errorf("open blobs os.Root: %w", err)
	}
	metaRoot, err := os.OpenRoot(metaDir)
	if err != nil {
		_ = blobsRoot.Close()
		return nil, fmt.Errorf("open meta os.Root: %w", err)
	}

	usedBytes, err := measureDirBytes(blobsDir)
	if err != nil {
		_ = blobsRoot.Close()
		_ = metaRoot.Close()
		return nil, fmt.Errorf("measure existing storage usage: %w", err)
	}

	return &LocalStore{
		baseDir:         absBase,
		blobsDir:        blobsDir,
		metaDir:         metaDir,
		blobsRoot:       blobsRoot,
		metaRoot:        metaRoot,
		ttl:             ttl,
		maxStorageBytes: maxStorageBytes,
		maxDownloads:    maxDownloads,
		usedBytes:       usedBytes,
	}, nil
}

func measureDirBytes(dir string) (int64, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if info, err := e.Info(); err == nil {
			total += info.Size()
		}
	}
	return total, nil
}

// Close releases the underlying os.Root directory descriptors.
func (s *LocalStore) Close() error {
	var firstErr error
	if s.blobsRoot != nil {
		if err := s.blobsRoot.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.metaRoot != nil {
		if err := s.metaRoot.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Save validates filename, extension, and Magic Bytes MIME type, then streams the file
// into an isolated non-executable blob with atomic rename and JSON metadata persistence.
func (s *LocalStore) Save(ctx context.Context, rawFilename string, r io.Reader, maxBytes int64) (model.FileMeta, error) {
	cleanName, ext, err := security.ValidateAndSanitizeFilename(rawFilename)
	if err != nil {
		return model.FileMeta{}, err
	}

	// Read leading bytes directly from the stream to sniff actual content type.
	head := make([]byte, security.SniffBytes)
	n, readErr := io.ReadFull(r, head)
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return model.FileMeta{}, fmt.Errorf("read file header: %w", readErr)
	}
	if n == 0 {
		return model.FileMeta{}, security.ErrEmptyFile
	}
	head = head[:n]

	detectedMIME, err := security.ValidateContent(ext, head)
	if err != nil {
		return model.FileMeta{}, err
	}

	id, err := security.GenerateToken(security.DefaultTokenBytes)
	if err != nil {
		return model.FileMeta{}, err
	}
	storedName := id + ".bin"

	finalBlobPath, err := security.SafeJoin(s.blobsDir, storedName)
	if err != nil {
		return model.FileMeta{}, err
	}

	// Write to a temporary file first with owner-only non-executable permissions (0600).
	tmpFile, err := os.CreateTemp(s.blobsDir, ".upload-*")
	if err != nil {
		return model.FileMeta{}, fmt.Errorf("create temp blob: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		return model.FileMeta{}, fmt.Errorf("chmod temp blob: %w", err)
	}

	hasher := sha256.New()
	limited := io.LimitReader(io.MultiReader(bytes.NewReader(head), r), maxBytes+1)
	written, err := io.Copy(io.MultiWriter(tmpFile, hasher), limited)
	if err != nil {
		return model.FileMeta{}, fmt.Errorf("write uploaded blob: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return model.FileMeta{}, err
	}
	if written > maxBytes {
		return model.FileMeta{}, ErrFileTooLarge
	}

	if err := tmpFile.Sync(); err != nil {
		return model.FileMeta{}, fmt.Errorf("sync temp blob: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return model.FileMeta{}, fmt.Errorf("close temp blob: %w", err)
	}

	// Enforce total server storage quota atomically before committing the blob.
	s.metaMu.Lock()
	if s.maxStorageBytes > 0 && s.usedBytes+written > s.maxStorageBytes {
		s.metaMu.Unlock()
		return model.FileMeta{}, ErrStorageQuotaExceeded
	}
	if err := os.Rename(tmpPath, finalBlobPath); err != nil {
		s.metaMu.Unlock()
		return model.FileMeta{}, fmt.Errorf("commit blob: %w", err)
	}
	cleanupTmp = false
	s.usedBytes += written

	now := time.Now().UTC()
	meta := model.FileMeta{
		ID:           id,
		OriginalName: cleanName,
		StoredName:   storedName,
		MIMEType:     detectedMIME,
		Size:         written,
		SHA256:       hex.EncodeToString(hasher.Sum(nil)),
		CreatedAt:    now,
		ExpiresAt:    now.Add(s.ttl),
		Downloads:    0,
	}

	if err := s.writeMeta(meta); err != nil {
		_ = s.blobsRoot.Remove(storedName)
		s.usedBytes -= written
		if s.usedBytes < 0 {
			s.usedBytes = 0
		}
		s.metaMu.Unlock()
		return model.FileMeta{}, err
	}
	s.metaMu.Unlock()

	return meta, nil
}

// Stat loads metadata for id without opening the blob or incrementing download count.
func (s *LocalStore) Stat(id string) (model.FileMeta, error) {
	if err := security.ValidateID(id); err != nil {
		return model.FileMeta{}, ErrNotFound
	}

	meta, err := s.readMeta(id)
	if err != nil {
		return model.FileMeta{}, err
	}
	if meta.IsExpired(time.Now().UTC()) {
		_ = s.Delete(id)
		return model.FileMeta{}, ErrExpired
	}
	return meta, nil
}

// Open validates id, checks expiration, opens the confined blob file, and increments download count.
func (s *LocalStore) Open(id string) (model.FileMeta, io.ReadCloser, error) {
	if err := security.ValidateID(id); err != nil {
		return model.FileMeta{}, nil, ErrNotFound
	}

	s.metaMu.Lock()
	meta, err := s.readMeta(id)
	if err != nil {
		s.metaMu.Unlock()
		return model.FileMeta{}, nil, err
	}
	if meta.IsExpired(time.Now().UTC()) {
		s.metaMu.Unlock()
		_ = s.Delete(id)
		return model.FileMeta{}, nil, ErrExpired
	}
	if s.maxDownloads > 0 && meta.Downloads >= s.maxDownloads {
		s.metaMu.Unlock()
		return model.FileMeta{}, nil, ErrDownloadLimitReached
	}

	// Open strictly through os.Root to prevent symlink or path escape.
	file, err := s.blobsRoot.Open(meta.StoredName)
	if err != nil {
		s.metaMu.Unlock()
		if errors.Is(err, os.ErrNotExist) {
			return model.FileMeta{}, nil, ErrNotFound
		}
		return model.FileMeta{}, nil, fmt.Errorf("open blob: %w", err)
	}

	meta.Downloads++
	_ = s.writeMeta(meta)
	s.metaMu.Unlock()

	return meta, file, nil
}

// Delete removes both the stored blob and its metadata file.
func (s *LocalStore) Delete(id string) error {
	if err := security.ValidateID(id); err != nil {
		return ErrNotFound
	}

	s.metaMu.Lock()
	defer s.metaMu.Unlock()

	meta, _ := s.readMeta(id)
	blobName := id + ".bin"
	if meta.StoredName != "" {
		blobName = meta.StoredName
	}

	var blobSize int64
	if info, err := s.blobsRoot.Stat(blobName); err == nil {
		blobSize = info.Size()
	}

	if err := s.blobsRoot.Remove(blobName); err == nil && blobSize > 0 {
		s.usedBytes -= blobSize
		if s.usedBytes < 0 {
			s.usedBytes = 0
		}
	}
	if err := s.metaRoot.Remove(id + ".json"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove metadata: %w", err)
	}
	return nil
}

// CleanupExpired removes all files whose ExpiresAt is before now.
func (s *LocalStore) CleanupExpired(now time.Time) (int, error) {
	entries, err := os.ReadDir(s.metaDir)
	if err != nil {
		return 0, fmt.Errorf("read meta dir: %w", err)
	}

	removed := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if err := security.ValidateID(id); err != nil {
			continue
		}
		meta, err := s.readMeta(id)
		if err != nil {
			continue
		}
		if meta.IsExpired(now) {
			if err := s.Delete(id); err == nil {
				removed++
			}
		}
	}
	return removed, nil
}

func (s *LocalStore) readMeta(id string) (model.FileMeta, error) {
	raw, err := s.metaRoot.ReadFile(id + ".json")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return model.FileMeta{}, ErrNotFound
		}
		return model.FileMeta{}, fmt.Errorf("read metadata: %w", err)
	}

	var meta model.FileMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return model.FileMeta{}, fmt.Errorf("decode metadata: %w", err)
	}
	return meta, nil
}

func (s *LocalStore) writeMeta(meta model.FileMeta) error {
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("encode metadata: %w", err)
	}

	finalPath, err := security.SafeJoin(s.metaDir, meta.ID+".json")
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(s.metaDir, ".meta-*")
	if err != nil {
		return fmt.Errorf("create temp meta: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod temp meta: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp meta: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp meta: %w", err)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return fmt.Errorf("commit meta: %w", err)
	}
	cleanup = false
	return nil
}
