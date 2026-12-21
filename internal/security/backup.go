package security

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"helixmcp/internal/config"
)

var (
	ErrNoBackups      = errors.New("no edits available to undo")
	ErrBackupTooLarge = errors.New("file too large for backup snapshot")
)

const MaxBackupBytes = 4 * 1024 * 1024 // 4MB

// BackupEntry tracks one reversible file mutation.
type BackupEntry struct {
	ID          string      `json:"id"`
	ProjectSlug string      `json:"project_slug"`
	ProjectRoot string      `json:"project_root"`
	RelPath     string      `json:"rel_path"`
	Op          string      `json:"op"`
	Existed     bool        `json:"existed"`
	Mode        os.FileMode `json:"mode"`
	BlobFile    string      `json:"blob_file,omitempty"`
	Timestamp   time.Time   `json:"timestamp"`
}

// BackupManager manages an atomic LIFO undo stack (capped at config.MaxBackups).
type BackupManager struct {
	dir     string
	maxKeep int
	mu      sync.Mutex
}

// NewBackupManager creates a BackupManager rooted at backupsDir.
func NewBackupManager(backupsDir string, maxKeep int) (*BackupManager, error) {
	if maxKeep <= 0 {
		maxKeep = config.MaxBackups
	}
	if err := os.MkdirAll(backupsDir, 0o700); err != nil {
		return nil, err
	}
	return &BackupManager{dir: backupsDir, maxKeep: maxKeep}, nil
}

func (b *BackupManager) indexPath() string {
	return filepath.Join(b.dir, "index.json")
}

func (b *BackupManager) loadLocked() ([]BackupEntry, error) {
	data, err := os.ReadFile(b.indexPath())
	if err != nil {
		if os.IsNotExist(err) {
			return []BackupEntry{}, nil
		}
		return nil, err
	}
	var entries []BackupEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("parse backup index: %w", err)
	}
	return entries, nil
}

func (b *BackupManager) saveLocked(entries []BackupEntry) error {
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return config.AtomicWriteFile(b.indexPath(), data, 0o600)
}

// RecordBeforeEdit snapshots the existing file state before write_file, edit_file, or delete_file.
func (b *BackupManager) RecordBeforeEdit(projectSlug, projectRoot, relPath, absPath, op string) (BackupEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	id, err := config.GenerateToken("bk_", 8)
	if err != nil {
		return BackupEntry{}, err
	}

	entry := BackupEntry{
		ID:          id,
		ProjectSlug: projectSlug,
		ProjectRoot: projectRoot,
		RelPath:     filepath.ToSlash(relPath),
		Op:          op,
		Mode:        0o644,
		Timestamp:   time.Now().UTC(),
	}

	info, err := os.Stat(absPath)
	if err == nil {
		if !info.Mode().IsRegular() {
			return BackupEntry{}, ErrNotRegularFile
		}
		if info.Size() > MaxBackupBytes {
			return BackupEntry{}, ErrBackupTooLarge
		}
		raw, rerr := os.ReadFile(absPath)
		if rerr != nil {
			return BackupEntry{}, rerr
		}
		entry.Existed = true
		entry.Mode = info.Mode().Perm()
		entry.BlobFile = id + ".bak"
		if err := config.AtomicWriteFile(filepath.Join(b.dir, entry.BlobFile), raw, 0o600); err != nil {
			return BackupEntry{}, err
		}
	} else if !os.IsNotExist(err) {
		return BackupEntry{}, err
	}

	entries, err := b.loadLocked()
	if err != nil {
		return BackupEntry{}, err
	}
	entries = append(entries, entry)
	for len(entries) > b.maxKeep {
		evicted := entries[0]
		entries = entries[1:]
		if evicted.BlobFile != "" {
			_ = os.Remove(filepath.Join(b.dir, evicted.BlobFile))
		}
	}
	if err := b.saveLocked(entries); err != nil {
		return BackupEntry{}, err
	}
	return entry, nil
}

// UndoLast restores the most recent backup (filtered by projectSlug if non-empty).
// Re-validates the path through ResolveSafePath before mutating the filesystem.
func (b *BackupManager) UndoLast(projectSlug string) (BackupEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	entries, err := b.loadLocked()
	if err != nil {
		return BackupEntry{}, err
	}

	idx := -1
	for i := len(entries) - 1; i >= 0; i-- {
		if projectSlug == "" || entries[i].ProjectSlug == projectSlug {
			idx = i
			break
		}
	}
	if idx < 0 {
		return BackupEntry{}, ErrNoBackups
	}
	entry := entries[idx]

	_, resolved, _, err := ResolveSafePath(entry.ProjectRoot, entry.RelPath)
	if err != nil {
		return BackupEntry{}, err
	}

	if !entry.Existed {
		if err := os.Remove(resolved); err != nil && !os.IsNotExist(err) {
			return BackupEntry{}, err
		}
	} else {
		blobPath := filepath.Join(b.dir, entry.BlobFile)
		data, err := os.ReadFile(blobPath)
		if err != nil {
			return BackupEntry{}, fmt.Errorf("read backup blob: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(resolved), 0o755); err != nil {
			return BackupEntry{}, err
		}
		mode := entry.Mode
		if mode == 0 {
			mode = 0o644
		}
		if err := config.AtomicWriteFile(resolved, data, mode); err != nil {
			return BackupEntry{}, err
		}
		_ = os.Remove(blobPath)
	}

	entries = append(entries[:idx], entries[idx+1:]...)
	if err := b.saveLocked(entries); err != nil {
		return BackupEntry{}, err
	}
	return entry, nil
}
