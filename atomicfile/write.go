// Package atomicfile provides durable replacement and exclusive ownership of files.
package atomicfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// ErrPostRenameDurability means replacement committed but directory durability is uncertain.
var ErrPostRenameDurability = errors.New("post-rename parent directory fsync skipped")

// WriteFile replaces path after syncing its contents and permissions.
// A post-rename error means the new content is already visible. On Windows,
// permissions must be enforced by directory ACLs, not the mode argument.
func WriteFile(path string, data []byte, perm os.FileMode) error {
	return atomicWriteFileWithRename(path, data, perm, replaceFile)
}

func atomicWriteFileWithRename(path string, data []byte, perm os.FileMode, rename func(string, string) error) error {
	return writeFile(path, data, perm, rename, syncDirectory)
}

func writeFile(path string, data []byte, perm os.FileMode, rename func(string, string) error, syncDir func(string) error) error {
	dir := filepath.Dir(path)
	// Hidden, so a directory scan never takes an in-flight or
	// crash-orphaned write for a real file.
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp.*")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("chmod temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("sync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp: %w", err)
	}
	if err := rename(tmpPath, path); err != nil {
		// A refused replacement must not delete the previous destination.
		cleanup()
		return fmt.Errorf("rename: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("%w: %w", ErrPostRenameDurability, err)
	}
	return nil
}

func syncDirectory(path string) error {
	if runtime.GOOS == "windows" {
		return nil // Directory Sync is unsupported; see the platform durability limit.
	}
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
