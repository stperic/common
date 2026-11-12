package atomicfile

import (
	"errors"
	"fmt"
	"os"
)

// ErrLocked means another owner already holds the file lock.
var ErrLocked = errors.New("file is locked")

// Lock holds an exclusive advisory lock until the returned file is closed.
// The OS releases it on process exit. Never unlink a live lock file.
func Lock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock: %w", err)
	}
	if err := lock(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
