package atomicfile

import (
	"errors"
	"fmt"
	"os"
)

// ErrLocked means another owner already holds the file lock.
var ErrLocked = errors.New("file is locked")

// Lock holds an exclusive advisory lock until the returned file is closed.
// It returns ErrLocked without waiting when another owner holds the lock.
// The OS releases it on process exit. Never unlink a live lock file.
func Lock(path string) (*os.File, error) {
	return openLock(path, false)
}

// LockWait waits for an exclusive advisory lock until the previous owner closes
// it or exits. The wait cannot be canceled; use it only for short synchronous
// filesystem transactions, never across network calls, prompts or UI lifetime.
// Close the returned file to release ownership, and never unlink a live lock file.
func LockWait(path string) (*os.File, error) {
	return openLock(path, true)
}

func openLock(path string, wait bool) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock: %w", err)
	}
	if err := lock(f, wait); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
