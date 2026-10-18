//go:build !windows

package install

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Lock excludes another installer until the returned file is closed. The OS
// releases the lock on process exit; the caller-owned lock file remains on disk.
func Lock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("installation is locked: %w", err)
	}
	return f, nil
}
