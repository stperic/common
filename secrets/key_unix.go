//go:build !windows

package secrets

import (
	"fmt"
	"os"
)

func checkKeyPermissions(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("inspect encryption key permissions: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("encryption key must have owner-only permissions: %w", ErrInvalid)
	}
	return nil
}
