package install

import (
	"fmt"
	"os"
	"path/filepath"
)

// Stage publishes an immutable directory only after build succeeds. The caller
// holds the install lock and owns the parent. Existing versions are never replaced.
func Stage(destination string, build func(string) error) error {
	if _, err := os.Lstat(destination); !os.IsNotExist(err) {
		if err != nil {
			return err
		}
		return fmt.Errorf("version already exists: %s", destination)
	}
	staging, err := os.MkdirTemp(filepath.Dir(destination), ".stage-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	if err := build(staging); err != nil {
		return err
	}
	return os.Rename(staging, destination)
}
