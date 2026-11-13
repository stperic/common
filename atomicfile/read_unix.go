//go:build !windows

package atomicfile

import "os"

func openSnapshot(path string) (*os.File, error) { return os.Open(path) }
