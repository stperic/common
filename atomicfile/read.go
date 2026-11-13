package atomicfile

import "io"

// ReadFile reads a snapshot without a lock file or write access. On Windows,
// its handle permits WriteFile to replace the path while the reader finishes
// reading the old file. External writers must also use replacement, not edit
// the open file in place, to preserve complete snapshots.
func ReadFile(path string) ([]byte, error) {
	f, err := openSnapshot(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}
