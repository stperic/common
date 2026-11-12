package atomicfile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDirectorySyncFailureIsCommitted(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state")
	require.NoError(t, WriteFile(path, []byte("original"), 0o600))
	err := writeFile(path, []byte("committed"), 0o600, os.Rename, func(string) error { return os.ErrPermission })
	require.ErrorIs(t, err, ErrPostRenameDurability)
	require.ErrorIs(t, err, os.ErrPermission)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "committed", string(data))
}

func TestExclusiveLockReleasedOnClose(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "store.lock")
	one, err := Lock(path)
	require.NoError(t, err)
	_, err = Lock(path)
	require.ErrorIs(t, err, ErrLocked)
	require.NoError(t, one.Close())
	two, err := Lock(path)
	require.NoError(t, err)
	require.NoError(t, two.Close())
}
