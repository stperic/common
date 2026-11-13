package atomicfile

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLockWaitSerializesIndependentTransactions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "counter")
	lockPath := path + ".lock"
	require.NoError(t, os.WriteFile(path, []byte("0"), 0600))
	owner, err := Lock(lockPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = owner.Close() })

	const writers = 32
	started := make(chan struct{})
	results := make(chan error, writers)
	for range writers {
		go func() {
			started <- struct{}{}
			results <- incrementLockedCounter(path, lockPath)
		}()
	}
	for range writers {
		<-started
	}
	// The existing owner is still held, independent of how far each waiter ran.
	other, err := Lock(lockPath)
	if other != nil {
		_ = other.Close()
	}
	require.ErrorIs(t, err, ErrLocked)
	require.NoError(t, owner.Close())
	for range writers {
		require.NoError(t, <-results)
	}
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, strconv.Itoa(writers), string(data), "every accepted field transaction must be preserved")
	last, err := Lock(lockPath)
	require.NoError(t, err, "every completed transaction releases its owner")
	require.NoError(t, last.Close())
}

func incrementLockedCounter(path, lockPath string) error {
	owner, err := LockWait(lockPath)
	if err != nil {
		return err
	}
	defer owner.Close()
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	count, err := strconv.Atoi(string(data))
	if err != nil {
		return fmt.Errorf("read counter: %w", err)
	}
	runtime.Gosched()
	return os.WriteFile(path, []byte(strconv.Itoa(count+1)), 0600)
}

func TestLockWaitReturnsOpenFailure(t *testing.T) {
	owner, err := LockWait(filepath.Join(t.TempDir(), "missing", "owner.lock"))
	require.Nil(t, owner)
	require.ErrorIs(t, err, os.ErrNotExist)
}
