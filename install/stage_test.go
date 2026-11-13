package install

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stperic/common/atomicfile"
	"github.com/stretchr/testify/require"
)

func TestStageKeepsVersionsImmutableAndRemovesFailure(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "1.0.0")
	build := func(stage string) error { return os.WriteFile(filepath.Join(stage, "tool"), []byte("good"), 0o700) }
	require.NoError(t, Stage(dest, build))
	require.Error(t, Stage(dest, func(string) error { t.Fatal("must not rebuild an existing version"); return nil }))
	failure := errors.New("probe failure")
	require.ErrorIs(t, Stage(filepath.Join(dir, "2.0.0"), func(stage string) error { require.NoError(t, build(stage)); return failure }), failure)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
}

func TestLockExcludesConcurrentInstallAndReleasesOnClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	one, err := Lock(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = one.Close() })
	two, err := Lock(path)
	if two != nil {
		_ = two.Close()
	}
	require.ErrorIs(t, err, atomicfile.ErrLocked)
	require.Contains(t, err.Error(), "installation")
	require.NoError(t, one.Close())
	two, err = Lock(path)
	require.NoError(t, err)
	require.NoError(t, two.Close())
}
