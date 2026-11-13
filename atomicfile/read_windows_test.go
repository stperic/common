package atomicfile

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestSnapshotReaderAllowsReplacementWithOpenHandle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot")
	require.NoError(t, WriteFile(path, []byte("before"), 0600))
	f, err := openSnapshot(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	require.NoError(t, WriteFile(path, []byte("after"), 0600))
	old, err := io.ReadAll(f)
	require.NoError(t, err)
	assert.Equal(t, "before", string(old))
	next, err := ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "after", string(next))
}

func TestSnapshotReaderSharesExistingDeleteAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot")
	require.NoError(t, WriteFile(path, []byte("complete"), 0600))
	p, err := windows.UTF16PtrFromString(path)
	require.NoError(t, err)
	h, err := windows.CreateFile(p, windows.DELETE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = windows.CloseHandle(h) })
	data, err := ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "complete", string(data))
}

func TestSnapshotReaderLongAndRelativePaths(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, strings.Repeat("long", 20), strings.Repeat("path", 20), strings.Repeat("name", 20), "snapshot")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
	require.NoError(t, WriteFile(path, []byte("long"), 0600))
	data, err := ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "long", string(data))
	t.Chdir(root)
	relative, err := filepath.Rel(root, path)
	require.NoError(t, err)
	data, err = ReadFile(relative)
	require.NoError(t, err)
	assert.Equal(t, "long", string(data))
	_, err = ReadFile("")
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestSnapshotReplacementRefusalPreservesDestination(t *testing.T) {
	for _, reason := range []string{"read-only", "incompatible-reader"} {
		t.Run(reason, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "snapshot")
			require.NoError(t, WriteFile(path, []byte("previous"), 0600))
			before, err := os.Stat(path)
			require.NoError(t, err)
			if reason == "read-only" {
				require.NoError(t, os.Chmod(path, 0400))
				t.Cleanup(func() { _ = os.Chmod(path, 0600) })
			} else {
				// An unpaired reader has not granted replacement sharing.
				f, err := os.Open(path)
				require.NoError(t, err)
				t.Cleanup(func() { _ = f.Close() })
			}
			require.Error(t, WriteFile(path, []byte("candidate"), 0600))
			data, err := ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, "previous", string(data))
			after, err := os.Stat(path)
			require.NoError(t, err)
			assert.True(t, os.SameFile(before, after))
			entries, err := os.ReadDir(filepath.Dir(path))
			require.NoError(t, err)
			assert.Len(t, entries, 1, "refused replacement cleans only its temporary file")
		})
	}
}
