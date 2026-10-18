package install

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReplaceLinksPreflightsAndRestores(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	if err := os.Symlink("old", a); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	require.NoError(t, os.WriteFile(b, []byte("ordinary"), 0o600))
	links := []Link{{a, "new"}, {b, "new"}}
	require.Error(t, ReplaceLinks(links))
	got, err := os.Readlink(a)
	require.NoError(t, err)
	require.Equal(t, "old", got)
	require.NoError(t, os.Remove(b))
	failure := errors.New("injected rename failure")
	err = replaceLinks(links, func(target, link string) error {
		if link == b {
			return failure
		}
		return ReplaceSymlink(target, link)
	})
	require.ErrorIs(t, err, failure)
	got, err = os.Readlink(a)
	require.NoError(t, err)
	require.Equal(t, "old", got)
	require.NoError(t, ReplaceLinks(links))
	got, err = os.Readlink(a)
	require.NoError(t, err)
	require.Equal(t, "new", got)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 2)
}

func TestReplaceLinksReportsRestoreFailureAndDuplicate(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	if err := os.Symlink("old", a); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	failure, restore := errors.New("activate failed"), errors.New("restore failed")
	err := replaceLinks([]Link{{a, "new"}, {b, "new"}}, func(target, link string) error {
		if link == b {
			return failure
		}
		if target == "old" {
			return restore
		}
		return ReplaceSymlink(target, link)
	})
	require.ErrorIs(t, err, failure)
	require.ErrorIs(t, err, restore)
	require.Error(t, ReplaceLinks([]Link{{a, "new"}, {a, "different"}}))
}
