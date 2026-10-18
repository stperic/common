package artifact

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func testArchive(t *testing.T, format string, names, bodies []string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "release."+format)
	f, err := os.Create(file)
	require.NoError(t, err)
	if format == "zip" {
		w := zip.NewWriter(f)
		for n, name := range names {
			h := &zip.FileHeader{Name: name, Method: zip.Deflate}
			h.SetMode(0o755)
			out, err := w.CreateHeader(h)
			require.NoError(t, err)
			_, err = out.Write([]byte(bodies[n]))
			require.NoError(t, err)
		}
		require.NoError(t, w.Close())
	} else {
		gz := gzip.NewWriter(f)
		w := tar.NewWriter(gz)
		for n, name := range names {
			require.NoError(t, w.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(bodies[n]))}))
			_, err := w.Write([]byte(bodies[n]))
			require.NoError(t, err)
		}
		require.NoError(t, w.Close())
		require.NoError(t, gz.Close())
	}
	require.NoError(t, f.Close())
	return file
}

func TestExtractPublishesOnlyCompleteUniqueBinary(t *testing.T) {
	for _, format := range []string{"tar.gz", "zip"} {
		for _, tc := range []struct {
			name          string
			names, bodies []string
			pass          bool
		}{
			{"valid", []string{"dir/tool", "notice"}, []string{"new", "license"}, true},
			{"duplicate", []string{"dir/tool", "tool"}, []string{"new", "other"}, false},
			{"missing", []string{"tool-other"}, []string{"other"}, false},
			{"traversal", []string{"../tool"}, []string{"new"}, false},
			{"oversized after match", []string{"tool", "large"}, []string{"new", strings.Repeat("x", 65)}, false},
		} {
			t.Run(format+"/"+tc.name, func(t *testing.T) {
				archive := testArchive(t, format, tc.names, tc.bodies)
				dir := t.TempDir()
				dest := filepath.Join(dir, "tool")
				require.NoError(t, os.WriteFile(dest, []byte("old"), 0o700))
				err := ExtractBinary(archive, dest, ExtractOptions{Match: func(n string) bool { return n == "tool" }, MaxFileSize: 64, MaxTotalSize: 8192})
				content, readErr := os.ReadFile(dest)
				require.NoError(t, readErr)
				if tc.pass {
					require.NoError(t, err)
					require.Equal(t, "new", string(content))
				} else {
					require.Error(t, err)
					require.Equal(t, "old", string(content))
				}
				entries, err := os.ReadDir(dir)
				require.NoError(t, err)
				require.Len(t, entries, 1)
			})
		}
	}
}

func TestExtractBoundsSkippedExpansionAndDetectsCorruption(t *testing.T) {
	for _, format := range []string{"tar.gz", "zip"} {
		t.Run(format, func(t *testing.T) {
			archive := testArchive(t, format, []string{"skip1", "skip2", "tool"}, []string{strings.Repeat("x", 2000), strings.Repeat("x", 2000), "new"})
			dest := filepath.Join(t.TempDir(), "tool")
			err := ExtractBinary(archive, dest, ExtractOptions{Match: func(n string) bool { return n == "tool" }, MaxFileSize: 2048, MaxTotalSize: 3000})
			require.Error(t, err)
			_, err = os.Stat(dest)
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
	archive := testArchive(t, "tar.gz", []string{"tool"}, []string{"new"})
	data, err := os.ReadFile(archive)
	require.NoError(t, err)
	data[len(data)-8] ^= 1
	require.NoError(t, os.WriteFile(archive, data, 0o600))
	err = ExtractBinary(archive, filepath.Join(t.TempDir(), "tool"), ExtractOptions{Match: func(string) bool { return true }, MaxFileSize: 64, MaxTotalSize: 8192})
	require.Error(t, err)
}
