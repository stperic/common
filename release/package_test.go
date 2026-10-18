package release

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stperic/zzinstall/artifact"
	"github.com/stretchr/testify/require"
)

func TestPackageReproduciblyAndExtract(t *testing.T) {
	for _, format := range []string{"tar.gz", "zip"} {
		t.Run(format, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "tool")
			notice := filepath.Join(dir, "NOTICE")
			require.NoError(t, os.WriteFile(bin, []byte("binary"), 0o755))
			require.NoError(t, os.WriteFile(notice, []byte("license"), 0o644))
			a, b := filepath.Join(dir, "a."+format), filepath.Join(dir, "b."+format)
			require.NoError(t, Pack(a, []string{bin, notice}))
			require.NoError(t, Pack(b, []string{notice, bin}))
			da, err := os.ReadFile(a)
			require.NoError(t, err)
			db, err := os.ReadFile(b)
			require.NoError(t, err)
			require.Equal(t, da, db)
			dest := filepath.Join(dir, "extracted")
			require.NoError(t, artifact.ExtractBinary(a, dest, artifact.ExtractOptions{Match: func(n string) bool { return n == "tool" }, MaxFileSize: 100, MaxTotalSize: 8192}))
			got, err := os.ReadFile(dest)
			require.NoError(t, err)
			require.Equal(t, "binary", string(got))
			checksums := filepath.Join(dir, "checksums.txt")
			require.NoError(t, Checksums(checksums, []string{a, b}))
			data, err := os.ReadFile(checksums)
			require.NoError(t, err)
			entries, err := artifact.ParseChecksums(data)
			require.NoError(t, err)
			require.Len(t, entries, 2)
			require.NoError(t, artifact.VerifySHA256(a, entries[filepath.Base(a)]))
		})
	}
}

func TestPackageRejectsAmbiguousInputsWithoutReplacingOutput(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "file")
	out := filepath.Join(dir, "output.zip")
	require.NoError(t, os.WriteFile(a, []byte("file"), 0o600))
	require.NoError(t, os.WriteFile(out, []byte("old"), 0o600))
	for _, files := range [][]string{nil, {a, a}, {out}, {dir}} {
		require.Error(t, Pack(out, files))
	}
	got, err := os.ReadFile(out)
	require.NoError(t, err)
	require.Equal(t, "old", string(got))
}
