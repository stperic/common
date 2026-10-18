package artifact

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ErrNotFound means no regular archive member matched the requested binary.
var ErrNotFound = errors.New("binary not found in archive")

// ExtractOptions bounds both the requested binary and the entire expanded archive.
// Match receives a safe member basename; product-specific naming stays with the caller.
type ExtractOptions struct {
	Match        func(string) bool
	MaxFileSize  int64
	MaxTotalSize int64
}

const maxArchiveEntries = 10000

// ExtractBinary stages one regular member at dest. It refuses duplicate matches,
// checks the entire archive, and publishes only after all checks succeed.
// dest and its parent must be owned by the caller, which serializes writers.
func ExtractBinary(archivePath, dest string, opts ExtractOptions) (err error) {
	if opts.Match == nil || opts.MaxFileSize <= 0 || opts.MaxTotalSize < opts.MaxFileSize || opts.MaxTotalSize == int64(^uint64(0)>>1) {
		return errors.New("archive limits and a binary matcher are required")
	}
	out, err := os.CreateTemp(filepath.Dir(dest), ".extract-*")
	if err != nil {
		return err
	}
	defer func() { _ = out.Close(); _ = os.Remove(out.Name()) }()
	found := false
	accept := func(name string, size int64, mode os.FileMode, r io.Reader) error {
		if size < 0 || size > opts.MaxFileSize {
			return fmt.Errorf("file %s exceeds maximum allowed size (%d bytes)", name, opts.MaxFileSize)
		}
		if strings.Contains(name, "\\") || path.IsAbs(name) || path.Clean(name) == ".." || strings.HasPrefix(path.Clean(name), "../") {
			return fmt.Errorf("unsafe archive path %q", name)
		}
		if !opts.Match(path.Base(name)) {
			return nil
		}
		if found {
			return fmt.Errorf("duplicate binary in archive: %s", name)
		}
		found = true
		if _, err := io.CopyN(out, r, size); err != nil {
			return fmt.Errorf("extract %s: %w", name, err)
		}
		perm := mode.Perm()
		if perm == 0 {
			perm = 0o750
		}
		return out.Chmod(perm)
	}
	if strings.HasSuffix(strings.ToLower(archivePath), ".zip") {
		err = extractZip(archivePath, opts, accept)
	} else {
		err = extractTar(archivePath, opts, accept)
	}
	if err != nil {
		return err
	}
	if !found {
		return ErrNotFound
	}
	if err := out.Sync(); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(out.Name(), dest)
}

func extractTar(filename string, opts ExtractOptions, accept func(string, int64, os.FileMode, io.Reader) error) error {
	f, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	limited := &io.LimitedReader{R: gz, N: opts.MaxTotalSize + 1}
	reader := tar.NewReader(limited)
	for count := 0; ; count++ {
		h, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if count >= maxArchiveEntries {
			return errors.New("too many archive entries")
		}
		if h.Typeflag == tar.TypeReg {
			if err := accept(h.Name, h.Size, h.FileInfo().Mode(), reader); err != nil {
				return err
			}
		}
	}
	// Include padding, skipped entries and trailing gzip data in the same budget.
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return err
	}
	if limited.N == 0 {
		return errors.New("archive exceeds expanded size limit")
	}
	return nil
}

func extractZip(filename string, opts ExtractOptions, accept func(string, int64, os.FileMode, io.Reader) error) error {
	z, err := zip.OpenReader(filename)
	if err != nil {
		return err
	}
	defer z.Close()
	if len(z.File) > maxArchiveEntries {
		return errors.New("too many archive entries")
	}
	remaining := opts.MaxTotalSize
	for _, f := range z.File {
		if !f.Mode().IsRegular() {
			continue
		}
		if f.UncompressedSize64 > uint64(remaining) {
			return errors.New("archive exceeds expanded size limit")
		}
		r, err := f.Open()
		if err != nil {
			return err
		}
		limited := &io.LimitedReader{R: r, N: remaining + 1}
		err = accept(f.Name, int64(f.UncompressedSize64), f.Mode(), limited)
		if err == nil {
			_, err = io.Copy(io.Discard, limited)
		}
		closeErr := r.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		if limited.N == 0 {
			return errors.New("archive exceeds expanded size limit")
		}
		remaining = limited.N - 1
	}
	return nil
}
