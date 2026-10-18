// Package release packages caller-built files without product build or lifecycle policy.
package release

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/stperic/zzinstall/artifact"
)

func inputs(output string, files []string) ([]string, error) {
	if len(files) == 0 {
		return nil, errors.New("at least one input file is required")
	}
	files = append([]string(nil), files...)
	sort.Slice(files, func(i, j int) bool { return filepath.Base(files[i]) < filepath.Base(files[j]) })
	seen := map[string]bool{}
	for _, f := range files {
		name := filepath.Base(f)
		if strings.ContainsAny(name, " \t\r\n\\*") || seen[name] {
			return nil, fmt.Errorf("ambiguous release filename: %s", name)
		}
		seen[name] = true
		inAbs, err := filepath.Abs(f)
		if err != nil {
			return nil, err
		}
		outAbs, err := filepath.Abs(output)
		if err != nil {
			return nil, err
		}
		if inAbs == outAbs {
			return nil, errors.New("output is also an input")
		}
		info, err := os.Lstat(f)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("not a regular file: %s", f)
		}
	}
	return files, nil
}

func publish(output string, write func(*os.File) error) error {
	f, err := os.CreateTemp(filepath.Dir(output), ".release-*")
	if err != nil {
		return err
	}
	defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()
	if err := write(f); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), output)
}

// Pack creates a deterministic flat tar.gz or zip from explicitly named files.
func Pack(output string, files []string) error {
	files, err := inputs(output, files)
	if err != nil {
		return err
	}
	zipFormat := strings.HasSuffix(output, ".zip")
	if !zipFormat && !strings.HasSuffix(output, ".tar.gz") {
		return errors.New("archive output must end in .zip or .tar.gz")
	}
	return publish(output, func(f *os.File) error {
		var add func(string, os.FileInfo) (io.Writer, error)
		var closeArchive func() error
		if zipFormat {
			w := zip.NewWriter(f)
			closeArchive = w.Close
			add = func(name string, info os.FileInfo) (io.Writer, error) {
				h := &zip.FileHeader{Name: name, Method: zip.Deflate}
				h.SetMode(info.Mode().Perm())
				h.SetModTime(time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC))
				return w.CreateHeader(h)
			}
		} else {
			gz := gzip.NewWriter(f)
			w := tar.NewWriter(gz)
			closeArchive = func() error { return errors.Join(w.Close(), gz.Close()) }
			add = func(name string, info os.FileInfo) (io.Writer, error) {
				return w, w.WriteHeader(&tar.Header{Name: name, Mode: int64(info.Mode().Perm()), Size: info.Size(), Typeflag: tar.TypeReg})
			}
		}
		for _, file := range files {
			in, err := os.Open(file)
			if err != nil {
				_ = closeArchive()
				return err
			}
			info, err := in.Stat()
			if err == nil {
				var out io.Writer
				out, err = add(filepath.Base(file), info)
				if err == nil {
					_, err = io.CopyN(out, in, info.Size())
				}
			}
			closeErr := in.Close()
			if err != nil {
				_ = closeArchive()
				return err
			}
			if closeErr != nil {
				_ = closeArchive()
				return closeErr
			}
		}
		return closeArchive()
	})
}

// Checksums writes a sorted SHA256 list suitable for signing with Sigstore.
func Checksums(output string, files []string) error {
	files, err := inputs(output, files)
	if err != nil {
		return err
	}
	return publish(output, func(f *os.File) error {
		for _, file := range files {
			digest, err := artifact.ComputeSHA256(file)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintf(f, "%s  %s\n", digest, filepath.Base(file)); err != nil {
				return err
			}
		}
		return nil
	})
}
