package release

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// NoticeOptions selects the dependency graph compiled into the caller's binaries.
// Platforms are GOOS/GOARCH pairs; an empty list uses the current Go environment.
// The queries inherit the caller's other build settings, including CGO_ENABLED.
type NoticeOptions struct {
	Dir       string
	Packages  []string
	Platforms []string
	Tags      string
	// GoLicense overrides GOROOT/LICENSE for toolchain distributions that relocate it.
	GoLicense string
}

type noticeModule struct {
	Path, Version, Dir string
	Main               bool
	Replace            *noticeModule
}

func goOutput(ctx context.Context, dir string, env []string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(), env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return data, nil
}

// Notices writes the Go license and dependency license/notice texts in stable
// order. Query or missing-license failures leave any existing output untouched.
func Notices(ctx context.Context, output string, opts NoticeOptions) error {
	if len(opts.Packages) == 0 {
		return errors.New("at least one Go package is required")
	}
	data, err := goOutput(ctx, opts.Dir, nil, "env", "-json", "GOROOT", "GOVERSION")
	if err != nil {
		return err
	}
	var toolchain struct{ GOROOT, GOVERSION string }
	if err := json.Unmarshal(data, &toolchain); err != nil {
		return fmt.Errorf("read Go environment: %w", err)
	}
	platforms := opts.Platforms
	if len(platforms) == 0 {
		platforms = []string{""}
	}
	modules := map[string]string{}
	for _, platform := range platforms {
		var env []string
		if platform != "" {
			goos, goarch, ok := strings.Cut(platform, "/")
			if !ok || goos == "" || goarch == "" || strings.Contains(goarch, "/") {
				return fmt.Errorf("platform must be GOOS/GOARCH: %q", platform)
			}
			env = []string{"GOOS=" + goos, "GOARCH=" + goarch}
		}
		args := []string{"list", "-deps", "-json=Module"}
		if opts.Tags != "" {
			args = append(args, "-tags", opts.Tags)
		}
		data, err := goOutput(ctx, opts.Dir, env, append(args, opts.Packages...)...)
		if err != nil {
			return err
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		packageCount := 0
		for {
			var pkg struct{ Module *noticeModule }
			if err := decoder.Decode(&pkg); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return fmt.Errorf("read Go dependency graph: %w", err)
			}
			packageCount++
			module := pkg.Module
			if module == nil || module.Main {
				continue
			}
			name := module.Path + "@" + module.Version
			if module.Replace != nil {
				module = module.Replace
				if module.Version == "" {
					name += " (local replacement)"
				} else {
					name += " => " + module.Path + "@" + module.Version
				}
			}
			if module.Dir == "" {
				return fmt.Errorf("module directory is missing for %s", name)
			}
			modules[name] = module.Dir
		}
		if packageCount == 0 {
			return fmt.Errorf("no packages matched %s", strings.Join(opts.Packages, ", "))
		}
	}
	var text bytes.Buffer
	fmt.Fprintln(&text, "Third-party software compiled into the release binaries")
	fmt.Fprintln(&text, "Each component is listed with the license and notice files it publishes.")
	const rule = "========================================================================"
	fmt.Fprintf(&text, "\n%s\nGo standard library %s\n\n", rule, toolchain.GOVERSION)
	goLicense := opts.GoLicense
	if goLicense == "" {
		goLicense = filepath.Join(toolchain.GOROOT, "LICENSE")
	}
	license, err := os.ReadFile(goLicense)
	if err != nil {
		return fmt.Errorf("read Go license (set --go-license for a relocated toolchain license): %w", err)
	}
	if len(bytes.TrimSpace(license)) == 0 {
		return errors.New("Go license is empty")
	}
	text.Write(license)
	names := make([]string, 0, len(modules))
	for name := range modules {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		entries, err := os.ReadDir(modules[name])
		if err != nil {
			return fmt.Errorf("read license directory for %s: %w", name, err)
		}
		foundLicense := false
		fmt.Fprintf(&text, "\n%s\n%s\n", rule, name)
		for _, entry := range entries {
			lower := strings.ToLower(entry.Name())
			licenseFile := strings.HasPrefix(lower, "license") || strings.HasPrefix(lower, "licence") || strings.HasPrefix(lower, "copying")
			noticeFile := strings.HasPrefix(lower, "notice") || strings.HasPrefix(lower, "third_party_notice") || strings.HasPrefix(lower, "third-party-notice")
			if !entry.Type().IsRegular() || (!licenseFile && !noticeFile) {
				continue
			}
			data, err := os.ReadFile(filepath.Join(modules[name], entry.Name()))
			if err != nil {
				return fmt.Errorf("read %s for %s: %w", entry.Name(), name, err)
			}
			if licenseFile && len(bytes.TrimSpace(data)) > 0 {
				foundLicense = true
			}
			fmt.Fprintf(&text, "\n%s\n", data)
		}
		if !foundLicense {
			return fmt.Errorf("no license file for %s", name)
		}
	}
	return publish(output, func(file *os.File) error {
		_, err := file.Write(text.Bytes())
		return err
	})
}
