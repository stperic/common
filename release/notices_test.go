package release

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func noticeFixture(t *testing.T) (string, string) {
	t.Helper()
	t.Setenv("GOWORK", "off")
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOSUMDB", "off")
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOFLAGS", "")
	t.Setenv("CGO_ENABLED", "0")
	dir := filepath.Join(t.TempDir(), "project with spaces")
	require.NoError(t, os.Mkdir(dir, 0o755))
	write := func(name, text string) {
		t.Helper()
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(text), 0o644))
	}
	var mod strings.Builder
	mod.WriteString("module example.test/product\n\ngo 1.20\n")
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		mod.WriteString("require example.test/" + name + " v1.0.0\n")
		mod.WriteString("replace example.test/" + name + " => \"./dependency " + name + "\"\n")
		write("dependency "+name+"/go.mod", "module example.test/"+name+"\n\ngo 1.20\n")
		write("dependency "+name+"/dep.go", "package "+name+"\n")
		write("dependency "+name+"/LICENSE", "license for dependency "+name+"\n")
	}
	write("go.mod", mod.String())
	write("main.go", "package main\nimport _ \"example.test/a\"\nfunc main() {}\n")
	write("platform_linux.go", "package main\nimport _ \"example.test/b\"\n")
	write("platform_windows.go", "package main\nimport _ \"example.test/c\"\n")
	write("extra.go", "//go:build extra\n\npackage main\nimport _ \"example.test/d\"\n")
	write("platform_arm64.go", "package main\nimport _ \"example.test/e\"\n")
	write("cgo.go", "//go:build cgo\n\npackage main\nimport _ \"example.test/f\"\n")
	write("dependency a/NOTICE", "notice for dependency a\n")
	write("dependency a/THIRD_PARTY_NOTICES", "bundled grammar attribution\n")
	write("dependency b/third-party-notices.txt", "bundled dependency attribution\n")
	write("LICENSE", "main module license is packaged separately\n")
	write("go-license", "fixture toolchain license\n")
	return dir, filepath.Join(dir, "THIRD_PARTY_NOTICES")
}

func TestNoticesHonorsArchitectureAndCGO(t *testing.T) {
	dir, output := noticeFixture(t)
	opts := NoticeOptions{Dir: dir, Packages: []string{"."}, Platforms: []string{"linux/arm64"}, GoLicense: filepath.Join(dir, "go-license")}
	require.NoError(t, Notices(context.Background(), output, opts))
	data, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Contains(t, string(data), "license for dependency e")
	require.NotContains(t, string(data), "license for dependency f")
	t.Setenv("CGO_ENABLED", "1")
	require.NoError(t, Notices(context.Background(), output, opts))
	data, err = os.ReadFile(output)
	require.NoError(t, err)
	require.Contains(t, string(data), "license for dependency f")
}

func TestNoticesUsesBuildGraphAndReplacementPaths(t *testing.T) {
	dir, output := noticeFixture(t)
	opts := NoticeOptions{Dir: dir, Packages: []string{"."}, Platforms: []string{"windows/amd64", "linux/amd64"}, GoLicense: filepath.Join(dir, "go-license")}
	require.NoError(t, Notices(context.Background(), output, opts))
	data, err := os.ReadFile(output)
	require.NoError(t, err)
	text := string(data)
	require.Contains(t, text, "Go standard library go")
	require.Contains(t, text, "fixture toolchain license")
	for _, name := range []string{"a", "b", "c"} {
		require.Equal(t, 1, strings.Count(text, "example.test/"+name+"@v1.0.0 (local replacement)"))
		require.Contains(t, text, "license for dependency "+name)
	}
	require.Contains(t, text, "notice for dependency a")
	require.Contains(t, text, "bundled grammar attribution")
	require.Contains(t, text, "bundled dependency attribution")
	require.NotContains(t, text, "dependency d")
	require.NotContains(t, text, "main module license")
	require.NotContains(t, text, dir)
	opts.Platforms = []string{"linux/amd64", "windows/amd64", "linux/amd64"}
	require.NoError(t, Notices(context.Background(), output, opts))
	second, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Equal(t, data, second, "platform order and repeated dependencies must not change output")
	opts.Tags = "extra"
	require.NoError(t, Notices(context.Background(), output, opts))
	tagged, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Contains(t, string(tagged), "license for dependency d")
	opts.Tags = ""
	t.Setenv("GOFLAGS", "-tags=extra")
	require.NoError(t, Notices(context.Background(), output, opts))
	inherited, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Equal(t, tagged, inherited, "default options must inherit the caller's GOFLAGS")
}

func TestNoticesFailsWithoutReplacingOutput(t *testing.T) {
	for _, failure := range []string{"missing-license", "empty-license", "go-license", "query", "unmatched-pattern", "platform", "packages", "canceled"} {
		t.Run(failure, func(t *testing.T) {
			dir, output := noticeFixture(t)
			require.NoError(t, os.WriteFile(output, []byte("existing output"), 0o644))
			opts := NoticeOptions{Dir: dir, Packages: []string{"."}, Platforms: []string{"linux/amd64"}, GoLicense: filepath.Join(dir, "go-license")}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			message := ""
			switch failure {
			case "missing-license":
				require.NoError(t, os.Remove(filepath.Join(dir, "dependency a/LICENSE")))
				message = "no license file for example.test/a"
			case "empty-license":
				require.NoError(t, os.WriteFile(filepath.Join(dir, "dependency a/LICENSE"), []byte(" \n"), 0o644))
				message = "no license file for example.test/a"
			case "go-license":
				require.NoError(t, os.WriteFile(opts.GoLicense, nil, 0o644))
				message = "Go license is empty"
			case "query":
				opts.Packages = []string{"./missing"}
				message = "go list"
			case "unmatched-pattern":
				require.NoError(t, os.Mkdir(filepath.Join(dir, "missing"), 0o755))
				opts.Packages = []string{"./missing/..."}
				message = "no packages matched"
			case "platform":
				opts.Platforms = []string{"linux"}
				message = "platform must be GOOS/GOARCH"
			case "packages":
				opts.Packages = nil
				message = "at least one Go package"
			case "canceled":
				cancel()
				message = "context canceled"
			}
			require.ErrorContains(t, Notices(ctx, output, opts), message)
			data, err := os.ReadFile(output)
			require.NoError(t, err)
			require.Equal(t, "existing output", string(data))
		})
	}
}
