package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/stperic/common/artifact"
	"github.com/stperic/common/release"
)

func run(args []string) error {
	if len(args) > 0 && args[0] == "validate-version" {
		if len(args) != 2 {
			return fmt.Errorf("validate-version requires one release version")
		}
		return artifact.ValidateVersion(args[1])
	}
	if len(args) == 0 {
		return fmt.Errorf("usage: zzrelease pack|checksums --output FILE INPUT...; zzrelease notices --output FILE [--tags TAGS] [--platforms GOOS/GOARCH,...] PACKAGE...; zzrelease sign --identity URL@REF --issuer URL CHECKSUMS")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	output := f.String("output", "", "output archive or checksum list")
	identity := f.String("identity", "", "exact certificate workflow identity including tag ref")
	issuer := f.String("issuer", "", "certificate OIDC issuer")
	tags := f.String("tags", "", "Go build tags for dependency notices")
	platforms := f.String("platforms", "", "comma-separated GOOS/GOARCH targets for dependency notices")
	goLicense := f.String("go-license", "", "Go toolchain license when relocated from GOROOT/LICENSE")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if args[0] == "sign" {
		if len(f.Args()) != 1 || *output != "" {
			return fmt.Errorf("sign requires one checksum file")
		}
		return release.SignChecksums(context.Background(), f.Arg(0), *identity, *issuer, os.Stdout)
	}
	if *output == "" {
		return fmt.Errorf("--output is required")
	}
	switch args[0] {
	case "notices":
		opts := release.NoticeOptions{Packages: f.Args(), Tags: *tags, GoLicense: *goLicense}
		if *platforms != "" {
			opts.Platforms = strings.Split(*platforms, ",")
		}
		return release.Notices(context.Background(), *output, opts)
	case "pack":
		return release.Pack(*output, f.Args())
	case "checksums":
		return release.Checksums(*output, f.Args())
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "zzrelease:", err)
		os.Exit(1)
	}
}
