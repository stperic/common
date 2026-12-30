# common

Go packages for downloading, verifying, installing and releasing software,
plus libraries for MCP servers, OAuth, credential storage and HTTP clients.
[zzRouter](https://github.com/stperic/zzrouter) uses these packages.

## Install

With Go 1.26.12 or later, add the package you need from your Go module.
For example, to use the HTTP redirect policy, run

```sh
go get github.com/stperic/common/httpclient@latest
```

Go records the selected version in `go.mod`. Commit that file and `go.sum`
so other builds use the same version. See [releases](https://github.com/stperic/common/releases)
for published versions.

## Packages

| Package | Owns | Caller retains |
| --- | --- | --- |
| `download` | Resumable transfers, bounded files, stall detection, partial-file cleanup | HTTP client, credentials, URL policy |
| `retry` | Existing network classification, backoff and cancellation | Retry loop and limits |
| `artifact` | Offline Sigstore bundles, SHA256, canonical versions, bounded tar/zip extraction | Exact publisher workflow, issuer, version and binary matcher |
| `install` | Process locks, immutable staging, symlink activation and error restoration | Prefix ownership, binary set, history, service and database lifecycle |
| `release` | Deterministic packaging, sorted checksums, cosign signing and verification | Native/cgo builds, tool pins, release job and publication |
| [`mcp`](mcp/README.md) | MCP schemas, structured errors/results, server configuration, stdio and HTTP transport | Tools, routing, authorization, domain error bodies and summaries |
| [`mcp/oauth`](mcp/oauth/README.md) | HTTP OAuth and browser-session mechanisms, resource-bound grants, expiry, revocation and ownership checks | Identity verification, live permission policy, registered resources and page rendering |
| [`secrets`](secrets/README.md) | Encrypted versioned records, external key loading, rotation, explicit ownership modes and safe metadata | Field schema, access policy, endpoint binding, activation, backup custody and key provisioning |
| [`atomicfile`](atomicfile/README.md) | Durable replacement, read-only snapshots and exclusive file ownership | Directory ownership, filesystem policy and transactions spanning several resources |
| [`httpclient`](httpclient/README.md) | Same-origin redirect protection for headers and request bodies | Initial destination trust, TLS policy and unsigned CDN download handling |

## Release tools

`cmd/zzrelease` exposes `pack`, `checksums`, `notices`, `sign` and
`validate-version`. These examples assume a consumer module with `common`
in `go.mod`. Replace the product paths and supply your signing identity.

```sh
go run github.com/stperic/common/cmd/zzrelease validate-version 0.1.0-rc.1
go run github.com/stperic/common/cmd/zzrelease notices --output THIRD_PARTY_NOTICES ./cmd/product
go run github.com/stperic/common/cmd/zzrelease pack --output dist/product.tar.gz build/product LICENSE NOTICE
go run github.com/stperic/common/cmd/zzrelease checksums --output dist/checksums.txt dist/product.tar.gz
go run github.com/stperic/common/cmd/zzrelease sign --identity "$RELEASE_IDENTITY" --issuer https://token.actions.githubusercontent.com dist/checksums.txt
```

`notices` queries the compiled package graph, including replacement modules, and collects the Go standard-library license and dependency LICENSE/COPYING/NOTICE files, including published third-party notices. It uses the current build environment by default. For cross-built binaries, pass `--platforms linux/amd64,linux/arm64` and any `--tags release`. Set `CGO_ENABLED` to match the product build. Missing licenses or failed graph queries leave an existing output untouched. Package the product's own LICENSE and NOTICE separately.

Official Go distributions keep their license at `GOROOT/LICENSE`. For a distribution that relocates it, pass the exact toolchain license with `--go-license PATH`, for example `"$(brew --prefix go)/LICENSE"` for Homebrew.

Signing runs the caller's pinned `cosign` executable inside the product release job. It does not move signing into another workflow or choose a publisher from downloaded metadata. Verification requires the exact tag identity, Sigstore bundle v0.3, transparency evidence and an observed signing time. Review changes to the embedded public trust material separately from product releases.

## Installation safety

Use installation directories and staging parents owned by the caller. Hold
`install.Lock` while staging or activating. `Stage` refuses an existing version.
`ReplaceLinks` validates existing symlinks and restores earlier links if a
later rename fails. Each replacement is atomic. To switch a group of binaries
in one operation, point a single directory symlink at a complete version.
The application handles service health checks and database rollback.

## Development

Run the following checks from the repository root with Go 1.26.12 or later
and a C compiler for the race detector.

```sh
go mod verify
go build ./...
go vet ./...
go test -race -timeout 10m ./...
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
See [NOTICE](NOTICE) for attribution.
