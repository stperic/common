# common

Tools and libraries shared across projects. The Go module is `github.com/stperic/common`; its first consumers are zzRouter and zztrace. The repository is private. Releases use immutable Go module tags and authenticated Git access.

The initial packages handle installation and release delivery, extracted from zzRouter with its Apache 2.0 license and notices. Add other shared capabilities as focused packages with their own tests and clear consumers. Keep command entry points in `cmd/` and reusable code in the package that owns the concern. Product-specific policy stays in each product.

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

The MCP implementation and tests moved from the local `zzmcp` module. zztrace and zzRouter use this package; the original repository retains historical source and trace evidence. The owner selected Apache-2.0 for the MCP component on 2026-10-18. The root license covers this module, with the original zzRouter attribution preserved in NOTICE. Repository visibility is private; source and release access require authorization even though recipients receive Apache-2.0 rights.

`cmd/zzrelease` exposes `pack`, `checksums`, `notices`, `sign` and `validate-version`. For example, from a consumer module:

```sh
go run github.com/stperic/common/cmd/zzrelease validate-version 0.1.0-rc.1
go run github.com/stperic/common/cmd/zzrelease notices --output THIRD_PARTY_NOTICES ./cmd/product
go run github.com/stperic/common/cmd/zzrelease pack --output dist/product.tar.gz build/product LICENSE NOTICE
go run github.com/stperic/common/cmd/zzrelease checksums --output dist/checksums.txt dist/product.tar.gz
go run github.com/stperic/common/cmd/zzrelease sign --identity "$RELEASE_IDENTITY" --issuer https://token.actions.githubusercontent.com dist/checksums.txt
```

`notices` queries the compiled package graph, including replacement modules, and includes the Go standard-library license and dependency LICENSE/COPYING/NOTICE files, including published third-party notices. It uses the current build environment by default. For cross-built binaries, pass `--platforms linux/amd64,linux/arm64` and any `--tags release`; set `CGO_ENABLED` to match the product build. Missing licenses or failed graph queries leave an existing output untouched. Package the product's own LICENSE and NOTICE separately.

Official Go distributions keep their license at `GOROOT/LICENSE`. For a distribution that relocates it, pass the exact toolchain license with `--go-license PATH`, for example `"$(brew --prefix go)/LICENSE"` for Homebrew.

Signing runs the caller's pinned `cosign` executable inside the product release job. It does not move signing into another workflow or choose a publisher from downloaded metadata. Verification requires the exact tag identity, Sigstore bundle v0.3, transparency evidence and an observed signing time. The embedded public trust material was carried from zzRouter; changing that trust is a separate reviewed dependency update.

Installation directories and staging parents must be owned by the caller. Hold `install.Lock` while staging or activating. `Stage` refuses an existing version; `ReplaceLinks` validates existing symlinks and restores earlier links if a later rename fails. Each symlink replacement is atomic, but several replacements are not one crash-atomic transaction. Products needing one switch for a binary group can point one directory symlink at a complete version, as zztrace does. These primitives do not promise power-loss durability, service health or database rollback.

The router integration keeps its launcher pairing, legacy layouts, pruning, updater privileges and health confirmation. zztrace manages its two MVP CLI binaries and leaves evidence databases untouched. zzfuse can use the release primitives later; its Compose services, persistent volumes and database migrations remain product code.

Development uses Go 1.26.11 or later:

```sh
go test -race ./...
go vet ./...
go build ./...
```

Consumers set `GOPRIVATE=github.com/stperic/common` and authenticate Git to GitHub with an account or read-only deploy key that can read this repository. This avoids sending private module paths to the public Go proxy and checksum service. CI must keep credentials and private source caches out of public or fork-accessible jobs.

Before merging consumer integration, pin an immutable published module version, verify authenticated access, remove local sibling directives, and pass the required local checks. Batch main-branch publication after local validation, then inspect hosted CI for platform-only failures. Require green hosted CI before an explicitly requested release tag. Product release signing and native installation qualification remain with each product.
