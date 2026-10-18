# common

Tools and libraries shared across projects. The Go module is `github.com/stperic/common`; its first consumers are zzRouter and zztrace. The repository is currently local and has not been published to GitHub or the Go proxy.

The initial packages handle installation and release delivery, extracted from zzRouter with its Apache 2.0 license and notices. Add other shared capabilities as focused packages with their own tests and clear consumers. Keep command entry points in `cmd/` and reusable code in the package that owns the concern. Product-specific policy stays in each product.

| Package | Owns | Caller retains |
| --- | --- | --- |
| `download` | Resumable transfers, bounded files, stall detection, partial-file cleanup | HTTP client, credentials, URL policy |
| `retry` | Existing network classification, backoff and cancellation | Retry loop and limits |
| `artifact` | Offline Sigstore bundles, SHA256, canonical versions, bounded tar/zip extraction | Exact publisher workflow, issuer, version and binary matcher |
| `install` | Process locks, immutable staging, symlink activation and error restoration | Prefix ownership, binary set, history, service and database lifecycle |
| `release` | Deterministic packaging, sorted checksums, cosign signing and verification | Native/cgo builds, tool pins, release job and publication |
| [`mcp`](mcp/README.md) | MCP schemas, structured errors/results, server configuration, stdio and HTTP transport | Tools, routing, authorization, domain error bodies and summaries |

The MCP implementation and tests moved from the local `zzmcp` module. zztrace and zzRouter use this package; the original repository retains historical source and trace evidence. Its licensing remains undecided, matching its previous status. The Apache 2.0 license and notice cover the installation code extracted from zzRouter.

`cmd/zzrelease` exposes `pack`, `checksums`, `sign` and `validate-version`. For example, from a consumer module:

```sh
go run github.com/stperic/common/cmd/zzrelease validate-version 0.1.0-rc.1
go run github.com/stperic/common/cmd/zzrelease pack --output dist/product.tar.gz build/product LICENSE NOTICE
go run github.com/stperic/common/cmd/zzrelease checksums --output dist/checksums.txt dist/product.tar.gz
go run github.com/stperic/common/cmd/zzrelease sign --identity "$RELEASE_IDENTITY" --issuer https://token.actions.githubusercontent.com dist/checksums.txt
```

Signing runs the caller's pinned `cosign` executable inside the product release job. It does not move signing into another workflow or choose a publisher from downloaded metadata. Verification requires the exact tag identity, Sigstore bundle v0.3, transparency evidence and an observed signing time. The embedded public trust material was carried from zzRouter; changing that trust is a separate reviewed dependency update.

Installation directories and staging parents must be owned by the caller. Hold `install.Lock` while staging or activating. `Stage` refuses an existing version; `ReplaceLinks` validates existing symlinks and restores earlier links if a later rename fails. Each symlink replacement is atomic, but several replacements are not one crash-atomic transaction. Products needing one switch for a binary group can point one directory symlink at a complete version, as zztrace does. These primitives do not promise power-loss durability, service health or database rollback.

The router integration keeps its launcher pairing, legacy layouts, pruning, updater privileges and health confirmation. zztrace manages its two MVP CLI binaries and leaves evidence databases untouched. zzfuse can use the release primitives later; its Compose services, persistent volumes and database migrations remain product code.

Development uses Go 1.26.9 or later:

```sh
go test -race ./...
go vet ./...
go build ./...
```

Before merging consumer integration into a published product, publish an immutable module revision, replace local sibling directives with that version, and run clean hosted CI and the signed release smoke test. No public release or native Windows/Linux qualification is claimed by the local macOS trial.
