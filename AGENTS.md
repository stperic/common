# common instructions

This repository holds tools and libraries shared across projects. Its Go module is `github.com/stperic/common`. Read README.md before changing a boundary. Add focused packages for actual shared needs, with explicit consumers and tests; avoid a catch-all utility package or dependencies between unrelated capabilities.

The initial packages own artifact delivery, verification, staging and release packaging used by zzRouter and zztrace. Keep product naming, publisher authority, service privileges, database migrations and rollback history in consumers.

`mcp` owns the shared conventions over the official MCP Go SDK, moved from `zzmcp`. Keep tools, dispatch, authorization and domain schemas in consumers. Preserve SDK validation and transport contracts when adapting a consumer. The owner selected Apache-2.0 for the MCP component and private repository visibility on 2026-10-18.

Preserve extracted behavior and move tests with code. Do not import a consumer module. Changes to shared contracts require checking all callers in sibling zzrouter and zztrace checkouts. Format changed Go files and run `go test -race ./...`, `go vet ./...` and `go build ./...` before committing.

Run installation tests only in disposable owned prefixes. Never substitute a checksum for publisher authentication on a remote release. Do not add downloaded commands or install locations to privileged protocols. Never use em dashes in user-facing strings or documentation.

The repository is private. Keep consumer work on an integration branch until an immutable published dependency replaces sibling paths. Authenticate private Git downloads and set GOPRIVATE for this module; do not put its source in publicly accessible CI caches. Publication and live deployment are separate from local development.
