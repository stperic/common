# zzinstall instructions

This module owns artifact delivery, verification, staging and release packaging shared by zzRouter and zztrace. Keep product naming, publisher authority, service privileges, database migrations and rollback history in consumers. Read README.md before changing a boundary.

Preserve extracted behavior and move tests with code. Do not import a consumer module. Changes to shared contracts require checking all callers in sibling zzrouter and zztrace checkouts. Format changed Go files and run `go test -race ./...`, `go vet ./...` and `go build ./...` before committing.

Run installation tests only in disposable owned prefixes. Never substitute a checksum for publisher authentication on a remote release. Do not add downloaded commands or install locations to privileged protocols. Never use em dashes in user-facing strings or documentation.

The initial module is local and unpublished. Keep consumer work on an integration branch until an immutable published dependency replaces sibling paths. Publication and live deployment are separate from local development.
