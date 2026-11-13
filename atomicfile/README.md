# Durable file replacement

`WriteFile` writes a temporary file in the destination directory, applies permissions, syncs its contents, closes it, replaces the destination, then syncs the parent directory on Unix. A refused rename preserves the previous destination and cleans the temporary file. An error wrapping `ErrPostRenameDurability` is returned only after replacement: the bytes are already visible and callers must not pretend the old file remains active.

This is one-file atomic replacement, not a transaction spanning several files. Windows skips directory sync because that operation is unsupported here; this library does not claim a power-loss guarantee beyond the platform and filesystem. Windows confidentiality requires directory/file ACLs rather than Unix mode bits.

`Lock` takes a nonblocking exclusive advisory lock released by closing the returned file or by process exit. The lock file remains on disk. All writers must use the same path, and its parent must be caller-owned. Never unlink a live lock file. `install.Lock` remains a compatible entry point for existing installation consumers.

`LockWait` waits in the operating system for the same exclusive lock. Use it to serialize short synchronous read-modify-write transactions, such as client configuration changes across independent CLI processes. The wait cannot be canceled. Never hold this lock across network calls, prompts, editors or UI lifetime, and always close its file after the transaction. Nonparticipating external writers are outside advisory locking.

The replacement primitive and its regression tests were extracted from zzRouter. Shared OAuth and secret stores use the same implementation and committed-error semantics.

`ReadFile` reads a complete snapshot without a writable lock file. On Windows its read-only handle shares delete access, and `WriteFile` uses `FileRenameInfoEx` with POSIX replacement semantics so an existing reader can finish reading the previous file. This requires a Windows filesystem supporting that operation; unsupported operations return an error and preserve the old destination. Pair these APIs for concurrent snapshot reads and replacement on Windows; an arbitrary `os.ReadFile` handle does not grant replacement sharing. External writers that edit an open file in place are outside this guarantee.
