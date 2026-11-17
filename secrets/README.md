# Protected credential records

`common/secrets` owns encrypted, revisioned storage. Consumers decide what a credential means, who may change it, which destination may receive it, and how an accepted change becomes active. zzRouter uses provider and registry records; zztrace can use the same mechanism for forge or integration credentials without importing router types.

The store uses AES-256-GCM with a fresh random nonce for each write and authenticated format metadata. IDs, field names and values are encrypted together. The format is versioned and bounded. It detects a wrong key or modified ciphertext; it does not detect an attacker restoring an older valid backup. Protect the directory, backups, key source and host accordingly. Encryption does not protect against a compromised process that legitimately holds the key.

## Ownership and writes

Open one store per path and close it at service shutdown. An OS advisory lock excludes other cooperating writers until close or process exit. The lock file stays in place. Never unlink it while any process could own it; directory ownership is the caller's responsibility.

An absent record has mode `external` and revision zero. A consumer may resolve its external source in that mode. `Replace` stores a complete managed record with a new revision. `Remove` erases its values and retains mode `disabled`, preventing an old external credential from silently becoming active. `UseExternal` explicitly returns that choice to the consumer. Every mutation supplies the revision it observed. Concurrent stale writes return `ErrConflict`.

Snapshots defensively copy their maps. Use `Record.Metadata()` for API results. Record JSON and diagnostic formatting also expose only metadata; explicitly accessing `Values` returns secrets and must remain inside trusted application code. The library never logs values. Consumers must keep request bodies, provider errors and raw maps out of logs and tracing.

Writes replace the encrypted file atomically after file sync. A failure before rename leaves the previous disk and memory state intact. `atomicfile.ErrPostRenameDurability` means the new state is already visible, but parent-directory durability could not be confirmed. Memory follows the committed bytes, and callers must report the uncertainty rather than retry an obsolete revision. Windows does not provide the Unix directory-sync guarantee through this primitive. Filesystem and storage-device guarantees still apply.

## Keys and unattended services

`Open` requires a separately provisioned 32-byte key. It never generates a key, saves one next to the ciphertext, or falls back to plaintext. `LoadKeyFile` accepts either exactly 32 raw bytes or their strict base64 encoding. Provision that file through the service's protected secret mechanism, outside the ordinary configuration/export tree. A product's startup configuration may name the file; a remote API must not accept arbitrary key-file paths.

On Unix, the key must be a regular file with owner-only permissions, usually `0400` or `0600`. On Windows, the loader checks the opened file's owner and DACL: only the current service identity, SYSTEM and Administrators may receive access. It rejects unrestricted or unsupported ACL entries. `chmod` alone is not Windows protection. The service account must be able to read its key without an interactive login.

Back up encrypted state and the key separately under appropriate access control. Losing either loses access to stored credentials. Before restore, stop the writer, restore the matching pair, and verify an application operation. Restore into an owned directory, preserve the protection on the key, and rotate credentials if the backup's custody is uncertain.

`RotateKey` reencrypts the store and preserves record revisions. Provision and retain the replacement key first. Keep the old key until the encrypted write and restart using the new key have been verified. Switching the external key source and encrypted file is not one transaction; retain both keys during the transition so interruption is recoverable. A same-key rotation is rejected. Provider API-key replacement is a separate `Replace` operation, with upstream validation supplied by the product.

## Consumer responsibilities

A router adapter can store `{api_key, endpoint}` under a provider ID; a trace
adapter can store `{token, project}` under a forge-integration ID. Both call
`Replace(ctx, id, expectedRevision, values)` and receive the same safe metadata
and conflict semantics. Their field validation and user permissions remain in
their respective services. Record isolation across these two shapes is tested,
including restart after one consumer removes a credential. No application
package is imported into this library.

Authenticate and authorize every mutation. Validate declared fields, bind a credential to its intended endpoint, suppress cross-origin credential redirects, and translate errors without including upstream response bodies. Keep one effective snapshot for endpoint, headers and credential revision. Scope caches by that revision so an old in-flight request cannot populate current authenticated results.

Do not serialize credentials into ordinary config, synchronize them to other machines implicitly, or inject managed values into the process environment. Activation and publication may fail after storage succeeds; report those states honestly. The store promises atomicity for its own encrypted file, not across a product's configuration, catalog or external services.

## Offline validation

`ValidateState(data, key)` authenticates encrypted snapshot bytes and validates their record format using the live store decoder, without opening or locking a store or writing a file. Recovery tools supply a separately held key. This detects damage and a mismatched key; it does not detect rollback to an older valid snapshot or establish who supplied the backup. Consumers own archive custody, limits, installation locking and staged activation.
