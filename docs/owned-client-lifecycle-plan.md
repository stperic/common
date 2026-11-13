# Owned public OAuth client lifecycle

The native provider gateway in zzRouter is a standard PKCE client on a separate
origin. Its tokens exist only in bounded server memory. It must retire an
authorization even when code/refresh responses are lost or consent arrives late.
Use the existing OAuth client/grant store and serialized transaction. Do not add
an authorization-state ledger, public cleanup endpoint, product policy or a second
authority.

Options declares bounded named owned-client templates (name, one exact callback,
registered resource path). CreateOwnedClient mints a fresh reserved-prefix public
client from a declared template before each browser authorization. The gateway
knows that client ID before any network exchange. RetireOwnedClient removes only
that declared owner's exact stored client/audience grants and pending consent;
ResetOwnedClients performs the same operation for that template at generation
start/stop. Deleted reserved IDs cannot be fetched, registered or reused. Owned
callbacks do not permit variable loopback ports. Authorize, approval, token and
access validation preserve the exact owned audience.

Persist ownership on canonical client records. Public registration and remote
metadata decode through a public metadata DTO, excluding ownership and lifecycle
fields. Constructor reconciliation retires old stored ownership before accepting
changed/removed callback/audience declarations, without adopting unowned records.
Protect live owned clients from public metadata eviction; abandoned clients retain
finite expiry, and issued grants extend their client through existing pruning.

Every capability holds the authority mutex, checks close/cancellation, uses the
existing state save/rollback, and removes process-local pending consent only after
successful durability. Constructor errors release the state-file lock. Repeated
retirement is a no-op; foreign ownership is refused. Other clients/resources and
MCP grants remain unchanged.

Verify exact callbacks/audience, metadata ownership injection in both paths,
pending/late-consent retirement, lost code/refresh responses, restart reset,
declaration changes, foreign-owner isolation, serialized refresh/retirement,
bounded capacity, cancellation, persistence rollback and post-rename outcomes.
Run focused and full race, vet/build/module checks, Windows/Linux cross-builds,
and independent cold review before publication. Verify existing Router and trace
consumers with their policy/SDK contracts. No consumer pins a sibling worktree for
publication; use an immutable published module revision.

## Verification

Implemented against published common base d0cad280ffa6742298bd5fc628cdba302379eb55.
Full common race suite: 421 test/subtest passes across ten packages, no failures.
Vet, native build, Windows/Linux AMD64 builds, module verification and diff checks pass.
A fresh independent reviewer found no defects. A compiling Go overlay restoring
variable loopback callbacks fails the intended exact-callback assertion; the
unmodified tests pass. Router compatibility checks pass except two stale cookie
count assertions, reproduced against the unchanged published base and reported
to the Router integration owner. Consumer sources are not modified by the check.

zztrace compatibility using a temporary module file and this exact common tree
passed its full race suite: 1,401 test/subtest passes with no failures. The normal
source checkout and module files were unchanged. Its native consumer build also
passed. No production functional tests were substituted with these fixtures.
