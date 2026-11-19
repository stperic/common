# Console account callback login review

**Standards applied**

- `AGENTS.md`, `README.md`, `mcp/oauth/README.md`, and the supplied zzRouter Go review skill. `.Codex/references/stack.md` and `.Codex/references/conventions.md` are absent; review covers correctness, clarity, tests and stated common contracts.

**✅ Strengths**

- One login/session implementation preserves CSRF, peer admission, live binding resolution, persistence rollback and cookie publication after commit. Consumer identity policy remains outside common.
- Tests distinguish callback execution before browser validation, binding revocation between authentication and commit, persistence failure, and explicit credential rejection with an existing session.
- The callback contract acknowledges that its own transaction and session persistence are separate commits.

**⚠️ Issues**

- Lifecycle · Minor · `mcp/oauth/session.go:190` · HUMAN READS: `LoginWith` invokes its potentially state-changing callback before checking whether the authority is already closed. Calling it after `Close` can consume an invitation or create an account and then return `ErrClosed`. Previously the credential verifier was read-only; the new contract explicitly permits account/grant transactions. Check `closed` under the mutex before invoking the callback, retain the final closed check for concurrent shutdown, and test that a call after `Close` invokes the callback zero times. Document that shutdown racing an already-running callback can still prevent session creation.

**🔍 Questions**

- None blocking beyond the lifecycle correction. Empty legacy credentials now consume peer admission budget; that is a bounded behavior change, not an authorization defect.

**📋 Summary**

- Verdict: **Needs revision**. Critical: 0. Major: 0. Minor: 1.
- Passed: targeted callback and legacy browser-session tests with `-race`, `go vet ./mcp/oauth`, and `git diff --check`.
- Verified the unchanged zzRouter `Login` call; no `Login` callers found in the checked zztrace tree. Full common race/vet/build and consumer integration checks remain the implementer's responsibility before publication.

Do not start fixes without the user's approval; the existing approval to implement this feature covers corrections within that scope.

## Follow-up review and validation

The lifecycle finding above is resolved: LoginWith checks closed authority under its mutex before invoking the consumer callback, and retains its final commit check. The regression verifies zero callback invocations after Close. Concurrent shutdown after an admitted callback can still prevent session persistence; callers retain the documented recovery contract.

A fresh independent review on 2026-11-16 covered all uncommitted OAuth changes, including the persisted issuer/session-bound CSRF key, migration, consent checkpoints, callback login and authorization continuation. Verdict: ready to commit and suitable for publication, with no actionable findings. No OAuth consumer exists in the checked zztrace tree.

Validation passed with Go 1.26.11: full common go test -race ./..., go vet ./..., go build ./..., and git diff --check. Consumer console tests, scoped vet and project-pinned lint passed. Live consumer upgrades, signing and full-machine reboot qualification are separate installation checks.
