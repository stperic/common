# Client foundations release preparation

Candidate: **client foundations**, not published. Consumers may pin the reviewed, published commit using its Go pseudo-version. A tagged release such as **v0.4.0** is a separate, explicitly authorized action. The remote repository's current tags were checked on 2026-11-12; v0.3.1 is the latest published tag and v0.4.0 is unused. Recheck immediately before publishing a tag. This document prepares publication and consumer migration; it does not claim a release or immutable consumer pin.

## Release notes

- Add `secrets`: authenticated encrypted records, revision-checked changes, explicit managed/external/disabled ownership, separate protection-key loading, rotation and safe metadata.
- Add `mcp/oauth`: reusable HTTP authorization and browser sessions with consumer-owned identity and permission callbacks, resource-bound grants, replay handling, exact-origin CSRF, live revocation and expiry. Product pages and role policies remain outside common.
  Preserve standard-client refresh compatibility: an omitted resource retains the grant's original audience, and the original permission with optional `offline_access` is normalized to that permission. Explicit blank, wrong or repeated resources and expanded permissions remain rejected; authorization-code exchange still requires the exact resource.
  HTTPS browser authorities require `__Host-` cookie names and no legacy scoped path. Loopback HTTP uses distinct plain names. Repeated active cookie names fail closed even when values match. Upgrading an HTTPS consumer from plain names requires explicit re-login; old values are never promoted, and consumers strip both historical and active private names before forwarding.
- Add `atomicfile`: durable atomic replacement and exclusive file ownership, including a distinct error when replacement committed but directory durability could not be confirmed.
- Add `httpclient`: origin-bound redirect handling for credential headers and replayed bodies. Callers still own initial destination trust and TLS policy.
- Preserve existing MCP schema, transport and delivery APIs used by zzRouter and zztrace. Installation persistence now uses the shared atomic owner.

## Consumer contract

zzRouter uses all four packages. The browser and terminal remain clients of its existing services. zztrace's MCP transport remains stdio/Unix identity; this release does not enable remote browser authentication or replace its transaction-bound permission model.

The new secret store requires an externally provisioned protection key. Never silently generate a key beside encrypted state or return secret values from management APIs. Back up encrypted state and its separately protected key together through the operator's recovery procedure. Windows protection and locking require native runtime qualification in addition to cross-compilation.

`atomicfile.ErrPostRenameDurability` means new bytes are already visible. Consumers must publish committed state in memory and report the durability warning; treating it as rollback can leave disk and active identity divergent. It does not promise a transaction over multiple files.

## Publication and pinning sequence

1. Finish independent reviews and local common race/vet/build checks, plus both consumer suites against the candidate source. Record exact results in the router continuation report.
2. Review and commit the owned common changes on the integration branch, preserving unrelated work. Publish the reviewed commit through the repository's authorized process. A release tag requires separate explicit authorization; if authorized, use an unused immutable tag such as `v0.4.0` and never move an existing tag.
3. In zzRouter, with workspace substitution disabled, run `GOWORK=off GOPRIVATE=github.com/stperic/common go get github.com/stperic/common@<published-commit-or-tag>`, inspect only the intended module/sum changes, and verify `go list -m github.com/stperic/common` reports the immutable tag or Go pseudo-version resolved from that published commit.
4. Run router build, vet, lint and full race tests without the integration workspace. Verify zztrace compatibility against the published artifact; adopting new capabilities in zztrace is a separate feature.
5. Verify authenticated access to the immutable module and the required local consumer checks before merging. Batch main-branch publication after local validation; inspect hosted CI for platform-only failures after publication. Require green hosted CI before any explicitly requested release tag. Keep private source caches out of public or fork-accessible jobs. Live deployment remains a separate action.

Until publication, the router's recorded Go workspace is the explicit integration mechanism. Leave the existing published dependency pin truthful; do not substitute an invented checksum, an unpublished version or a sibling `replace` directive.
