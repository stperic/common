# MCP OAuth authority

`oauth.Server[B]` owns OAuth authorization codes, PKCE S256, rotating refresh tokens, resource audiences, replay revocation, browser sessions and their durable state. It has no router roles, routes, provider configuration, HTML, or product imports. The existing `common/mcp` transport API is unchanged.

A consumer supplies a comparable, JSON-serializable binding and three policy callbacks:

- `Authenticate(ctx, credential)` verifies the initial credential and returns its stable binding.
- `Resolve(ctx, binding)` checks that the identity and its credential version are still valid, then returns display metadata. This runs on every browser/token authentication and refresh; suspension, key rotation and tenant membership remain consumer decisions.
- `Authorize(ctx, binding, resource)` checks the current permission for the registered resource. Consent, access-token authentication and refresh all apply it. A stored grant is not permanent permission.

A binding must contain no reusable credentials. Keep its JSON schema stable when upgrading an existing installation. For example, one product can bind a key ID, credential version and role. A different consumer can bind tenant, project, actor, target, stage, operation, worktree, base, grant epoch and human-approval reference. Its `Resolve` and `Authorize` callbacks consult its existing grant authority; these fields do not become a shared RBAC taxonomy. `TestSecondConsumerExactPermissionAndOwnership` exercises that second shape and live permission removal without importing either product.

`Resolve`, `Authorize` and the renderer run inside the authority's serialized transaction and must not do network I/O or reenter the authority. Consumers with database-backed policy should provide a current local policy view or design an explicit transaction integration before adopting this package; remote zztrace authorization is not implemented by this library. Credential verification and client metadata fetching run outside the state mutex, and HTTP request/response I/O never holds it.

## Integration

Construct one `Server` with a fixed, canonical issuer, explicit resource paths and scopes, cookie names, a state path and an autoescaped `Render(io.Writer, Page)` callback. Use `html/template`; parse product templates once. Discovery never trusts request Host or forwarded headers. HTTPS is required except for an explicit loopback issuer. HTTPS requires both cookie names to start with `__Host-`, for example `__Host-myapp_session` and `__Host-myapp_csrf`, and rejects a nonempty `LegacyPath`. Explicit loopback HTTP uses separate plain names such as `myapp_session` and `myapp_csrf`; only that mode permits `LegacyPath`.

Route `ServeHTTP` to:

- `GET /.well-known/oauth-authorization-server` and `GET /.well-known/oauth-protected-resource{resource.Path}`.
- `GET/POST /oauth/authorize`, `GET/POST /oauth/connections`, `POST /oauth/logout`.
- `POST/OPTIONS /oauth/register`, `/oauth/token`, `/oauth/revoke`.

`Authenticate(ctx, token, absoluteResource)` returns the live binding. The consumer then runs its normal application authorization and quota path. `OwnsAccessToken` distinguishes an issued token by durable ownership, never by a prefix that might collide with native API keys. A consumer must only accept OAuth credentials on the registered resource endpoints or their explicitly preserved in-process dispatch context. Cookies must not establish MCP or compatibility API identity.

For a separate browser client:

- `Bootstrap` returns an authentication indicator, expiry and a CSRF proof. The session token appears only in an HttpOnly cookie.
- `Login` verifies the supplied credential, writes the session before setting its cookie, and replaces an existing session. Its returned CSRF proof replaces the caller's previous proof. A bad explicit credential never borrows an existing cookie identity.
- `BrowserSession` resolves the live binding. Mount it only on the consumer's intended browser-management/self routes; an explicit API credential must take precedence, including explicit invalid or empty credentials.
- `CheckBrowserMutation` requires the exact configured Origin plus the browser-bound CSRF proof. JSON clients send `X-CSRF-Token`; bounded form clients parse the body first. Call it for every cookie-authenticated mutation.
- `Connections` and `RevokeConnection` enforce exact live-binding ownership, including all fields in `B`. Foreign/absent grant revocations are indistinguishable no-ops.
- `Logout` persists an existing session's revocation before clearing its cookie and rotating the proof. Missing/unknown sessions clear cookies without writing state. It also requires Origin/CSRF; bootstrap again before the next sign-in.

The consumer bounds and decodes its API bodies, maps error sentinels to its HTTP envelope, returns `Cache-Control: no-store`, and never serializes the binding as public session data. Session APIs do not expose raw authorization codes, session tokens or refresh tokens. Registration and credential-login budgets are independent.

Cookies are host-only, HttpOnly, SameSite=Lax and root-scoped. HTTPS sets Secure and requires the `__Host-` names, so conforming browsers reject parent-domain or scoped cookies with those names. Set and deletion responses preserve Secure, `Path=/` and no Domain. See the [HTTPWG host-prefix contract](https://httpwg.org/http-extensions/draft-ietf-httpbis-rfc6265bis.html#name-the-__host-prefix).

`BrowserOptions.LegacyPath` is only for loopback HTTP: it clears an earlier same-name scoped cookie and promotes a verified session to the root path. All repeated active session or CSRF names fail closed, including identical values and separate Cookie headers. A missing CSRF cookie does not prevent a read-only session lookup; mutations still require the valid session-bound proof. Call `StripCookies` with every active and historical private cookie name on every provider or cluster forward, even when an explicit native key authenticated that request. Forward unrelated cookies only according to the consumer's existing policy.

When upgrading HTTPS from plain names, require a fresh bootstrap and explicit sign-in. Never accept or promote old plain cookie values, even if their opaque session still resolves: the [Cookie header does not convey Domain or Path provenance](https://httpwg.org/http-extensions/draft-ietf-httpbis-rfc6265bis.html#section-4.2.2). Old plain cookies may remain in the browser but confer no HTTPS authority and must still be stripped before forwarding. The persisted state format and existing OAuth grants and tokens do not change.

## Browser proof lifetime

The proof is a random nonce plus a hex HMAC-SHA256, separated by a dot. The HMAC covers length-framed session-cookie and nonce values; the session cookie itself is never exposed. A 256-bit key belongs to one authority instance, is generated before opening its state writer, and is never persisted. Startup returns an entropy error before acquiring file ownership. Anonymous proofs bind an empty session value. Validation requires the cookie and submitted proof to match, verifies its session binding in constant time, and rejects malformed or conflicting proofs.

Successful JSON and HTML explicit sign-in rotates the proof with the new session; logout rotates it to an anonymous proof. `Bootstrap` and HTML reads reuse a valid proof for their session, avoiding disruption between tabs with the same identity. A delayed old bootstrap response cannot make its proof valid for a newer session. Existing persisted sessions survive restart, but their process-local proofs need a fresh bootstrap or page load. Invalid credentials and failed persistence publish no replacement cookies. A post-rename durability error preserves the committed server state but returns failure without publishing new browser authority; bootstrap before deciding whether to sign in again.

These rules follow [OWASP's session-bound signed double-submit guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html#signed-double-submit-cookie-recommended). A client retains the proof for the identity its page displays and refreshes identity and proof together; it must not silently retry an old mutation under a new identity.

## Persistence and lifetime

A single mutex serializes the complete protocol transaction and one state store. An exclusive `atomicfile.Lock(statePath + ".lock")` prevents multiple authorities from writing the same file. Stop routing requests, then call `Close`; release it on constructor failures too. A second instance cannot open that state until the first has closed. `Close` is idempotent and later authenticated operations fail closed.

The JSON file preserves the previous field layout and hashes protocol/session secrets before storage. Consumer binding fields stay in their original `identity` object. Atomic writes use mode 0600 and retain committed bytes for rollback before rename. `atomicfile.ErrPostRenameDurability` means the new bytes are already authoritative but the parent-directory durability could not be confirmed; memory is not rolled back and callers receive failure rather than an uncommitted credential. Protect the containing directory and backup metadata. On Windows, deployments must supply appropriate directory/file ACLs; a Unix mode bit is not an ACL policy.

State, pending authorizations, live grants, refresh history, client metadata and HTTP bodies are bounded. Client metadata requests require public DNS results, pin the selected IP, disable redirects/proxies, and use time and size limits. This is a local-file authority for a single active process, not a distributed authorization server.
