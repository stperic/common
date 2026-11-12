# Credential-bearing HTTP redirects

`SameOrigin(client)` returns a shallow client copy that shares transport/pools
but rejects redirects to another scheme or host before replaying a request.
This covers credentials in custom headers and request bodies, including HTTP
307/308 replay. TLS downgrades and redirect user-info are refused. The original
client is unchanged, same-origin redirects remain available, and a stricter
existing redirect policy still runs. Exact authority comparison is conservative
about explicit default ports. Redirect chains are bounded to ten hops.

Use it for coordinator/API clients and authenticated provider requests. It does
not validate the initially configured destination or authenticate that server;
those remain caller responsibilities. Public metadata retrieval may refuse all
redirects. Downloads using signed CDN links need an explicit unsigned cross-origin
policy that removes every provider credential header, rather than this policy.
