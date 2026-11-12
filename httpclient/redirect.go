// Package httpclient provides explicit policies for credential-bearing HTTP clients.
package httpclient

import (
	"errors"
	"net/http"
	"strings"
)

// SameOrigin clones client while sharing its transport and pools. It prevents
// redirect replay of credentials in headers or bodies to another scheme/host,
// including TLS downgrades. Exact authority matching is deliberately conservative:
// an added default port is refused too. A stricter caller policy is preserved.
// Client must be non-nil. Signed CDN downloads need a separate unsigned policy.
func SameOrigin(client *http.Client) *http.Client {
	protected := *client
	previous := client.CheckRedirect
	protected.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("too many HTTP redirects")
		}
		if req.URL.User != nil || len(via) > 0 && (!strings.EqualFold(req.URL.Host, via[0].URL.Host) || req.URL.Scheme != via[0].URL.Scheme) {
			return http.ErrUseLastResponse
		}
		if previous != nil {
			return previous(req, via)
		}
		return nil
	}
	return &protected
}
