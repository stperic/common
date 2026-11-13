package oauth

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// ValidateIssuer requires an origin whose spelling survives browser serialization.
// Only an explicit loopback origin may use HTTP. Request/proxy headers never select it.
func ValidateIssuer(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("OAuth issuer: %w", err)
	}
	invalid := func() error {
		return fmt.Errorf("OAuth issuer must be a canonical HTTPS origin: lowercase ASCII hostname (use punycode for international names), canonical IP spelling, no default port, trailing slash, query or fragment; HTTP is allowed only on loopback")
	}
	if u.Host == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") || u.Path != "" || u.RawPath != "" || u.Scheme != "http" && u.Scheme != "https" {
		return invalid()
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if ip != nil {
		if host != ip.String() {
			return invalid()
		}
	} else if !canonicalDNSHost(host) {
		return invalid()
	}
	port, ok := canonicalIssuerPort(u.Scheme, u.Port())
	if !ok {
		return invalid()
	}

	authority := host
	if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	if port != "" {
		authority = net.JoinHostPort(host, port)
	}
	if raw != u.Scheme+"://"+authority {
		return invalid()
	}
	if u.Scheme == "http" && host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return invalid()
	}
	return nil
}

func canonicalDNSHost(host string) bool {
	if host == "" || host != strings.ToLower(host) || len(host) > 253 {
		return false
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_') {
				return false
			}
		}
	}
	// WHATWG URL parsing interprets numeric-ending hosts as IPv4, including
	// short, octal and hexadecimal forms that net.ParseIP intentionally rejects.
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") == "" {
		return false
	}
	if strings.HasPrefix(last, "0x") && strings.Trim(strings.TrimPrefix(last, "0x"), "0123456789abcdef") == "" {
		return false
	}
	return true
}

func canonicalIssuerPort(scheme, port string) (string, bool) {
	if port == "" {
		return "", true
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 || strconv.Itoa(number) != port {
		return "", false
	}
	if scheme == "https" && port == "443" || scheme == "http" && port == "80" {
		return "", true
	}
	return port, true
}

func validateOptions[B comparable](opts Options[B]) error {
	if err := ValidateIssuer(opts.Issuer); err != nil {
		return err
	}
	if opts.StatePath == "" || opts.Authenticate == nil || opts.Resolve == nil || opts.Authorize == nil || opts.Render == nil {
		return fmt.Errorf("OAuth requires a state path, identity policy and renderer")
	}
	if len(opts.Resources) == 0 {
		return fmt.Errorf("OAuth requires at least one resource")
	}
	if err := validateOwnedClients(opts.Issuer, opts.Resources, opts.OwnedClients); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, resource := range opts.Resources {
		if !strings.HasPrefix(resource.Path, "/") || strings.HasPrefix(resource.Path, "//") || strings.ContainsAny(resource.Path, "?#%\\") || path.Clean(resource.Path) != resource.Path || seen[resource.Path] {
			return fmt.Errorf("invalid or duplicate OAuth resource path %q", resource.Path)
		}
		seen[resource.Path] = true
		if resource.Scope == "" || resource.Scope == "offline_access" {
			return fmt.Errorf("invalid OAuth scope")
		}
		for _, ch := range resource.Scope {
			if ch < 0x21 || ch > 0x7e || ch == '"' || ch == '\\' {
				return fmt.Errorf("invalid OAuth scope")
			}
		}
	}
	secure := strings.HasPrefix(opts.Issuer, "https://")
	for _, name := range []string{opts.Browser.SessionCookie, opts.Browser.CSRFCookie} {
		if err := (&http.Cookie{Name: name, Value: "validation"}).Valid(); err != nil {
			return fmt.Errorf("invalid OAuth cookie name: %w", err)
		}
		if secure && !strings.HasPrefix(name, "__Host-") {
			return fmt.Errorf("HTTPS OAuth cookies require __Host- names")
		}
		if !secure && (strings.HasPrefix(name, "__Secure-") || strings.HasPrefix(name, "__Host-")) {
			return fmt.Errorf("secure cookie names require an HTTPS issuer")
		}
	}
	if opts.Browser.SessionCookie == opts.Browser.CSRFCookie {
		return fmt.Errorf("OAuth cookie names must be distinct")
	}
	if secure && opts.Browser.LegacyPath != "" {
		return fmt.Errorf("__Host- OAuth cookies cannot use a legacy scoped path")
	}
	if p := opts.Browser.LegacyPath; p != "" && (p == "/" || !strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.ContainsAny(p, "?;#\r\n")) {
		return fmt.Errorf("invalid legacy OAuth cookie path")
	}
	return nil
}

func (s *Server[B]) scopes() []string {
	scopes := []string{}
	seen := map[string]bool{}
	for _, resource := range s.opts.Resources {
		if !seen[resource.Scope] {
			scopes = append(scopes, resource.Scope)
			seen[resource.Scope] = true
		}
	}
	return append(scopes, "offline_access")
}
