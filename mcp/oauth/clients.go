package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	oauth2 "github.com/go-oauth2/oauth2/v4"
	oautherrors "github.com/go-oauth2/oauth2/v4/errors"
)

func metadataClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: publicDial}}
}
func publicDial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for _, ip := range addresses {
		if !publicIP(ip) {
			return nil, fmt.Errorf("client metadata must resolve to public addresses")
		}
	}
	var dialErr error
	for _, ip := range addresses {
		var d net.Dialer
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		dialErr = err
	}
	if dialErr == nil {
		dialErr = fmt.Errorf("no addresses for client metadata")
	}
	return nil, dialErr
}
func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !(ip.Is4() && (netip.MustParsePrefix("100.64.0.0/10").Contains(ip) || netip.MustParsePrefix("169.254.0.0/16").Contains(ip)))
}
func redirectURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, false
	}
	for _, ch := range u.Host {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.ContainsRune(".-:[]", ch)) {
			return nil, false
		}
	}
	ip := net.ParseIP(u.Hostname())
	loop := u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
	return u, u.Scheme == "https" || u.Scheme == "http" && loop
}
func validRedirect(registered []string, raw string) bool {
	candidate, ok := redirectURL(raw)
	if !ok {
		return false
	}
	for _, uri := range registered {
		if uri == raw {
			return true
		}
		original, ok := redirectURL(uri)
		if !ok || original.Scheme != "http" || candidate.Scheme != "http" {
			continue
		}
		// Only the port may vary for a registered loopback callback.
		if original.Hostname() == candidate.Hostname() && original.EscapedPath() == candidate.EscapedPath() && original.RawQuery == candidate.RawQuery {
			return true
		}
	}
	return false
}

func validClientRedirect(c *client, raw string) bool {
	if c.Owner != "" {
		return len(c.Redirects) == 1 && c.Redirects[0] == raw
	}
	return validRedirect(c.Redirects, raw)
}

// Public metadata cannot assign persisted ownership or lifecycle authority.
type clientMetadata struct {
	ID         string   `json:"client_id"`
	Name       string   `json:"client_name"`
	Redirects  []string `json:"redirect_uris"`
	AuthMethod string   `json:"token_endpoint_auth_method"`
}

func (m clientMetadata) client() *client {
	return &client{ID: m.ID, Name: m.Name, Redirects: m.Redirects, AuthMethod: m.AuthMethod}
}
func validateClient(c *client) bool {
	if len(c.Name) == 0 || len(c.Name) > 200 || len(c.Redirects) == 0 || len(c.Redirects) > 10 || c.AuthMethod != "" && c.AuthMethod != "none" {
		return false
	}
	for _, uri := range c.Redirects {
		if len(uri) > 2048 {
			return false
		}
		if _, ok := redirectURL(uri); !ok {
			return false
		}
	}
	return true
}

// Include the JSON map key and reserve full-width UTC timestamps so expiry
// extension cannot exceed this budget later. Encoding also counts HTML escapes.
func clientWithinBudget(c *client) bool {
	entry := *c
	entry.CreatedAt = time.Date(9999, time.December, 31, 23, 59, 59, 999999999, time.UTC)
	entry.ExpiresAt = entry.CreatedAt
	encoded, err := json.Marshal(map[string]client{entry.ID: entry})
	return err == nil && len(encoded) <= maxClientStateBytes
}

func (s *Server[B]) register(w http.ResponseWriter, r *http.Request) {
	if !s.budgets.forPeer(requestPeer(r)).registration.Allow() {
		oauthError(w, 429, "temporarily_unavailable", "Client registration limit reached.")
		return
	}
	var metadata clientMetadata
	if err := json.NewDecoder(r.Body).Decode(&metadata); err != nil || !validateClient(metadata.client()) {
		oauthError(w, 400, "invalid_client_metadata", "Use a client name, public authentication and exact HTTPS or loopback callback URLs.")
		return
	}
	c := metadata.client()
	c.ID = randomToken("client_")
	c.AuthMethod = "none"
	c.CreatedAt = time.Now().UTC()
	c.ExpiresAt = time.Now().UTC().Add(clientTTL)
	if !clientWithinBudget(c) {
		oauthError(w, 400, "invalid_client_metadata", "Client metadata exceeds the stored size limit.")
		return
	}
	if !s.makeClientRoom(c.ID) {
		oauthError(w, 429, "temporarily_unavailable", "Client registration limit reached.")
		return
	}
	s.store.state.Clients[c.ID] = c
	if !s.commit(w) {
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"client_id": c.ID, "client_name": c.Name, "redirect_uris": c.Redirects, "token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}})
}

// GetByID implements the library's client store without network I/O.
// Server.mu covers every library call.
func (s *Server[B]) GetByID(_ context.Context, id string) (oauth2.ClientInfo, error) {
	c := s.store.state.Clients[id]
	if c == nil || c.Owner != "" && !s.matchesOwnedClient(c) || strings.HasPrefix(id, ownedClientPrefix) && c.Owner == "" {
		return nil, oautherrors.ErrInvalidClient
	}
	return c, nil
}
func (s *Server[B]) ensureClient(ctx context.Context, id string) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	s.store.prune()
	c := s.store.state.Clients[id]
	cached := c != nil && (c.ExpiresAt.IsZero() || time.Now().UTC().Before(c.ExpiresAt))
	_, evictable := s.inactiveClient()
	full := len(s.store.state.Clients) >= maxEntries && c == nil && !evictable
	s.mu.Unlock()
	if cached {
		return nil
	}
	if strings.HasPrefix(id, ownedClientPrefix) {
		return oautherrors.ErrInvalidClient
	}
	if full {
		return oautherrors.ErrInvalidClient
	}
	select {
	case s.fetchSlots <- struct{}{}:
		defer func() { <-s.fetchSlots }()
	default:
		return oautherrors.ErrInvalidClient
	}
	c, err := s.fetchMetadata(ctx, id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	s.store.prune()
	if !s.makeClientRoom(id) {
		return oautherrors.ErrInvalidClient
	}
	if old := s.store.state.Clients[id]; old != nil {
		c.CreatedAt = old.CreatedAt
	}
	s.store.state.Clients[id] = c
	return nil
}
func (s *Server[B]) fetchMetadata(ctx context.Context, id string) (*client, error) {
	u, err := url.Parse(id)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path == "" || u.Path == "/" || u.Fragment != "" || len(id) > 2048 || strings.Contains(strings.ToLower(u.EscapedPath()), "%2e") || strings.Contains(u.Path, "/../") || strings.HasSuffix(u.Path, "/..") || strings.Contains(u.Path, "/./") {
		return nil, oautherrors.ErrInvalidClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.fetchClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, oautherrors.ErrInvalidClient
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<10+1))
	if err != nil || len(data) > 32<<10 {
		return nil, oautherrors.ErrInvalidClient
	}
	var metadata clientMetadata
	if json.Unmarshal(data, &metadata) != nil || metadata.ID != id || !validateClient(metadata.client()) {
		return nil, oautherrors.ErrInvalidClient
	}
	c := metadata.client()
	c.AuthMethod = "none"
	c.CreatedAt = time.Now().UTC()
	c.ExpiresAt = time.Now().UTC().Add(time.Hour)
	if !clientWithinBudget(c) {
		return nil, oautherrors.ErrInvalidClient
	}
	return c, nil
}
