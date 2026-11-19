package oauth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type pendingRequest struct {
	Query     url.Values
	Browser   string
	Peer      string
	ExpiresAt time.Time
}

// Page is presentation data for the consumer's autoescaped HTML renderer.
// No API key, session token, authorization code or refresh token belongs here.
type Page struct {
	Title, Message, Pending, CSRF, Client, Resource, Scope, Identity, Callback string
	// AuthorizationURL restarts the same validated authorization after a
	// consumer-owned sign-in rotates browser proof. Consent is still required.
	AuthorizationURL string
	SignedIn         bool
	Connections      []Connection
}

// Connection is safe metadata for one revocable client grant.
type Connection struct {
	ID        string    `json:"id"`
	Client    string    `json:"client"`
	Scope     string    `json:"scope"`
	Resource  string    `json:"resource"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func (s *Server[B]) login(r *http.Request) (B, string, error) {
	// An explicitly supplied proof cannot silently fall back to an existing session.
	proof, supplied := r.Context().Value(loginProofKey{}).(loginProof[B])
	if !supplied {
		if ref, ok := s.browserIdentity(r); ok {
			return ref, "", nil
		}
		var zero B
		return zero, "", ErrUnauthenticated
	}
	if proof.Err != nil {
		return proof.Reference, "", proof.Err
	}
	old, _ := cookieValue(r, s.opts.Browser.SessionCookie)
	return s.createSession(r.Context(), proof.Reference, old)
}
func (s *Server[B]) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clean := url.Values{}
	for _, name := range []string{"client_id", "redirect_uri", "response_type", "resource", "code_challenge", "code_challenge_method", "scope", "state"} {
		if values, ok := q[name]; ok {
			clean[name] = values
		}
	}
	q = clean
	for _, field := range []string{"client_id", "redirect_uri", "response_type", "resource", "code_challenge", "code_challenge_method"} {
		if len(q[field]) != 1 {
			oauthError(w, 400, "invalid_request", "A required authorization parameter is missing or repeated.")
			return
		}
	}
	if len(q["scope"]) > 1 || len(q["state"]) > 1 {
		oauthError(w, 400, "invalid_request", "Repeated authorization parameter.")
		return
	}
	req, err := s.protocol.ValidationAuthorizeRequest(r)
	if err != nil {
		s.protocolError(w, r.Context(), err)
		return
	}
	resource, ok := s.resource(q.Get("resource"))
	scope := resource.Scope
	if !ok {
		oauthError(w, 400, "invalid_target", "Unknown MCP resource.")
		return
	}
	for _, v := range strings.Fields(req.Scope) {
		if v != scope && v != "offline_access" {
			oauthError(w, 400, "invalid_scope", "Scope does not match this MCP endpoint.")
			return
		}
	}
	// Store only the effective resource permission; refresh is separately managed.
	q.Set("scope", scope)
	c := s.store.state.Clients[req.ClientID]
	if c == nil || !validClientRedirect(c, req.RedirectURI) || !s.clientResourceAllowed(req.ClientID, q.Get("resource")) {
		oauthError(w, 400, "invalid_client", "The client or callback could not be validated.")
		return
	}
	peer := requestPeer(r)
	if !s.reservePendingSlot(peer, req.ClientID) {
		oauthError(w, 429, "temporarily_unavailable", "Too many pending authorizations from this connection.")
		return
	}
	csrf := s.csrf(w, r)
	id := randomToken("")
	s.pending[digest(id)] = pendingRequest{Query: q, Browser: digest(csrf), Peer: peer, ExpiresAt: time.Now().UTC().Add(requestTTL)}
	ref, signed := s.browserIdentity(r)
	s.page(w, Page{Title: "Connect application", Pending: id, CSRF: csrf, Client: c.Name, Resource: q.Get("resource"), Scope: scope, Identity: s.identityLabel(r.Context(), ref, signed), SignedIn: signed, Callback: q.Get("redirect_uri"), AuthorizationURL: "/oauth/authorize?" + q.Encode()})
}
func (s *Server[B]) approve(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || !s.validCSRF(r) {
		oauthError(w, 403, "access_denied", "Invalid browser request. Start the connection again.")
		return
	}
	id := r.PostForm.Get("pending")
	p, ok := s.pending[digest(id)]
	if !ok || p.Browser != digest(r.PostForm.Get("csrf")) || !time.Now().UTC().Before(p.ExpiresAt) {
		oauthError(w, 400, "invalid_request", "Authorization expired. Start the connection again.")
		return
	}
	if !s.clientResourceAllowed(p.Query.Get("client_id"), p.Query.Get("resource")) {
		oauthError(w, 400, "invalid_client", "The client is no longer authorized.")
		return
	}
	if r.PostForm.Get("action") == "deny" {
		delete(s.pending, digest(id))
		s.redirect(w, r, p.Query, map[string]string{"error": "access_denied"})
		return
	}
	checkpoint := s.store.approvalCheckpoint()
	committed := false
	defer func() {
		if !committed {
			s.store.state = checkpoint
		}
	}()
	ref, session, err := s.login(r)
	if err != nil {
		s.page(w, Page{Title: "Connect application", Message: "Sign-in failed. Check your key or try again shortly.", Pending: id, CSRF: r.PostForm.Get("csrf"), Client: s.clientName(p.Query.Get("client_id")), Resource: p.Query.Get("resource"), Scope: p.Query.Get("scope"), Callback: p.Query.Get("redirect_uri"), AuthorizationURL: "/oauth/authorize?" + p.Query.Encode()})
		return
	}
	resource, ok := s.resource(p.Query.Get("resource"))
	if !ok || s.opts.Authorize(r.Context(), ref, resource) != nil {
		oauthError(w, 403, "access_denied", "This identity does not have permission for this MCP endpoint.")
		return
	}
	if s.store.grantCount(ref) >= maxGrantsPerBinding || len(s.store.state.Grants) >= maxGrants {
		oauthError(w, 429, "temporarily_unavailable", "Connection limit reached. Revoke an old connection first.")
		return
	}
	g := &grant[B]{ID: randomToken("grant_"), ClientID: p.Query.Get("client_id"), Resource: p.Query.Get("resource"), Scope: resource.Scope, Identity: ref, CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(grantTTL)}
	s.store.state.Grants[g.ID] = g
	if c := s.store.state.Clients[g.ClientID]; c != nil && strings.HasPrefix(c.ID, "client_") {
		if c.ExpiresAt.IsZero() || c.ExpiresAt.Before(g.ExpiresAt) {
			c.ExpiresAt = g.ExpiresAt
		}
	}
	req := r.Clone(r.Context())
	req.Method = http.MethodGet
	req.URL = &url.URL{Path: "/oauth/authorize", RawQuery: p.Query.Encode()}
	req.Form = p.Query
	req.PostForm = nil
	ar, err := s.protocol.ValidationAuthorizeRequest(req)
	if err != nil {
		s.protocolError(w, r.Context(), err)
		return
	}
	ar.UserID = g.ID
	ti, err := s.protocol.GetAuthorizeToken(r.Context(), ar)
	if err != nil {
		delete(s.store.state.Grants, g.ID)
		s.protocolError(w, r.Context(), err)
		return
	}
	if !s.commit(w) {
		return
	}
	committed = true
	delete(s.pending, digest(id))
	if session != "" {
		s.publishSession(w, session)
	}
	s.redirect(w, r, p.Query, map[string]string{"code": ti.GetCode()})
}
func (s *Server[B]) redirect(w http.ResponseWriter, r *http.Request, q url.Values, result map[string]string) {
	target, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		oauthError(w, 400, "invalid_request", "Invalid callback.")
		return
	}
	w.Header().Set("Content-Security-Policy", callbackPolicy(q.Get("redirect_uri")))
	values := target.Query()
	for k, v := range result {
		values.Set(k, v)
	}
	values.Set("iss", s.opts.Issuer)
	if v := q.Get("state"); v != "" {
		values.Set("state", v)
	}
	target.RawQuery = values.Encode()
	http.Redirect(w, r, target.String(), http.StatusSeeOther)
}
func (s *Server[B]) connections(w http.ResponseWriter, r *http.Request) {
	ref, signed := s.browserIdentity(r)
	data := Page{Title: "Connected clients", CSRF: s.csrf(w, r), SignedIn: signed, Identity: s.identityLabel(r.Context(), ref, signed)}
	if signed {
		data.Connections = s.connectionsFor(ref)
	}

	s.page(w, data)
}
func (s *Server[B]) revokeConnection(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || !s.validCSRF(r) {
		oauthError(w, 403, "access_denied", "Invalid browser request.")
		return
	}
	ref, session, err := s.login(r)
	if err != nil {
		oauthError(w, 401, "access_denied", "Sign-in failed. Check your key or try again shortly.")
		return
	}
	if id := r.PostForm.Get("grant"); id != "" {
		if g := s.store.state.Grants[id]; g != nil && g.Identity == ref {
			delete(s.store.state.Grants, id)
		}
	}
	if !s.commit(w) {
		return
	}
	if session != "" {
		s.publishSession(w, session)
	}
	http.Redirect(w, r, "/oauth/connections", http.StatusSeeOther)
}
func (s *Server[B]) logout(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || !s.validCSRF(r) {
		oauthError(w, 403, "access_denied", "Invalid browser request.")
		return
	}
	raw, err := cookieValue(r, s.opts.Browser.SessionCookie)
	if err != nil && err != ErrUnauthenticated {
		oauthError(w, 403, "access_denied", "Invalid browser request.")
		return
	}
	if err := s.revokeSession(raw); err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Could not save authorization. Please retry.")
		return
	}
	s.publishSession(w, "")
	http.Redirect(w, r, "/oauth/connections", http.StatusSeeOther)
}
func (s *Server[B]) page(w http.ResponseWriter, data Page) {
	if data.Callback != "" {
		w.Header().Set("Content-Security-Policy", callbackPolicy(data.Callback))
	}
	var rendered bytes.Buffer
	if err := s.opts.Render(&rendered, data); err != nil {
		oauthError(w, 500, "server_error", "Could not render login.")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(rendered.Bytes())
}

func (s *Server[B]) clientName(id string) string {
	if c := s.store.state.Clients[id]; c != nil {
		return c.Name
	}
	return id
}

func callbackPolicy(raw string) string {
	policy := browserPolicy + "; form-action 'self'"
	if u, ok := redirectURL(raw); ok {
		policy += " " + u.Scheme + "://" + u.Host
	}
	return policy
}
