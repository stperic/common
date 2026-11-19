package oauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	oauth2 "github.com/go-oauth2/oauth2/v4"
	oautherrors "github.com/go-oauth2/oauth2/v4/errors"
	"github.com/go-oauth2/oauth2/v4/manage"
	oauthserver "github.com/go-oauth2/oauth2/v4/server"

	"github.com/stperic/common/atomicfile"
)

const browserPolicy = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"

// Resource binds one protected path to the permission named in consent and tokens.
type Resource struct {
	Path  string
	Scope string
}

// IdentityView contains display metadata, never credentials or authorization rules.
type IdentityView struct {
	ID   string
	Name string
}

// BrowserOptions requires __Host- cookie names for HTTPS and plain names for
// loopback HTTP. LegacyPath clears old scoped cookies only for loopback HTTP;
// old plain HTTPS cookies are not accepted or promoted to __Host- authority.
type BrowserOptions struct {
	SessionCookie string
	CSRFCookie    string
	LegacyPath    string
}

// Options supplies identity policy and presentation for the shared authority.
// B must serialize to JSON without secrets and must have stable equality.
// Resolve and Authorize run inside serialized protocol transactions; they must
// not perform network I/O or reenter this authority.
type Options[B comparable] struct {
	Issuer       string
	StatePath    string
	Resources    []Resource
	OwnedClients map[string]OwnedClient
	Authenticate func(context.Context, string) (B, error)
	Resolve      func(context.Context, B) (IdentityView, error)
	Authorize    func(context.Context, B, Resource) error
	Browser      BrowserOptions
	Render       func(io.Writer, Page) error
}

// Server owns complete serialized OAuth transactions and browser sessions.
type Server[B comparable] struct {
	csrfKey     [32]byte
	fileLock    *os.File
	closed      bool
	mu          sync.Mutex
	opts        Options[B]
	store       *store[B]
	manager     *manage.Manager
	protocol    *oauthserver.Server
	pending     map[string]pendingRequest
	budgets     peerBudgets
	fetchClient *http.Client
	fetchSlots  chan struct{}
}

// New constructs an OAuth authority without starting background goroutines.
func New[B comparable](opts Options[B]) (*Server[B], error) {
	if err := validateOptions(opts); err != nil {
		return nil, err
	}
	opts.Resources = append([]Resource(nil), opts.Resources...)
	opts.OwnedClients = maps.Clone(opts.OwnedClients)
	if err := os.MkdirAll(filepath.Dir(opts.StatePath), 0700); err != nil {
		return nil, fmt.Errorf("create OAuth state directory: %w", err)
	}
	lock, err := atomicfile.Lock(opts.StatePath + ".lock")
	if err != nil {
		return nil, fmt.Errorf("lock OAuth state: %w", err)
	}
	st, err := newStore[B](opts.StatePath)
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	// Browser sessions and their signing key share one durable lifetime. An
	// ordinary restart must not invalidate the proof held by an open editor.
	if len(st.state.CSRFKey) == 0 {
		st.state.CSRFKey = make([]byte, 32)
		if _, err := rand.Read(st.state.CSRFKey); err != nil {
			_ = lock.Close()
			return nil, fmt.Errorf("create browser proof key: %w", err)
		}
		if err := st.save(); err != nil {
			_ = lock.Close()
			return nil, fmt.Errorf("save browser proof key: %w", err)
		}
	}
	if len(st.state.CSRFKey) != 32 {
		_ = lock.Close()
		return nil, fmt.Errorf("invalid browser proof key in OAuth state")
	}
	var csrfKey [32]byte
	copy(csrfKey[:], st.state.CSRFKey)
	s := &Server[B]{csrfKey: csrfKey, fileLock: lock, opts: opts, store: st, pending: map[string]pendingRequest{}, fetchClient: metadataClient(), fetchSlots: make(chan struct{}, 4)}
	if err := s.reconcileOwnedClients(); err != nil {
		_ = lock.Close()
		return nil, err
	}
	m := manage.NewDefaultManager()
	m.MapClientStorage(s)
	m.MapTokenStorage(st)
	m.MapAuthorizeGenerate(codeGenerator{})
	m.MapAccessGenerate(accessGenerator{})
	m.SetAuthorizeCodeExp(2 * time.Minute)
	m.SetAuthorizeCodeTokenCfg(&manage.Config{AccessTokenExp: accessTTL, RefreshTokenExp: grantTTL, IsGenerateRefresh: true})
	m.SetRefreshTokenCfg(&manage.RefreshingConfig{AccessTokenExp: accessTTL, IsGenerateRefresh: true, IsRemoveAccess: true, IsRemoveRefreshing: true})
	m.SetValidateURIHandler(func(id, redirect string) error {
		c := st.state.Clients[id]
		if c == nil || !validClientRedirect(c, redirect) {
			return oautherrors.ErrInvalidRedirectURI
		}
		return nil
	})
	s.manager = m
	s.protocol = oauthserver.NewServer(&oauthserver.Config{TokenType: "Bearer", AllowedResponseTypes: []oauth2.ResponseType{oauth2.Code}, AllowedGrantTypes: []oauth2.GrantType{oauth2.AuthorizationCode, oauth2.Refreshing}, AllowedCodeChallengeMethods: []oauth2.CodeChallengeMethod{oauth2.CodeChallengeS256}, ForcePKCE: true}, m)
	s.protocol.ClientInfoHandler = oauthserver.ClientFormHandler
	return s, nil
}

type codeGenerator struct{}

func (codeGenerator) Token(context.Context, *oauth2.GenerateBasic) (string, error) {
	return randomToken("mcpc_"), nil
}

type accessGenerator struct{}

func (accessGenerator) Token(_ context.Context, _ *oauth2.GenerateBasic, refresh bool) (string, string, error) {
	r := ""
	if refresh {
		r = randomToken("mcpr_")
	}
	return randomToken("mcpa_"), r, nil
}

// Authenticate verifies a token, its audience and the live consumer permission.
func (s *Server[B]) Authenticate(ctx context.Context, raw, audience string) (B, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var zero B
	if s.closed {
		return zero, ErrClosed
	}
	ti, err := s.manager.LoadAccessToken(ctx, raw)
	if err != nil {
		return zero, err
	}
	g := s.store.state.Grants[ti.GetUserID()]
	resource, ok := s.resource(audience)
	if !ok || g == nil || g.Resource != audience || g.Scope != resource.Scope || !s.clientResourceAllowed(g.ClientID, audience) || !time.Now().UTC().Before(g.ExpiresAt) {
		return zero, oautherrors.ErrInvalidAccessToken
	}
	if _, err := s.opts.Resolve(ctx, g.Identity); err != nil {
		return zero, err
	}
	if err := s.opts.Authorize(ctx, g.Identity, resource); err != nil {
		return zero, err
	}
	return g.Identity, nil
}

// Challenge advertises the exact protected resource and its minimum scope.
func (s *Server[B]) Challenge(path string) string {
	resource, ok := s.resource(s.opts.Issuer + path)
	if !ok {
		return ""
	}
	return fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource%s", scope="%s"`, s.opts.Issuer, path, resource.Scope)
}
func (s *Server[B]) resource(raw string) (Resource, bool) {
	for _, resource := range s.opts.Resources {
		if raw == s.opts.Issuer+resource.Path {
			return resource, true
		}
	}
	return Resource{}, false
}

func validRefreshScope(requested, permission string) bool {
	if requested == "" {
		return true
	}
	matched := false
	for _, scope := range strings.Fields(requested) {
		if scope != permission && scope != "offline_access" {
			return false
		}
		matched = matched || scope == permission
	}
	return matched
}

// ServeHTTP handles discovery, protocol endpoints and browser actions.
func (s *Server[B]) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// HTML form POSTs need a real Origin; no-referrer changes it to null.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", browserPolicy+"; form-action 'self'")
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	// Metadata never depends on an unauthenticated request's Host or proxy headers.
	if strings.HasPrefix(r.URL.Path, "/.well-known/") && r.Method == http.MethodGet {
		s.metadata(w, r)
		return
	}
	if r.URL.Path == "/oauth/token" || r.URL.Path == "/oauth/register" || r.URL.Path == "/oauth/revoke" {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	if !s.prepare(w, r) {
		return
	}
	response := &transactionResponse{header: http.Header{}}
	s.serveTransaction(response, r)
	for name, values := range response.header {
		w.Header()[name] = values
	}
	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = controller.SetWriteDeadline(time.Time{}) }()
	status := response.status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = w.Write(response.body.Bytes())
}
func (s *Server[B]) serveTransaction(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		oauthError(w, 503, "temporarily_unavailable", "Authorization server is closed.")
		return
	}
	s.store.prune()
	for id, p := range s.pending {
		if !time.Now().UTC().Before(p.ExpiresAt) {
			delete(s.pending, id)
		}
	}
	switch {
	case r.URL.Path == "/oauth/authorize" && r.Method == http.MethodGet:
		s.authorize(w, r)
	case r.URL.Path == "/oauth/authorize" && r.Method == http.MethodPost:
		s.approve(w, r)
	case r.URL.Path == "/oauth/connections" && r.Method == http.MethodGet:
		s.connections(w, r)
	case r.URL.Path == "/oauth/connections" && r.Method == http.MethodPost:
		s.revokeConnection(w, r)
	case r.URL.Path == "/oauth/logout" && r.Method == http.MethodPost:
		s.logout(w, r)
	case r.URL.Path == "/oauth/register" && r.Method == http.MethodPost:
		s.register(w, r)
	case r.URL.Path == "/oauth/token" && r.Method == http.MethodPost:
		s.token(w, r)
	case r.URL.Path == "/oauth/revoke" && r.Method == http.MethodPost:
		s.revoke(w, r)
	default:
		http.NotFound(w, r)
	}
}
func oauthError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}
func (s *Server[B]) commit(w http.ResponseWriter) bool {
	if err := s.store.save(); err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Could not save authorization. Please retry.")
		return false
	}
	return true
}
func (s *Server[B]) protocolError(w http.ResponseWriter, ctx context.Context, err error) {
	if errors.Is(err, oautherrors.ErrInvalidGrant) || errors.Is(err, oautherrors.ErrInvalidRedirectURI) || errors.Is(err, oautherrors.ErrInvalidRefreshToken) || errors.Is(err, oautherrors.ErrExpiredRefreshToken) {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "Authorization has expired or was revoked.")
		return
	}
	data, status, _ := s.protocol.GetErrorData(ctx, err)
	if status == 0 {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, data)
}

func (s *Server[B]) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || len(r.URL.Query()) != 0 {
		oauthError(w, 400, "invalid_request", "Invalid token request.")
		return
	}
	for _, field := range []string{"client_id", "grant_type", "resource", "code", "redirect_uri", "code_verifier", "refresh_token", "scope"} {
		if len(r.PostForm[field]) > 1 {
			oauthError(w, 400, "invalid_request", "Repeated token parameter.")
			return
		}
	}
	grantType := r.PostForm.Get("grant_type")
	if grantType == "" {
		oauthError(w, 400, "invalid_request", "A grant type is required.")
		return
	}
	if !s.protocol.CheckGrantType(oauth2.GrantType(grantType)) {
		oauthError(w, 400, "unsupported_grant_type", "The OAuth grant type is not supported.")
		return
	}
	gt, tgr, err := s.protocol.ValidationTokenRequest(r)
	if err != nil {
		s.protocolError(w, r.Context(), err)
		return
	}
	var ti oauth2.TokenInfo
	switch gt {
	case oauth2.AuthorizationCode:
		ti, err = s.store.GetByCode(r.Context(), tgr.Code)
	case oauth2.Refreshing:
		if id := s.store.usedRefreshOwner(tgr.Refresh); id != "" {
			delete(s.store.state.Grants, id)
			if s.commit(w) {
				oauthError(w, 400, "invalid_grant", "Refresh token reuse revoked this connection.")
			}
			return
		}
		ti, err = s.store.GetByRefresh(r.Context(), tgr.Refresh)
	}
	if err != nil || ti == nil {
		oauthError(w, 400, "invalid_grant", "Authorization has expired or was revoked.")
		return
	}
	g := s.store.state.Grants[ti.GetUserID()]
	// Only an omitted refresh resource retains the grant's original audience.
	checkResource := gt != oauth2.Refreshing || len(r.PostForm["resource"]) != 0
	if g == nil || g.ClientID != tgr.ClientID || !s.clientResourceAllowed(g.ClientID, g.Resource) || checkResource && (len(r.PostForm["resource"]) != 1 || g.Resource != r.PostForm.Get("resource")) || !time.Now().UTC().Before(g.ExpiresAt) {
		oauthError(w, 400, "invalid_grant", "Client or resource does not match authorization.")
		return
	}
	scopeValid := tgr.Scope == "" || tgr.Scope == g.Scope
	if gt == oauth2.Refreshing {
		scopeValid = validRefreshScope(tgr.Scope, g.Scope)
	}
	if !scopeValid {
		oauthError(w, 400, "invalid_scope", "Scope must match the original authorization.")
		return
	}
	resource, registered := s.resource(g.Resource)
	if _, err = s.opts.Resolve(r.Context(), g.Identity); err == nil && registered {
		err = s.opts.Authorize(r.Context(), g.Identity, resource)
	}
	if err != nil || !registered || g.Scope != resource.Scope {
		oauthError(w, 400, "invalid_grant", "The original identity is no longer authorized.")
		return
	}
	if gt == oauth2.Refreshing {
		// Refresh already permits offline access; the resource permission stays exact.
		tgr.Scope = g.Scope
		if len(s.store.state.UsedRefresh[g.ID]) >= maxRefreshRotations {
			delete(s.store.state.Grants, g.ID)
			if s.commit(w) {
				oauthError(w, 400, "invalid_grant", "This connection reached its rotation limit. Reconnect this client.")
			}
			return
		}
	}

	issued, issueErr := s.protocol.GetAccessToken(r.Context(), gt, tgr)
	if issueErr != nil && gt == oauth2.AuthorizationCode {
		delete(s.store.state.Grants, g.ID)
	}
	// Even a rejected PKCE attempt may consume its code; persist before responding.
	if !s.commit(w) {
		return
	}
	if issueErr != nil {
		s.protocolError(w, r.Context(), issueErr)
		return
	}
	writeJSON(w, 200, s.protocol.GetTokenData(issued))
}
func (s *Server[B]) revoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || len(r.URL.Query()) != 0 {
		oauthError(w, 400, "invalid_request", "Invalid revocation request.")
		return
	}
	ti, _ := s.store.GetByRefresh(r.Context(), r.Form.Get("token"))
	if ti == nil {
		ti, _ = s.store.GetByAccess(r.Context(), r.Form.Get("token"))
	}
	owner := s.store.usedRefreshOwner(r.Form.Get("token"))
	if ti != nil {
		owner = ti.GetUserID()
	}
	if grant := s.store.state.Grants[owner]; grant != nil && grant.ClientID == r.Form.Get("client_id") {
		delete(s.store.state.Grants, owner)
		if !s.commit(w) {
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server[B]) metadata(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.URL.Path == "/.well-known/oauth-authorization-server" {
		writeJSON(w, 200, map[string]any{"issuer": s.opts.Issuer, "authorization_endpoint": s.opts.Issuer + "/oauth/authorize", "token_endpoint": s.opts.Issuer + "/oauth/token", "registration_endpoint": s.opts.Issuer + "/oauth/register", "revocation_endpoint": s.opts.Issuer + "/oauth/revoke", "response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"}, "code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none"}, "revocation_endpoint_auth_methods_supported": []string{"none"}, "scopes_supported": s.scopes(), "authorization_response_iss_parameter_supported": true, "client_id_metadata_document_supported": true})
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/.well-known/oauth-protected-resource")
	if resource, ok := s.resource(s.opts.Issuer + path); ok {
		writeJSON(w, 200, map[string]any{"resource": s.opts.Issuer + path, "authorization_servers": []string{s.opts.Issuer}, "scopes_supported": []string{resource.Scope}, "bearer_methods_supported": []string{"header"}})
		return
	}
	http.NotFound(w, r)
}

var _ oauth2.ClientStore = (*Server[string])(nil)

// Browser proof is prepared outside the state transaction, then resolved again
// under the lock before it can create any authorization.
type loginProofKey struct{}
type loginProof[B comparable] struct {
	Reference B
	Err       error
}

func (s *Server[B]) prepare(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path == "/oauth/authorize" || r.URL.Path == "/oauth/connections" || r.URL.Path == "/oauth/logout" {
		for _, name := range []string{s.opts.Browser.SessionCookie, s.opts.Browser.CSRFCookie} {
			if _, err := cookieValue(r, name); errors.Is(err, ErrAmbiguousCookie) {
				oauthError(w, 403, "access_denied", "Ambiguous browser cookies. Clear cookies and sign in again.")
				return false
			}
		}
	}
	if len(r.URL.RawQuery) > 8<<10 {
		oauthError(w, http.StatusRequestURITooLong, "invalid_request", "Authorization URL exceeds the size limit.")
		return false
	}
	if r.Method == http.MethodPost {
		data, err := ReadBody(w, r, 32<<10)
		if err != nil {
			oauthError(w, 400, "invalid_request", "Could not read the authorization request.")
			return false
		}
		r.Body = io.NopCloser(bytes.NewReader(data))
		if r.URL.Path != "/oauth/register" {
			if err = r.ParseForm(); err != nil {
				oauthError(w, 400, "invalid_request", "Invalid form request.")
				return false
			}
		}
	}
	id := ""
	if r.URL.Path == "/oauth/authorize" && r.Method == http.MethodGet {
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			oauthError(w, 400, "invalid_request", "Invalid authorization query.")
			return false
		}
		// SDK form lookup must never parse a multipart GET body under the lock.
		r.Form, r.PostForm = query, url.Values{}
		id = query.Get("client_id")
	}
	if r.Method == http.MethodPost && (r.URL.Path == "/oauth/authorize" || r.URL.Path == "/oauth/connections") && s.validCSRF(r) {
		if r.PostForm.Get("key") != "" {
			proof := loginProof[B]{Err: ErrLoginLimited}
			if s.budgets.forPeer(requestPeer(r)).login.Allow() {
				proof.Reference, proof.Err = s.opts.Authenticate(r.Context(), r.PostForm.Get("key"))
			}
			*r = *r.WithContext(context.WithValue(r.Context(), loginProofKey{}, proof))
		}
		if r.URL.Path == "/oauth/authorize" {
			s.mu.Lock()
			id = s.pending[digest(r.PostForm.Get("pending"))].Query.Get("client_id")
			s.mu.Unlock()
		}
	}
	if id != "" {
		if err := s.ensureClient(r.Context(), id); err != nil {
			if errors.Is(err, ErrClosed) {
				oauthError(w, 503, "temporarily_unavailable", "Authorization server is closed.")
			} else {
				oauthError(w, 400, "invalid_client", "The OAuth client could not be validated.")
			}
			return false
		}
	}
	return true
}

// A transaction never writes to a remote peer while holding the authority lock.
type transactionResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *transactionResponse) Header() http.Header { return w.header }
func (w *transactionResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}
func (w *transactionResponse) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	return w.body.Write(p)
}

// Issuer returns the immutable authorization server identifier.
func (s *Server[B]) Issuer() string { return s.opts.Issuer }

// OwnsAccessToken identifies retained access-token records issued by this
// authority. A prefix alone never reserves a native API key.
func (s *Server[B]) OwnsAccessToken(raw string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	_, ok := s.store.state.Tokens["a:"+digest(raw)]
	return ok
}

// Close releases the exclusive durable-state writer. Stop routing requests before
// closing. All subsequent authority operations fail closed; Close is idempotent.
func (s *Server[B]) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.fileLock.Close()
}
