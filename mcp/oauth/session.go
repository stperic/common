package oauth

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
)

var (
	// ErrClosed means the authority released its durable-state ownership.
	ErrClosed = errors.New("OAuth authority is closed")
	// ErrUnauthenticated means no current browser identity is available.
	ErrUnauthenticated = errors.New("browser authentication required")
	// ErrCSRF means the request did not prove its origin and browser binding.
	ErrCSRF = errors.New("invalid browser origin or CSRF proof")
	// ErrAmbiguousCookie rejects repeated names, even when their values agree.
	ErrAmbiguousCookie = errors.New("ambiguous browser cookie")
	// ErrLoginLimited bounds credential verification and live session count.
	ErrLoginLimited = errors.New("browser sign-in temporarily limited")
)

// SessionInfo is safe bootstrap data. The opaque session stays in an HttpOnly
// cookie; CSRF is a separate browser-bound proof, never an authentication token.
type SessionInfo struct {
	Authenticated bool      `json:"authenticated"`
	CSRF          string    `json:"csrf"`
	ExpiresAt     time.Time `json:"expires_at,omitzero"`
}

func cookieValue(r *http.Request, name string) (string, error) {
	var value string
	seen := false
	for _, cookie := range r.Cookies() {
		if cookie.Name != name {
			continue
		}
		if seen {
			return "", ErrAmbiguousCookie
		}
		value, seen = cookie.Value, true
	}
	if !seen || value == "" {
		return "", ErrUnauthenticated
	}
	return value, nil
}

func (s *Server[B]) cookie(w http.ResponseWriter, name, value string, maxAge int) {
	cookie := &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: strings.HasPrefix(s.opts.Issuer, "https://"), SameSite: http.SameSiteLaxMode, MaxAge: maxAge} //nolint:gosec // Plain HTTP is limited to the validated explicit loopback issuer.
	// Remove the earlier scoped cookie before installing the root-scoped one.
	if s.opts.Browser.LegacyPath != "" {
		old := *cookie
		old.Path, old.Value, old.MaxAge = s.opts.Browser.LegacyPath, "", -1
		http.SetCookie(w, &old)
	}
	http.SetCookie(w, cookie)
}

func (s *Server[B]) session(ctx context.Context, r *http.Request) (B, SessionInfo, error) {
	var zero B
	if s.closed {
		return zero, SessionInfo{}, ErrClosed
	}
	if _, err := cookieValue(r, s.opts.Browser.CSRFCookie); errors.Is(err, ErrAmbiguousCookie) {
		return zero, SessionInfo{}, err
	}
	raw, err := cookieValue(r, s.opts.Browser.SessionCookie)
	if err != nil {
		return zero, SessionInfo{}, err
	}
	b, ok := s.store.state.Sessions[digest(raw)]
	if !ok || !time.Now().UTC().Before(b.ExpiresAt) {
		return zero, SessionInfo{}, ErrUnauthenticated
	}
	if _, err := s.opts.Resolve(ctx, b.Identity); err != nil {
		return zero, SessionInfo{}, ErrUnauthenticated
	}
	return b.Identity, SessionInfo{Authenticated: true, ExpiresAt: b.ExpiresAt}, nil
}

func (s *Server[B]) browserIdentity(r *http.Request) (B, bool) {
	ref, _, err := s.session(r.Context(), r)
	return ref, err == nil
}

// BrowserSession resolves the live binding without writing or exposing the token.
// Consumers decide which routes accept this authentication kind.
func (s *Server[B]) BrowserSession(ctx context.Context, r *http.Request) (B, SessionInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.session(ctx, r)
}

// Bootstrap returns session metadata and a CSRF proof without reissuing the session.
// It deliberately does not authenticate a request for a consumer's application.
func (s *Server[B]) Bootstrap(ctx context.Context, w http.ResponseWriter, r *http.Request) (SessionInfo, error) {
	s.mu.Lock()
	_, info, err := s.session(ctx, r)
	s.mu.Unlock()
	if err != nil && !errors.Is(err, ErrUnauthenticated) {
		return SessionInfo{}, err
	}
	info.CSRF = s.csrf(w, r)
	return info, nil
}

// publishSession changes the browser's authority and proof only after commit.
func (s *Server[B]) publishSession(w http.ResponseWriter, raw string) string {
	maxAge := 0
	if raw == "" {
		maxAge = -1
	}
	s.cookie(w, s.opts.Browser.SessionCookie, raw, maxAge)
	return s.rotateCSRF(w, raw)
}

func (s *Server[B]) createSession(ctx context.Context, binding B, replaced string) (B, string, error) {
	if _, err := s.opts.Resolve(ctx, binding); err != nil {
		return binding, "", ErrUnauthenticated
	}
	// Replacement frees its own slot before capacity eviction. Keep admission
	// provisional so a rejected login cannot remove any existing session.
	sessions := maps.Clone(s.store.state.Sessions)
	if replaced != "" {
		delete(sessions, digest(replaced))
	}
	for {
		count, oldest := 0, ""
		for id, session := range sessions {
			if session.Identity == binding {
				count++
				if oldest == "" || session.ExpiresAt.Before(sessions[oldest].ExpiresAt) {
					oldest = id
				}
			}
		}
		if count < maxSessionsPerBinding && len(sessions) < maxEntries {
			break
		}
		if oldest == "" {
			return binding, "", ErrLoginLimited
		}
		delete(sessions, oldest)
	}
	raw := randomToken("mcps_")
	sessions[digest(raw)] = browserSession[B]{Identity: binding, ExpiresAt: time.Now().UTC().Add(browserTTL)}
	s.store.state.Sessions = sessions
	return binding, raw, nil
}

// Login verifies a consumer credential outside the state lock, persists a new
// session and only then sets its cookie. Existing cookie authority is not a
// fallback for a rejected explicit credential. Callers must bound the input body.
func (s *Server[B]) Login(ctx context.Context, w http.ResponseWriter, r *http.Request, credential string) (SessionInfo, error) {
	return s.LoginWith(ctx, w, r, func(ctx context.Context) (B, error) {
		if credential == "" {
			var zero B
			return zero, ErrUnauthenticated
		}
		return s.opts.Authenticate(ctx, credential)
	})
}

// LoginWith authenticates a consumer-owned sign-in ceremony using the same
// admission, CSRF, session rotation and persistence rules as Login. authenticate
// runs outside the authority's state lock; Resolve rechecks its binding before
// committing. The callback must not write response headers or cookies. Callers
// own input limits and any atomic account or one-time-grant transaction. Such a
// transaction can commit even if subsequent session persistence fails.
func (s *Server[B]) LoginWith(ctx context.Context, w http.ResponseWriter, r *http.Request, authenticate func(context.Context) (B, error)) (SessionInfo, error) {
	if err := ctx.Err(); err != nil {
		return SessionInfo{}, err
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return SessionInfo{}, ErrClosed
	}
	if _, err := cookieValue(r, s.opts.Browser.SessionCookie); errors.Is(err, ErrAmbiguousCookie) {
		return SessionInfo{}, err
	}
	if err := s.CheckBrowserMutation(r); err != nil {
		return SessionInfo{}, err
	}
	if authenticate == nil {
		return SessionInfo{}, ErrUnauthenticated
	}
	if !s.budgets.forPeer(requestPeer(r)).login.Allow() {
		return SessionInfo{}, ErrLoginLimited
	}
	binding, err := authenticate(ctx)
	if err != nil {
		return SessionInfo{}, ErrUnauthenticated
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return SessionInfo{}, ErrClosed
	}
	s.store.prune()
	old, _ := cookieValue(r, s.opts.Browser.SessionCookie)
	_, raw, err := s.createSession(ctx, binding, old)
	if err == nil {
		err = s.store.save()
	}
	var info SessionInfo
	if err == nil {
		info = SessionInfo{Authenticated: true, ExpiresAt: s.store.state.Sessions[digest(raw)].ExpiresAt}
	}
	s.mu.Unlock()
	if err != nil {
		return SessionInfo{}, err
	}
	info.CSRF = s.publishSession(w, raw)
	return info, nil
}

// Logout persists session revocation before clearing both current and legacy cookies.
func (s *Server[B]) Logout(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.CheckBrowserMutation(r); err != nil {
		return err
	}
	raw, err := cookieValue(r, s.opts.Browser.SessionCookie)
	if err != nil && !errors.Is(err, ErrUnauthenticated) {
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	err = s.revokeSession(raw)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	s.publishSession(w, "")
	return nil
}

// revokeSession requires the state lock and persists only an actual revocation.
func (s *Server[B]) revokeSession(raw string) error {
	id := digest(raw)
	if _, ok := s.store.state.Sessions[id]; !ok {
		return nil
	}
	delete(s.store.state.Sessions, id)
	return s.store.save()
}

func (s *Server[B]) identityLabel(ctx context.Context, ref B, signed bool) string {
	if !signed {
		return ""
	}
	view, err := s.opts.Resolve(ctx, ref)
	if err != nil {
		return ""
	}
	if view.Name != "" {
		return view.Name
	}
	return view.ID
}

func (s *Server[B]) connectionsFor(owner B) []Connection {
	out := []Connection{}
	for _, g := range s.store.state.Grants {
		if g.Identity == owner && time.Now().UTC().Before(g.ExpiresAt) {
			out = append(out, Connection{ID: g.ID, Client: s.clientName(g.ClientID), Scope: g.Scope, Resource: g.Resource, CreatedAt: g.CreatedAt, ExpiresAt: g.ExpiresAt})
		}
	}
	slices.SortFunc(out, func(a, b Connection) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// Connections lists only grants owned by the currently resolvable binding.
func (s *Server[B]) Connections(ctx context.Context, owner B) ([]Connection, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrClosed
	}
	if _, err := s.opts.Resolve(ctx, owner); err != nil {
		return nil, ErrUnauthenticated
	}
	return s.connectionsFor(owner), nil
}

// RevokeConnection checks exact binding ownership before revocation. An absent
// or foreign grant is a no-op so callers cannot discover other users' grants.
func (s *Server[B]) RevokeConnection(ctx context.Context, owner B, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if _, err := s.opts.Resolve(ctx, owner); err != nil {
		return ErrUnauthenticated
	}
	if g := s.store.state.Grants[id]; g != nil && g.Identity == owner {
		delete(s.store.state.Grants, id)
		return s.store.save()
	}
	return nil
}

// StripCookies removes named private browser cookies before any upstream forwarding.
// Unrelated cookies are preserved; malformed cookie fragments are discarded.
func StripCookies(h http.Header, names ...string) {
	cookies := (&http.Request{Header: h}).Cookies()
	h.Del("Cookie")
	request := &http.Request{Header: h}
	for _, cookie := range cookies {
		if !slices.Contains(names, cookie.Name) {
			request.AddCookie(cookie)
		}
	}
}
