package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stperic/common/atomicfile"
	"github.com/stretchr/testify/require"
)

func bootstrapRequest(t *testing.T, s *Server[testBinding]) (*http.Request, SessionInfo) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, testIssuer+"/session", nil)
	w := httptest.NewRecorder()
	info, err := s.Bootstrap(t.Context(), w, r)
	require.NoError(t, err)
	r = httptest.NewRequest(http.MethodPost, testIssuer+"/session", nil)
	for _, cookie := range w.Result().Cookies() {
		if cookie.MaxAge >= 0 {
			r.AddCookie(cookie)
		}
	}
	r.Header.Set("Origin", testIssuer)
	r.Header.Set("X-CSRF-Token", info.CSRF)
	return r, info
}

func TestBrowserSessionSecurityAndPersistence(t *testing.T) {
	s, opts := authority(t)
	r, bootstrap := bootstrapRequest(t, s)
	require.False(t, bootstrap.Authenticated)
	bootstrapJSON, err := json.Marshal(bootstrap)
	require.NoError(t, err)
	require.NotContains(t, string(bootstrapJSON), `"expires_at"`, "an anonymous bootstrap has no session expiry")
	for _, origin := range []string{"", "null", "https://attacker.example"} {
		bad := r.Clone(t.Context())
		bad.Header.Set("Origin", origin)
		_, err := s.Login(t.Context(), httptest.NewRecorder(), bad, loginKey)
		require.ErrorIs(t, err, ErrCSRF)
	}
	w := httptest.NewRecorder()
	info, err := s.Login(t.Context(), w, r, loginKey)
	require.NoError(t, err)
	require.True(t, info.Authenticated)
	var raw string
	for _, cookie := range w.Result().Cookies() {
		require.Equal(t, "/", cookie.Path)
		require.True(t, cookie.HttpOnly)
		require.Equal(t, http.SameSiteLaxMode, cookie.SameSite)
		if cookie.Name == s.opts.Browser.SessionCookie {
			raw = cookie.Value
		}
	}
	replaceBrowserCookies(t, r, w.Result().Cookies())
	r.Header.Set("X-CSRF-Token", info.CSRF)
	body, err := json.Marshal(info)
	require.NoError(t, err)
	require.Contains(t, string(body), `"expires_at"`)
	require.NotContains(t, string(body), "0001-01-01")
	require.NotContains(t, string(body), raw)
	require.NotContains(t, string(body), loginKey)
	_, _, err = s.BrowserSession(t.Context(), r)
	require.NoError(t, err)
	// An explicit rejected credential never borrows the existing session.
	_, err = s.Login(t.Context(), httptest.NewRecorder(), r, "rejected")
	require.ErrorIs(t, err, ErrUnauthenticated)

	// Failed persistence must leave the current session available for retry.
	s.store.path = t.TempDir()
	require.Error(t, s.Logout(t.Context(), httptest.NewRecorder(), r))
	_, _, err = s.BrowserSession(t.Context(), r)
	require.NoError(t, err)
	s.store.path = opts.StatePath
	require.NoError(t, s.Logout(t.Context(), httptest.NewRecorder(), r))
	require.NoError(t, s.Close())
	restarted, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, restarted.Close()) })
	_, _, err = restarted.BrowserSession(t.Context(), r)
	require.ErrorIs(t, err, ErrUnauthenticated)
}

func TestBrowserLoginRejectsIdentityRevokedAfterCredentialCheck(t *testing.T) {
	s, _ := authority(t)
	r, _ := bootstrapRequest(t, s)
	first := httptest.NewRecorder()
	info, err := s.Login(t.Context(), first, r, loginKey)
	require.NoError(t, err)
	replaceBrowserCookies(t, r, first.Result().Cookies())
	r.Header.Set("X-CSRF-Token", info.CSRF)
	before := append([]byte(nil), s.store.committed...)
	authenticate, resolve := s.opts.Authenticate, s.opts.Resolve
	var revoked atomic.Bool
	s.opts.Authenticate = func(ctx context.Context, credential string) (testBinding, error) {
		binding, err := authenticate(ctx, credential)
		if err == nil {
			revoked.Store(true) // Credential policy changes before the locked recheck.
		}
		return binding, err
	}
	s.opts.Resolve = func(ctx context.Context, binding testBinding) (IdentityView, error) {
		if revoked.Load() {
			return IdentityView{}, errors.New("consumer credential was revoked")
		}
		return resolve(ctx, binding)
	}
	response := httptest.NewRecorder()
	info, err = s.Login(t.Context(), response, r, loginKey)
	require.ErrorIs(t, err, ErrUnauthenticated)
	require.False(t, info.Authenticated)
	require.Empty(t, response.Result().Cookies(), "rejected revalidation must not publish browser authority")
	require.Equal(t, before, s.store.committed)
	after, err := json.Marshal(s.store.state)
	require.NoError(t, err)
	require.JSONEq(t, string(before), string(after), "failed revalidation must not replace the existing session")
}

func TestLogoutWritesOnlyForExistingSessions(t *testing.T) {
	for _, surface := range []string{"json", "html"} {
		t.Run(surface, func(t *testing.T) {
			s, opts := authority(t)
			s.opts.Browser.LegacyPath = "/oauth"
			r, _ := bootstrapRequest(t, s)
			initialState, err := os.ReadFile(opts.StatePath)
			require.NoError(t, err)
			logout := func(raw string) {
				t.Helper()
				req := r.Clone(t.Context())
				if raw != "" {
					req.AddCookie(&http.Cookie{Name: s.opts.Browser.SessionCookie, Value: raw})
				}
				bootstrap := httptest.NewRecorder()
				info, err := s.Bootstrap(t.Context(), bootstrap, req)
				require.NoError(t, err)
				replaceBrowserCookies(t, req, bootstrap.Result().Cookies())
				req.Header.Set("X-CSRF-Token", info.CSRF)
				w := httptest.NewRecorder()
				if surface == "json" {
					require.NoError(t, s.Logout(t.Context(), w, req))
				} else {
					req.URL.Path = "/oauth/logout"
					s.ServeHTTP(w, req)
					require.Equal(t, http.StatusSeeOther, w.Code)
				}
				cookies := w.Result().Cookies()
				require.Len(t, cookies, 4)
				for _, cookie := range cookies {
					if cookie.Name == s.opts.Browser.SessionCookie {
						require.Equal(t, -1, cookie.MaxAge)
						require.Empty(t, cookie.Value)
					}
				}
				require.Equal(t, "/oauth", cookies[0].Path)
				require.Equal(t, "/", cookies[1].Path)
			}
			// Repeated anonymous requests must not rewrite durable state.
			for range 2 {
				logout("")
				logout("unknown-session")
			}
			currentState, err := os.ReadFile(opts.StatePath)
			require.NoError(t, err)
			require.Equal(t, initialState, currentState)

			w := httptest.NewRecorder()
			_, err = s.Login(t.Context(), w, r, loginKey)
			require.NoError(t, err)
			var session string
			for _, cookie := range w.Result().Cookies() {
				if cookie.Name == s.opts.Browser.SessionCookie && cookie.MaxAge >= 0 {
					session = cookie.Value
				}
			}
			require.NotEmpty(t, session)
			before, err := os.Stat(opts.StatePath)
			require.NoError(t, err)
			logout("")
			logout("unknown-session")
			after, err := os.Stat(opts.StatePath)
			require.NoError(t, err)
			require.True(t, os.SameFile(before, after), "a no-op must not replace the state file")
			stored, err := newStore[testBinding](opts.StatePath)
			require.NoError(t, err)
			require.Contains(t, stored.state.Sessions, digest(session))

			logout(session)
			stored, err = newStore[testBinding](opts.StatePath)
			require.NoError(t, err)
			require.Empty(t, stored.state.Sessions, "actual revocation must survive restart")
		})
	}
}

func TestBrowserLegacyCookiesAndIndependentBudgets(t *testing.T) {
	s, _ := authority(t)
	s.opts.Browser.LegacyPath = "/oauth"
	r, _ := bootstrapRequest(t, s)
	// Registration exhaustion cannot starve credential authentication.
	registrationBudget := s.budgets.forPeer(requestPeer(r)).registration
	registrationBudget.SetLimit(0)
	require.True(t, registrationBudget.AllowN(time.Now(), 5))
	w := httptest.NewRecorder()
	_, err := s.Login(t.Context(), w, r, loginKey)
	require.NoError(t, err)
	cookies := w.Result().Cookies()
	require.Len(t, cookies, 4)
	require.Equal(t, "/oauth", cookies[0].Path)
	require.Equal(t, -1, cookies[0].MaxAge)
	require.Equal(t, "/", cookies[1].Path)
	// A legacy browser sends the same name/value without its Path attribute.
	legacy := r.Clone(t.Context())
	replaceBrowserCookies(t, legacy, cookies)
	read := httptest.NewRecorder()
	info, err := s.Bootstrap(t.Context(), read, legacy)
	require.NoError(t, err)
	require.True(t, info.Authenticated)
	for _, cookie := range read.Result().Cookies() {
		require.NotEqual(t, s.opts.Browser.SessionCookie, cookie.Name)
	}
	legacy.AddCookie(&http.Cookie{Name: s.opts.Browser.SessionCookie, Value: "conflicting-old-path"})
	_, _, err = s.BrowserSession(t.Context(), legacy)
	require.ErrorIs(t, err, ErrAmbiguousCookie)
	_, err = s.Login(t.Context(), httptest.NewRecorder(), legacy, loginKey)
	require.ErrorIs(t, err, ErrAmbiguousCookie)

	other, _ := authority(t)
	loginBudget := other.budgets.forPeer(requestPeer(r)).login
	loginBudget.SetLimit(0)
	require.True(t, loginBudget.AllowN(time.Now(), 5))
	require.NotEmpty(t, registered(t, other))
}

func TestAuthorityExclusiveWriterAndClosedLifetime(t *testing.T) {
	s, opts := authority(t)
	_, err := New(opts)
	require.ErrorIs(t, err, atomicfile.ErrLocked)
	require.NoError(t, s.Close())
	require.NoError(t, s.Close())
	_, _, err = s.BrowserSession(t.Context(), httptest.NewRequest("GET", testIssuer, nil))
	require.ErrorIs(t, err, ErrClosed)
	_, err = s.Authenticate(t.Context(), "unused", testIssuer+AdminPath)
	require.ErrorIs(t, err, ErrClosed)
	require.Equal(t, http.StatusServiceUnavailable, request(s, "GET", "/oauth/connections", nil, nil).Code)
	next, err := New(opts)
	require.NoError(t, err)
	require.NoError(t, next.Close())
}

// This fixture models exact project/worktree authorization without sharing a
// router role taxonomy. SQL grant lookup and human provenance stay in callbacks.
type traceBinding struct {
	Tenant, Project, Actor, Target, Stage, Operation, Worktree, Base, HumanGrant string
	Epoch                                                                        uint64
}

func TestSecondConsumerExactPermissionAndOwnership(t *testing.T) {
	binding := traceBinding{Tenant: "tenant", Project: "project", Actor: "actor", Target: "target", Stage: "review", Operation: "read", Worktree: "worktree", Base: "base", HumanGrant: "human-approved-42", Epoch: 3}
	var revoked atomic.Bool
	var permissionRemoved atomic.Bool
	opts := Options[traceBinding]{Issuer: testIssuer, StatePath: filepath.Join(t.TempDir(), "trace.json"), Resources: []Resource{{Path: "/trace/mcp", Scope: "trace:invoke"}}, Browser: BrowserOptions{SessionCookie: "trace_session", CSRFCookie: "trace_csrf"},
		Authenticate: func(_ context.Context, key string) (traceBinding, error) {
			if key != "trace-login" {
				return traceBinding{}, ErrUnauthenticated
			}
			return binding, nil
		},
		Resolve: func(_ context.Context, b traceBinding) (IdentityView, error) {
			if revoked.Load() || b.Epoch != 3 {
				return IdentityView{}, ErrUnauthenticated
			}
			return IdentityView{ID: b.Actor}, nil
		},
		Authorize: func(_ context.Context, b traceBinding, resource Resource) error {
			if permissionRemoved.Load() || b != binding || resource.Scope != "trace:invoke" {
				return errors.New("exact grant missing")
			}
			return nil
		},
		Render: func(w io.Writer, page Page) error { return fixturePage.Execute(w, page) },
	}
	s, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	id := registered(t, s)
	form, _ := authorization(t, s, id, "trace-login", testIssuer+"/trace/mcp")
	access, refresh := tokens(t, request(s, "POST", "/oauth/token", form, nil))
	got, err := s.Authenticate(t.Context(), access, testIssuer+"/trace/mcp")
	require.NoError(t, err)
	require.Equal(t, binding, got)
	connections, err := s.Connections(t.Context(), binding)
	require.NoError(t, err)
	require.Len(t, connections, 1)
	foreign := binding
	foreign.Project = "different-project"
	require.NoError(t, s.RevokeConnection(t.Context(), foreign, connections[0].ID))
	_, err = s.Authenticate(t.Context(), access, testIssuer+"/trace/mcp")
	require.NoError(t, err)
	permissionRemoved.Store(true)
	_, err = s.Authenticate(t.Context(), access, testIssuer+"/trace/mcp")
	require.Error(t, err)
	refreshForm := url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "resource": {testIssuer + "/trace/mcp"}, "refresh_token": {refresh}}
	require.Equal(t, 400, request(s, "POST", "/oauth/token", refreshForm, nil).Code)
	permissionRemoved.Store(false)
	revoked.Store(true)
	_, err = s.Connections(t.Context(), binding)
	require.ErrorIs(t, err, ErrUnauthenticated)
	revoked.Store(false)
	require.NoError(t, s.RevokeConnection(t.Context(), binding, connections[0].ID))
	_, err = s.Authenticate(t.Context(), access, testIssuer+"/trace/mcp")
	require.Error(t, err)
	data, err := os.ReadFile(opts.StatePath)
	require.NoError(t, err)
	for _, secret := range []string{access, refresh, "trace-login"} {
		require.NotContains(t, string(data), secret)
	}
}

func TestStripPrivateBrowserCookies(t *testing.T) {
	header := http.Header{"Cookie": {"keep=one; session=secret; csrf=proof", "other=two; session=duplicate"}}
	StripCookies(header, "session", "csrf")
	require.Equal(t, "keep=one; other=two", header.Get("Cookie"))
	require.NotContains(t, strings.Join(header.Values("Cookie"), ";"), "secret")
}

func TestLegacyIdentityJSONSessionRead(t *testing.T) {
	type legacyBinding struct {
		IsVirtual   bool   `json:"is_virtual"`
		ID          string `json:"id"`
		Version     string `json:"version"`
		Role        string `json:"role"`
		Fingerprint string `json:"fingerprint"`
	}
	binding := legacyBinding{ID: "admin", Version: "credential-version-digest", Role: "admin", Fingerprint: "safe-fingerprint"}
	raw := "zzos_legacy-session-opaque-token"
	path := filepath.Join(t.TempDir(), "oauth.json")
	// The previous on-disk layout, before the generic extraction. There is no
	// wrapper or migration marker around the original identity/session fields.
	data := `{"clients":{},"grants":{},"tokens":{},"used_refresh":{},"sessions":{"` + digest(raw) + `":{"identity":{"is_virtual":false,"id":"admin","version":"credential-version-digest","role":"admin","fingerprint":"safe-fingerprint"},"expires_at":"` + time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano) + `"}}}`
	require.NoError(t, os.WriteFile(path, []byte(data), 0600))
	s, err := New(Options[legacyBinding]{Issuer: testIssuer, StatePath: path, Resources: []Resource{{Path: AdminPath, Scope: "fixture:manage"}}, Browser: BrowserOptions{SessionCookie: "legacy_session", CSRFCookie: "legacy_csrf", LegacyPath: "/oauth"},
		Authenticate: func(context.Context, string) (legacyBinding, error) { return binding, nil },
		Resolve: func(_ context.Context, got legacyBinding) (IdentityView, error) {
			if got != binding {
				return IdentityView{}, ErrUnauthenticated
			}
			return IdentityView{ID: got.ID}, nil
		},
		Authorize: func(context.Context, legacyBinding, Resource) error { return nil },
		Render:    func(w io.Writer, page Page) error { return fixturePage.Execute(w, page) },
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	r := httptest.NewRequest("GET", testIssuer+"/oauth/connections", nil)
	r.AddCookie(&http.Cookie{Name: "legacy_session", Value: raw})
	got, _, err := s.BrowserSession(t.Context(), r)
	require.NoError(t, err)
	require.Equal(t, binding, got)
	w := httptest.NewRecorder()
	info, err := s.Bootstrap(t.Context(), w, r)
	require.NoError(t, err)
	require.True(t, info.Authenticated)
	for _, cookie := range w.Result().Cookies() {
		require.NotEqual(t, "legacy_session", cookie.Name, "reading legacy state must not reissue its session")
	}
}
