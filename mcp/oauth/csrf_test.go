package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const csrfUserKey = "test-oauth-user-credential-that-never-goes-to-client"

func signInBrowser(t *testing.T, s *Server[testBinding], r *http.Request, key string) (*http.Request, SessionInfo) {
	t.Helper()
	w := httptest.NewRecorder()
	info, err := s.Login(t.Context(), w, r, key)
	require.NoError(t, err)
	next := r.Clone(t.Context())
	replaceBrowserCookies(t, next, w.Result().Cookies())
	next.Header.Set("X-CSRF-Token", info.CSRF)
	require.NoError(t, s.CheckBrowserMutation(next))
	return next, info
}

func TestCSRFProofFollowsBrowserIdentity(t *testing.T) {
	s, _ := authority(t)
	anonymous, initial := bootstrapRequest(t, s)
	require.NoError(t, s.CheckBrowserMutation(anonymous))
	a, first := signInBrowser(t, s, anonymous, loginKey)
	require.NotEqual(t, initial.CSRF, first.CSRF)
	bootstrap := httptest.NewRecorder()
	same, err := s.Bootstrap(t.Context(), bootstrap, a)
	require.NoError(t, err)
	require.True(t, same.Authenticated)
	require.Equal(t, first.CSRF, same.CSRF, "same-identity tabs retain a stable proof")
	b, second := signInBrowser(t, s, a, csrfUserKey)
	require.NotEqual(t, first.CSRF, second.CSRF)
	ref, _, err := s.BrowserSession(t.Context(), b)
	require.NoError(t, err)
	require.Equal(t, "user", ref.ID)
	stale := b.Clone(t.Context())
	stale.Header.Set("X-CSRF-Token", first.CSRF)
	require.ErrorIs(t, s.CheckBrowserMutation(stale), ErrCSRF)

	// A delayed Bootstrap request has its old cookies, but its response lands
	// after identity B signed in. Cookie equality alone would accept that proof.
	for _, old := range []*http.Request{anonymous, a} {
		response := httptest.NewRecorder()
		info, err := s.Bootstrap(t.Context(), response, old)
		require.NoError(t, err)
		require.False(t, info.Authenticated)
		replayed := b.Clone(t.Context())
		replaceBrowserCookies(t, replayed, response.Result().Cookies())
		replayed.Header.Set("X-CSRF-Token", info.CSRF)
		ref, _, err := s.BrowserSession(t.Context(), replayed)
		require.NoError(t, err)
		require.Equal(t, "user", ref.ID, "the replacement session cookie remains B")
		require.ErrorIs(t, s.CheckBrowserMutation(replayed), ErrCSRF, "old cookie and matching old proof must not validate for B")
	}
	require.NoError(t, s.CheckBrowserMutation(b))
}

func TestCSRFRestartRefreshesProofWithoutReplacingSession(t *testing.T) {
	s, opts := authority(t)
	r, _ := bootstrapRequest(t, s)
	r, signed := signInBrowser(t, s, r, loginKey)
	require.NoError(t, s.Close())
	restarted, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, restarted.Close()) })
	ref, _, err := restarted.BrowserSession(t.Context(), r)
	require.NoError(t, err)
	require.Equal(t, "admin", ref.ID)
	require.ErrorIs(t, restarted.CheckBrowserMutation(r), ErrCSRF)
	w := httptest.NewRecorder()
	info, err := restarted.Bootstrap(t.Context(), w, r)
	require.NoError(t, err)
	require.True(t, info.Authenticated)
	require.NotEqual(t, signed.CSRF, info.CSRF)
	replaceBrowserCookies(t, r, w.Result().Cookies())
	r.Header.Set("X-CSRF-Token", info.CSRF)
	require.NoError(t, restarted.CheckBrowserMutation(r))
}

func TestCSRFPersistenceFailureDoesNotPublishIdentity(t *testing.T) {
	s, opts := authority(t)
	r, _ := bootstrapRequest(t, s)
	r, signed := signInBrowser(t, s, r, loginKey)
	s.store.path = t.TempDir()
	w := httptest.NewRecorder()
	_, err := s.Login(t.Context(), w, r, csrfUserKey)
	require.Error(t, err)
	require.Empty(t, w.Result().Cookies())
	ref, _, err := s.BrowserSession(t.Context(), r)
	require.NoError(t, err)
	require.Equal(t, "admin", ref.ID)
	require.NoError(t, s.CheckBrowserMutation(r))
	w = httptest.NewRecorder()
	require.Error(t, s.Logout(t.Context(), w, r))
	require.Empty(t, w.Result().Cookies())
	_, _, err = s.BrowserSession(t.Context(), r)
	require.NoError(t, err)
	s.store.path = opts.StatePath
	w = httptest.NewRecorder()
	require.NoError(t, s.Logout(t.Context(), w, r))
	replaceBrowserCookies(t, r, w.Result().Cookies())
	require.ErrorIs(t, s.CheckBrowserMutation(r), ErrCSRF, "the old signed-in proof must not survive logout")
	_, _, err = s.BrowserSession(t.Context(), r)
	require.ErrorIs(t, err, ErrUnauthenticated)
	w = httptest.NewRecorder()
	info, err := s.Bootstrap(t.Context(), w, r)
	require.NoError(t, err)
	require.False(t, info.Authenticated)
	require.NotEqual(t, signed.CSRF, info.CSRF)
	r.Header.Set("X-CSRF-Token", info.CSRF)
	require.NoError(t, s.CheckBrowserMutation(r))
}

func TestCSRFHTMLIdentityTransitions(t *testing.T) {
	for _, path := range []string{"/oauth/authorize", "/oauth/connections"} {
		t.Run(path, func(t *testing.T) {
			s, _ := authority(t)
			r, _ := bootstrapRequest(t, s)
			r, signed := signInBrowser(t, s, r, loginKey)
			form := url.Values{"csrf": {signed.CSRF}, "key": {csrfUserKey}}
			if path == "/oauth/authorize" {
				id := registered(t, s)
				challenge := sha256.Sum256([]byte(strings.Repeat("v", 64)))
				q := url.Values{"client_id": {id}, "redirect_uri": {"http://127.0.0.1/callback"}, "response_type": {"code"}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "resource": {testIssuer + InferencePath}}
				page := request(s, http.MethodGet, path+"?"+q.Encode(), nil, r.Cookies())
				require.Equal(t, http.StatusOK, page.Code, page.Body.String())
				pending := regexp.MustCompile(`name="pending" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
				require.Len(t, pending, 2)
				form.Set("pending", pending[1])
				form.Set("action", "allow")
			}
			response := request(s, http.MethodPost, path, form, r.Cookies())
			require.Equal(t, http.StatusSeeOther, response.Code, response.Body.String())
			replaceBrowserCookies(t, r, response.Result().Cookies())
			ref, _, err := s.BrowserSession(t.Context(), r)
			require.NoError(t, err)
			require.Equal(t, "user", ref.ID)
			require.ErrorIs(t, s.CheckBrowserMutation(r), ErrCSRF)
			page := request(s, http.MethodGet, "/oauth/connections", nil, r.Cookies())
			proof := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
			require.Len(t, proof, 2)
			require.NotEqual(t, signed.CSRF, proof[1])
			r.Header.Set("X-CSRF-Token", proof[1])
			require.NoError(t, s.CheckBrowserMutation(r))
			response = request(s, http.MethodPost, "/oauth/logout", url.Values{"csrf": {proof[1]}}, r.Cookies())
			require.Equal(t, http.StatusSeeOther, response.Code, response.Body.String())
			replaceBrowserCookies(t, r, response.Result().Cookies())
			require.ErrorIs(t, s.CheckBrowserMutation(r), ErrCSRF)
			_, _, err = s.BrowserSession(t.Context(), r)
			require.ErrorIs(t, err, ErrUnauthenticated)
		})
	}
}

func TestCSRFFailedHTMLMutationDoesNotPublishCookies(t *testing.T) {
	s, _ := authority(t)
	r, _ := bootstrapRequest(t, s)
	r, signed := signInBrowser(t, s, r, loginKey)
	s.store.path = t.TempDir()
	for _, path := range []string{"/oauth/connections", "/oauth/logout"} {
		form := url.Values{"csrf": {signed.CSRF}}
		if path == "/oauth/connections" {
			form.Set("key", csrfUserKey)
		}
		response := request(s, http.MethodPost, path, form, r.Cookies())
		require.Equal(t, http.StatusServiceUnavailable, response.Code, response.Body.String())
		require.Empty(t, response.Result().Cookies())
		ref, _, err := s.BrowserSession(t.Context(), r)
		require.NoError(t, err)
		require.Equal(t, "admin", ref.ID)
		require.NoError(t, s.CheckBrowserMutation(r))
	}
}

func TestCSRFProofRejectsAmbiguityAndMalformedSignatures(t *testing.T) {
	s, _ := authority(t)
	r, _ := bootstrapRequest(t, s)
	r, _ = signInBrowser(t, s, r, loginKey)
	for _, proof := range []string{"", strings.Repeat("x", 52), strings.Repeat("x", 52) + "." + strings.Repeat("0", 64), strings.Repeat("n", 129) + "." + strings.Repeat("0", 64)} {
		bad := r.Clone(t.Context())
		replaceBrowserCookies(t, bad, []*http.Cookie{{Name: s.opts.Browser.CSRFCookie, Value: proof}})
		bad.Header.Set("X-CSRF-Token", proof)
		require.Error(t, s.CheckBrowserMutation(bad))
	}
	bad := r.Clone(t.Context())
	bad.PostForm = url.Values{"csrf": {"different-form-proof"}}
	require.ErrorIs(t, s.CheckBrowserMutation(bad), ErrCSRF)
	for _, name := range []string{s.opts.Browser.SessionCookie, s.opts.Browser.CSRFCookie} {
		bad := r.Clone(t.Context())
		bad.AddCookie(&http.Cookie{Name: name, Value: "conflicting-legacy-cookie"})
		require.ErrorIs(t, s.CheckBrowserMutation(bad), ErrAmbiguousCookie)
		_, err := s.Bootstrap(t.Context(), httptest.NewRecorder(), bad)
		require.ErrorIs(t, err, ErrAmbiguousCookie)
	}
}
