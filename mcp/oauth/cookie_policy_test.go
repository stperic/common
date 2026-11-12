package oauth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const secureTestIssuer = "https://router.example"

var secureTestCookies = BrowserOptions{SessionCookie: "__Host-fixture_session", CSRFCookie: "__Host-fixture_csrf"}

func TestAuthorityCookieNamesMatchIssuerSecurity(t *testing.T) {
	for _, tt := range []struct {
		name    string
		issuer  string
		browser BrowserOptions
		valid   bool
	}{
		{"HTTPS host names", secureTestIssuer, secureTestCookies, true},
		{"HTTPS plain names", secureTestIssuer, BrowserOptions{SessionCookie: "session", CSRFCookie: "csrf"}, false},
		{"HTTPS Secure names", secureTestIssuer, BrowserOptions{SessionCookie: "__Secure-session", CSRFCookie: "__Secure-csrf"}, false},
		{"HTTPS mixed names", secureTestIssuer, BrowserOptions{SessionCookie: "__Host-session", CSRFCookie: "csrf"}, false},
		{"HTTPS scoped legacy", secureTestIssuer, BrowserOptions{SessionCookie: "__Host-session", CSRFCookie: "__Host-csrf", LegacyPath: "/oauth"}, false},
		{"HTTP localhost", "http://localhost:9090", BrowserOptions{SessionCookie: "session", CSRFCookie: "csrf", LegacyPath: "/oauth"}, true},
		{"HTTP IPv4 loopback", testIssuer, BrowserOptions{SessionCookie: "session", CSRFCookie: "csrf"}, true},
		{"HTTP IPv6 loopback", "http://[::1]:9090", BrowserOptions{SessionCookie: "session", CSRFCookie: "csrf"}, true},
		{"HTTP host names", testIssuer, secureTestCookies, false},
		{"HTTP Secure names", testIssuer, BrowserOptions{SessionCookie: "__Secure-session", CSRFCookie: "__Secure-csrf"}, false},
		{"HTTP remote", "http://router.example", BrowserOptions{SessionCookie: "session", CSRFCookie: "csrf"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			original, opts := authority(t)
			require.NoError(t, original.Close())
			opts.Issuer, opts.Browser = tt.issuer, tt.browser
			s, err := New(opts)
			if s != nil {
				t.Cleanup(func() { require.NoError(t, s.Close()) })
			}
			if tt.valid {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func secureAuthority(t *testing.T) *Server[testBinding] {
	t.Helper()
	original, opts := authority(t)
	require.NoError(t, original.Close())
	opts.Issuer, opts.Browser = secureTestIssuer, secureTestCookies
	s, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

func secureBrowser(t *testing.T, s *Server[testBinding]) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, secureTestIssuer+"/session", nil)
	w := httptest.NewRecorder()
	info, err := s.Bootstrap(t.Context(), w, r)
	require.NoError(t, err)
	for _, cookie := range w.Result().Cookies() {
		r.AddCookie(cookie)
	}
	r.Header.Set("Origin", secureTestIssuer)
	r.Header.Set("X-CSRF-Token", info.CSRF)
	w = httptest.NewRecorder()
	info, err = s.Login(t.Context(), w, r, loginKey)
	require.NoError(t, err)
	r.Header.Del("Cookie")
	for _, cookie := range w.Result().Cookies() {
		r.AddCookie(cookie)
	}
	r.Header.Set("X-CSRF-Token", info.CSRF)
	return r
}

func TestHTTPSCookieSetAndClearKeepHostPrefixInvariants(t *testing.T) {
	s := secureAuthority(t)
	for _, name := range []string{secureTestCookies.SessionCookie, secureTestCookies.CSRFCookie} {
		for _, maxAge := range []int{0, -1} {
			w := httptest.NewRecorder()
			s.cookie(w, name, "", maxAge)
			cookies := w.Result().Cookies()
			require.Len(t, cookies, 1, "HTTPS must not emit a scoped legacy deletion")
			cookie := cookies[0]
			require.Equal(t, name, cookie.Name)
			require.Equal(t, "/", cookie.Path)
			require.Empty(t, cookie.Domain)
			require.True(t, cookie.Secure)
			require.True(t, cookie.HttpOnly)
			require.Equal(t, http.SameSiteLaxMode, cookie.SameSite)
			require.Equal(t, maxAge, cookie.MaxAge)
		}
	}
	r := secureBrowser(t, s)
	w := httptest.NewRecorder()
	require.NoError(t, s.Logout(t.Context(), w, r))
	require.Len(t, w.Result().Cookies(), 2)
	for _, cookie := range w.Result().Cookies() {
		require.True(t, strings.HasPrefix(cookie.Name, "__Host-"))
		require.True(t, cookie.Secure)
		require.True(t, cookie.HttpOnly)
		require.Equal(t, "/", cookie.Path)
		require.Empty(t, cookie.Domain)
	}
}

func TestHTTPSNeverPromotesLivePlainCookies(t *testing.T) {
	s := secureAuthority(t)
	live := secureBrowser(t, s)
	_, _, err := s.BrowserSession(t.Context(), live)
	require.NoError(t, err)
	require.NoError(t, s.CheckBrowserMutation(live))
	old := live.Clone(t.Context())
	old.Header.Del("Cookie")
	for _, cookie := range live.Cookies() {
		cookie.Name = strings.TrimPrefix(cookie.Name, "__Host-")
		old.AddCookie(cookie)
	}
	_, _, err = s.BrowserSession(t.Context(), old)
	require.ErrorIs(t, err, ErrUnauthenticated, "a live session under an old name has no HTTPS authority")
	require.Error(t, s.CheckBrowserMutation(old), "the old live session-bound proof cannot authorize a mutation")
	w := httptest.NewRecorder()
	info, err := s.Bootstrap(t.Context(), w, old)
	require.NoError(t, err)
	require.False(t, info.Authenticated)
	for _, cookie := range w.Result().Cookies() {
		require.NotEqual(t, secureTestCookies.SessionCookie, cookie.Name, "bootstrap must not promote a plain session")
	}
	_, err = s.Login(t.Context(), httptest.NewRecorder(), old, loginKey)
	require.Error(t, err, "old proof requires a fresh bootstrap before explicit re-login")

	// A missing CSRF cookie does not weaken a read's session lookup contract.
	read := live.Clone(t.Context())
	read.Header.Del("Cookie")
	session, err := live.Cookie(secureTestCookies.SessionCookie)
	require.NoError(t, err)
	read.AddCookie(session)
	_, _, err = s.BrowserSession(t.Context(), read)
	require.NoError(t, err)
}

func TestDuplicateIssuerCookieNamesAlwaysFailClosed(t *testing.T) {
	s := secureAuthority(t)
	live := secureBrowser(t, s)
	for _, name := range []string{secureTestCookies.SessionCookie, secureTestCookies.CSRFCookie} {
		for _, separateHeader := range []bool{false, true} {
			t.Run(name+"/separateHeader="+map[bool]string{false: "false", true: "true"}[separateHeader], func(t *testing.T) {
				r := live.Clone(t.Context())
				cookie, err := live.Cookie(name)
				require.NoError(t, err)
				if separateHeader {
					r.Header.Add("Cookie", cookie.String())
				} else {
					r.AddCookie(cookie)
				}
				_, _, err = s.BrowserSession(t.Context(), r)
				require.ErrorIs(t, err, ErrAmbiguousCookie)
				_, err = s.Bootstrap(t.Context(), httptest.NewRecorder(), r)
				require.ErrorIs(t, err, ErrAmbiguousCookie)
				require.ErrorIs(t, s.CheckBrowserMutation(r), ErrAmbiguousCookie)
				_, err = s.Login(t.Context(), httptest.NewRecorder(), r, loginKey)
				require.ErrorIs(t, err, ErrAmbiguousCookie)
				require.ErrorIs(t, s.Logout(t.Context(), httptest.NewRecorder(), r), ErrAmbiguousCookie)
				r.Method, r.URL.Path = http.MethodGet, "/oauth/connections"
				w := httptest.NewRecorder()
				s.ServeHTTP(w, r)
				require.Equal(t, http.StatusForbidden, w.Code)
			})
		}
	}

	anonymous := httptest.NewRequest(http.MethodGet, secureTestIssuer+"/session", nil)
	anonymous.Header.Add("Cookie", secureTestCookies.CSRFCookie+"=same")
	anonymous.Header.Add("Cookie", secureTestCookies.CSRFCookie+"=same")
	_, err := s.Bootstrap(t.Context(), httptest.NewRecorder(), anonymous)
	require.ErrorIs(t, err, ErrAmbiguousCookie)
}
