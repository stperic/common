package oauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/stperic/common/atomicfile"
	"github.com/stretchr/testify/require"
)

func cookieNamed(cookies []*http.Cookie, name string) string {
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie.Value
		}
	}
	return ""
}

func TestBrowserSessionCapacityEvictsOnlyOwnerAfterCommit(t *testing.T) {
	for _, surface := range []string{"json", "html"} {
		t.Run(surface, func(t *testing.T) {
			s, _ := authority(t)
			now := time.Now().UTC()
			owner := testBinding{ID: "admin", Role: "admin"}
			for i := range maxSessionsPerBinding {
				s.store.state.Sessions[digest(fmt.Sprintf("session-%d", i))] = browserSession[testBinding]{Identity: owner, ExpiresAt: now.Add(time.Hour + time.Duration(i)*time.Minute)}
			}
			s.store.state.Sessions[digest("foreign")] = browserSession[testBinding]{Identity: testBinding{ID: "other", Role: "user"}, ExpiresAt: now.Add(time.Minute)}
			addGrant(t, s.store, "oauth-grant", "client", owner, liveCode("oauth-code"))
			require.NoError(t, s.store.save())
			baseline := append([]byte(nil), s.store.committed...)
			r, _ := bootstrapRequest(t, s)
			invoke := func() (*httptest.ResponseRecorder, error) {
				w := httptest.NewRecorder()
				if surface == "json" {
					_, err := s.Login(t.Context(), w, r, loginKey)
					return w, err
				}
				form := url.Values{"key": {loginKey}, "csrf": {r.Header.Get("X-CSRF-Token")}}
				return request(s, http.MethodPost, "/oauth/connections", form, r.Cookies()), nil
			}
			s.store.writeFile = func(string, []byte, os.FileMode) error { return errors.New("test pre-rename failure") }
			failed, err := invoke()
			if surface == "json" {
				require.Error(t, err)
			} else {
				require.Equal(t, http.StatusServiceUnavailable, failed.Code)
			}
			require.Empty(t, cookieNamed(failed.Result().Cookies(), s.opts.Browser.SessionCookie))
			after, err := json.Marshal(s.store.state)
			require.NoError(t, err)
			require.JSONEq(t, string(baseline), string(after))
			s.store.writeFile = atomicfile.WriteFile
			response, err := invoke()
			require.NoError(t, err)
			if surface == "html" {
				require.Equal(t, http.StatusSeeOther, response.Code)
			}
			require.NotEmpty(t, cookieNamed(response.Result().Cookies(), s.opts.Browser.SessionCookie))
			require.Len(t, s.store.state.Sessions, maxSessionsPerBinding+1)
			require.NotContains(t, s.store.state.Sessions, digest("session-0"))
			require.Contains(t, s.store.state.Sessions, digest("session-1"))
			require.Contains(t, s.store.state.Sessions, digest("foreign"))
			require.Contains(t, s.store.state.Grants, "oauth-grant")
			require.Len(t, s.store.state.Grants, 1)
		})
	}
}

func TestHTMLExplicitLoginReplacesPresentedBrowserSession(t *testing.T) {
	s, _ := authority(t)
	r, _ := bootstrapRequest(t, s)
	w := httptest.NewRecorder()
	info, err := s.Login(t.Context(), w, r, loginKey)
	require.NoError(t, err)
	old := cookieNamed(w.Result().Cookies(), s.opts.Browser.SessionCookie)
	require.NotEmpty(t, old)
	form := url.Values{"key": {loginKey}, "csrf": {info.CSRF}}
	response := request(s, http.MethodPost, "/oauth/connections", form, browserCookies(t, r.Cookies(), w.Result().Cookies()))
	require.Equal(t, http.StatusSeeOther, response.Code, response.Body.String())
	current := cookieNamed(response.Result().Cookies(), s.opts.Browser.SessionCookie)
	require.NotEmpty(t, current)
	require.NotEqual(t, old, current)
	require.Len(t, s.store.state.Sessions, 1)
	require.Contains(t, s.store.state.Sessions, digest(current))
	require.NotContains(t, s.store.state.Sessions, digest(old))
}

func TestBrowserGlobalSessionLimitNeverEvictsAnotherBinding(t *testing.T) {
	s, _ := authority(t)
	now := time.Now().UTC()
	for i := range maxEntries {
		id := fmt.Sprintf("other-%d", i)
		s.store.state.Sessions[digest(id)] = browserSession[testBinding]{Identity: testBinding{ID: id, Role: "user"}, ExpiresAt: now.Add(browserTTL)}
	}
	require.NoError(t, s.store.save())
	r, _ := bootstrapRequest(t, s)
	_, err := s.Login(t.Context(), httptest.NewRecorder(), r, loginKey)
	require.ErrorIs(t, err, ErrLoginLimited)
	require.Len(t, s.store.state.Sessions, maxEntries)
	for i := range maxEntries {
		require.Contains(t, s.store.state.Sessions, digest(fmt.Sprintf("other-%d", i)))
	}
	s.store.state.Sessions[digest("other-0")] = browserSession[testBinding]{Identity: testBinding{ID: "admin", Role: "admin"}, ExpiresAt: now.Add(browserTTL)}
	require.NoError(t, s.store.save())
	_, err = s.Login(t.Context(), httptest.NewRecorder(), r, loginKey)
	require.NoError(t, err)
	require.Len(t, s.store.state.Sessions, maxEntries)
	require.NotContains(t, s.store.state.Sessions, digest("other-0"))
	require.Contains(t, s.store.state.Sessions, digest("other-1"))
}

func TestBrowserLegacySessionExcessShrinksOnlyItsBinding(t *testing.T) {
	s, _ := authority(t)
	now := time.Now().UTC()
	for i := range maxSessionsPerBinding + 5 {
		s.store.state.Sessions[digest(fmt.Sprint(i))] = browserSession[testBinding]{Identity: testBinding{ID: "admin", Role: "admin"}, ExpiresAt: now.Add(time.Hour + time.Duration(i)*time.Minute)}
	}
	s.store.state.Sessions[digest("foreign")] = browserSession[testBinding]{Identity: testBinding{ID: "other", Role: "user"}, ExpiresAt: now.Add(time.Minute)}
	require.NoError(t, s.store.save())
	r, _ := bootstrapRequest(t, s)
	_, err := s.Login(t.Context(), httptest.NewRecorder(), r, loginKey)
	require.NoError(t, err)
	require.Len(t, s.store.state.Sessions, maxSessionsPerBinding+1)
	require.Contains(t, s.store.state.Sessions, digest("foreign"))
	for i := range 6 {
		require.NotContains(t, s.store.state.Sessions, digest(fmt.Sprint(i)))
	}
}

func TestBrowserPostRenameWarningPublishesLoginAndLogoutCookies(t *testing.T) {
	for _, surface := range []string{"json", "html"} {
		t.Run(surface, func(t *testing.T) {
			s, opts := authority(t)
			r, _ := bootstrapRequest(t, s)
			s.store.writeFile = writeWithDurabilityWarning
			response := httptest.NewRecorder()
			var csrf string
			if surface == "json" {
				info, err := s.Login(t.Context(), response, r, loginKey)
				require.NoError(t, err)
				require.True(t, info.Authenticated)
				csrf = info.CSRF
			} else {
				form := url.Values{"key": {loginKey}, "csrf": {r.Header.Get("X-CSRF-Token")}}
				response = request(s, http.MethodPost, "/oauth/connections", form, r.Cookies())
				require.Equal(t, http.StatusSeeOther, response.Code)
				page := request(s, http.MethodGet, "/oauth/connections", nil, browserCookies(t, r.Cookies(), response.Result().Cookies()))
				field := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
				require.Len(t, field, 2)
				csrf = field[1]
			}
			replaceBrowserCookies(t, r, response.Result().Cookies())
			r.Header.Set("X-CSRF-Token", csrf)
			_, _, err := s.BrowserSession(t.Context(), r)
			require.NoError(t, err)
			logout := httptest.NewRecorder()
			require.NoError(t, s.Logout(t.Context(), logout, r))
			cleared := false
			for _, cookie := range logout.Result().Cookies() {
				if cookie.Name == s.opts.Browser.SessionCookie && cookie.Value == "" && cookie.MaxAge < 0 {
					cleared = true
				}
			}
			require.True(t, cleared)
			require.NoError(t, s.Close())
			restarted, err := New(opts)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, restarted.Close()) })
			_, _, err = restarted.BrowserSession(t.Context(), r)
			require.ErrorIs(t, err, ErrUnauthenticated)
		})
	}
}

func TestBrowserDelayedReadCannotReplaceNewSession(t *testing.T) {
	for _, transport := range []string{"http", "http-legacy-cleanup", "https"} {
		for _, surface := range []string{"bootstrap", "connections", "authorize"} {
			t.Run(transport+"/"+surface, func(t *testing.T) {
				var s *Server[testBinding]
				if transport == "https" {
					s = secureAuthority(t)
				} else {
					s, _ = authority(t)
					if transport == "http-legacy-cleanup" {
						s.opts.Browser.LegacyPath = "/oauth"
					}
				}
				origin, err := url.Parse(s.Issuer())
				require.NoError(t, err)
				jar, err := cookiejar.New(nil)
				require.NoError(t, err)
				csrf := ""
				browserRequest := func(method, path string) *http.Request {
					r := httptest.NewRequest(method, s.Issuer()+path, nil)
					for _, cookie := range jar.Cookies(r.URL) {
						r.AddCookie(cookie)
					}
					r.Header.Set("Origin", s.Issuer())
					r.Header.Set("X-CSRF-Token", csrf)
					return r
				}
				bootstrap := httptest.NewRecorder()
				info, err := s.Bootstrap(t.Context(), bootstrap, browserRequest(http.MethodGet, "/session"))
				require.NoError(t, err)
				jar.SetCookies(origin, bootstrap.Result().Cookies())
				csrf = info.CSRF
				signIn := func(key string) {
					t.Helper()
					w := httptest.NewRecorder()
					info, err := s.Login(t.Context(), w, browserRequest(http.MethodPost, "/session"), key)
					require.NoError(t, err)
					jar.SetCookies(origin, w.Result().Cookies())
					csrf = info.CSRF
				}
				signIn(loginKey)
				old := browserRequest(http.MethodGet, "/session")
				delayed := httptest.NewRecorder()
				switch surface {
				case "bootstrap":
					info, err = s.Bootstrap(t.Context(), delayed, old)
					require.NoError(t, err)
					require.True(t, info.Authenticated)
				case "connections":
					s.ServeHTTP(delayed, browserRequest(http.MethodGet, "/oauth/connections"))
				case "authorize":
					query := consentQuery(registered(t, s), s.Issuer()+AdminPath)
					s.ServeHTTP(delayed, browserRequest(http.MethodGet, "/oauth/authorize?"+query.Encode()))
				}
				require.Equal(t, http.StatusOK, delayed.Code, delayed.Body.String())
				// The old read has finished, but its response reaches the browser
				// only after a second sign-in has installed a new session.
				signIn(csrfUserKey)
				jar.SetCookies(origin, delayed.Result().Cookies())
				ref, _, err := s.BrowserSession(t.Context(), browserRequest(http.MethodGet, "/session"))
				require.NoError(t, err, "a delayed read must not overwrite the replacement session")
				require.Equal(t, "user", ref.ID)
				// A stale proof remains unusable for the newer session. Refreshing
				// bootstrap recovers proof without changing that session's authority.
				require.ErrorIs(t, s.CheckBrowserMutation(browserRequest(http.MethodPost, "/session")), ErrCSRF)
				fresh := httptest.NewRecorder()
				info, err = s.Bootstrap(t.Context(), fresh, browserRequest(http.MethodGet, "/session"))
				require.NoError(t, err)
				require.True(t, info.Authenticated)
				jar.SetCookies(origin, fresh.Result().Cookies())
				csrf = info.CSRF
				require.NoError(t, s.CheckBrowserMutation(browserRequest(http.MethodPost, "/session")))
				_, _, err = s.BrowserSession(t.Context(), old)
				require.ErrorIs(t, err, ErrUnauthenticated)
				for _, cookie := range delayed.Result().Cookies() {
					require.NotEqual(t, s.opts.Browser.SessionCookie, cookie.Name, "reads never publish session authority")
				}
			})
		}
	}
}

func TestBrowserReplacementAtCapacityPreservesOtherSessions(t *testing.T) {
	for _, surface := range []string{"json", "html"} {
		t.Run(surface, func(t *testing.T) {
			s, _ := authority(t)
			id := registered(t, s)
			form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
			access, _ := tokens(t, request(s, http.MethodPost, "/oauth/token", form, nil))
			browsers := make([]*http.Request, maxSessionsPerBinding)
			for i := range browsers {
				r, _ := bootstrapRequest(t, s)
				r.RemoteAddr = fmt.Sprintf("192.0.2.%d:12345", i+1)
				browsers[i], _ = signInBrowser(t, s, r, loginKey)
			}
			presented := browsers[len(browsers)-1]
			baseline := append([]byte(nil), s.store.committed...)
			invoke := func() (*httptest.ResponseRecorder, error) {
				w := httptest.NewRecorder()
				if surface == "json" {
					_, err := s.Login(t.Context(), w, presented, loginKey)
					return w, err
				}
				form := url.Values{"key": {loginKey}, "csrf": {presented.Header.Get("X-CSRF-Token")}}
				return request(s, http.MethodPost, "/oauth/connections", form, presented.Cookies()), nil
			}
			s.store.writeFile = func(string, []byte, os.FileMode) error { return errors.New("test pre-rename failure") }
			failed, err := invoke()
			if surface == "json" {
				require.Error(t, err)
			} else {
				require.Equal(t, http.StatusServiceUnavailable, failed.Code)
			}
			require.Empty(t, failed.Result().Cookies())
			after, err := json.Marshal(s.store.state)
			require.NoError(t, err)
			require.JSONEq(t, string(baseline), string(after))
			for _, browser := range browsers {
				_, _, err := s.BrowserSession(t.Context(), browser)
				require.NoError(t, err, "failed replacement must preserve every original browser")
			}
			s.store.writeFile = atomicfile.WriteFile
			response, err := invoke()
			require.NoError(t, err)
			if surface == "html" {
				require.Equal(t, http.StatusSeeOther, response.Code, response.Body.String())
			}
			for _, browser := range browsers[:len(browsers)-1] {
				_, _, err := s.BrowserSession(t.Context(), browser)
				require.NoError(t, err, "replacement has its own slot and must not evict another browser")
			}
			_, _, err = s.BrowserSession(t.Context(), presented)
			require.ErrorIs(t, err, ErrUnauthenticated)
			next := presented.Clone(t.Context())
			replaceBrowserCookies(t, next, response.Result().Cookies())
			_, _, err = s.BrowserSession(t.Context(), next)
			require.NoError(t, err)
			require.Len(t, s.store.state.Sessions, maxSessionsPerBinding)
			_, err = s.Authenticate(t.Context(), access, testIssuer+AdminPath)
			require.NoError(t, err, "browser rotation never revokes OAuth grants")
		})
	}
}
