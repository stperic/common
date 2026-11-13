package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"errors"
	"github.com/stretchr/testify/require"
	"html/template"
)

type testBinding struct{ ID, Role string }

const AdminPath = "/admin/mcp"
const InferencePath = "/inference/mcp"

var fixturePage = template.Must(template.New("fixture").Parse(`<h1>{{.Title}}</h1><p>{{.Message}}</p>{{if .SignedIn}}<p>Signed in as {{.Identity}}</p>{{end}}<input name="pending" value="{{.Pending}}"><input name="csrf" value="{{.CSRF}}">{{range .Connections}}<p>{{.Client}}</p><input name="grant" value="{{.ID}}">{{end}}`))

const testIssuer = "http://127.0.0.1:9099"
const loginKey = "test-oauth-admin-credential-that-never-goes-to-client"

func authority(t *testing.T) (*Server[testBinding], Options[testBinding]) {
	t.Helper()
	opts := Options[testBinding]{Issuer: testIssuer, StatePath: filepath.Join(t.TempDir(), "oauth.json"),
		Resources: []Resource{{Path: AdminPath, Scope: "fixture:manage"}, {Path: InferencePath, Scope: "fixture:inference"}},
		Browser:   BrowserOptions{SessionCookie: "fixture_session", CSRFCookie: "fixture_csrf"},
		Authenticate: func(_ context.Context, key string) (testBinding, error) {
			switch key {
			case loginKey:
				return testBinding{ID: "admin", Role: "admin"}, nil
			case "test-oauth-user-credential-that-never-goes-to-client":
				return testBinding{ID: "user", Role: "user"}, nil
			}
			return testBinding{}, errors.New("invalid key")
		},
		Resolve: func(_ context.Context, b testBinding) (IdentityView, error) {
			if b.ID == "" {
				return IdentityView{}, errors.New("invalid binding")
			}
			return IdentityView{ID: b.ID}, nil
		},
		Authorize: func(_ context.Context, b testBinding, r Resource) error {
			if b.Role == "admin" && r.Path == AdminPath || b.Role == "user" && r.Path == InferencePath {
				return nil
			}
			return errors.New("permission denied")
		},
		Render: func(w io.Writer, page Page) error { return fixturePage.Execute(w, page) },
	}
	s, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s, opts
}
func request[B comparable](s *Server[B], method, path string, form url.Values, cookies []*http.Cookie) *httptest.ResponseRecorder {
	var body strings.Reader
	if form != nil {
		body = *strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, testIssuer+path, &body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", testIssuer)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func browserCookies(t *testing.T, groups ...[]*http.Cookie) []*http.Cookie {
	t.Helper()
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	origin, err := url.Parse(testIssuer)
	require.NoError(t, err)
	for _, cookies := range groups {
		jar.SetCookies(origin, cookies)
	}
	return jar.Cookies(origin)
}

func replaceBrowserCookies(t *testing.T, r *http.Request, cookies []*http.Cookie) {
	t.Helper()
	next := browserCookies(t, r.Cookies(), cookies)
	r.Header.Del("Cookie")
	for _, cookie := range next {
		r.AddCookie(cookie)
	}
}
func registered[B comparable](t *testing.T, s *Server[B]) string {
	t.Helper()
	r := httptest.NewRequest("POST", testIssuer+"/oauth/register", strings.NewReader(`{"client_name":"Test client","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none"}`))
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	require.Equal(t, 201, w.Code, w.Body.String())
	var c client
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &c))
	return c.ID
}
func authorization[B comparable](t *testing.T, s *Server[B], id, key, resource string) (url.Values, []*http.Cookie) {
	t.Helper()
	verifier := strings.Repeat("v", 64)
	h := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {id}, "redirect_uri": {"http://127.0.0.1:44551/callback"}, "response_type": {"code"}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(h[:])}, "resource": {resource}, "state": {"opaque-state"}}
	w := request(s, "GET", "/oauth/authorize?"+q.Encode(), nil, nil)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, "same-origin", w.Header().Get("Referrer-Policy"))
	require.Contains(t, w.Header().Get("Content-Security-Policy"), "http://127.0.0.1:44551")
	field := func(name string) string {
		match := regexp.MustCompile(`name="` + name + `" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
		require.Len(t, match, 2)
		return match[1]
	}
	cookies := w.Result().Cookies()
	form := url.Values{"pending": {field("pending")}, "csrf": {field("csrf")}, "key": {key}, "action": {"allow"}}
	approved := request(s, "POST", "/oauth/authorize", form, cookies)
	require.Equal(t, 303, approved.Code, approved.Body.String())
	require.Equal(t, "same-origin", approved.Header().Get("Referrer-Policy"))
	require.Contains(t, approved.Header().Get("Content-Security-Policy"), "http://127.0.0.1:44551")
	target, err := url.Parse(approved.Header().Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "opaque-state", target.Query().Get("state"))
	require.Equal(t, testIssuer, target.Query().Get("iss"))
	require.NotEmpty(t, target.Query().Get("code"))
	return url.Values{"grant_type": {"authorization_code"}, "client_id": {id}, "redirect_uri": {q.Get("redirect_uri")}, "resource": {resource}, "code": {target.Query().Get("code")}, "code_verifier": {verifier}}, browserCookies(t, cookies, approved.Result().Cookies())
}
func tokens(t *testing.T, w *httptest.ResponseRecorder) (string, string) {
	t.Helper()
	require.Equal(t, 200, w.Code, w.Body.String())
	var v struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &v))
	require.NotEmpty(t, v.Access)
	require.NotEmpty(t, v.Refresh)
	return v.Access, v.Refresh
}
func TestBrowserOAuthLifecycle(t *testing.T) {
	s, opts := authority(t)
	id := registered(t, s)
	form, cookies := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	access, refresh := tokens(t, request(s, "POST", "/oauth/token", form, nil))
	ac, err := s.Authenticate(t.Context(), access, testIssuer+AdminPath)
	require.NoError(t, err)
	require.Equal(t, "admin", ac.Role)
	_, err = s.Authenticate(t.Context(), access, testIssuer+InferencePath)
	require.Error(t, err)
	require.Equal(t, 400, request(s, "POST", "/oauth/token", form, nil).Code)
	data, err := os.ReadFile(opts.StatePath)
	require.NoError(t, err)
	for _, secret := range []string{loginKey, access, refresh, form.Get("code"), cookies[len(cookies)-1].Value} {
		require.NotContains(t, string(data), secret)
	}
	info, err := os.Stat(opts.StatePath)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	}
	require.NoError(t, s.Close())
	restarted, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, restarted.Close()) })
	_, err = restarted.Authenticate(t.Context(), access, testIssuer+AdminPath)
	require.NoError(t, err)
	refreshForm := url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "resource": {testIssuer + AdminPath}, "refresh_token": {refresh}}
	refreshed, newRefresh := tokens(t, request(restarted, "POST", "/oauth/token", refreshForm, nil))
	require.NotEqual(t, refresh, newRefresh)
	_, err = restarted.Authenticate(t.Context(), access, testIssuer+AdminPath)
	require.Error(t, err)
	_, err = restarted.Authenticate(t.Context(), refreshed, testIssuer+AdminPath)
	require.NoError(t, err)
	require.Equal(t, 400, request(restarted, "POST", "/oauth/token", refreshForm, nil).Code)
	_, err = restarted.Authenticate(t.Context(), refreshed, testIssuer+AdminPath)
	require.Error(t, err)
}
func TestOAuthBindingsAndConcurrentCode(t *testing.T) {
	s, _ := authority(t)
	id := registered(t, s)
	other := registered(t, s)
	form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	invalid := cloneValues(form)
	invalid.Set("client_id", other)
	require.Equal(t, 400, request(s, "POST", "/oauth/token", invalid, nil).Code)
	invalid = cloneValues(form)
	invalid.Set("resource", testIssuer+InferencePath)
	require.Equal(t, 400, request(s, "POST", "/oauth/token", invalid, nil).Code)
	var wg sync.WaitGroup
	statuses := make(chan int, 2)
	for range 2 {
		wg.Go(func() { statuses <- request(s, "POST", "/oauth/token", form, nil).Code })
	}
	wg.Wait()
	close(statuses)
	success := 0
	for status := range statuses {
		if status == 200 {
			success++
		} else {
			require.Equal(t, 400, status)
		}
	}
	require.Equal(t, 1, success)
	form, _ = authorization(t, s, id, loginKey, testIssuer+AdminPath)
	_, refresh := tokens(t, request(s, "POST", "/oauth/token", form, nil))
	rf := url.Values{"grant_type": {"refresh_token"}, "client_id": {other}, "resource": {testIssuer + AdminPath}, "refresh_token": {refresh}}
	require.Equal(t, 400, request(s, "POST", "/oauth/token", rf, nil).Code)
	rf.Set("client_id", id)
	rf.Set("scope", "fixture:inference")
	require.Equal(t, 400, request(s, "POST", "/oauth/token", rf, nil).Code)
	rf.Del("scope")
	rf.Set("resource", testIssuer+InferencePath)
	require.Equal(t, 400, request(s, "POST", "/oauth/token", rf, nil).Code)
	rf.Set("resource", testIssuer+AdminPath)
	tokens(t, request(s, "POST", "/oauth/token", rf, nil))
}
func TestOAuthCSRFAndPersistenceFailure(t *testing.T) {
	s, _ := authority(t)
	require.Equal(t, 403, request(s, "POST", "/oauth/connections", url.Values{"key": {loginKey}}, nil).Code)
	id := registered(t, s)
	form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	s.store.path = t.TempDir()
	w := request(s, "POST", "/oauth/token", form, nil)
	require.Equal(t, 503, w.Code)
	require.NotContains(t, w.Body.String(), "access_token")
}
func TestRedirectAndMetadataAddressPolicy(t *testing.T) {
	for _, tc := range []struct {
		registered, actual string
		ok                 bool
	}{
		{"http://127.0.0.1/callback", "http://127.0.0.1:4242/callback", true},
		{"http://localhost/callback", "http://127.0.0.1:4242/callback", false},
		{"https://example.com/callback", "https://example.com:4242/callback", false},
		{"https://example.com/callback", "https://example.com/callback/extra", false},
		{"http://127.0.0.1/callback", "http://evil.example/callback", false},
	} {
		require.Equal(t, tc.ok, validRedirect([]string{tc.registered}, tc.actual), fmt.Sprint(tc))
	}
	for _, ip := range []string{"127.0.0.1", "::1", "10.1.2.3", "169.254.169.254", "100.100.100.200", "::ffff:127.0.0.1"} {
		require.False(t, publicIP(netip.MustParseAddr(ip)), ip)
	}
}

func cloneValues(v url.Values) url.Values {
	out := url.Values{}
	for k, a := range v {
		out[k] = append([]string(nil), a...)
	}
	return out
}

type metadataTransport func(*http.Request) (*http.Response, error)

func (f metadataTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestOAuthClientMetadataAndIssuerDiscovery(t *testing.T) {
	s, _ := authority(t)
	id := "https://client.example/oauth/client.json"
	s.fetchClient = &http.Client{Transport: metadataTransport(func(r *http.Request) (*http.Response, error) {
		require.Equal(t, id, r.URL.String())
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"client_id":"https://client.example/oauth/client.json","client_name":"Metadata client","redirect_uris":["http://127.0.0.1/callback"]}`)), Header: http.Header{}}, nil
	})}
	form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	tokens(t, request(s, "POST", "/oauth/token", form, nil))
	metadata := request(s, "GET", "/.well-known/oauth-protected-resource"+InferencePath, nil, nil)
	require.Equal(t, 200, metadata.Code)
	require.Contains(t, metadata.Body.String(), testIssuer+InferencePath)
	require.NotContains(t, metadata.Body.String(), "fixture:manage")
	r := httptest.NewRequest("GET", "http://evil.example/.well-known/oauth-authorization-server", nil)
	r.Header.Set("X-Forwarded-Host", "evil.example")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	require.Contains(t, w.Body.String(), testIssuer)
	require.NotContains(t, w.Body.String(), "evil.example")
	require.Contains(t, s.Challenge(InferencePath), "fixture:inference")
	_, err := publicDial(t.Context(), "tcp", "127.0.0.1:1")
	require.Error(t, err)
}

func TestOAuthDiscoverySelectsPublicClientRevocation(t *testing.T) {
	s, _ := authority(t)
	id := registered(t, s)
	form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	access, refresh := tokens(t, request(s, http.MethodPost, "/oauth/token", form, nil))
	discovery := request(s, http.MethodGet, "/.well-known/oauth-authorization-server", nil, nil)
	require.Equal(t, http.StatusOK, discovery.Code)
	var metadata struct {
		Endpoint string   `json:"revocation_endpoint"`
		Methods  []string `json:"revocation_endpoint_auth_methods_supported"`
	}
	require.NoError(t, json.Unmarshal(discovery.Body.Bytes(), &metadata))
	method := "client_secret_basic" // RFC 8414's default when the field is absent.
	if len(metadata.Methods) != 0 {
		method = metadata.Methods[0]
	}
	revocation := url.Values{"token": {refresh}}
	if method == "none" {
		revocation.Set("client_id", id)
	}
	req := httptest.NewRequest(http.MethodPost, metadata.Endpoint, strings.NewReader(revocation.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if method == "client_secret_basic" {
		req.SetBasicAuth(id, "")
	}
	response := httptest.NewRecorder()
	s.ServeHTTP(response, req)
	require.Equal(t, http.StatusOK, response.Code)
	_, err := s.Authenticate(t.Context(), access, testIssuer+AdminPath)
	require.Error(t, err, "discovery-selected revocation must retire the grant, not return a successful no-op")
	refreshed := request(s, http.MethodPost, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}}, nil)
	require.Equal(t, http.StatusBadRequest, refreshed.Code)
	require.Equal(t, []string{"none"}, metadata.Methods)
}

func TestOAuthPKCEAndBrowserRevocation(t *testing.T) {
	s, _ := authority(t)
	id := registered(t, s)
	bad, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	bad.Set("code_verifier", strings.Repeat("x", 64))
	require.Equal(t, 400, request(s, "POST", "/oauth/token", bad, nil).Code)
	form, cookies := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	access, refresh := tokens(t, request(s, "POST", "/oauth/token", form, nil))
	page := request(s, "GET", "/oauth/connections", nil, cookies)
	require.Contains(t, page.Body.String(), "Test client")
	match := regexp.MustCompile(`name="grant" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
	require.Len(t, match, 2)
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
	require.Len(t, csrf, 2)
	invalid := request(s, "POST", "/oauth/connections", url.Values{"csrf": {"wrong"}, "grant": {match[1]}}, cookies)
	require.Equal(t, 403, invalid.Code)
	_, err := s.Authenticate(t.Context(), access, testIssuer+AdminPath)
	require.NoError(t, err)
	revoked := request(s, "POST", "/oauth/connections", url.Values{"csrf": {csrf[1]}, "grant": {match[1]}}, cookies)
	require.Equal(t, 303, revoked.Code)
	_, err = s.Authenticate(t.Context(), access, testIssuer+AdminPath)
	require.Error(t, err)
	require.Equal(t, 400, request(s, "POST", "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "resource": {testIssuer + AdminPath}, "refresh_token": {refresh}}, nil).Code)
}
func TestOAuthConcurrentRefresh(t *testing.T) {
	s, _ := authority(t)
	id := registered(t, s)
	form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	_, refresh := tokens(t, request(s, "POST", "/oauth/token", form, nil))
	rf := url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "resource": {testIssuer + AdminPath}, "refresh_token": {refresh}}
	statuses := make(chan int, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { statuses <- request(s, "POST", "/oauth/token", rf, nil).Code })
	}
	wg.Wait()
	close(statuses)
	count := 0
	for status := range statuses {
		if status == 200 {
			count++
		} else {
			require.Equal(t, 400, status)
		}
	}
	require.Equal(t, 1, count)
}

func TestOAuthRevocationRetrySurvivesRestart(t *testing.T) {
	s, opts := authority(t)
	id := registered(t, s)
	form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	access, refresh := tokens(t, request(s, "POST", "/oauth/token", form, nil))
	revoke := url.Values{"client_id": {id}, "token": {refresh}}
	s.store.path = t.TempDir()
	require.Equal(t, 503, request(s, "POST", "/oauth/revoke", revoke, nil).Code)
	s.store.path = opts.StatePath
	require.Equal(t, 200, request(s, "POST", "/oauth/revoke", revoke, nil).Code)
	require.NoError(t, s.Close())
	restarted, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, restarted.Close()) })
	_, err = restarted.Authenticate(t.Context(), access, testIssuer+AdminPath)
	require.Error(t, err)
}

func TestOAuthUnknownRevocationDoesNotWriteState(t *testing.T) {
	s, opts := authority(t)
	id := registered(t, s)
	form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	access, refresh := tokens(t, request(s, "POST", "/oauth/token", form, nil))
	// Any persistence attempt fails; unauthenticated no-op revocations must
	// remain idempotent without putting disk I/O under the authority lock.
	s.store.path = t.TempDir()
	for _, input := range []url.Values{
		{},
		{"client_id": {id}, "token": {"unknown-synthetic-token"}},
		{"client_id": {"another-client"}, "token": {refresh}},
	} {
		require.Equal(t, http.StatusOK, request(s, "POST", "/oauth/revoke", input, nil).Code)
	}
	_, err := s.Authenticate(t.Context(), access, testIssuer+AdminPath)
	require.NoError(t, err, "a non-owner must not revoke this grant")
	s.store.path = opts.StatePath
}

type blockedBody struct {
	started, release chan struct{}
	once             sync.Once
}

func (b *blockedBody) Read([]byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	return 0, io.EOF
}
func (*blockedBody) Close() error { return nil }

func TestOAuthMultipartGETDoesNotReadBodyOrBlockOtherRequests(t *testing.T) {
	s, _ := authority(t)
	id := registered(t, s)
	form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	access, _ := tokens(t, request(s, http.MethodPost, "/oauth/token", form, nil))
	started, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	releaseBody := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseBody()
	query := consentQuery(id, testIssuer+AdminPath).Encode()
	req := httptest.NewRequest(http.MethodGet, testIssuer+"/oauth/authorize?"+query, nil)
	req.Header.Set("Content-Type", "multipart/form-data; boundary=stalled")
	req.Body = &blockedBody{started: started, release: release}
	response, done := httptest.NewRecorder(), make(chan struct{})
	go func() { defer close(done); s.ServeHTTP(response, req) }()
	select {
	case <-started:
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("authorization never entered its request handling")
	}
	var authErr error
	var ordinary *httptest.ResponseRecorder
	authDone, ordinaryDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(authDone)
		_, authErr = s.Authenticate(t.Context(), access, testIssuer+AdminPath)
	}()
	go func() {
		defer close(ordinaryDone)
		ordinary = request(s, http.MethodGet, "/oauth/authorize?"+query, nil, nil)
	}()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	authProgress, ordinaryProgress := false, false
	select {
	case <-authDone:
		authProgress = true
	case <-ctx.Done():
	}
	select {
	case <-ordinaryDone:
		ordinaryProgress = true
	case <-ctx.Done():
	}
	releaseBody()
	<-done
	<-authDone
	<-ordinaryDone
	require.True(t, authProgress && ordinaryProgress, "requests must progress before body release: authentication=%t, ordinary OAuth=%t", authProgress, ordinaryProgress)
	require.NoError(t, authErr)
	require.Equal(t, http.StatusOK, ordinary.Code)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	select {
	case <-started:
		t.Fatal("GET authorization must use URL parameters without reading its body")
	default:
	}
}

func TestOAuthGETAuthorizationRejectsInvalidQueryBeforeFormLookup(t *testing.T) {
	s, _ := authority(t)
	id := registered(t, s)
	query := consentQuery(id, testIssuer+AdminPath).Encode()
	for _, suffix := range []string{"&client_id=" + id, "&state=%zz"} {
		response := request(s, http.MethodGet, "/oauth/authorize?"+query+suffix, nil, nil)
		require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
	}
	require.Empty(t, s.pending)
	req := httptest.NewRequest(http.MethodGet, testIssuer+"/oauth/authorize?"+query, nil)
	req.Form = url.Values{"response_type": {"token"}}
	req.PostForm = req.Form
	response := httptest.NewRecorder()
	s.ServeHTTP(response, req)
	require.Equal(t, http.StatusOK, response.Code, "GET authorization must use the URL query, even after unrelated form parsing")
}

func TestOAuthSlowInputDoesNotBlockAuthentication(t *testing.T) {
	for _, kind := range []string{"body", "metadata"} {
		t.Run(kind, func(t *testing.T) {
			s, _ := authority(t)
			id := registered(t, s)
			form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
			access, _ := tokens(t, request(s, "POST", "/oauth/token", form, nil))
			started, release := make(chan struct{}), make(chan struct{})
			done := make(chan struct{})
			var req *http.Request
			if kind == "body" {
				req = httptest.NewRequest("POST", testIssuer+"/oauth/token", nil)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Body = &blockedBody{started: started, release: release}
			} else {
				s.fetchClient = &http.Client{Transport: metadataTransport(func(*http.Request) (*http.Response, error) {
					close(started)
					<-release
					return &http.Response{StatusCode: 400, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}, nil
				})}
				req = httptest.NewRequest("GET", testIssuer+"/oauth/authorize?client_id=https://slow.example/client.json", nil)
			}
			go func() { defer close(done); s.ServeHTTP(httptest.NewRecorder(), req) }()
			<-started
			authenticated := make(chan error, 1)
			go func() { _, err := s.Authenticate(t.Context(), access, testIssuer+AdminPath); authenticated <- err }()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			var authErr error
			select {
			case authErr = <-authenticated:
			case <-ctx.Done():
				authErr = ctx.Err()
			}
			close(release)
			<-done
			require.NoError(t, authErr)
		})
	}
}
func TestOAuthRefreshHistoryOwnedByConnection(t *testing.T) {
	s, _ := authority(t)
	id := registered(t, s)
	first, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	_, firstRefresh := tokens(t, request(s, "POST", "/oauth/token", first, nil))
	second, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	secondAccess, secondRefresh := tokens(t, request(s, "POST", "/oauth/token", second, nil))
	ti, _ := s.store.GetByRefresh(t.Context(), firstRefresh)
	owner := ti.GetUserID()
	s.store.state.UsedRefresh[owner] = map[string]struct{}{}
	for i := range maxRefreshRotations {
		s.store.state.UsedRefresh[owner][digest(fmt.Sprint(i))] = struct{}{}
	}
	refreshForm := func(raw string) url.Values {
		return url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "resource": {testIssuer + AdminPath}, "refresh_token": {raw}}
	}
	require.Equal(t, 400, request(s, "POST", "/oauth/token", refreshForm(firstRefresh), nil).Code)
	_, err := s.Authenticate(t.Context(), secondAccess, testIssuer+AdminPath)
	require.NoError(t, err)
	tokens(t, request(s, "POST", "/oauth/token", refreshForm(secondRefresh), nil))
	require.False(t, s.store.state.Clients[id].ExpiresAt.IsZero())
	for _, grant := range s.store.state.Grants {
		require.False(t, s.store.state.Clients[id].ExpiresAt.Before(grant.ExpiresAt))
	}
}

type blockedResponse struct {
	header           http.Header
	started, release chan struct{}
}

func (w *blockedResponse) Header() http.Header { return w.header }
func (*blockedResponse) WriteHeader(int)       {}
func (w *blockedResponse) Write(p []byte) (int, error) {
	close(w.started)
	<-w.release
	return len(p), nil
}
func TestOAuthSlowResponseDoesNotBlockAuthentication(t *testing.T) {
	s, _ := authority(t)
	id := registered(t, s)
	form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	access, _ := tokens(t, request(s, "POST", "/oauth/token", form, nil))
	writer := &blockedResponse{header: http.Header{}, started: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.ServeHTTP(writer, httptest.NewRequest("GET", testIssuer+"/oauth/connections", nil))
	}()
	<-writer.started
	auth := make(chan error, 1)
	go func() { _, err := s.Authenticate(t.Context(), access, testIssuer+AdminPath); auth <- err }()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var err error
	select {
	case err = <-auth:
	case <-ctx.Done():
		err = ctx.Err()
	}
	close(writer.release)
	<-done
	require.NoError(t, err)
}
func TestOAuthUntrustedStateBoundsAndCallbackPolicy(t *testing.T) {
	s, _ := authority(t)
	w := request(s, "GET", "/oauth/authorize?state="+strings.Repeat("x", 9<<10), nil, nil)
	require.Equal(t, 414, w.Code)
	for i := range maxEntries {
		id := fmt.Sprint(i)
		s.store.state.Clients[id] = &client{ID: id}
		s.pending[id] = pendingRequest{Query: url.Values{"client_id": {id}}, ExpiresAt: time.Now().UTC().Add(requestTTL)}
	}
	r := httptest.NewRequest("POST", testIssuer+"/oauth/register", strings.NewReader(`{"client_name":"Overflow","redirect_uris":["http://127.0.0.1/callback"]}`))
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	require.Equal(t, 429, w.Code)
	require.Len(t, s.store.state.Clients, maxEntries)
	require.Contains(t, callbackPolicy("http://127.0.0.1:41234/callback"), "form-action 'self' http://127.0.0.1:41234")
	_, ok := redirectURL("https://evil.example;form-action/callback")
	require.False(t, ok)
}

func TestOAuthExistingMetadataRefreshAtClientCapacity(t *testing.T) {
	s, _ := authority(t)
	id := "https://client.example/oauth/client.json"
	s.fetchClient = &http.Client{Transport: metadataTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"client_id":"https://client.example/oauth/client.json","client_name":"Metadata client","redirect_uris":["http://127.0.0.1/callback"]}`)), Header: http.Header{}}, nil
	})}
	form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	_, refresh := tokens(t, request(s, "POST", "/oauth/token", form, nil))
	s.store.state.Clients[id].ExpiresAt = time.Now().UTC().Add(-time.Minute)
	for i := 0; len(s.store.state.Clients) < maxEntries; i++ {
		key := fmt.Sprint(i)
		s.store.state.Clients[key] = &client{ID: key}
	}
	refreshForm := url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "resource": {testIssuer + AdminPath}, "refresh_token": {refresh}}
	tokens(t, request(s, "POST", "/oauth/token", refreshForm, nil))
	require.Len(t, s.store.state.Clients, maxEntries)
}

func TestOAuthHTMLFormOriginPolicy(t *testing.T) {
	s, _ := authority(t)
	page := request(s, http.MethodGet, "/oauth/connections", nil, nil)
	require.Equal(t, 200, page.Code)
	cookies := page.Result().Cookies()
	field := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
	require.Len(t, field, 2)
	form := url.Values{"csrf": {field[1]}, "key": {loginKey}}
	// Fetch's append-request-Origin-header algorithm changes navigate-mode
	// HTML form POST Origin to null under a no-referrer document policy.
	origin := testIssuer
	if page.Header().Get("Referrer-Policy") == "no-referrer" {
		origin = "null"
	}
	post := func(path string, values url.Values, origin string, cookies []*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, testIssuer+path, strings.NewReader(values.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		r.Header.Set("Sec-Fetch-Dest", "document")
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	for _, rejected := range []string{"null", "", "https://untrusted.example"} {
		denied := post("/oauth/connections", form, rejected, cookies)
		require.Equal(t, 403, denied.Code, rejected)
	}
	signed := post("/oauth/connections", form, origin, cookies)
	require.Equal(t, http.StatusSeeOther, signed.Code, signed.Body.String())
	require.Equal(t, "same-origin", page.Header().Get("Referrer-Policy"))
	cookies = browserCookies(t, cookies, signed.Result().Cookies())
	account := request(s, http.MethodGet, "/oauth/connections", nil, cookies)
	require.Contains(t, account.Body.String(), "Signed in as admin")
	require.Equal(t, "same-origin", account.Header().Get("Referrer-Policy"))
	field = regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(account.Body.String())
	require.Len(t, field, 2)
	loggedOut := post("/oauth/logout", url.Values{"csrf": {field[1]}}, origin, cookies)
	require.Equal(t, http.StatusSeeOther, loggedOut.Code, loggedOut.Body.String())
	cookies = browserCookies(t, cookies, loggedOut.Result().Cookies())
	require.NotContains(t, request(s, http.MethodGet, "/oauth/connections", nil, cookies).Body.String(), "Signed in as admin")
}

func TestProtocolEarlyErrorsPreservePublicCORS(t *testing.T) {
	for _, endpoint := range []struct {
		path   string
		public bool
	}{
		{"/oauth/token", true},
		{"/oauth/register", true},
		{"/oauth/revoke", true},
		{"/oauth/authorize", false},
		{"/oauth/connections", false},
		{"/oauth/logout", false},
	} {
		for _, input := range []string{"malformed", "oversized-body", "oversized-query", "unreadable"} {
			t.Run(endpoint.path+"/"+input, func(t *testing.T) {
				s, _ := authority(t)
				var body io.Reader = strings.NewReader("field=%zz")
				path, status := endpoint.path, http.StatusBadRequest
				errorCode := "invalid_request"
				switch input {
				case "oversized-body":
					body = strings.NewReader(strings.Repeat("x", (32<<10)+1))
				case "oversized-query":
					path += "?field=" + strings.Repeat("x", 8<<10)
					status = http.StatusRequestURITooLong
				case "unreadable":
					body = iotest.ErrReader(errors.New("test request read failure"))
				case "malformed":
					if endpoint.path == "/oauth/register" {
						body = strings.NewReader(`{"client_name":`)
						errorCode = "invalid_client_metadata"
					}
				}
				r := httptest.NewRequest(http.MethodPost, testIssuer+path, body)
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if endpoint.path == "/oauth/register" {
					r.Header.Set("Content-Type", "application/json")
				}
				r.Header.Set("Origin", "https://mcp-client.example")
				w := httptest.NewRecorder()
				s.ServeHTTP(w, r)
				require.Equal(t, status, w.Code, w.Body.String())
				var response map[string]string
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
				require.Equal(t, errorCode, response["error"])
				if endpoint.public {
					require.Equal(t, "*", w.Header().Get("Access-Control-Allow-Origin"), "public protocol errors must remain readable to browser clients")
				} else {
					require.Empty(t, w.Header().Get("Access-Control-Allow-Origin"), "browser routes must not acquire public protocol CORS")
				}
				require.Empty(t, w.Header().Get("Access-Control-Allow-Credentials"))
				require.Empty(t, w.Result().Cookies())
			})
		}
	}
}

func TestClosedAuthorizationReportsTemporaryUnavailability(t *testing.T) {
	s, _ := authority(t)
	id := registered(t, s)
	query := consentQuery(id, testIssuer+AdminPath)
	require.NoError(t, s.Close())
	w := request(s, http.MethodGet, "/oauth/authorize?"+query.Encode(), nil, nil)
	require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	var response map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	require.Equal(t, "temporarily_unavailable", response["error"])
	require.Empty(t, w.Header().Get("Access-Control-Allow-Origin"))
	require.Empty(t, w.Result().Cookies())
}

func TestTokenGrantTypeErrorsOverHTTP(t *testing.T) {
	for _, tt := range []struct {
		name, form, errorCode string
		status                int
		omitClient            bool
	}{
		{"missing type", "", "invalid_request", 400, false},
		{"empty type", "grant_type=", "invalid_request", 400, false},
		{"unknown type", "grant_type=unknown", "unsupported_grant_type", 400, false},
		{"client credentials", "grant_type=client_credentials", "unsupported_grant_type", 400, false},
		{"password", "grant_type=password&username=user&password=credential", "unsupported_grant_type", 400, false},
		{"JWT bearer", "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=opaque", "unsupported_grant_type", 400, false},
		{"code missing", "grant_type=authorization_code&redirect_uri=http%3A%2F%2F127.0.0.1%2Fcallback&code_verifier=verifier", "invalid_request", 400, false},
		{"code invalid", "grant_type=authorization_code&redirect_uri=http%3A%2F%2F127.0.0.1%2Fcallback&code_verifier=verifier&code=unknown", "invalid_grant", 400, false},
		{"refresh missing", "grant_type=refresh_token", "invalid_request", 400, false},
		{"refresh invalid", "grant_type=refresh_token&refresh_token=unknown", "invalid_grant", 400, false},
		{"client missing", "grant_type=refresh_token&refresh_token=unknown", "invalid_client", 401, true},
		{"duplicate type", "grant_type=authorization_code&grant_type=client_credentials", "invalid_request", 400, false},
		{"malformed form", "grant_type=refresh_token&refresh_token=%zz", "invalid_request", 400, false},
		{"malformed unsupported form", "grant_type=client_credentials&extra=%zz", "invalid_request", 400, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, _ := authority(t)
			id := registered(t, s)
			before, err := json.Marshal(s.store.state)
			require.NoError(t, err)
			committed := append([]byte(nil), s.store.committed...)
			var writes atomic.Int64
			s.store.writeFile = func(string, []byte, os.FileMode) error {
				writes.Add(1)
				return errors.New("unexpected rejected-token persistence")
			}
			server := httptest.NewServer(s)
			t.Cleanup(server.Close)
			form := tt.form
			if !tt.omitClient {
				form += "&client_id=" + url.QueryEscape(id)
			}
			response, err := server.Client().Post(server.URL+"/oauth/token", "application/x-www-form-urlencoded", strings.NewReader(form))
			require.NoError(t, err)
			defer response.Body.Close()
			data, err := io.ReadAll(response.Body)
			require.NoError(t, err)
			require.Equal(t, tt.status, response.StatusCode, string(data))
			var protocolError map[string]any
			require.NoError(t, json.Unmarshal(data, &protocolError))
			require.Equal(t, tt.errorCode, protocolError["error"])
			require.Equal(t, "*", response.Header.Get("Access-Control-Allow-Origin"))
			require.Empty(t, response.Cookies())
			require.Zero(t, writes.Load())
			s.mu.Lock()
			after, encodeErr := json.Marshal(s.store.state)
			afterCommitted := append([]byte(nil), s.store.committed...)
			s.mu.Unlock()
			require.NoError(t, encodeErr)
			require.JSONEq(t, string(before), string(after), "rejected requests must not mutate authority")
			require.Equal(t, committed, afterCommitted)
		})
	}
}
