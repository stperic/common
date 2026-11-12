package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	clientoauth "golang.org/x/oauth2"
)

func TestOAuthStandardClientRefreshRetainsAudience(t *testing.T) {
	s, opts := authority(t)
	id := registered(t, s)
	form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	access, refresh := tokens(t, request(s, "POST", "/oauth/token", form, nil))
	grantID := s.store.state.Tokens["r:"+digest(refresh)].UserID
	originalExpiry := s.store.state.Grants[grantID].ExpiresAt
	s.store.state.Tokens["a:"+digest(access)].AccessCreateAt = time.Now().UTC().Add(-accessTTL - time.Minute)
	require.NoError(t, s.store.save())
	require.NoError(t, s.Close())
	restarted, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, restarted.Close()) })
	_, err = restarted.Authenticate(t.Context(), access, testIssuer+AdminPath)
	require.Error(t, err)
	endpoint := httptest.NewServer(restarted)
	t.Cleanup(endpoint.Close)
	client := clientoauth.Config{ClientID: id, Endpoint: clientoauth.Endpoint{
		TokenURL: endpoint.URL + "/oauth/token", AuthStyle: clientoauth.AuthStyleInParams,
	}}
	refreshed, err := client.TokenSource(t.Context(), &clientoauth.Token{
		AccessToken: access, RefreshToken: refresh, Expiry: time.Now().UTC().Add(-time.Minute),
	}).Token()
	require.NoError(t, err)
	require.NotEqual(t, access, refreshed.AccessToken)
	require.NotEqual(t, refresh, refreshed.RefreshToken)
	require.WithinDuration(t, time.Now().UTC().Add(accessTTL), refreshed.Expiry, time.Minute)
	require.Equal(t, originalExpiry, restarted.store.state.Grants[grantID].ExpiresAt, "refresh cannot extend the absolute grant lifetime")
	_, err = restarted.Authenticate(t.Context(), refreshed.AccessToken, testIssuer+AdminPath)
	require.NoError(t, err)
	_, err = restarted.Authenticate(t.Context(), refreshed.AccessToken, testIssuer+InferencePath)
	require.Error(t, err)
	replayed := request(restarted, "POST", "/oauth/token", url.Values{
		"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh},
	}, nil)
	require.Equal(t, http.StatusBadRequest, replayed.Code)
	_, err = restarted.Authenticate(t.Context(), refreshed.AccessToken, testIssuer+AdminPath)
	require.Error(t, err, "replay without resource must still revoke the entire grant")
}

func TestRefreshScopeCanonicalization(t *testing.T) {
	for _, resource := range []struct{ key, path, scope string }{
		{loginKey, AdminPath, "fixture:manage"},
		{"test-oauth-user-credential-that-never-goes-to-client", InferencePath, "fixture:inference"},
	} {
		t.Run(resource.scope, func(t *testing.T) {
			for _, tt := range []struct {
				name  string
				scope string
				valid bool
			}{
				{"empty", "", true},
				{"permission", resource.scope, true},
				{"offline suffix", resource.scope + " offline_access", true},
				{"offline prefix", "offline_access " + resource.scope, true},
				{"duplicate permission", resource.scope + " " + resource.scope, true},
				{"duplicate offline", "offline_access " + resource.scope + " offline_access", true},
				{"whitespace", "\t" + resource.scope + "\n offline_access ", true},
				{"only whitespace", " \t", false},
				{"only offline", "offline_access", false},
				{"different permission", "other:permission", false},
				{"expanded permission", resource.scope + " other:permission", false},
				{"openid", resource.scope + " openid", false},
			} {
				t.Run(tt.name, func(t *testing.T) {
					s, _ := authority(t)
					id := registered(t, s)
					form, _ := authorization(t, s, id, resource.key, testIssuer+resource.path)
					access, refresh := tokens(t, request(s, "POST", "/oauth/token", form, nil))
					refreshForm := url.Values{
						"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh},
						"resource": {testIssuer + resource.path}, "scope": {tt.scope},
					}
					result := request(s, "POST", "/oauth/token", refreshForm, nil)
					if !tt.valid {
						require.Equal(t, http.StatusBadRequest, result.Code, result.Body.String())
						require.Contains(t, result.Body.String(), `"error":"invalid_scope"`)
						_, err := s.Authenticate(t.Context(), access, testIssuer+resource.path)
						require.NoError(t, err, "a refused scope must not revoke its grant")
						refreshForm.Del("scope")
						result = request(s, "POST", "/oauth/token", refreshForm, nil)
					}
					refreshed, rotated := tokens(t, result)
					require.NotEqual(t, refresh, rotated)
					var body map[string]any
					require.NoError(t, json.Unmarshal(result.Body.Bytes(), &body))
					require.Equal(t, resource.scope, body["scope"])
					stored := s.store.state.Tokens["a:"+digest(refreshed)]
					require.Equal(t, resource.scope, stored.Scope)
					require.Equal(t, resource.scope, s.store.state.Grants[stored.UserID].Scope)
					_, err := s.Authenticate(t.Context(), refreshed, testIssuer+resource.path)
					require.NoError(t, err)
					otherPath := InferencePath
					if resource.path == InferencePath {
						otherPath = AdminPath
					}
					_, err = s.Authenticate(t.Context(), refreshed, testIssuer+otherPath)
					require.Error(t, err, "refresh must not add another resource audience")
				})
			}
		})
	}
}

func TestOAuthRefreshRejectsExplicitInvalidAudienceAndScope(t *testing.T) {
	for _, tt := range []struct {
		name  string
		field string
		value []string
	}{
		{"blank resource", "resource", []string{""}},
		{"wrong resource", "resource", []string{testIssuer + InferencePath}},
		{"repeated resource", "resource", []string{testIssuer + AdminPath, testIssuer + AdminPath}},
		{"repeated scope", "scope", []string{"fixture:manage", "offline_access"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, _ := authority(t)
			id := registered(t, s)
			form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
			access, refresh := tokens(t, request(s, "POST", "/oauth/token", form, nil))
			refreshForm := url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}, "resource": {testIssuer + AdminPath}}
			refreshForm[tt.field] = tt.value
			result := request(s, "POST", "/oauth/token", refreshForm, nil)
			require.Equal(t, http.StatusBadRequest, result.Code, result.Body.String())
			_, err := s.Authenticate(t.Context(), access, testIssuer+AdminPath)
			require.NoError(t, err, "invalid refresh parameters must not consume valid authority")
			refreshForm.Del(tt.field)
			refreshForm.Set("resource", testIssuer+AdminPath)
			tokens(t, request(s, "POST", "/oauth/token", refreshForm, nil))
		})
	}
}

func TestOAuthCodeExchangeStillRequiresExplicitExactResource(t *testing.T) {
	for _, tt := range []struct {
		name      string
		resources []string
	}{
		{"omitted", nil}, {"blank", []string{""}}, {"wrong", []string{testIssuer + InferencePath}},
		{"repeated", []string{testIssuer + AdminPath, testIssuer + AdminPath}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, _ := authority(t)
			id := registered(t, s)
			form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
			invalid := cloneValues(form)
			invalid["resource"] = tt.resources
			require.Equal(t, http.StatusBadRequest, request(s, "POST", "/oauth/token", invalid, nil).Code)
			tokens(t, request(s, "POST", "/oauth/token", form, nil))
		})
	}
}

func TestOAuthCompatibleRefreshStillChecksLiveAuthorityAndExpiry(t *testing.T) {
	for _, denied := range []string{"identity", "permission", "grant expiry", "refresh expiry"} {
		t.Run(denied, func(t *testing.T) {
			s, _ := authority(t)
			id := registered(t, s)
			form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
			_, refresh := tokens(t, request(s, "POST", "/oauth/token", form, nil))
			token := s.store.state.Tokens["r:"+digest(refresh)]
			checkedLivePolicy := false
			switch denied {
			case "identity":
				s.opts.Resolve = func(context.Context, testBinding) (IdentityView, error) {
					checkedLivePolicy = true
					return IdentityView{}, errors.New("identity revoked")
				}
			case "permission":
				s.opts.Authorize = func(context.Context, testBinding, Resource) error {
					checkedLivePolicy = true
					return errors.New("permission removed")
				}
			case "grant expiry":
				s.store.state.Grants[token.UserID].ExpiresAt = time.Now().UTC().Add(-time.Minute)
			case "refresh expiry":
				token.RefreshCreateAt = time.Now().UTC().Add(-grantTTL - time.Minute)
			}
			refreshForm := url.Values{
				"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}, "scope": {"fixture:manage offline_access"},
			}
			result := request(s, "POST", "/oauth/token", refreshForm, nil)
			require.Equal(t, http.StatusBadRequest, result.Code, result.Body.String())
			require.Contains(t, result.Body.String(), `"error":"invalid_grant"`)
			if denied == "identity" || denied == "permission" {
				require.True(t, checkedLivePolicy, "the compatible refresh must still consult consumer authority")
			}
		})
	}
}
