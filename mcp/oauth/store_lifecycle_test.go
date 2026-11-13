package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	oauth2 "github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/models"
	"github.com/stperic/common/atomicfile"
	"github.com/stretchr/testify/require"
)

func consentQuery(id, resource string) url.Values {
	challenge := sha256.Sum256([]byte(strings.Repeat("v", 64)))
	return url.Values{"client_id": {id}, "redirect_uri": {"http://127.0.0.1:44551/callback"}, "response_type": {"code"}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "resource": {resource}}
}

func consentForm(t *testing.T, page *httptest.ResponseRecorder) url.Values {
	t.Helper()
	require.Equal(t, http.StatusOK, page.Code, page.Body.String())
	form := url.Values{"key": {loginKey}, "action": {"allow"}}
	for _, name := range []string{"pending", "csrf"} {
		field := regexp.MustCompile(`name="` + name + `" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
		require.Len(t, field, 2)
		form.Set(name, field[1])
	}
	return form
}

func addGrant(t *testing.T, st *store[testBinding], id, clientID string, binding testBinding, token *models.Token) {
	t.Helper()
	now := time.Now().UTC()
	st.state.Grants[id] = &grant[testBinding]{ID: id, ClientID: clientID, Resource: testIssuer + AdminPath, Scope: "fixture:manage", Identity: binding, CreatedAt: now, ExpiresAt: now.Add(grantTTL)}
	token.ClientID, token.UserID = clientID, id
	require.NoError(t, st.Create(t.Context(), token))
}

func liveCode(id string) *models.Token {
	return &models.Token{Code: id, CodeCreateAt: time.Now().UTC(), CodeExpiresIn: time.Hour}
}

func TestOAuthPruneRemovesAbandonedGrantsAndExpiredTokenAliases(t *testing.T) {
	st, err := newStore[testBinding](filepath.Join(t.TempDir(), "oauth.json"))
	require.NoError(t, err)
	now := time.Now().UTC()
	owner := testBinding{ID: "admin", Role: "admin"}
	addGrant(t, st, "code", "client", owner, liveCode("live-code"))
	addGrant(t, st, "abandoned", "client", owner, &models.Token{Code: "old-code", CodeCreateAt: now.Add(-time.Hour), CodeExpiresIn: time.Minute})
	addGrant(t, st, "refresh", "client", owner, &models.Token{Access: "old-access", AccessCreateAt: now.Add(-time.Hour), AccessExpiresIn: time.Minute, Refresh: "live-refresh", RefreshCreateAt: now, RefreshExpiresIn: grantTTL})
	addGrant(t, st, "expired", "client", owner, &models.Token{Access: "expired-access", AccessCreateAt: now.Add(-time.Hour), AccessExpiresIn: time.Minute, Refresh: "expired-refresh", RefreshCreateAt: now.Add(-time.Hour), RefreshExpiresIn: time.Minute})
	addGrant(t, st, "access", "client", owner, &models.Token{Access: "live-access", AccessCreateAt: now, AccessExpiresIn: accessTTL})
	addGrant(t, st, "expired-grant", "client", owner, liveCode("expired-grant-code"))
	st.state.Grants["expired-grant"].ExpiresAt = now.Add(-time.Minute)
	for _, id := range []string{"refresh", "abandoned", "expired"} {
		st.state.UsedRefresh[id] = map[string]struct{}{digest("used-" + id): {}}
	}
	require.NoError(t, st.save())
	require.Len(t, st.state.Grants, 3)
	for _, id := range []string{"code", "refresh", "access"} {
		require.Contains(t, st.state.Grants, id)
	}
	require.Len(t, st.state.Tokens, 3)
	require.Contains(t, st.state.Tokens, "c:"+digest("live-code"))
	require.Contains(t, st.state.Tokens, "r:"+digest("live-refresh"))
	require.Contains(t, st.state.Tokens, "a:"+digest("live-access"))
	require.Equal(t, "refresh", st.usedRefreshOwner("used-refresh"))
	require.Empty(t, st.usedRefreshOwner("used-abandoned"))
	restarted, err := newStore[testBinding](st.path)
	require.NoError(t, err)
	require.Equal(t, st.state, restarted.state)
}

func TestOAuthDynamicClientExpiryMigratesLegacyRegistrations(t *testing.T) {
	st, err := newStore[testBinding](filepath.Join(t.TempDir(), "oauth.json"))
	require.NoError(t, err)
	now := time.Now().UTC()
	st.state.Clients["client_active"] = &client{ID: "client_active"}
	st.state.Clients["client_inactive"] = &client{ID: "client_inactive"}
	metadataID := "https://client.example/metadata.json"
	st.state.Clients[metadataID] = &client{ID: metadataID, ExpiresAt: now.Add(-time.Minute)}
	owner := testBinding{ID: "admin", Role: "admin"}
	addGrant(t, st, "first", "client_active", owner, liveCode("first"))
	addGrant(t, st, "latest", "client_active", owner, liveCode("latest"))
	st.state.Grants["first"].ExpiresAt = now.Add(time.Hour)
	st.state.Grants["latest"].ExpiresAt = now.Add(2 * time.Hour)
	addGrant(t, st, "metadata", metadataID, owner, liveCode("metadata"))
	require.NoError(t, st.save())
	require.Equal(t, st.state.Grants["latest"].ExpiresAt, st.state.Clients["client_active"].ExpiresAt)
	require.WithinDuration(t, now.Add(clientTTL), st.state.Clients["client_inactive"].ExpiresAt, time.Second)
	require.Equal(t, now.Add(-time.Minute), st.state.Clients[metadataID].ExpiresAt, "active metadata still needs its independent cache refresh")
	restarted, err := newStore[testBinding](st.path)
	require.NoError(t, err)
	require.False(t, restarted.state.Clients["client_inactive"].ExpiresAt.IsZero())
	restarted.state.Clients["client_inactive"].ExpiresAt = now.Add(-time.Minute)
	restarted.prune()
	require.NotContains(t, restarted.state.Clients, "client_inactive")
	require.Contains(t, restarted.state.Clients, "client_active")
}

type rejectedCodeGenerator struct{}

func (rejectedCodeGenerator) Token(context.Context, *oauth2.GenerateBasic) (string, error) {
	return "", errors.New("test code generation rejected")
}

func TestOAuthApprovalFailureRestoresStateAndKeepsConsentRetryable(t *testing.T) {
	for _, failure := range []string{"permission", "capacity", "protocol", "generation", "persistence"} {
		t.Run(failure, func(t *testing.T) {
			s, _ := authority(t)
			id := registered(t, s)
			if failure == "capacity" {
				for i := range maxGrantsPerBinding {
					name := fmt.Sprintf("existing-%d", i)
					addGrant(t, s.store, name, id, testBinding{ID: "admin", Role: "admin"}, liveCode(name))
				}
				require.NoError(t, s.store.save())
			}
			page := request(s, http.MethodGet, "/oauth/authorize?"+consentQuery(id, testIssuer+AdminPath).Encode(), nil, nil)
			form := consentForm(t, page)
			pendingID := digest(form.Get("pending"))
			baseline := append([]byte(nil), s.store.committed...)
			status := http.StatusForbidden
			switch failure {
			case "permission":
				form.Set("key", "test-oauth-user-credential-that-never-goes-to-client")
			case "capacity":
				status = http.StatusTooManyRequests
			case "protocol":
				s.pending[pendingID].Query.Set("response_type", "token")
				status = http.StatusUnauthorized
			case "generation":
				s.manager.MapAuthorizeGenerate(rejectedCodeGenerator{})
				status = http.StatusInternalServerError
			case "persistence":
				s.store.writeFile = func(string, []byte, os.FileMode) error { return errors.New("test pre-rename failure") }
				status = http.StatusServiceUnavailable
			}
			response := request(s, http.MethodPost, "/oauth/authorize", form, page.Result().Cookies())
			require.Equal(t, status, response.Code, response.Body.String())
			after, err := json.Marshal(s.store.state)
			require.NoError(t, err)
			require.JSONEq(t, string(baseline), string(after))
			require.Contains(t, s.pending, pendingID)
			for _, cookie := range response.Result().Cookies() {
				require.NotEqual(t, s.opts.Browser.SessionCookie, cookie.Name)
			}
			s.store.writeFile = atomicfile.WriteFile
			require.NoError(t, s.store.save())
			persisted, err := os.ReadFile(s.store.path)
			require.NoError(t, err)
			require.JSONEq(t, string(baseline), string(persisted), "an unrelated save must not publish failed approval state")
			form.Set("key", loginKey)
			s.pending[pendingID].Query.Set("response_type", "code")
			s.manager.MapAuthorizeGenerate(codeGenerator{})
			if failure == "capacity" {
				delete(s.store.state.Grants, "existing-0")
				require.NoError(t, s.store.save())
			}
			response = request(s, http.MethodPost, "/oauth/authorize", form, page.Result().Cookies())
			require.Equal(t, http.StatusSeeOther, response.Code, response.Body.String())
			require.NotContains(t, s.pending, pendingID)
		})
	}
}

func TestOAuthGrantCapacityIsPerBindingAndGloballyBounded(t *testing.T) {
	s, _ := authority(t)
	id := registered(t, s)
	for i := range maxGrantsPerBinding {
		name := fmt.Sprintf("admin-%d", i)
		addGrant(t, s.store, name, id, testBinding{ID: "admin", Role: "admin"}, liveCode(name))
	}
	require.NoError(t, s.store.save())
	page := request(s, http.MethodGet, "/oauth/authorize?"+consentQuery(id, testIssuer+AdminPath).Encode(), nil, nil)
	form := consentForm(t, page)
	require.Equal(t, http.StatusTooManyRequests, request(s, http.MethodPost, "/oauth/authorize", form, page.Result().Cookies()).Code)
	userKey := "test-oauth-user-credential-that-never-goes-to-client"
	authorization(t, s, id, userKey, testIssuer+InferencePath)
	require.Len(t, s.store.state.Grants, maxGrantsPerBinding+1)
	for i := len(s.store.state.Grants); i < maxGrants; i++ {
		name := fmt.Sprintf("other-%d", i)
		addGrant(t, s.store, name, id, testBinding{ID: name, Role: "admin"}, liveCode(name))
	}
	require.NoError(t, s.store.save())
	page = request(s, http.MethodGet, "/oauth/authorize?"+consentQuery(id, testIssuer+InferencePath).Encode(), nil, nil)
	form = consentForm(t, page)
	form.Set("key", userKey)
	require.Equal(t, http.StatusTooManyRequests, request(s, http.MethodPost, "/oauth/authorize", form, page.Result().Cookies()).Code)
	require.Len(t, s.store.state.Grants, maxGrants)
}

func writeWithDurabilityWarning(path string, data []byte, mode os.FileMode) error {
	if err := atomicfile.WriteFile(path, data, mode); err != nil {
		return err
	}
	return fmt.Errorf("test directory sync: %w", atomicfile.ErrPostRenameDurability)
}

func TestOAuthPostRenameWarningDeliversSavedTokensAndRevocations(t *testing.T) {
	for _, operation := range []string{"approval", "code", "refresh", "revoke", "connection"} {
		t.Run(operation, func(t *testing.T) {
			s, opts := authority(t)
			id := registered(t, s)
			if operation == "approval" {
				s.store.writeFile = writeWithDurabilityWarning
			}
			form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
			if operation == "code" {
				s.store.writeFile = writeWithDurabilityWarning
			}
			access, refresh := tokens(t, request(s, http.MethodPost, "/oauth/token", form, nil))
			s.store.writeFile = writeWithDurabilityWarning
			if operation == "refresh" {
				old := refresh
				access, refresh = tokens(t, request(s, http.MethodPost, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}}, nil))
				require.NotEmpty(t, s.store.usedRefreshOwner(old))
			}
			revoked := operation == "revoke" || operation == "connection"
			if operation == "revoke" {
				require.Equal(t, http.StatusOK, request(s, http.MethodPost, "/oauth/revoke", url.Values{"client_id": {id}, "token": {refresh}}, nil).Code)
			}
			if operation == "connection" {
				ti, err := s.store.GetByAccess(t.Context(), access)
				require.NoError(t, err)
				require.NoError(t, s.RevokeConnection(t.Context(), testBinding{ID: "admin", Role: "admin"}, ti.GetUserID()))
			}
			require.NoError(t, s.Close())
			restarted, err := New(opts)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, restarted.Close()) })
			_, err = restarted.Authenticate(t.Context(), access, testIssuer+AdminPath)
			if revoked {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				tokens(t, request(restarted, http.MethodPost, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}}, nil))
			}
		})
	}
}

func TestOAuthPreRenameTokenFailureCanRetryOriginalCredential(t *testing.T) {
	for _, operation := range []string{"code", "refresh"} {
		t.Run(operation, func(t *testing.T) {
			s, _ := authority(t)
			id := registered(t, s)
			form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
			if operation == "refresh" {
				_, refresh := tokens(t, request(s, http.MethodPost, "/oauth/token", form, nil))
				form = url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}}
			}
			before := append([]byte(nil), s.store.committed...)
			s.store.writeFile = func(string, []byte, os.FileMode) error { return errors.New("test pre-rename failure") }
			failed := request(s, http.MethodPost, "/oauth/token", form, nil)
			require.Equal(t, http.StatusServiceUnavailable, failed.Code)
			require.NotContains(t, failed.Body.String(), "access_token")
			after, err := json.Marshal(s.store.state)
			require.NoError(t, err)
			require.JSONEq(t, string(before), string(after))
			s.store.writeFile = atomicfile.WriteFile
			tokens(t, request(s, http.MethodPost, "/oauth/token", form, nil))
		})
	}
}

func TestOAuthConsumedRefreshCanRevokeOnlyItsOwnClient(t *testing.T) {
	s, opts := authority(t)
	id, other := registered(t, s), registered(t, s)
	form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	_, oldRefresh := tokens(t, request(s, http.MethodPost, "/oauth/token", form, nil))
	access, _ := tokens(t, request(s, http.MethodPost, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {oldRefresh}}, nil))
	require.Equal(t, http.StatusOK, request(s, http.MethodPost, "/oauth/revoke", url.Values{"client_id": {other}, "token": {oldRefresh}}, nil).Code)
	_, err := s.Authenticate(t.Context(), access, testIssuer+AdminPath)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, request(s, http.MethodPost, "/oauth/revoke", url.Values{"client_id": {id}, "token": {oldRefresh}}, nil).Code)
	require.NoError(t, s.Close())
	restarted, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, restarted.Close()) })
	_, err = restarted.Authenticate(t.Context(), access, testIssuer+AdminPath)
	require.Error(t, err)
}
