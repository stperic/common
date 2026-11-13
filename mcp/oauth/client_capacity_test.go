package oauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-oauth2/oauth2/v4/models"
	"github.com/stperic/common/atomicfile"
	"github.com/stretchr/testify/require"
)

func rawMetadata(t *testing.T, c client) string {
	t.Helper()
	var data bytes.Buffer
	encoder := json.NewEncoder(&data)
	encoder.SetEscapeHTML(false)
	require.NoError(t, encoder.Encode(c))
	return data.String()
}

func metadataResponse(body string) *http.Client {
	return &http.Client{Transport: metadataTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})}
}

func clientEntrySize(t *testing.T, c client) int {
	t.Helper()
	data, err := json.Marshal(map[string]client{c.ID: c})
	require.NoError(t, err)
	return len(data)
}

func clientAtSize(t *testing.T, id string, size int, escaped bool) client {
	t.Helper()
	stamp := time.Date(9999, time.December, 31, 23, 59, 59, 999999999, time.UTC)
	c := client{ID: id, Name: "Boundary client", AuthMethod: "none", CreatedAt: stamp, ExpiresAt: stamp,
		Redirects: []string{"http://127.0.0.1/callback", "https://client.example/a?", "https://client.example/b?"}}
	remaining := size - clientEntrySize(t, c)
	require.Positive(t, remaining)
	for i := 1; i < len(c.Redirects) && remaining > 0; i++ {
		if escaped {
			n := min(remaining/6, 2048-len(c.Redirects[i]))
			c.Redirects[i] += strings.Repeat("&", n)
			remaining -= n * 6
		}
		n := min(remaining, 2048-len(c.Redirects[i]))
		c.Redirects[i] += strings.Repeat("a", n)
		remaining -= n
	}
	require.Zero(t, remaining)
	require.Equal(t, size, clientEntrySize(t, c))
	require.True(t, validateClient(&c))
	return c
}

func TestOAuthClientEncodedEntryBoundary(t *testing.T) {
	for _, entry := range []string{"registration", "metadata"} {
		for _, escaped := range []bool{false, true} {
			for _, delta := range []int{-1, 0, 1} {
				t.Run(fmt.Sprintf("%s/escaped=%t/delta=%d", entry, escaped, delta), func(t *testing.T) {
					s, _ := authority(t)
					id := "https://client.example/metadata.json?hint=<>&"
					if entry == "registration" {
						id = randomToken("client_")
					}
					c := clientAtSize(t, id, maxClientStateBytes+delta, escaped)
					var response *httptest.ResponseRecorder
					status := http.StatusOK
					if entry == "registration" {
						response = peerRequest(s, http.MethodPost, "/oauth/register", "192.0.2.1:1234", rawMetadata(t, c))
						status = http.StatusCreated
					} else {
						s.fetchClient = metadataResponse(rawMetadata(t, c))
						response = request(s, http.MethodGet, "/oauth/authorize?"+consentQuery(id, testIssuer+AdminPath).Encode(), nil, nil)
					}
					if delta > 0 {
						status = http.StatusBadRequest
					}
					require.Equal(t, status, response.Code, response.Body.String())
					if delta > 0 {
						require.Empty(t, s.store.state.Clients)
						return
					}
					require.Len(t, s.store.state.Clients, 1)
					for _, stored := range s.store.state.Clients {
						require.LessOrEqual(t, clientEntrySize(t, *stored), maxClientStateBytes)
						id = stored.ID
					}
					// A later grant extension must still fit the admitted client budget.
					authorization(t, s, id, loginKey, testIssuer+AdminPath)
					require.LessOrEqual(t, clientEntrySize(t, *s.store.state.Clients[id]), maxClientStateBytes)
				})
			}
		}
	}
}

func TestOAuthRejectsExpandedClientStateBeforePublication(t *testing.T) {
	for _, entry := range []string{"registration", "metadata"} {
		t.Run(entry, func(t *testing.T) {
			s, _ := authority(t)
			id := "https://client.example/metadata.json"
			c := client{ID: id, Name: "Untrusted client", AuthMethod: "none", Redirects: []string{"http://127.0.0.1/callback"}}
			for range 9 {
				c.Redirects = append(c.Redirects, "https://client.example/?"+strings.Repeat("&", 2000))
			}
			body := rawMetadata(t, c)
			require.Less(t, len(body), 32<<10, "the ordinary HTTP body limit does not catch this expansion")
			encoded, err := json.Marshal(c)
			require.NoError(t, err)
			require.Greater(t, len(encoded), 100<<10)
			var response *httptest.ResponseRecorder
			if entry == "registration" {
				response = peerRequest(s, http.MethodPost, "/oauth/register", "192.0.2.1:1234", body)
			} else {
				s.fetchClient = metadataResponse(body)
				response = request(s, http.MethodGet, "/oauth/authorize?"+consentQuery(id, testIssuer+AdminPath).Encode(), nil, nil)
			}
			require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
			require.Empty(t, s.store.state.Clients, "oversized client records must never reach shared state")
			r, _ := bootstrapRequest(t, s)
			_, err = s.Login(t.Context(), httptest.NewRecorder(), r, loginKey)
			require.NoError(t, err, "an unrelated save must remain usable after rejected metadata")
		})
	}
}

func TestOAuthApprovalRollbackPreservesPreparedMetadataRequest(t *testing.T) {
	for _, failure := range []string{"credentials", "permission", "persistence"} {
		t.Run(failure, func(t *testing.T) {
			s, _ := authority(t)
			id := registered(t, s)
			now := time.Now().UTC()
			for _, role := range []string{"admin", "user"} {
				for i := range maxSessionsPerBinding {
					s.store.state.Sessions[digest(fmt.Sprintf("%s-%d", role, i))] = browserSession[testBinding]{Identity: testBinding{ID: role, Role: role}, ExpiresAt: now.Add(time.Hour + time.Duration(i)*time.Minute)}
				}
			}
			addGrant(t, s.store, "existing", id, testBinding{ID: "admin", Role: "admin"}, &models.Token{Access: "existing-access", AccessCreateAt: now, AccessExpiresIn: accessTTL, Refresh: "existing-refresh", RefreshCreateAt: now, RefreshExpiresIn: grantTTL})
			s.store.state.UsedRefresh["existing"] = map[string]struct{}{digest("existing-used-refresh"): {}}
			require.NoError(t, s.store.save())
			page := request(s, http.MethodGet, "/oauth/authorize?"+consentQuery(id, testIssuer+AdminPath).Encode(), nil, nil)
			form := consentForm(t, page)
			originalExpiry := s.store.state.Clients[id].ExpiresAt
			metadataID := "https://client.example/prepared.json"
			s.fetchClient = metadataResponse(rawMetadata(t, client{ID: metadataID, Name: "Prepared", AuthMethod: "none", Redirects: []string{"http://127.0.0.1/callback"}}))
			prepared := httptest.NewRequest(http.MethodGet, testIssuer+"/oauth/authorize?"+consentQuery(metadataID, testIssuer+AdminPath).Encode(), nil)
			require.True(t, s.prepare(httptest.NewRecorder(), prepared))
			require.Contains(t, s.store.state.Clients, metadataID)
			baseline, err := json.Marshal(s.store.state)
			require.NoError(t, err)
			expected := http.StatusOK
			switch failure {
			case "credentials":
				form.Set("key", "rejected-credential")
			case "permission":
				form.Set("key", "test-oauth-user-credential-that-never-goes-to-client")
				expected = http.StatusForbidden
			case "persistence":
				s.store.writeFile = func(string, []byte, os.FileMode) error { return errors.New("test pre-rename failure") }
				expected = http.StatusServiceUnavailable
			}
			failed := request(s, http.MethodPost, "/oauth/authorize", form, page.Result().Cookies())
			require.Equal(t, expected, failed.Code, failed.Body.String())
			require.Contains(t, s.store.state.Clients, metadataID, "another request's completed metadata preparation must survive")
			require.Equal(t, originalExpiry, s.store.state.Clients[id].ExpiresAt)
			after, err := json.Marshal(s.store.state)
			require.NoError(t, err)
			require.JSONEq(t, string(baseline), string(after), "all provisional mutations must roll back, including session eviction and client expiry")
			require.Contains(t, s.pending, digest(form.Get("pending")))
			// Interleave at ServeHTTP's preparation/transaction boundary deterministically.
			response := httptest.NewRecorder()
			s.serveTransaction(response, prepared)
			require.Equal(t, http.StatusOK, response.Code, response.Body.String())
			s.store.writeFile = atomicfile.WriteFile
			require.NoError(t, s.store.save())
			stored, err := newStore[testBinding](s.store.path)
			require.NoError(t, err)
			require.Contains(t, stored.state.Clients, metadataID)
			persisted, err := json.Marshal(stored.state)
			require.NoError(t, err)
			require.JSONEq(t, string(baseline), string(persisted))
		})
	}
}

func TestOAuthPersistedCapacityLeavesStateHeadroom(t *testing.T) {
	s, _ := authority(t)
	now := time.Now().UTC()
	for i := range maxEntries {
		id := fmt.Sprintf("https://client.example/%04d.json", i)
		c := clientAtSize(t, id, maxClientStateBytes, true)
		s.store.state.Clients[id] = &c
		s.store.state.Sessions[digest(fmt.Sprint(i))] = browserSession[testBinding]{Identity: testBinding{ID: fmt.Sprint(i), Role: "admin"}, ExpiresAt: now.Add(browserTTL)}
	}
	clientBytes, err := json.Marshal(s.store.state.Clients)
	require.NoError(t, err)
	require.LessOrEqual(t, len(clientBytes), maxEntries*maxClientStateBytes)
	for i := range maxGrants {
		id := fmt.Sprintf("grant-%d", i)
		clientID := fmt.Sprintf("https://client.example/%04d.json", i)
		// Deliberately overestimate a persisted callback with the whole URL limit
		// and maximal escaping; real registered callbacks share the client budget.
		addGrant(t, s.store, id, clientID, testBinding{ID: id, Role: "admin"}, &models.Token{RedirectURI: strings.Repeat("&", 8<<10), Access: id + "access", AccessCreateAt: now, AccessExpiresIn: accessTTL, Refresh: id + "refresh", RefreshCreateAt: now, RefreshExpiresIn: grantTTL})
		history := make(map[string]struct{}, maxRefreshRotations)
		for rotation := range maxRefreshRotations {
			history[digest(fmt.Sprintf("%s/%d", id, rotation))] = struct{}{}
		}
		s.store.state.UsedRefresh[id] = history
	}
	encoded, err := json.Marshal(s.store.state)
	require.NoError(t, err)
	require.Less(t, len(encoded), maxStateBytes, "full bounded structures with ordinary consumer bindings must remain below the store guard")
	t.Logf("Full conservative state: %d bytes of %d", len(encoded), maxStateBytes)
}

func TestOAuthStartupRetiresOversizedInactiveLegacyClients(t *testing.T) {
	s, opts := authority(t)
	require.NoError(t, s.Close())
	now := time.Now().UTC()
	activeID := "client_0000"
	for i := range 512 {
		id := fmt.Sprintf("client_%04d", i)
		c := &client{ID: id, Name: "Legacy client", AuthMethod: "none", CreatedAt: now, ExpiresAt: now.Add(clientTTL), Redirects: []string{"http://127.0.0.1/callback"}}
		for range 9 {
			c.Redirects = append(c.Redirects, "https://client.example/?"+strings.Repeat("&", 2000))
		}
		s.store.state.Clients[id] = c
	}
	addGrant(t, s.store, "existing", activeID, testBinding{ID: "admin", Role: "admin"}, &models.Token{Access: "existing-access", AccessCreateAt: now, AccessExpiresIn: accessTTL, Refresh: "existing-refresh", RefreshCreateAt: now, RefreshExpiresIn: grantTTL, Scope: "fixture:manage"})
	legacy, err := json.Marshal(s.store.state)
	require.NoError(t, err)
	require.Less(t, len(legacy), maxStateBytes)
	require.Greater(t, len(legacy), 50<<20, "exercise a previously readable near-capacity state file")
	require.NoError(t, atomicfile.WriteFile(opts.StatePath, legacy, 0600))
	restarted, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, restarted.Close()) })
	require.Len(t, restarted.store.state.Clients, 1)
	require.Contains(t, restarted.store.state.Clients, activeID)
	require.Contains(t, restarted.store.state.Grants, "existing")
	_, err = restarted.Authenticate(t.Context(), "existing-access", testIssuer+AdminPath)
	require.NoError(t, err)
	page := request(restarted, http.MethodGet, "/oauth/authorize?"+consentQuery(activeID, testIssuer+AdminPath).Encode(), nil, nil)
	form := consentForm(t, page)
	pendingID := digest(form.Get("pending"))
	r, _ := bootstrapRequest(t, restarted)
	restarted.store.writeFile = func(string, []byte, os.FileMode) error { return errors.New("test first write failed") }
	_, err = restarted.Login(t.Context(), httptest.NewRecorder(), r, loginKey)
	require.Error(t, err)
	require.Len(t, restarted.store.state.Clients, 1, "rollback must not resurrect retired legacy metadata")
	require.Contains(t, restarted.pending, pendingID)
	_, err = restarted.Authenticate(t.Context(), "existing-access", testIssuer+AdminPath)
	require.NoError(t, err)
	restarted.store.writeFile = atomicfile.WriteFile
	_, err = restarted.Login(t.Context(), httptest.NewRecorder(), r, loginKey)
	require.NoError(t, err)
	persisted, err := os.ReadFile(opts.StatePath)
	require.NoError(t, err)
	require.Less(t, len(persisted), 1<<20)
	require.Contains(t, restarted.store.state.Clients, activeID)
	require.Contains(t, restarted.pending, pendingID)
	_, err = restarted.Authenticate(t.Context(), "existing-access", testIssuer+AdminPath)
	require.NoError(t, err)
}
