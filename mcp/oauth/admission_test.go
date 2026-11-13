package oauth

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func peerRequest[B comparable](s *Server[B], method, path, peer, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, testIssuer+path, strings.NewReader(body))
	r.RemoteAddr = peer
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

const registrationBody = `{"client_name":"Test client","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none"}`

func TestOAuthLoginBudgetsUseTransportPeerAndIgnoreSpoofedHeaders(t *testing.T) {
	s, _ := authority(t)
	r, _ := bootstrapRequest(t, s)
	r.RemoteAddr = "192.0.2.1:4000"
	budget := s.budgets.forPeer(requestPeer(r)).login
	budget.SetLimit(0)
	for i := range 5 {
		r.RemoteAddr = fmt.Sprintf("[::ffff:192.0.2.1]:%d", 5000+i)
		r.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i))
		r.Header.Set("CF-Connecting-IP", fmt.Sprintf("198.51.100.%d", i))
		r.Header.Set("Forwarded", fmt.Sprintf("for=198.51.100.%d", i))
		_, err := s.Login(t.Context(), httptest.NewRecorder(), r, "invalid")
		require.ErrorIs(t, err, ErrUnauthenticated)
	}
	_, err := s.Login(t.Context(), httptest.NewRecorder(), r, loginKey)
	require.ErrorIs(t, err, ErrLoginLimited)
	r.RemoteAddr = "192.0.2.2:5000"
	r.Header.Set("X-Forwarded-For", "192.0.2.1")
	r.Header.Set("CF-Connecting-IP", "192.0.2.1")
	info, err := s.Login(t.Context(), httptest.NewRecorder(), r, loginKey)
	require.NoError(t, err)
	require.True(t, info.Authenticated)
}

func TestOAuthRegistrationBudgetDoesNotStarveAnotherPeer(t *testing.T) {
	s, _ := authority(t)
	budget := s.budgets.forPeer("192.0.2.1").registration
	budget.SetLimit(0)
	for range 5 {
		require.Equal(t, http.StatusCreated, peerRequest(s, http.MethodPost, "/oauth/register", "192.0.2.1:1234", registrationBody).Code)
	}
	require.Equal(t, http.StatusTooManyRequests, peerRequest(s, http.MethodPost, "/oauth/register", "192.0.2.1:2345", registrationBody).Code)
	require.Equal(t, http.StatusCreated, peerRequest(s, http.MethodPost, "/oauth/register", "192.0.2.2:1234", registrationBody).Code)
}

func TestOAuthPeerBudgetMapEvictsOldestAndRemovesIdleEntries(t *testing.T) {
	var budgets peerBudgets
	for i := range maxEntries {
		budgets.forPeer(fmt.Sprintf("peer-%d", i))
	}
	budgets.entries["peer-0"].touched = time.Now().UTC().Add(-time.Minute)
	require.True(t, budgets.forPeer("new-peer").login.Allow())
	require.Len(t, budgets.entries, maxEntries)
	require.NotContains(t, budgets.entries, "peer-0")
	budgets.entries["peer-1"].touched = time.Now().UTC().Add(-2 * requestTTL)
	budgets.forPeer("new-peer")
	require.Len(t, budgets.entries, maxEntries-1)
	require.NotContains(t, budgets.entries, "peer-1")
}

func TestOAuthPeerBudgetsAreConcurrentAndBounded(t *testing.T) {
	var budgets peerBudgets
	var workers sync.WaitGroup
	for worker := range 16 {
		workers.Go(func() {
			for i := range 100 {
				budget := budgets.forPeer(fmt.Sprintf("%d-%d", worker, i))
				budget.login.Allow()
				budget.registration.Allow()
			}
		})
	}
	workers.Wait()
	require.LessOrEqual(t, len(budgets.entries), maxEntries)
	require.True(t, budgets.forPeer("final-peer").login.Allow())
}

func TestOAuthPendingLimitsSeparatePeersAndSharedClients(t *testing.T) {
	s, _ := authority(t)
	clients := make([]string, 5)
	for i := range clients {
		clients[i] = registered(t, s)
	}
	path := func(id string) string { return "/oauth/authorize?" + consentQuery(id, testIssuer+AdminPath).Encode() }
	for range maxPendingPerPeerClient {
		require.Equal(t, http.StatusOK, peerRequest(s, http.MethodGet, path(clients[0]), "192.0.2.1:1234", "").Code)
	}
	require.Equal(t, http.StatusTooManyRequests, peerRequest(s, http.MethodGet, path(clients[0]), "192.0.2.1:4567", "").Code)
	require.Equal(t, http.StatusOK, peerRequest(s, http.MethodGet, path(clients[0]), "192.0.2.2:1234", "").Code, "a popular metadata client is not one global budget")
	for _, id := range clients[1:4] {
		for range maxPendingPerPeerClient {
			require.Equal(t, http.StatusOK, peerRequest(s, http.MethodGet, path(id), "192.0.2.1:1234", "").Code)
		}
	}
	require.Equal(t, http.StatusTooManyRequests, peerRequest(s, http.MethodGet, path(clients[4]), "192.0.2.1:1234", "").Code)
	require.Len(t, s.pending, maxPendingPerPeer+1)
	page := peerRequest(s, http.MethodGet, path(clients[4]), "192.0.2.3:1234", "")
	require.Equal(t, http.StatusOK, page.Code)
}

func TestOAuthPendingGlobalCapacityEvictsOldestConsent(t *testing.T) {
	s, _ := authority(t)
	id := registered(t, s)
	now := time.Now().UTC()
	for i := range maxEntries {
		key := fmt.Sprintf("pending-%04d", i)
		s.pending[key] = pendingRequest{Peer: fmt.Sprintf("peer-%d", i), Query: consentQuery(id, testIssuer+AdminPath), ExpiresAt: now.Add(time.Minute + time.Duration(i)*time.Millisecond)}
	}
	page := peerRequest(s, http.MethodGet, "/oauth/authorize?"+consentQuery(id, testIssuer+AdminPath).Encode(), "192.0.2.20:1234", "")
	require.Equal(t, http.StatusOK, page.Code, page.Body.String())
	require.Len(t, s.pending, maxEntries)
	require.NotContains(t, s.pending, "pending-0000")
	require.Contains(t, s.pending, "pending-0001")
}

func fillClientCache(t *testing.T, s *Server[testBinding]) []string {
	t.Helper()
	now := time.Now().UTC()
	ids := make([]string, maxEntries)
	for i := range ids {
		id := fmt.Sprintf("client_%04d", i)
		ids[i] = id
		s.store.state.Clients[id] = &client{ID: id, Name: id, Redirects: []string{"http://127.0.0.1/callback"}, AuthMethod: "none", CreatedAt: now.Add(time.Duration(i-maxEntries) * time.Minute), ExpiresAt: now.Add(clientTTL)}
	}
	addGrant(t, s.store, "active", ids[0], testBinding{ID: "admin", Role: "admin"}, liveCode("active"))
	s.pending["consent"] = pendingRequest{Query: consentQuery(ids[1], testIssuer+AdminPath), ExpiresAt: now.Add(requestTTL)}
	require.NoError(t, s.store.save())
	return ids
}

func TestOAuthFullClientCacheEvictsOnlyOldestInactiveClient(t *testing.T) {
	for _, entry := range []string{"registration", "metadata"} {
		t.Run(entry, func(t *testing.T) {
			s, _ := authority(t)
			ids := fillClientCache(t, s)
			if entry == "registration" {
				response := peerRequest(s, http.MethodPost, "/oauth/register", "192.0.2.1:1234", registrationBody)
				require.Equal(t, http.StatusCreated, response.Code, response.Body.String())
			} else {
				id := "https://client.example/new.json"
				s.fetchClient = &http.Client{Transport: metadataTransport(func(*http.Request) (*http.Response, error) {
					body := fmt.Sprintf(`{"client_id":%q,"client_name":"Metadata","redirect_uris":["http://127.0.0.1/callback"]}`, id)
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
				})}
				require.NoError(t, s.ensureClient(t.Context(), id))
			}
			require.Len(t, s.store.state.Clients, maxEntries)
			require.Contains(t, s.store.state.Clients, ids[0], "a live grant protects its client")
			require.Contains(t, s.store.state.Clients, ids[1], "live consent protects its client")
			require.NotContains(t, s.store.state.Clients, ids[2])
			require.Contains(t, s.store.state.Clients, ids[3])
		})
	}
}

func TestOAuthFullActiveClientCacheRefusesMetadataAdmission(t *testing.T) {
	s, _ := authority(t)
	ids := fillClientCache(t, s)
	clear(s.pending)
	for _, id := range ids {
		s.pending[id] = pendingRequest{Query: url.Values{"client_id": {id}}, ExpiresAt: time.Now().UTC().Add(requestTTL)}
	}
	fetched := false
	s.fetchClient = &http.Client{Transport: metadataTransport(func(*http.Request) (*http.Response, error) {
		fetched = true
		return nil, fmt.Errorf("unexpected fetch")
	})}
	require.Error(t, s.ensureClient(t.Context(), "https://client.example/new.json"))
	require.False(t, fetched)
	require.Len(t, s.store.state.Clients, maxEntries)
	for _, id := range ids {
		require.Contains(t, s.store.state.Clients, id)
	}
}
