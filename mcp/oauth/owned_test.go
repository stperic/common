package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stperic/common/atomicfile"
	"github.com/stretchr/testify/require"
)

func ownedAuthority(t *testing.T) (*Server[testBinding], Options[testBinding]) {
	t.Helper()
	previous, opts := authority(t)
	require.NoError(t, previous.Close())
	opts.OwnedClients = map[string]OwnedClient{
		"browser": {Name: "Native interface", RedirectURI: "http://127.0.0.1:44551/callback", ResourcePath: AdminPath},
		"other":   {Name: "Another consumer", RedirectURI: "http://127.0.0.1:44551/callback", ResourcePath: AdminPath},
	}
	s, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s, opts
}

func ownedTokens(t *testing.T, s *Server[testBinding], owner string) (string, string, string) {
	t.Helper()
	id, err := s.CreateOwnedClient(t.Context(), owner)
	require.NoError(t, err)
	form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	access, refresh := tokens(t, request(s, http.MethodPost, "/oauth/token", form, nil))
	return id, access, refresh
}

func TestOwnedClientRetirementAndResetPreserveForeignGrants(t *testing.T) {
	s, _ := ownedAuthority(t)
	ordinary := registered(t, s)
	ordinaryForm, _ := authorization(t, s, ordinary, loginKey, testIssuer+AdminPath)
	ordinaryAccess, _ := tokens(t, request(s, http.MethodPost, "/oauth/token", ordinaryForm, nil))
	foreign, foreignAccess, _ := ownedTokens(t, s, "other")
	id, access, refresh := ownedTokens(t, s, "browser")
	require.ErrorIs(t, s.RetireOwnedClient(t.Context(), "browser", ordinary), ErrOwnedClient)
	require.ErrorIs(t, s.RetireOwnedClient(t.Context(), "browser", foreign), ErrOwnedClient)
	require.NoError(t, s.RetireOwnedClient(t.Context(), "browser", id))
	_, err := s.Authenticate(t.Context(), access, testIssuer+AdminPath)
	require.Error(t, err)
	require.Equal(t, http.StatusBadRequest, request(s, http.MethodPost, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}}, nil).Code)
	_, _, _ = ownedTokens(t, s, "browser")
	require.NoError(t, s.ResetOwnedClients(t.Context(), "browser"))
	for _, token := range []string{ordinaryAccess, foreignAccess} {
		_, err := s.Authenticate(t.Context(), token, testIssuer+AdminPath)
		require.NoError(t, err)
	}
	require.Len(t, s.store.state.Grants, 2)
	require.Len(t, s.store.state.Clients, 2)
	s.store.writeFile = func(string, []byte, os.FileMode) error {
		t.Error("idempotent retirement wrote state")
		return errors.New("unexpected write")
	}
	require.NoError(t, s.RetireOwnedClient(t.Context(), "browser", id))
	require.NoError(t, s.ResetOwnedClients(t.Context(), "browser"))
}

func TestOwnedClientRetirementInvalidatesPendingAndLateConsent(t *testing.T) {
	s, _ := ownedAuthority(t)
	id, err := s.CreateOwnedClient(t.Context(), "browser")
	require.NoError(t, err)
	query := consentQuery(id, testIssuer+AdminPath)
	page := request(s, http.MethodGet, "/oauth/authorize?"+query.Encode(), nil, nil)
	form := consentForm(t, page)
	require.Len(t, s.pending, 1)
	require.NoError(t, s.RetireOwnedClient(t.Context(), "browser", id))
	require.Empty(t, s.pending)
	require.Equal(t, http.StatusBadRequest, request(s, http.MethodPost, "/oauth/authorize", form, page.Result().Cookies()).Code)
	s.fetchClient.Transport = metadataTransport(func(*http.Request) (*http.Response, error) {
		t.Error("deleted reserved client triggered metadata lookup")
		return nil, errors.New("unexpected fetch")
	})
	require.Equal(t, http.StatusBadRequest, request(s, http.MethodGet, "/oauth/authorize?"+query.Encode(), nil, nil).Code)
	require.Empty(t, s.store.state.Grants)
	require.Empty(t, s.store.state.Tokens)
}

func TestOwnedClientExactCallbackAndAudience(t *testing.T) {
	s, _ := ownedAuthority(t)
	id, err := s.CreateOwnedClient(t.Context(), "browser")
	require.NoError(t, err)
	for _, change := range []func(url.Values){
		func(q url.Values) { q.Set("redirect_uri", "http://127.0.0.1:44552/callback") },
		func(q url.Values) { q.Set("resource", testIssuer+InferencePath) },
	} {
		q := consentQuery(id, testIssuer+AdminPath)
		change(q)
		require.Equal(t, http.StatusBadRequest, request(s, http.MethodGet, "/oauth/authorize?"+q.Encode(), nil, nil).Code)
	}
	require.Empty(t, s.pending)
	_, access, _ := ownedTokens(t, s, "browser")
	_, err = s.Authenticate(t.Context(), access, testIssuer+InferencePath)
	require.Error(t, err)
}

func TestOwnedClientPublicMetadataCannotAssignOwnership(t *testing.T) {
	s, _ := ownedAuthority(t)
	payload := `{"client_id":"owned_stolen","owner":"browser","owned_resource":"` + testIssuer + AdminPath + `","client_name":"Untrusted","redirect_uris":["http://127.0.0.1:44551/callback"],"token_endpoint_auth_method":"none"}`
	r := httptest.NewRequest(http.MethodPost, testIssuer+"/oauth/register", strings.NewReader(payload))
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var response clientMetadata
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	require.True(t, strings.HasPrefix(response.ID, "client_"))
	require.Empty(t, s.store.state.Clients[response.ID].Owner)
	require.Empty(t, s.store.state.Clients[response.ID].Resource)
	require.ErrorIs(t, s.RetireOwnedClient(t.Context(), "browser", response.ID), ErrOwnedClient)
	const remoteID = "https://metadata.example/client"
	s.fetchClient.Transport = metadataTransport(func(r *http.Request) (*http.Response, error) {
		data := strings.Replace(payload, "owned_stolen", remoteID, 1)
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(data))}, nil
	})
	require.NoError(t, s.ensureClient(t.Context(), remoteID))
	require.Empty(t, s.store.state.Clients[remoteID].Owner)
	require.Empty(t, s.store.state.Clients[remoteID].Resource)
	require.ErrorIs(t, s.RetireOwnedClient(t.Context(), "browser", remoteID), ErrOwnedClient)
}

func TestOwnedClientLostCodeAndRefreshResponsesRemainRetirable(t *testing.T) {
	for _, refresh := range []bool{false, true} {
		t.Run(fmt.Sprint(refresh), func(t *testing.T) {
			s, _ := ownedAuthority(t)
			id, err := s.CreateOwnedClient(t.Context(), "browser")
			require.NoError(t, err)
			form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
			if refresh {
				_, handle := tokens(t, request(s, http.MethodPost, "/oauth/token", form, nil))
				w := request(s, http.MethodPost, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {handle}}, nil)
				require.Equal(t, http.StatusOK, w.Code)
			}
			require.NoError(t, s.RetireOwnedClient(t.Context(), "browser", id))
			require.Empty(t, s.store.state.Clients)
			require.Empty(t, s.store.state.Grants)
			require.Empty(t, s.store.state.Tokens)
			require.Empty(t, s.store.state.UsedRefresh)
			require.Equal(t, http.StatusBadRequest, request(s, http.MethodPost, "/oauth/token", form, nil).Code)
		})
	}
}

func TestOwnedClientPersistenceFailureKeepsPendingConsentRetryable(t *testing.T) {
	s, _ := ownedAuthority(t)
	id, err := s.CreateOwnedClient(t.Context(), "browser")
	require.NoError(t, err)
	query := consentQuery(id, testIssuer+AdminPath)
	page := request(s, http.MethodGet, "/oauth/authorize?"+query.Encode(), nil, nil)
	form := consentForm(t, page)
	write := s.store.writeFile
	s.store.writeFile = func(string, []byte, os.FileMode) error { return errors.New("storage unavailable") }
	_, err = s.CreateOwnedClient(t.Context(), "browser")
	require.Error(t, err)
	require.Len(t, s.store.state.Clients, 1)
	require.Error(t, s.RetireOwnedClient(t.Context(), "browser", id))
	require.Len(t, s.pending, 1)
	require.Contains(t, s.store.state.Clients, id)
	s.store.writeFile = write
	w := request(s, http.MethodPost, "/oauth/authorize", form, page.Result().Cookies())
	require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
	require.NoError(t, s.RetireOwnedClient(t.Context(), "browser", id))
	require.Empty(t, s.store.state.Grants)
}

func TestOwnedClientPostRenameAndRestartReset(t *testing.T) {
	s, opts := ownedAuthority(t)
	write := s.store.writeFile
	s.store.writeFile = func(path string, data []byte, mode os.FileMode) error {
		if err := write(path, data, mode); err != nil {
			return err
		}
		return atomicfile.ErrPostRenameDurability
	}
	id, _, _ := ownedTokens(t, s, "browser")
	require.Contains(t, s.store.state.Clients, id)
	require.NoError(t, s.Close())
	restarted, err := New(opts)
	require.NoError(t, err)
	defer restarted.Close()
	require.Contains(t, restarted.store.state.Clients, id)
	require.NoError(t, restarted.ResetOwnedClients(t.Context(), "browser"))
	require.Empty(t, restarted.store.state.Clients)
	require.Empty(t, restarted.store.state.Grants)
}

func TestOwnedClientDeclarationChangesRetireStoredOwnership(t *testing.T) {
	for _, change := range []string{"callback", "audience", "removed", "name"} {
		t.Run(change, func(t *testing.T) {
			s, opts := ownedAuthority(t)
			id, access, _ := ownedTokens(t, s, "browser")
			foreign, foreignAccess, _ := ownedTokens(t, s, "other")
			require.NoError(t, s.Close())
			template := opts.OwnedClients["browser"]
			switch change {
			case "callback":
				template.RedirectURI = "http://127.0.0.1:44559/callback"
			case "audience":
				template.ResourcePath = InferencePath
			case "name":
				template.Name = "New identity"
			}
			opts.OwnedClients["browser"] = template
			if change == "removed" {
				delete(opts.OwnedClients, "browser")
			}
			restarted, err := New(opts)
			require.NoError(t, err)
			defer restarted.Close()
			require.NotContains(t, restarted.store.state.Clients, id)
			require.Contains(t, restarted.store.state.Clients, foreign)
			_, err = restarted.Authenticate(t.Context(), access, testIssuer+AdminPath)
			require.Error(t, err)
			_, err = restarted.Authenticate(t.Context(), foreignAccess, testIssuer+AdminPath)
			require.NoError(t, err)
		})
	}
}

func TestOwnedClientConcurrentRefreshAndRetirement(t *testing.T) {
	s, _ := ownedAuthority(t)
	id, _, refresh := ownedTokens(t, s, "browser")
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make(chan error, 1)
	response := make(chan *httptest.ResponseRecorder, 1)
	wg.Go(func() { <-start; results <- s.RetireOwnedClient(t.Context(), "browser", id) })
	wg.Go(func() {
		<-start
		response <- request(s, http.MethodPost, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}}, nil)
	})
	close(start)
	wg.Wait()
	require.NoError(t, <-results)
	w := <-response
	require.Contains(t, []int{http.StatusOK, http.StatusBadRequest}, w.Code)
	if w.Code == http.StatusOK {
		access, _ := tokens(t, w)
		_, err := s.Authenticate(t.Context(), access, testIssuer+AdminPath)
		require.Error(t, err)
	}
	require.Empty(t, s.store.state.Clients)
	require.Empty(t, s.store.state.Grants)
	require.Empty(t, s.store.state.Tokens)
}

func TestOwnedClientCapabilitiesFailClosed(t *testing.T) {
	s, _ := ownedAuthority(t)
	_, err := s.CreateOwnedClient(t.Context(), "unknown")
	require.ErrorIs(t, err, ErrOwnedClient)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = s.CreateOwnedClient(ctx, "browser")
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, s.store.state.Clients)
	require.NoError(t, s.Close())
	_, err = s.CreateOwnedClient(t.Context(), "browser")
	require.ErrorIs(t, err, ErrClosed)
}

func TestOwnedClientCapacityProtectsReservationsAndReclaimsAbandonedClients(t *testing.T) {
	s, _ := ownedAuthority(t)
	id, access, _ := ownedTokens(t, s, "browser")
	prototype := *s.store.state.Clients[id]
	for i := 1; i < maxEntries; i++ {
		c := prototype
		c.ID = fmt.Sprintf("owned_reserved_%04d", i)
		c.ExpiresAt = time.Now().UTC().Add(requestTTL)
		s.store.state.Clients[c.ID] = &c
	}
	require.NoError(t, s.store.save())
	_, err := s.CreateOwnedClient(t.Context(), "browser")
	require.ErrorIs(t, err, ErrOwnedClient)
	w := peerRequest(s, http.MethodPost, "/oauth/register", "192.0.2.1:1234", registrationBody)
	require.Equal(t, http.StatusTooManyRequests, w.Code)
	require.Len(t, s.store.state.Clients, maxEntries)
	require.Contains(t, s.store.state.Clients, id)
	// An active grant extends its client; an abandoned reservation expires.
	s.store.state.Clients[id].ExpiresAt = time.Now().UTC().Add(-time.Minute)
	expired := "owned_reserved_0001"
	s.store.state.Clients[expired].ExpiresAt = time.Now().UTC().Add(-time.Minute)
	next, err := s.CreateOwnedClient(t.Context(), "browser")
	require.NoError(t, err)
	require.Contains(t, s.store.state.Clients, next)
	require.NotContains(t, s.store.state.Clients, expired)
	require.Len(t, s.store.state.Clients, maxEntries)
	_, err = s.Authenticate(t.Context(), access, testIssuer+AdminPath)
	require.NoError(t, err)
}

func TestOwnedClientTemplatesAreValidatedAndDetached(t *testing.T) {
	s, opts := ownedAuthority(t)
	opts.OwnedClients["browser"] = OwnedClient{}
	id, err := s.CreateOwnedClient(t.Context(), "browser")
	require.NoError(t, err)
	require.Equal(t, "http://127.0.0.1:44551/callback", s.store.state.Clients[id].Redirects[0])
	require.NoError(t, s.Close())
	valid := OwnedClient{Name: "Browser", RedirectURI: "http://127.0.0.1/callback", ResourcePath: AdminPath}
	for _, test := range []struct {
		name, owner string
		template    OwnedClient
	}{
		{"empty owner", "", valid},
		{"noncanonical owner", "Browser", valid},
		{"long owner", strings.Repeat("a", 65), valid},
		{"undeclared resource", "browser", OwnedClient{Name: "Browser", RedirectURI: valid.RedirectURI, ResourcePath: "/missing"}},
		{"unsafe redirect", "browser", OwnedClient{Name: "Browser", RedirectURI: "http://public.example/callback", ResourcePath: AdminPath}},
		{"missing name", "browser", OwnedClient{RedirectURI: valid.RedirectURI, ResourcePath: AdminPath}},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts.OwnedClients = map[string]OwnedClient{test.owner: test.template}
			_, err := New(opts)
			require.Error(t, err)
		})
	}
	opts.OwnedClients = map[string]OwnedClient{}
	for i := range 17 {
		opts.OwnedClients[fmt.Sprintf("owner%d", i)] = valid
	}
	_, err = New(opts)
	require.Error(t, err)
}

func TestOwnedClientTokenExchangeKeepsExactCallbackAndAudience(t *testing.T) {
	for _, field := range []string{"redirect_uri", "resource"} {
		t.Run(field, func(t *testing.T) {
			s, _ := ownedAuthority(t)
			id, err := s.CreateOwnedClient(t.Context(), "browser")
			require.NoError(t, err)
			form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
			if field == "redirect_uri" {
				form.Set(field, "http://127.0.0.1:44552/callback")
			} else {
				form.Set(field, testIssuer+InferencePath)
			}
			require.Equal(t, http.StatusBadRequest, request(s, http.MethodPost, "/oauth/token", form, nil).Code)
		})
	}
}
