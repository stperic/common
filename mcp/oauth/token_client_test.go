package oauth

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	oautherrors "github.com/go-oauth2/oauth2/v4/errors"
	"github.com/stretchr/testify/require"
)

func TestOAuthTokenExchangeSurvivesUnavailableMetadata(t *testing.T) {
	for _, scenario := range []struct {
		mode, grantType string
	}{{"offline", "authorization_code"}, {"busy", "authorization_code"}, {"offline", "refresh_token"}, {"busy", "refresh_token"}} {
		t.Run(scenario.grantType+"/"+scenario.mode, func(t *testing.T) {
			s, _ := authority(t)
			id := "https://client.example/oauth/client.json"
			s.fetchClient = &http.Client{Transport: metadataTransport(func(*http.Request) (*http.Response, error) {
				body := fmt.Sprintf(`{"client_id":%q,"client_name":"Metadata","redirect_uris":["http://127.0.0.1/callback"]}`, id)
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
			})}
			form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
			if scenario.grantType == "refresh_token" {
				_, refresh := tokens(t, request(s, http.MethodPost, "/oauth/token", form, nil))
				form = url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}}
			}
			s.store.state.Clients[id].ExpiresAt = time.Now().UTC().Add(-time.Minute)
			fetches := 0
			s.fetchClient = &http.Client{Transport: metadataTransport(func(*http.Request) (*http.Response, error) {
				fetches++
				return nil, errors.New("test discovery offline")
			})}
			if scenario.mode == "busy" {
				for range cap(s.fetchSlots) {
					s.fetchSlots <- struct{}{}
				}
			}
			access, _ := tokens(t, request(s, http.MethodPost, "/oauth/token", form, nil))
			require.Zero(t, fetches, "issued grants must not depend on metadata availability")
			_, err := s.Authenticate(t.Context(), access, testIssuer+AdminPath)
			require.NoError(t, err)
			page := request(s, http.MethodGet, "/oauth/authorize?"+consentQuery(id, testIssuer+AdminPath).Encode(), nil, nil)
			require.Equal(t, http.StatusBadRequest, page.Code, "new consent must still validate expired metadata")
			require.Contains(t, page.Body.String(), "invalid_client")
		})
	}
}

func TestOAuthUnknownTokenClientDoesNotFetchMetadata(t *testing.T) {
	s, _ := authority(t)
	fetches := 0
	s.fetchClient = &http.Client{Transport: metadataTransport(func(*http.Request) (*http.Response, error) {
		fetches++
		return nil, errors.New("unexpected discovery")
	})}
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {"https://unknown.example/client.json"}, "refresh_token": {"unknown-token"}}
	response := request(s, http.MethodPost, "/oauth/token", form, nil)
	require.Equal(t, http.StatusBadRequest, response.Code)
	require.Zero(t, fetches)
}

func TestOAuthCodeExchangeRejectsWrongRedirectAsClientError(t *testing.T) {
	s, _ := authority(t)
	id := registered(t, s)
	form, _ := authorization(t, s, id, loginKey, testIssuer+AdminPath)
	form.Set("redirect_uri", "https://unregistered.example/callback")
	response := request(s, http.MethodPost, "/oauth/token", form, nil)
	require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
	require.Contains(t, response.Body.String(), "invalid_grant")
	require.Empty(t, s.store.state.Grants, "a rejected exchange cannot leave an unusable grant")
	require.Empty(t, s.store.state.Tokens)
}

func TestOAuthProtocolErrorClassifiesInvalidTokenCredentials(t *testing.T) {
	s, _ := authority(t)
	for _, err := range []error{oautherrors.ErrInvalidGrant, oautherrors.ErrInvalidRedirectURI, oautherrors.ErrInvalidRefreshToken, oautherrors.ErrExpiredRefreshToken} {
		t.Run(err.Error(), func(t *testing.T) {
			response := httptest.NewRecorder()
			s.protocolError(response, t.Context(), fmt.Errorf("wrapped: %w", err))
			require.Equal(t, http.StatusBadRequest, response.Code)
			require.Contains(t, response.Body.String(), "invalid_grant")
		})
	}
	response := httptest.NewRecorder()
	s.protocolError(response, t.Context(), errors.New("unexpected internal failure"))
	require.Equal(t, http.StatusInternalServerError, response.Code)
	require.Contains(t, response.Body.String(), "server_error")
}
