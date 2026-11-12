package httpclient

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSameOriginPreventsHeaderAndBodyReplay(t *testing.T) {
	var received atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { received.Add(1) }))
	defer destination.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPut, origin.URL, strings.NewReader("synthetic-credential-body"))
	require.NoError(t, err)
	request.Header.Set("X-Private-Key", "synthetic-header")
	response, err := SameOrigin(origin.Client()).Do(request)
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusTemporaryRedirect, response.StatusCode)
	require.Zero(t, received.Load(), "refuse the request before any credential or body reaches another origin")
}

func TestSameOriginPreservesLocalRedirectAndStricterPolicy(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old" {
			http.Redirect(w, r, "/new", http.StatusTemporaryRedirect)
			return
		}
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write(body)
	}))
	defer origin.Close()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPut, origin.URL+"/old", strings.NewReader("candidate"))
	require.NoError(t, err)
	response, err := SameOrigin(origin.Client()).Do(request)
	require.NoError(t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.Equal(t, "candidate", string(body))
	refusal := errors.New("caller refuses redirects")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return refusal }}
	base := &http.Request{URL: &url.URL{Scheme: "https", Host: "example.invalid"}}
	require.ErrorIs(t, SameOrigin(client).CheckRedirect(base, []*http.Request{base}), refusal)
	downgrade := &http.Request{URL: &url.URL{Scheme: "http", Host: "example.invalid"}}
	require.ErrorIs(t, SameOrigin(client).CheckRedirect(downgrade, []*http.Request{base}), http.ErrUseLastResponse)
}
