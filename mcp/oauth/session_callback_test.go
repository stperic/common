package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCallbackLoginUsesBrowserGuardsBeforeAuthentication(t *testing.T) {
	s, _ := authority(t)
	r, _ := bootstrapRequest(t, s)
	calls := 0
	authenticate := func(ctx context.Context) (testBinding, error) {
		calls++
		return s.opts.Authenticate(ctx, loginKey)
	}
	bad := r.Clone(t.Context())
	bad.Header.Set("Origin", "https://other.example")
	_, err := s.LoginWith(t.Context(), httptest.NewRecorder(), bad, authenticate)
	require.ErrorIs(t, err, ErrCSRF)
	require.Zero(t, calls)
	_, err = s.LoginWith(t.Context(), httptest.NewRecorder(), r, nil)
	require.ErrorIs(t, err, ErrUnauthenticated)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = s.LoginWith(ctx, httptest.NewRecorder(), r, authenticate)
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, calls)
	for range 50 {
		_, _ = s.LoginWith(t.Context(), httptest.NewRecorder(), r, authenticate)
	}
	before := calls
	_, err = s.LoginWith(t.Context(), httptest.NewRecorder(), r, authenticate)
	require.ErrorIs(t, err, ErrLoginLimited)
	require.Equal(t, before, calls)
}

func TestCallbackLoginRechecksBindingAndPreservesSessionOnFailure(t *testing.T) {
	s, opts := authority(t)
	r, _ := bootstrapRequest(t, s)
	w := httptest.NewRecorder()
	info, err := s.Login(t.Context(), w, r, loginKey)
	require.NoError(t, err)
	replaceBrowserCookies(t, r, w.Result().Cookies())
	r.Header.Set("X-CSRF-Token", info.CSRF)
	before := append([]byte(nil), s.store.committed...)
	resolve := s.opts.Resolve
	response := httptest.NewRecorder()
	_, err = s.LoginWith(t.Context(), response, r, func(ctx context.Context) (testBinding, error) {
		// Re-entering a read operation proves the callback is outside s.mu.
		_, _, readErr := s.BrowserSession(ctx, r)
		require.NoError(t, readErr)
		binding, authErr := s.opts.Authenticate(ctx, loginKey)
		s.opts.Resolve = func(context.Context, testBinding) (IdentityView, error) {
			return IdentityView{}, errors.New("revoked")
		}
		return binding, authErr
	})
	require.ErrorIs(t, err, ErrUnauthenticated)
	require.Empty(t, response.Result().Cookies())
	require.Equal(t, before, s.store.committed)
	s.opts.Resolve = resolve
	_, _, err = s.BrowserSession(t.Context(), r)
	require.NoError(t, err)
	s.store.path = t.TempDir()
	response = httptest.NewRecorder()
	_, err = s.LoginWith(t.Context(), response, r, func(ctx context.Context) (testBinding, error) {
		return s.opts.Authenticate(ctx, loginKey)
	})
	require.Error(t, err)
	require.Empty(t, response.Result().Cookies())
	require.Equal(t, before, s.store.committed)
	s.store.path = opts.StatePath
	_, _, err = s.BrowserSession(t.Context(), r)
	require.NoError(t, err)
}

func TestCallbackLoginFailureDoesNotBorrowExistingSession(t *testing.T) {
	s, _ := authority(t)
	r, _ := bootstrapRequest(t, s)
	w := httptest.NewRecorder()
	info, err := s.Login(t.Context(), w, r, loginKey)
	require.NoError(t, err)
	replaceBrowserCookies(t, r, w.Result().Cookies())
	r.Header.Set("X-CSRF-Token", info.CSRF)
	refused := httptest.NewRecorder()
	_, err = s.LoginWith(t.Context(), refused, r, func(context.Context) (testBinding, error) {
		return testBinding{}, errors.New("bad password")
	})
	require.ErrorIs(t, err, ErrUnauthenticated)
	require.Empty(t, refused.Result().Cookies())
	require.Equal(t, http.StatusOK, refused.Code)
	_, _, err = s.BrowserSession(t.Context(), r)
	require.NoError(t, err)
}

func TestCallbackLoginAfterCloseDoesNotConsumeConsumerAuthority(t *testing.T) {
	s, _ := authority(t)
	r, _ := bootstrapRequest(t, s)
	require.NoError(t, s.Close())
	called := false
	_, err := s.LoginWith(t.Context(), httptest.NewRecorder(), r, func(context.Context) (testBinding, error) {
		called = true
		return testBinding{}, nil
	})
	require.ErrorIs(t, err, ErrClosed)
	require.False(t, called)
}
