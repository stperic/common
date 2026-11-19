package oauth

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBrowserProofBindsIssuerAcrossRestart(t *testing.T) {
	s, opts := authority(t)
	r, _ := bootstrapRequest(t, s)
	require.NoError(t, s.Close())
	opts.Issuer = "http://localhost:9099"
	restarted, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, restarted.Close()) })
	r.Header.Set("Origin", opts.Issuer)
	require.ErrorIs(t, restarted.CheckBrowserMutation(r), ErrCSRF)
}

func TestBrowserProofKeyMigrationAndCorruption(t *testing.T) {
	for name, key := range map[string][]byte{"legacy": nil, "corrupt": {1, 2, 3}} {
		t.Run(name, func(t *testing.T) {
			s, opts := authority(t)
			require.NoError(t, s.Close())
			s.store.state.CSRFKey = key
			data, err := json.Marshal(s.store.state)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(opts.StatePath, data, 0600))
			restarted, err := New(opts)
			if len(key) != 0 {
				require.Error(t, err)
				require.Nil(t, restarted)
				// Failed construction releases ownership for repair.
				require.NoError(t, os.WriteFile(opts.StatePath, []byte(`{"clients":{},"grants":{},"tokens":{},"used_refresh":{},"sessions":{}}`), 0600))
				restarted, err = New(opts)
			}
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, restarted.Close()) })
			stored, err := newStore[testBinding](opts.StatePath)
			require.NoError(t, err)
			require.Len(t, stored.state.CSRFKey, 32)
			require.Equal(t, restarted.csrfKey[:], stored.state.CSRFKey)
		})
	}
}
