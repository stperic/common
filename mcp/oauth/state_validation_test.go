package oauth

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestValidateStateDoesNotPruneOrWrite(t *testing.T) {
	st, err := newStore[testBinding](filepath.Join(t.TempDir(), "oauth.json"))
	require.NoError(t, err)
	st.state.Grants["expired"] = &grant[testBinding]{ID: "expired", ClientID: "client", ExpiresAt: time.Unix(1, 0)}
	data, err := json.Marshal(st.state)
	require.NoError(t, err)
	original := bytes.Clone(data)
	require.NoError(t, ValidateState[testBinding](data))
	require.Equal(t, original, data)
	require.Contains(t, st.state.Grants, "expired")
	_, err = os.Stat(st.path)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestValidateStateRejectsInvalidPersistedAuthority(t *testing.T) {
	base := map[string]any{"clients": map[string]any{}, "grants": map[string]any{}, "tokens": map[string]any{}, "used_refresh": map[string]any{}, "sessions": map[string]any{}}
	for _, field := range []string{"clients", "grants", "tokens", "used_refresh", "sessions"} {
		t.Run(field, func(t *testing.T) {
			base[field] = nil
			data, err := json.Marshal(base)
			require.NoError(t, err)
			require.Error(t, ValidateState[testBinding](data))
			base[field] = map[string]any{}
		})
	}
	for _, field := range []string{"clients", "grants", "tokens"} {
		base[field] = map[string]any{"invalid": nil}
		data, err := json.Marshal(base)
		require.NoError(t, err)
		require.Error(t, ValidateState[testBinding](data))
		base[field] = map[string]any{}
	}
	for _, data := range [][]byte{[]byte("{broken"), []byte("null"), bytes.Repeat([]byte{' '}, maxStateBytes+1)} {
		require.Error(t, ValidateState[testBinding](data))
	}
}
