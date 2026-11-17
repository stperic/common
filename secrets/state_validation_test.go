package secrets

import (
	"bytes"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateStateAuthenticatesWithoutOpeningOrWriting(t *testing.T) {
	store, path, key := testStore(t)
	_, err := store.Replace(t.Context(), "provider/test", 0, map[string]string{"token": "synthetic-secret"})
	require.NoError(t, err)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	original := bytes.Clone(data)
	// The live store still owns its lock. Validation is pure and leaves it alone.
	require.NoError(t, ValidateState(data, key))
	require.Equal(t, original, data)
	require.ErrorIs(t, ValidateState(data, testKey(t)), ErrDecrypt)
	require.ErrorIs(t, ValidateState(data, nil), ErrInvalid)
	data[len(data)-1] ^= 1
	require.ErrorIs(t, ValidateState(data, key), ErrDecrypt)
	for _, invalid := range [][]byte{nil, []byte("garbage"), original[:len(original)-1]} {
		require.ErrorIs(t, ValidateState(invalid, key), ErrDecrypt)
	}
	current, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, original, current)
	record, err := store.Snapshot("provider/test")
	require.NoError(t, err)
	require.Equal(t, "synthetic-secret", record.Values["token"])
}
