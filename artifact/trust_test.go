package artifact

import (
	"encoding/json"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/stretchr/testify/require"
)

func TestEmbeddedSigstoreTrustIsValid(t *testing.T) {
	material, err := root.NewTrustedRootFromJSON([]byte(sigstoreTrustedRoot))
	require.NoError(t, err)
	require.NotEmpty(t, material.FulcioCertificateAuthorities())
	require.NotEmpty(t, material.RekorLogs())
	var metadata map[string]any
	require.NoError(t, json.Unmarshal([]byte(sigstoreTrustedRoot), &metadata))
	require.Equal(t, "application/vnd.dev.sigstore.trustedroot+json;version=0.1", metadata["mediaType"])
}
