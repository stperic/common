package artifact

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	bundleproto "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	commonproto "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	rekorproto "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/tlog"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

func signedUpdateChecksums(t *testing.T, content []byte, releaseVersion string) ([]byte, root.TrustedMaterial) {
	t.Helper()
	return signedUpdateChecksumsFrom(t, content, releaseVersion, "stperic/zzrouter")
}

func signedUpdateChecksumsFrom(t *testing.T, content []byte, releaseVersion, publisher string) ([]byte, root.TrustedMaterial) {
	t.Helper()
	authority, err := ca.NewVirtualSigstore()
	require.NoError(t, err)
	entity, err := authority.Sign("https://github.com/"+publisher+"/.github/workflows/release.yaml@refs/tags/v"+releaseVersion, "https://token.actions.githubusercontent.com", content)
	require.NoError(t, err)
	verification, err := entity.VerificationContent()
	require.NoError(t, err)
	signature, err := entity.SignatureContent()
	require.NoError(t, err)
	b := &bundleproto.Bundle{
		MediaType:            "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: &bundleproto.VerificationMaterial{Content: &bundleproto.VerificationMaterial_Certificate{Certificate: &commonproto.X509Certificate{RawBytes: verification.Certificate().Raw}}},
		Content:              &bundleproto.Bundle_MessageSignature{MessageSignature: &commonproto.MessageSignature{MessageDigest: &commonproto.HashOutput{Algorithm: commonproto.HashAlgorithm_SHA2_256, Digest: signature.MessageSignatureContent().Digest()}, Signature: signature.Signature()}},
	}
	logs, err := entity.TlogEntries()
	require.NoError(t, err)
	for _, log := range logs {
		entry := log.TransparencyLogEntry()
		entry.KindVersion = &rekorproto.KindVersion{Kind: "hashedrekord", Version: "0.0.1"}
		proof, err := authority.GetInclusionProof(entry.CanonicalizedBody)
		require.NoError(t, err)
		rootHash, err := hex.DecodeString(*proof.RootHash)
		require.NoError(t, err)
		entry.LogIndex = *proof.LogIndex
		entry.InclusionProof = &rekorproto.InclusionProof{LogIndex: *proof.LogIndex, RootHash: rootHash, TreeSize: *proof.TreeSize, Checkpoint: &rekorproto.Checkpoint{Envelope: *proof.Checkpoint}}
		for _, hash := range proof.Hashes {
			decoded, err := hex.DecodeString(hash)
			require.NoError(t, err)
			entry.InclusionProof.Hashes = append(entry.InclusionProof.Hashes, decoded)
		}
		promise, err := authority.RekorSignPayload(tlog.RekorPayload{Body: base64.StdEncoding.EncodeToString(entry.CanonicalizedBody), IntegratedTime: entry.IntegratedTime, LogIndex: entry.LogIndex, LogID: hex.EncodeToString(entry.LogId.KeyId)})
		require.NoError(t, err)
		entry.InclusionPromise = &rekorproto.InclusionPromise{SignedEntryTimestamp: promise}
		b.VerificationMaterial.TlogEntries = append(b.VerificationMaterial.TlogEntries, entry)
	}
	timestamps, err := entity.Timestamps()
	require.NoError(t, err)
	b.VerificationMaterial.TimestampVerificationData = &bundleproto.TimestampVerificationData{}
	for _, stamp := range timestamps {
		b.VerificationMaterial.TimestampVerificationData.Rfc3161Timestamps = append(b.VerificationMaterial.TimestampVerificationData.Rfc3161Timestamps, &commonproto.RFC3161SignedTimestamp{SignedTimestamp: stamp})
	}
	encoded, err := protojson.Marshal(b)
	require.NoError(t, err)
	return encoded, authority
}

func TestVerifierRequiresAuthenticatedBundle(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*Verifier, *bundleproto.Bundle, []byte) []byte
		version string
		pass    bool
		reason  string
	}{
		{name: "valid", version: "1.2.3", pass: true},
		{name: "producer SET without TSA", version: "1.2.3", pass: true, change: func(_ *Verifier, b *bundleproto.Bundle, c []byte) []byte {
			b.VerificationMaterial.TimestampVerificationData = nil
			return c
		}},
		{name: "legacy bundle", version: "1.2.3", reason: "requires Sigstore bundle v0.3", change: func(_ *Verifier, b *bundleproto.Bundle, c []byte) []byte {
			b.MediaType = "application/vnd.dev.sigstore.bundle+json;version=0.1"
			for _, entry := range b.VerificationMaterial.TlogEntries {
				entry.InclusionProof = nil
			}
			cert := b.VerificationMaterial.GetCertificate()
			b.VerificationMaterial.Content = &bundleproto.VerificationMaterial_X509CertificateChain{X509CertificateChain: &commonproto.X509CertificateChain{Certificates: []*commonproto.X509Certificate{cert}}}
			return c
		}},
		{name: "wrong version", version: "1.2.4"},
		{name: "different publisher", version: "1.2.3", change: func(v *Verifier, _ *bundleproto.Bundle, c []byte) []byte {
			v.Workflow = "https://github.com/attacker/router/.github/workflows/release.yaml"
			return c
		}},
		{name: "wrong issuer", version: "1.2.3", change: func(v *Verifier, _ *bundleproto.Bundle, c []byte) []byte {
			v.Issuer = "https://attacker.invalid"
			return c
		}},
		{name: "missing signing time", version: "1.2.3", change: func(_ *Verifier, b *bundleproto.Bundle, c []byte) []byte {
			b.VerificationMaterial.TimestampVerificationData = nil
			for _, entry := range b.VerificationMaterial.TlogEntries {
				entry.InclusionPromise = nil
			}
			return c
		}},
		{name: "untrusted chain", version: "1.2.3", change: func(v *Verifier, _ *bundleproto.Bundle, c []byte) []byte { v.TrustedMaterial = nil; return c }},
		{name: "missing transparency", version: "1.2.3", change: func(_ *Verifier, b *bundleproto.Bundle, c []byte) []byte {
			b.VerificationMaterial.TlogEntries = nil
			return c
		}},
		{name: "tampered inclusion proof", version: "1.2.3", change: func(_ *Verifier, b *bundleproto.Bundle, c []byte) []byte {
			b.VerificationMaterial.TlogEntries[0].InclusionProof.RootHash[0] ^= 1
			return c
		}},
		{name: "tampered signing time", version: "1.2.3", change: func(_ *Verifier, b *bundleproto.Bundle, c []byte) []byte {
			b.VerificationMaterial.TimestampVerificationData = nil
			b.VerificationMaterial.TlogEntries[0].InclusionPromise.SignedEntryTimestamp[0] ^= 1
			return c
		}},
		{name: "tampered signature", version: "1.2.3", change: func(_ *Verifier, b *bundleproto.Bundle, c []byte) []byte {
			b.GetMessageSignature().Signature[0] ^= 1
			return c
		}},
		{name: "tampered checksums", version: "1.2.3", change: func(_ *Verifier, _ *bundleproto.Bundle, c []byte) []byte { return append(c, 'x') }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := []byte("abc123  file.tar.gz\n")
			encoded, material := signedUpdateChecksums(t, content, "1.2.3")
			v := &Verifier{Workflow: "https://github.com/stperic/zzrouter/.github/workflows/release.yaml", Issuer: "https://token.actions.githubusercontent.com"}
			v.TrustedMaterial = material
			var b bundleproto.Bundle
			require.NoError(t, protojson.Unmarshal(encoded, &b))
			if tc.change != nil {
				content = tc.change(v, &b, content)
			}
			encoded, err := protojson.Marshal(&b)
			require.NoError(t, err)
			dir := t.TempDir()
			checksums := filepath.Join(dir, "checksums.txt")
			bundle := filepath.Join(dir, "checksums.txt.sigstore.json")
			require.NoError(t, os.WriteFile(checksums, content, 0600))
			require.NoError(t, os.WriteFile(bundle, encoded, 0600))
			err = v.VerifySignature(content, bundle, tc.version)
			if tc.pass {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				if tc.reason != "" {
					require.ErrorContains(t, err, tc.reason)
				}
			}
		})
	}
}
