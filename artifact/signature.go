// Package artifact verifies and stages release artifacts.
package artifact

import (
	"bytes"

	_ "embed"
	"fmt"
	"io"
	"os"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// The public trust material was authenticated through Sigstore TUF before embedding.
//
//go:embed sigstore_trusted_root.json
var sigstoreTrustedRoot string

// Verifier authenticates release checksums before accepting their archive digest.
type Verifier struct {
	Workflow        string
	Issuer          string
	TrustedMaterial root.TrustedMaterial
}

// MaxMetadataSize bounds checksum lists and signature bundles.
const MaxMetadataSize = 1024 * 1024

// VerifySignature authenticates these exact checksum bytes for the exact release tag.
func (v *Verifier) VerifySignature(content []byte, bundlePath, releaseVersion string) error {
	if v.Workflow == "" || v.Issuer == "" {
		return fmt.Errorf("release publisher workflow and issuer are required")
	}
	if bundlePath == "" {
		return fmt.Errorf("release requires checksums.txt.sigstore.json; detached signatures are not sufficient")
	}
	if err := ValidateVersion(releaseVersion); err != nil {
		return err
	}
	encoded, err := ReadMetadata(bundlePath)
	if err != nil {
		return fmt.Errorf("read signature bundle: %w", err)
	}
	entity := new(bundle.Bundle)
	if err := entity.UnmarshalJSON(encoded); err != nil {
		return fmt.Errorf("decode signature bundle: %w", err)
	}
	if bundleVersion, err := entity.Version(); err != nil || bundleVersion != "v0.3" {
		return fmt.Errorf("release requires Sigstore bundle v0.3")
	}
	material := v.TrustedMaterial
	if material == nil {
		material, err = root.NewTrustedRootFromJSON([]byte(sigstoreTrustedRoot))
		if err != nil {
			return fmt.Errorf("load built-in Sigstore trust: %w", err)
		}
	}
	verifier, err := verify.NewVerifier(material, verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1))
	if err != nil {
		return fmt.Errorf("initialize Sigstore verification: %w", err)
	}
	identity, err := verify.NewShortCertificateIdentity(v.Issuer, "", v.Workflow+"@refs/tags/v"+releaseVersion, "")
	if err != nil {
		return fmt.Errorf("initialize release identity: %w", err)
	}
	if _, err = verifier.Verify(entity, verify.NewPolicy(verify.WithArtifact(bytes.NewReader(content)), verify.WithCertificateIdentity(identity))); err != nil {
		return fmt.Errorf("authenticate release checksums: %w", err)
	}
	return nil
}

// ReadMetadata reads a bounded nonempty verification file.
func ReadMetadata(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, MaxMetadataSize+1))
	if err != nil {
		return nil, err
	}
	if len(content) == 0 || int64(len(content)) > MaxMetadataSize {
		return nil, fmt.Errorf("verification metadata must contain 1 to %d bytes", MaxMetadataSize)
	}
	return content, nil
}
