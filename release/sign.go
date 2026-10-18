package release

import (
	"context"
	"errors"
	"io"
	"os/exec"
)

// SignChecksums uses the caller's pinned cosign installation and OIDC identity.
// It verifies the new bundle against the exact workflow identity before returning.
// Run it in the product's release job so that job remains the certificate subject.
func SignChecksums(ctx context.Context, path, identity, issuer string, out io.Writer) error {
	if path == "" || identity == "" || issuer == "" {
		return errors.New("checksum path, certificate identity and issuer are required")
	}
	for _, args := range [][]string{
		{"sign-blob", "--yes", "--new-bundle-format", "--bundle", path + ".sigstore.json", "--output-signature", path + ".sig", "--output-certificate", path + ".pem", path},
		{"verify-blob", "--new-bundle-format", "--bundle", path + ".sigstore.json", "--certificate-identity", identity, "--certificate-oidc-issuer", issuer, path},
	} {
		cmd := exec.CommandContext(ctx, "cosign", args...)
		cmd.Stdout = out
		cmd.Stderr = out
		if err := cmd.Run(); err != nil {
			return err
		}
	}
	return nil
}
