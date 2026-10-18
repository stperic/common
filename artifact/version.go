package artifact

import (
	"fmt"

	"github.com/blang/semver"
)

// ValidateVersion requires a canonical full semantic version without a v prefix.
func ValidateVersion(value string) error {
	parsed, err := semver.Parse(value)
	if err != nil || parsed.String() != value {
		return fmt.Errorf("invalid release version %q", value)
	}
	return nil
}
