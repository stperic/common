package artifact

import "testing"

func TestCanonicalReleaseVersions(t *testing.T) {
	for _, value := range []string{"0.1.0", "1.2.3-rc.1", "1.2.3+build.1", "1.2.3-rc.1+build.1"} {
		if err := ValidateVersion(value); err != nil {
			t.Fatalf("%s: %v", value, err)
		}
	}
	for _, value := range []string{"", "v1.2.3", "01.2.3", "1.2", "1.2.3-alpha..1", "1.2.3-01", "../escape", "1.2.3;exit"} {
		if err := ValidateVersion(value); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
}
