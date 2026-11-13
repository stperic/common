package install

import (
	"fmt"
	"os"

	"github.com/stperic/common/atomicfile"
)

// Lock excludes another installer until the returned file is closed.
// It retains the installer API over the shared exclusive-file primitive.
func Lock(path string) (*os.File, error) {
	f, err := atomicfile.Lock(path)
	if err != nil {
		return nil, fmt.Errorf("lock installation: %w", err)
	}
	return f, nil
}
