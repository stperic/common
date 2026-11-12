package install

import (
	"os"

	"github.com/stperic/common/atomicfile"
)

// Lock excludes another installer until the returned file is closed.
// It retains the installer API over the shared exclusive-file primitive.
func Lock(path string) (*os.File, error) { return atomicfile.Lock(path) }
