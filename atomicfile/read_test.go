package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadFileSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot")
	_, err := ReadFile(path)
	require.ErrorIs(t, err, os.ErrNotExist)
	var pathError *os.PathError
	require.True(t, errors.As(err, &pathError))
	assert.Equal(t, path, pathError.Path)
	require.NoError(t, WriteFile(path, []byte("complete"), 0400))
	data, err := ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "complete", string(data))
}

func TestReadFileDuringReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot")
	first, second := strings.Repeat("a", 8192), strings.Repeat("b", 8192)
	require.NoError(t, WriteFile(path, []byte(first), 0600))
	stop := make(chan struct{})
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		for {
			data, err := ReadFile(path)
			if err != nil {
				done <- err
				return
			}
			if string(data) != first && string(data) != second {
				done <- errors.New("reader observed an incomplete snapshot")
				return
			}
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
		}
	}()
	<-started
	for i := range 32 {
		data := first
		if i%2 == 0 {
			data = second
		}
		assert.NoError(t, WriteFile(path, []byte(data), 0600))
	}
	close(stop)
	require.NoError(t, <-done)
}
