package secrets

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stperic/common/atomicfile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	return key
}

func testStore(t *testing.T) (*Store, string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "credentials.enc")
	key := testKey(t)
	s, err := Open(path, key)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s, path, key
}

func TestStoreRestartOwnershipAndRedaction(t *testing.T) {
	t.Parallel()
	s, path, key := testStore(t)
	before, err := s.Snapshot("provider/openai")
	require.NoError(t, err)
	require.Equal(t, External, before.Mode)
	for _, v := range []any{before.Metadata(), before} {
		data, err := json.Marshal(v)
		require.NoError(t, err)
		require.NotContains(t, string(data), `"updated_at"`, "an external credential with no local record has no update time")
	}
	values := map[string]string{"api_key": "test-provider-secret-value", "endpoint": "https://example.invalid"}
	meta, err := s.Replace(t.Context(), "provider/openai", 0, values)
	require.NoError(t, err)
	require.EqualValues(t, 1, meta.Revision)
	values["api_key"] = "caller-mutated-input"
	record, err := s.Snapshot("provider/openai")
	require.NoError(t, err)
	require.Equal(t, "test-provider-secret-value", record.Values["api_key"])
	record.Values["api_key"] = "caller-mutated-output"
	record, err = s.Snapshot("provider/openai")
	require.NoError(t, err)
	require.Equal(t, "test-provider-secret-value", record.Values["api_key"])
	for _, v := range []any{meta, record} {
		data, err := json.Marshal(v)
		require.NoError(t, err)
		assert.NotContains(t, string(data), "test-provider-secret-value")
		assert.Contains(t, string(data), `"updated_at"`)
		assert.NotContains(t, string(data), "0001-01-01")
	}
	assert.NotContains(t, fmt.Sprintf("%+v %#v", record, record), "test-provider-secret-value")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.NotContains(t, string(data), "test-provider-secret-value")
	assert.NotContains(t, string(data), "provider/openai")
	require.NoError(t, s.Close())
	s, err = Open(path, key)
	require.NoError(t, err)
	defer s.Close()
	record, err = s.Snapshot("provider/openai")
	require.NoError(t, err)
	require.Equal(t, "test-provider-secret-value", record.Values["api_key"])
	removed, err := s.Remove(t.Context(), "provider/openai", record.Revision)
	require.NoError(t, err)
	require.Equal(t, Disabled, removed.Mode)
	record, err = s.Snapshot("provider/openai")
	require.NoError(t, err)
	require.Empty(t, record.Values)
	require.Equal(t, Disabled, record.Mode)
	_, err = s.Replace(t.Context(), "provider/openai", 1, values)
	require.ErrorIs(t, err, ErrConflict)
	external, err := s.UseExternal(t.Context(), "provider/openai", removed.Revision)
	require.NoError(t, err)
	require.Equal(t, External, external.Mode)
	require.Greater(t, external.Revision, removed.Revision)
}

func TestStoreRejectsWrongKeyAndTampering(t *testing.T) {
	t.Parallel()
	s, path, key := testStore(t)
	_, err := s.Replace(t.Context(), "registry", 0, map[string]string{"token": "do-not-log-this"})
	require.NoError(t, err)
	require.NoError(t, s.Close())
	_, err = Open(path, testKey(t))
	require.ErrorIs(t, err, ErrDecrypt)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	data[len(data)-1] ^= 0x01
	require.NoError(t, os.WriteFile(path, data, 0o600))
	_, err = Open(path, key)
	require.ErrorIs(t, err, ErrDecrypt)
	assert.NotContains(t, err.Error(), "do-not-log-this")
}

// Product adapters use independent namespaces and field schemas. Removing one
// integration must not reset another record's revision or external ownership.
func TestStoreIndependentConsumerRecords(t *testing.T) {
	t.Parallel()
	s, path, key := testStore(t)
	_, err := s.Replace(t.Context(), "router/provider", 0, map[string]string{"api_key": "synthetic-router-key", "endpoint": "https://models.example.invalid"})
	require.NoError(t, err)
	_, err = s.Replace(t.Context(), "trace/forge", 0, map[string]string{"token": "synthetic-forge-token", "project": "sample-project"})
	require.NoError(t, err)
	_, err = s.Remove(t.Context(), "router/provider", 1)
	require.NoError(t, err)
	require.NoError(t, s.Close())
	s, err = Open(path, key)
	require.NoError(t, err)
	defer s.Close()
	router, err := s.Snapshot("router/provider")
	require.NoError(t, err)
	require.Equal(t, Disabled, router.Mode)
	require.EqualValues(t, 2, router.Revision)
	require.Empty(t, router.Values)
	trace, err := s.Snapshot("trace/forge")
	require.NoError(t, err)
	require.Equal(t, Managed, trace.Mode)
	require.EqualValues(t, 1, trace.Revision)
	require.Equal(t, "synthetic-forge-token", trace.Values["token"])
}

func TestStoreRevisionConflictUnderConcurrentWrites(t *testing.T) {
	t.Parallel()
	s, _, _ := testStore(t)
	start := make(chan struct{})
	results := make(chan error, 12)
	var wg sync.WaitGroup
	for i := 0; i < cap(results); i++ {
		wg.Go(func() {
			<-start
			_, err := s.Replace(t.Context(), "shared", 0, map[string]string{"token": "candidate"})
			results <- err
		})
	}
	close(start)
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else {
			require.ErrorIs(t, err, ErrConflict)
		}
	}
	require.Equal(t, 1, winners)
}

func TestStorePersistenceOutcomeAndCancellation(t *testing.T) {
	t.Parallel()
	s, path, key := testStore(t)
	_, err := s.Replace(t.Context(), "cloud", 0, map[string]string{"token": "original"})
	require.NoError(t, err)
	s.write = func(string, []byte, os.FileMode) error { return os.ErrPermission }
	_, err = s.Replace(t.Context(), "cloud", 1, map[string]string{"token": "refused"})
	require.ErrorIs(t, err, os.ErrPermission)
	record, err := s.Snapshot("cloud")
	require.NoError(t, err)
	require.Equal(t, "original", record.Values["token"])
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s.write = func(string, []byte, os.FileMode) error { t.Fatal("canceled operation wrote state"); return nil }
	_, err = s.Remove(ctx, "cloud", 1)
	require.ErrorIs(t, err, context.Canceled)
	s.write = func(path string, data []byte, mode os.FileMode) error {
		if err := atomicfile.WriteFile(path, data, mode); err != nil {
			return err
		}
		return atomicfile.ErrPostRenameDurability
	}
	meta, err := s.Replace(t.Context(), "cloud", 1, map[string]string{"token": "committed"})
	require.ErrorIs(t, err, atomicfile.ErrPostRenameDurability)
	require.EqualValues(t, 2, meta.Revision)
	record, err = s.Snapshot("cloud")
	require.NoError(t, err)
	require.Equal(t, "committed", record.Values["token"])
	require.NoError(t, s.Close())
	s, err = Open(path, key)
	require.NoError(t, err)
	defer s.Close()
	record, err = s.Snapshot("cloud")
	require.NoError(t, err)
	require.EqualValues(t, 2, record.Revision)
	require.Equal(t, "committed", record.Values["token"])
}

func TestStoreExclusiveOwnerRotationAndClose(t *testing.T) {
	t.Parallel()
	s, path, oldKey := testStore(t)
	_, err := Open(path, oldKey)
	require.ErrorIs(t, err, atomicfile.ErrLocked)
	_, err = s.Replace(t.Context(), "trace/forge", 0, map[string]string{"access_token": "trace-shaped-secret"})
	require.NoError(t, err)
	require.ErrorIs(t, s.RotateKey(t.Context(), oldKey), ErrInvalid)
	newKey := testKey(t)
	require.NoError(t, s.RotateKey(t.Context(), newKey))
	record, err := s.Snapshot("trace/forge")
	require.NoError(t, err)
	require.EqualValues(t, 1, record.Revision)
	require.NoError(t, s.Close())
	_, err = s.Snapshot("trace/forge")
	require.ErrorIs(t, err, ErrClosed)
	_, err = s.Remove(t.Context(), "trace/forge", 1)
	require.ErrorIs(t, err, ErrClosed)
	_, err = Open(path, oldKey)
	require.ErrorIs(t, err, ErrDecrypt)
	s, err = Open(path, newKey)
	require.NoError(t, err)
	defer s.Close()
	record, err = s.Snapshot("trace/forge")
	require.NoError(t, err)
	require.Equal(t, "trace-shaped-secret", record.Values["access_token"])
}

func TestStoreRefusesOversizedAndInvalidInputs(t *testing.T) {
	t.Parallel()
	s, _, _ := testStore(t)
	for _, id := range []string{"", " with-space", "bad\nname", strings.Repeat("a", maxNameBytes+1)} {
		_, err := s.Replace(t.Context(), id, 0, nil)
		require.ErrorIs(t, err, ErrInvalid)
	}
	_, err := s.Replace(t.Context(), "cloud", 0, map[string]string{"token": strings.Repeat("secret", maxValueBytes)})
	require.ErrorIs(t, err, ErrInvalid)
	assert.NotContains(t, err.Error(), "secret")
	_, err = s.Replace(t.Context(), "cloud", 0, map[string]string{"bad\x00field": "value"})
	require.ErrorIs(t, err, ErrInvalid)
	record, err := s.Snapshot("cloud")
	require.NoError(t, err)
	require.Equal(t, External, record.Mode)
}

func TestLoadKeyFile(t *testing.T) {
	t.Parallel()
	key := testKey(t)
	for _, encoded := range []bool{false, true} {
		t.Run(fmt.Sprint(encoded), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "master.key")
			data := key
			if encoded {
				data = []byte(base64.StdEncoding.EncodeToString(key) + "\n")
			}
			require.NoError(t, os.WriteFile(path, data, 0o600))
			got, err := LoadKeyFile(path)
			require.NoError(t, err)
			require.True(t, bytes.Equal(key, got))
			if runtime.GOOS != "windows" {
				require.NoError(t, os.Chmod(path, 0o644))
				_, err = LoadKeyFile(path)
				require.ErrorIs(t, err, ErrInvalid)
			}
		})
	}
	path := filepath.Join(t.TempDir(), "invalid.key")
	require.NoError(t, os.WriteFile(path, []byte("invalid-secret-material"), 0o600))
	_, err := LoadKeyFile(path)
	require.ErrorIs(t, err, ErrInvalid)
	require.NotContains(t, err.Error(), "invalid-secret-material")
	_, err = LoadKeyFile(path + "-absent")
	require.True(t, errors.Is(err, os.ErrNotExist))
}
