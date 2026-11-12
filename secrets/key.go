package secrets

import (
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"
)

// LoadKeyFile reads a separately provisioned raw or base64-encoded 32-byte key.
// The file must be private to its owner (plus system administrators on Windows).
func LoadKeyFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open credential encryption key: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect credential encryption key: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("encryption key must be a regular file: %w", ErrInvalid)
	}
	if err = checkKeyPermissions(f); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, 65))
	if err != nil {
		return nil, fmt.Errorf("read credential encryption key: %w", err)
	}
	if len(data) == 32 {
		return data, nil
	}
	defer clear(data)
	if len(data) > 64 {
		return nil, fmt.Errorf("encryption key size: %w", ErrInvalid)
	}
	key, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) != 32 {
		clear(key)
		return nil, fmt.Errorf("encryption key must be 32 bytes or its base64 encoding: %w", ErrInvalid)
	}
	return key, nil
}
