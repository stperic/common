// Package secrets stores versioned credentials without choosing consumer policy.
package secrets

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/stperic/common/atomicfile"
)

// Mode names who supplies a record's effective credentials.
type Mode string

const (
	// External leaves resolution to the consumer's external source.
	External Mode = "external"
	// Managed supplies the stored values.
	Managed Mode = "managed"
	// Disabled deliberately suppresses all external fallback.
	Disabled Mode = "disabled"

	maxRecords    = 1024
	maxFields     = 32
	maxNameBytes  = 128
	maxValueBytes = 16 << 10
	maxStateBytes = 8 << 20
	maxKeyWrites  = (1 << 32) - 1
	fileVersion   = 1
	fileHeader    = "zzsecrets\x01"
)

var (
	// ErrConflict means the caller's revision no longer matches.
	ErrConflict = errors.New("credential revision conflict")
	// ErrClosed means the store no longer owns its file.
	ErrClosed = errors.New("credential store is closed")
	// ErrInvalid rejects malformed or oversized input without echoing its values.
	ErrInvalid = errors.New("invalid credential record")
	// ErrDecrypt means the key or encrypted content could not be authenticated.
	ErrDecrypt = errors.New("credential store authentication failed")
)

// Record is an isolated in-memory snapshot. Values must never be logged or returned by an API.
type Record struct {
	Mode      Mode              `json:"mode"`
	Revision  uint64            `json:"revision"`
	UpdatedAt time.Time         `json:"updated_at"`
	Values    map[string]string `json:"values,omitempty"`
}

// Metadata is the safe projection of a record, without credential values.
type Metadata struct {
	Mode      Mode      `json:"mode"`
	Revision  uint64    `json:"revision"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
	Fields    []string  `json:"fields"`
}

// Metadata returns stable field names and lifecycle information only.
func (r Record) Metadata() Metadata {
	fields := make([]string, 0, len(r.Values))
	for field := range r.Values {
		fields = append(fields, field)
	}
	slices.Sort(fields)
	return Metadata{Mode: r.Mode, Revision: r.Revision, UpdatedAt: r.UpdatedAt, Fields: fields}
}

// MarshalJSON exposes only safe metadata. Persistence uses its private record type.
func (r Record) MarshalJSON() ([]byte, error) { return json.Marshal(r.Metadata()) }

// String keeps credentials out of ordinary diagnostic formatting.
func (r Record) String() string {
	data, _ := r.MarshalJSON()
	return string(data)
}

// GoString keeps credentials out of Go-syntax diagnostic formatting.
func (r Record) GoString() string { return r.String() }

type storedRecord Record

type state struct {
	Version int                     `json:"version"`
	Writes  uint64                  `json:"writes"`
	Records map[string]storedRecord `json:"records"`
}

// Store exclusively owns one encrypted file until Close.
// The caller owns the parent directory and provisions its encryption key separately.
type Store struct {
	mu      sync.RWMutex
	path    string
	aead    cipher.AEAD
	keyHash [32]byte
	state   state
	lock    *os.File
	write   func(string, []byte, os.FileMode) error
}

// Open authenticates an existing store or prepares an empty one using a 32-byte key.
// It never creates or persists an encryption key.
func Open(path string, key []byte) (*Store, error) {
	aead, err := encryption(key)
	if err != nil {
		return nil, err
	}
	if path == "" {
		return nil, fmt.Errorf("store path: %w", ErrInvalid)
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create credential directory: %w", err)
	}
	lock, err := atomicfile.Lock(path + ".lock")
	if err != nil {
		return nil, fmt.Errorf("lock credential store: %w", err)
	}
	s := &Store{path: path, aead: aead, keyHash: sha256.Sum256(key), lock: lock, write: atomicfile.WriteFile,
		state: state{Version: fileVersion, Records: map[string]storedRecord{}}}
	if err = s.load(); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return s, nil
}

func encryption(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("encryption key must contain 32 bytes: %w", ErrInvalid)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create credential cipher: %w", err)
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (s *Store) load() error {
	f, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open credential store: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("inspect credential store: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("credential store must be a regular file: %w", ErrInvalid)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxStateBytes+int64(s.aead.Overhead())+int64(len(fileHeader))+1))
	if err != nil {
		return fmt.Errorf("read credential store: %w", err)
	}
	s.state, err = s.decode(data)
	return err
}

// ValidateState authenticates a persisted record set without creating files or
// acquiring a live store's ownership. The caller retains key custody.
func ValidateState(data, key []byte) error {
	aead, err := encryption(key)
	if err != nil {
		return err
	}
	_, err = (&Store{aead: aead}).decode(data)
	return err
}

func (s *Store) decode(data []byte) (state, error) {
	if len(data) > maxStateBytes+s.aead.Overhead()+len(fileHeader) || !strings.HasPrefix(string(data), fileHeader) {
		return state{}, ErrDecrypt
	}
	plain, err := s.aead.Open(nil, nil, data[len(fileHeader):], []byte(fileHeader))
	if err != nil {
		return state{}, ErrDecrypt
	}
	defer clear(plain)
	var decoded state
	if err = json.Unmarshal(plain, &decoded); err != nil {
		return state{}, ErrDecrypt
	}
	if decoded.Version != fileVersion || decoded.Records == nil || len(decoded.Records) > maxRecords || decoded.Writes > maxKeyWrites {
		return state{}, ErrDecrypt
	}
	for id, r := range decoded.Records {
		if !validName(id) || r.Revision == 0 || r.UpdatedAt.IsZero() || validate(r.Mode, r.Values) != nil {
			return state{}, ErrDecrypt
		}
	}
	return decoded, nil
}

// Snapshot returns a defensive copy, or External revision zero for an absent ID.
func (s *Store) Snapshot(id string) (Record, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.lock == nil {
		return Record{}, ErrClosed
	}
	if !validName(id) {
		return Record{}, ErrInvalid
	}
	r, ok := s.state.Records[id]
	if !ok {
		return Record{Mode: External}, nil
	}
	r.Values = maps.Clone(r.Values)
	return Record(r), nil
}

// Replace atomically replaces a complete record after checking its revision.
func (s *Store) Replace(ctx context.Context, id string, expected uint64, values map[string]string) (Metadata, error) {
	return s.change(ctx, id, expected, Managed, values)
}

// Remove erases managed values and persists a tombstone that suppresses fallback.
func (s *Store) Remove(ctx context.Context, id string, expected uint64) (Metadata, error) {
	return s.change(ctx, id, expected, Disabled, nil)
}

// UseExternal explicitly returns a record to consumer-owned external resolution.
func (s *Store) UseExternal(ctx context.Context, id string, expected uint64) (Metadata, error) {
	return s.change(ctx, id, expected, External, nil)
}

func (s *Store) change(ctx context.Context, id string, expected uint64, mode Mode, values map[string]string) (Metadata, error) {
	if err := ctx.Err(); err != nil {
		return Metadata{}, err
	}
	if !validName(id) {
		return Metadata{}, ErrInvalid
	}
	values = maps.Clone(values)
	if err := validate(mode, values); err != nil {
		return Metadata{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return Metadata{}, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return Metadata{}, err
	}
	old, exists := s.state.Records[id]
	if old.Revision != expected {
		return Metadata{}, ErrConflict
	}
	if old.Revision == math.MaxUint64 || (!exists && len(s.state.Records) >= maxRecords) {
		return Metadata{}, ErrInvalid
	}
	next := s.state
	next.Records = maps.Clone(s.state.Records)
	record := Record{Mode: mode, Revision: old.Revision + 1, UpdatedAt: time.Now().UTC(), Values: values}
	next.Records[id] = storedRecord(record)
	err := s.persist(next, s.aead)
	if err != nil && !errors.Is(err, atomicfile.ErrPostRenameDurability) {
		return Metadata{}, err
	}
	return record.Metadata(), err
}

func validate(mode Mode, values map[string]string) error {
	if mode != Managed && mode != External && mode != Disabled {
		return ErrInvalid
	}
	if mode != Managed && len(values) != 0 {
		return ErrInvalid
	}
	if len(values) > maxFields {
		return ErrInvalid
	}
	for name, value := range values {
		if !validName(name) || len(value) > maxValueBytes || !utf8.ValidString(value) {
			return ErrInvalid
		}
	}
	return nil
}

func validName(name string) bool {
	return name != "" && len(name) <= maxNameBytes && utf8.ValidString(name) && strings.TrimSpace(name) == name && strings.IndexFunc(name, unicode.IsControl) < 0
}

func (s *Store) persist(next state, aead cipher.AEAD) error {
	if next.Writes >= maxKeyWrites {
		return fmt.Errorf("rotate credential encryption key before further writes: %w", ErrInvalid)
	}
	next.Writes++
	plain, err := json.Marshal(next)
	if err != nil {
		return fmt.Errorf("encode credential store: %w", ErrInvalid)
	}
	defer clear(plain)
	if len(plain) > maxStateBytes {
		return fmt.Errorf("credential store size limit: %w", ErrInvalid)
	}
	data := aead.Seal([]byte(fileHeader), nil, plain, []byte(fileHeader))
	err = s.write(s.path, data, 0o600)
	if err == nil || errors.Is(err, atomicfile.ErrPostRenameDurability) {
		s.state = next
		s.aead = aead
	}
	if err != nil {
		return fmt.Errorf("persist credential store: %w", err)
	}
	return nil
}

// RotateKey reencrypts the current records under an externally provisioned key.
// Keep the replacement key recoverable before calling; switching its external
// source and this file is not a transaction. Record revisions remain unchanged.
func (s *Store) RotateKey(ctx context.Context, key []byte) error {
	aead, err := encryption(key)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return ErrClosed
	}
	keyHash := sha256.Sum256(key)
	if keyHash == s.keyHash {
		return fmt.Errorf("replacement encryption key must differ: %w", ErrInvalid)
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	next := s.state
	next.Writes = 0
	err = s.persist(next, aead)
	if err == nil || errors.Is(err, atomicfile.ErrPostRenameDurability) {
		s.keyHash = keyHash
	}
	return err
}

// Close releases exclusive ownership. Reads and writes after Close fail closed.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return nil
	}
	err := s.lock.Close()
	s.lock = nil
	s.state = state{}
	s.aead = nil
	s.keyHash = [32]byte{}
	return err
}
