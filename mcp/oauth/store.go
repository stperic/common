// Package oauth supplies MCP authorization mechanisms with consumer-owned identity and permission policy.
package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	oauth2 "github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/models"

	"github.com/stperic/common/atomicfile"
)

const (
	accessTTL           = 15 * time.Minute
	grantTTL            = 30 * 24 * time.Hour
	browserTTL          = 12 * time.Hour
	requestTTL          = 10 * time.Minute
	maxEntries          = 1024
	maxStateBytes       = 64 << 20
	maxGrants           = 64
	maxRefreshRotations = 4096
)

type client struct {
	ID         string    `json:"client_id"`
	Name       string    `json:"client_name"`
	Redirects  []string  `json:"redirect_uris"`
	AuthMethod string    `json:"token_endpoint_auth_method"`
	ExpiresAt  time.Time `json:"expires_at"`
}

func (c *client) GetID() string     { return c.ID }
func (*client) GetSecret() string   { return "" }
func (c *client) GetDomain() string { return c.ID }
func (*client) IsPublic() bool      { return true }
func (*client) GetUserID() string   { return "" }

type grant[B comparable] struct {
	ID        string    `json:"id"`
	ClientID  string    `json:"client_id"`
	Resource  string    `json:"resource"`
	Scope     string    `json:"scope"`
	Identity  B         `json:"identity"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}
type browserSession[B comparable] struct {
	Identity  B         `json:"identity"`
	ExpiresAt time.Time `json:"expires_at"`
}
type state[B comparable] struct {
	Clients     map[string]*client             `json:"clients"`
	Grants      map[string]*grant[B]           `json:"grants"`
	Tokens      map[string]*models.Token       `json:"tokens"`
	UsedRefresh map[string]map[string]struct{} `json:"used_refresh"`
	Sessions    map[string]browserSession[B]   `json:"sessions"`
}

// store is accessed only while Server.mu is held, including full exchanges.
type store[B comparable] struct {
	state     state[B]
	path      string
	committed []byte
}

func newStore[B comparable](path string) (*store[B], error) {
	s := &store[B]{path: path, state: state[B]{Clients: map[string]*client{}, Grants: map[string]*grant[B]{}, Tokens: map[string]*models.Token{}, UsedRefresh: map[string]map[string]struct{}{}, Sessions: map[string]browserSession[B]{}}}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		s.committed, _ = json.Marshal(s.state)
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open OAuth state: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read OAuth state: %w", err)
	}
	if len(data) > maxStateBytes {
		return nil, fmt.Errorf("OAuth state exceeds size limit")
	}
	if err = json.Unmarshal(data, &s.state); err != nil {
		return nil, fmt.Errorf("decode OAuth state: %w", err)
	}
	if s.state.Clients == nil || s.state.Grants == nil || s.state.Tokens == nil || s.state.UsedRefresh == nil || s.state.Sessions == nil {
		return nil, fmt.Errorf("incomplete OAuth state")
	}
	s.committed = append([]byte(nil), data...)
	s.prune()
	return s, nil
}
func (s *store[B]) save() (saveErr error) {
	defer func() {
		if saveErr != nil && !errors.Is(saveErr, atomicfile.ErrPostRenameDurability) {
			var restored state[B]
			_ = json.Unmarshal(s.committed, &restored)
			s.state = restored
		}
	}()
	s.prune()
	data, err := json.Marshal(s.state)
	if err != nil {
		return fmt.Errorf("encode OAuth state: %w", err)
	}
	if len(data) > maxStateBytes {
		return fmt.Errorf("OAuth state exceeds size limit")
	}
	if err = os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return fmt.Errorf("create OAuth state directory: %w", err)
	}
	if err = atomicfile.WriteFile(s.path, data, 0600); err != nil {
		if errors.Is(err, atomicfile.ErrPostRenameDurability) {
			s.committed = append([]byte(nil), data...)
		}
		return fmt.Errorf("persist OAuth state: %w", err)
	}
	s.committed = append([]byte(nil), data...)
	return nil
}
func (s *store[B]) prune() {
	now := time.Now().UTC()
	for id, g := range s.state.Grants {
		if g == nil || !now.Before(g.ExpiresAt) {
			delete(s.state.Grants, id)
		}
	}
	for k, t := range s.state.Tokens {
		if t == nil || s.state.Grants[t.UserID] == nil || t.Code != "" && !now.Before(t.CodeCreateAt.Add(t.CodeExpiresIn)) {
			delete(s.state.Tokens, k)
		}
	}
	for id := range s.state.UsedRefresh {
		if s.state.Grants[id] == nil {
			delete(s.state.UsedRefresh, id)
		}
	}
	for k, b := range s.state.Sessions {
		if !now.Before(b.ExpiresAt) {
			delete(s.state.Sessions, k)
		}
	}
	activeClients := map[string]bool{}
	for _, g := range s.state.Grants {
		activeClients[g.ClientID] = true
	}
	for k, c := range s.state.Clients {
		if c == nil || !activeClients[k] && !c.ExpiresAt.IsZero() && !now.Before(c.ExpiresAt) {
			delete(s.state.Clients, k)
		}
	}
}
func digest(raw string) string {
	d := sha256.Sum256([]byte(raw))
	return "sha256:" + hex.EncodeToString(d[:])
}
func randomToken(prefix string) string { return prefix + rand.Text() + rand.Text() }

func (s *store[B]) Create(_ context.Context, info oauth2.TokenInfo) error {
	if len(s.state.Tokens) >= maxEntries*4 {
		return fmt.Errorf("OAuth token limit reached")
	}
	original, ok := info.(*models.Token)
	if !ok {
		return fmt.Errorf("unsupported OAuth token model")
	}
	t := *original
	t.Code = digestIfSet(t.Code)
	t.Access = digestIfSet(t.Access)
	t.Refresh = digestIfSet(t.Refresh)
	if t.Code != "" {
		s.state.Tokens["c:"+t.Code] = &t
	}
	if t.Access != "" {
		s.state.Tokens["a:"+t.Access] = &t
	}
	if t.Refresh != "" {
		s.state.Tokens["r:"+t.Refresh] = &t
	}
	return nil
}
func digestIfSet(raw string) string {
	if raw == "" {
		return ""
	}
	return digest(raw)
}
func (s *store[B]) get(kind, raw string) (oauth2.TokenInfo, error) {
	t := s.state.Tokens[kind+digest(raw)]
	if t == nil {
		return nil, nil
	}
	cp := *t
	switch kind {
	case "c:":
		cp.Code = raw
	case "a:":
		cp.Access = raw
	case "r:":
		cp.Refresh = raw
	}
	return &cp, nil
}
func (s *store[B]) GetByCode(_ context.Context, raw string) (oauth2.TokenInfo, error) {
	return s.get("c:", raw)
}
func (s *store[B]) GetByAccess(_ context.Context, raw string) (oauth2.TokenInfo, error) {
	return s.get("a:", raw)
}
func (s *store[B]) GetByRefresh(_ context.Context, raw string) (oauth2.TokenInfo, error) {
	return s.get("r:", raw)
}
func (s *store[B]) RemoveByCode(_ context.Context, raw string) error {
	delete(s.state.Tokens, "c:"+digest(raw))
	return nil
}
func (s *store[B]) RemoveByAccess(_ context.Context, raw string) error {
	// Refresh loads only the access hash. This path is never a public lookup.
	key := raw
	if len(raw) < 7 || raw[:7] != "sha256:" {
		key = digest(raw)
	}
	delete(s.state.Tokens, "a:"+key)
	return nil
}
func (s *store[B]) RemoveByRefresh(_ context.Context, raw string) error {
	key := "r:" + digest(raw)
	if t := s.state.Tokens[key]; t != nil {
		if s.state.UsedRefresh[t.UserID] == nil {
			s.state.UsedRefresh[t.UserID] = map[string]struct{}{}
		}
		s.state.UsedRefresh[t.UserID][digest(raw)] = struct{}{}
	}
	delete(s.state.Tokens, key)
	return nil
}

func (s *store[B]) usedRefreshOwner(raw string) string {
	hash := digest(raw)
	for id, used := range s.state.UsedRefresh {
		if _, ok := used[hash]; ok {
			return id
		}
	}
	return ""
}
