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
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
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
	clientTTL           = 24 * time.Hour
	maxEntries          = 1024
	maxStateBytes       = 64 << 20
	maxClientStateBytes = 4 << 10
	maxGrantsPerBinding = 64
	// At most about 40 MiB of refresh hashes, leaving room under maxStateBytes.
	maxGrants           = 2 * maxGrantsPerBinding
	maxRefreshRotations = 4096
)

type client struct {
	Owner      string    `json:"owner,omitempty"`
	Resource   string    `json:"owned_resource,omitempty"`
	ID         string    `json:"client_id"`
	Name       string    `json:"client_name"`
	Redirects  []string  `json:"redirect_uris"`
	AuthMethod string    `json:"token_endpoint_auth_method"`
	CreatedAt  time.Time `json:"created_at,omitzero"`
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
	CSRFKey     []byte                         `json:"csrf_key,omitempty"`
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
	writeFile func(string, []byte, os.FileMode) error
}

func newStore[B comparable](path string) (*store[B], error) {
	s := &store[B]{path: path, writeFile: atomicfile.WriteFile, state: state[B]{Clients: map[string]*client{}, Grants: map[string]*grant[B]{}, Tokens: map[string]*models.Token{}, UsedRefresh: map[string]map[string]struct{}{}, Sessions: map[string]browserSession[B]{}}}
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
	s.state, err = decodeState[B](data)
	if err != nil {
		return nil, err
	}
	s.prune()
	// Pending consent is process-local and cannot exist during startup. Retire
	// oversized legacy metadata only when no surviving token family needs it.
	activeClients := make(map[string]bool)
	for _, g := range s.state.Grants {
		activeClients[g.ClientID] = true
	}
	for id, c := range s.state.Clients {
		if !activeClients[id] && !clientWithinBudget(c) {
			delete(s.state.Clients, id)
		}
	}
	s.committed, err = json.Marshal(s.state)
	if err != nil {
		return nil, fmt.Errorf("encode normalized OAuth state: %w", err)
	}
	return s, nil
}

// ValidateState checks persisted OAuth authority without acquiring ownership,
// pruning expired grants, migrating state or writing any files.
func ValidateState[B comparable](data []byte) error {
	_, err := decodeState[B](data)
	return err
}

func decodeState[B comparable](data []byte) (state[B], error) {
	var result state[B]
	if len(data) > maxStateBytes {
		return result, fmt.Errorf("OAuth state exceeds size limit")
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return result, fmt.Errorf("decode OAuth state: %w", err)
	}
	if result.Clients == nil || result.Grants == nil || result.Tokens == nil || result.UsedRefresh == nil || result.Sessions == nil {
		return result, fmt.Errorf("incomplete OAuth state")
	}
	if len(result.CSRFKey) != 0 && len(result.CSRFKey) != 32 {
		return result, fmt.Errorf("invalid OAuth proof key")
	}
	for _, client := range result.Clients {
		if client == nil {
			return result, fmt.Errorf("invalid OAuth client")
		}
	}
	for _, grant := range result.Grants {
		if grant == nil {
			return result, fmt.Errorf("invalid OAuth grant")
		}
	}
	for _, token := range result.Tokens {
		if token == nil {
			return result, fmt.Errorf("invalid OAuth token")
		}
	}
	return result, nil
}

func (s *store[B]) save() (saveErr error) {
	defer func() {
		if saveErr != nil {
			s.restore()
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
	if err = s.writeFile(s.path, data, 0600); err != nil {
		if errors.Is(err, atomicfile.ErrPostRenameDurability) {
			s.committed = append([]byte(nil), data...)
			slog.Warn("OAuth state committed with uncertain directory durability", "error", err)
			return nil
		}
		return fmt.Errorf("persist OAuth state: %w", err)
	}
	s.committed = append([]byte(nil), data...)
	return nil
}

func (s *store[B]) restore() {
	var restored state[B]
	_ = json.Unmarshal(s.committed, &restored)
	s.state = restored
}

// approvalCheckpoint preserves validated metadata fetched since the last save.
// Approval changes map membership and client expiry, but never mutates existing
// grants, tokens or refresh-history sets. Copy the mutable client records too.
func (s *store[B]) approvalCheckpoint() state[B] {
	checkpoint := state[B]{
		CSRFKey:     s.state.CSRFKey,
		Clients:     maps.Clone(s.state.Clients),
		Grants:      maps.Clone(s.state.Grants),
		Tokens:      maps.Clone(s.state.Tokens),
		UsedRefresh: maps.Clone(s.state.UsedRefresh),
		Sessions:    maps.Clone(s.state.Sessions),
	}
	for id, c := range checkpoint.Clients {
		if c != nil {
			copy := *c
			copy.Redirects = append([]string(nil), c.Redirects...)
			checkpoint.Clients[id] = &copy
		}
	}
	return checkpoint
}

func (s *store[B]) prune() {
	now := time.Now().UTC()
	for id, g := range s.state.Grants {
		if g == nil || !now.Before(g.ExpiresAt) {
			delete(s.state.Grants, id)
		}
	}
	liveGrants := map[string]bool{}
	for k, t := range s.state.Tokens {
		if t == nil || s.state.Grants[t.UserID] == nil || !tokenLive(k, t, now) {
			delete(s.state.Tokens, k)
			continue
		}
		liveGrants[t.UserID] = true
	}
	for id := range s.state.Grants {
		if !liveGrants[id] {
			delete(s.state.Grants, id)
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
	activeClients := map[string]time.Time{}
	for _, g := range s.state.Grants {
		if g.ExpiresAt.After(activeClients[g.ClientID]) {
			activeClients[g.ClientID] = g.ExpiresAt
		}
	}
	for k, c := range s.state.Clients {
		if c == nil {
			delete(s.state.Clients, k)
			continue
		}
		activeUntil := activeClients[k]
		if strings.HasPrefix(c.ID, "client_") || c.Owner != "" {
			if !activeUntil.IsZero() && (c.ExpiresAt.IsZero() || c.ExpiresAt.Before(activeUntil)) {
				c.ExpiresAt = activeUntil
			} else if c.ExpiresAt.IsZero() {
				// Give legacy permanent registrations a finite reconnect window.
				c.ExpiresAt = now.Add(clientTTL)
			}
		}
		if activeUntil.IsZero() && !c.ExpiresAt.IsZero() && !now.Before(c.ExpiresAt) {
			delete(s.state.Clients, k)
		}
	}
}

func tokenLive(key string, token *models.Token, now time.Time) bool {
	switch {
	case strings.HasPrefix(key, "c:"):
		return token.Code != "" && now.Before(token.CodeCreateAt.Add(token.CodeExpiresIn))
	case strings.HasPrefix(key, "a:"):
		return token.Access != "" && now.Before(token.AccessCreateAt.Add(token.AccessExpiresIn))
	case strings.HasPrefix(key, "r:"):
		return token.Refresh != "" && now.Before(token.RefreshCreateAt.Add(token.RefreshExpiresIn))
	default:
		return false
	}
}

func (s *store[B]) grantCount(binding B) int {
	count := 0
	for _, g := range s.state.Grants {
		if g.Identity == binding {
			count++
		}
	}
	return count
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
