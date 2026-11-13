package oauth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const ownedClientPrefix = "owned_"

// OwnedClient declares a trusted public-client template for an in-process consumer.
// Each authorization uses a new client ID; callbacks and audiences remain exact.
type OwnedClient struct {
	Name         string
	RedirectURI  string
	ResourcePath string
}

// ErrOwnedClient refuses an undeclared template, foreign ownership or exhausted capacity.
var ErrOwnedClient = errors.New("owned OAuth client unavailable")

func validateOwnedClients(issuer string, resources []Resource, templates map[string]OwnedClient) error {
	if len(templates) > 16 {
		return fmt.Errorf("at most 16 owned OAuth client templates are allowed")
	}
	for owner, template := range templates {
		if owner == "" || len(owner) > 64 || strings.Trim(owner, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return fmt.Errorf("invalid owned OAuth client template name")
		}
		declared := false
		for _, resource := range resources {
			declared = declared || resource.Path == template.ResourcePath
		}
		c := &client{ID: ownedClientPrefix + strings.Repeat("x", 52), Owner: owner, Resource: issuer + template.ResourcePath, Name: template.Name, Redirects: []string{template.RedirectURI}, AuthMethod: "none"}
		if !declared || !validateClient(c) || !clientWithinBudget(c) {
			return fmt.Errorf("invalid owned OAuth client template %q", owner)
		}
	}
	return nil
}

func (s *Server[B]) matchesOwnedClient(c *client) bool {
	if c == nil {
		return false
	}
	template, ok := s.opts.OwnedClients[c.Owner]
	return ok && strings.HasPrefix(c.ID, ownedClientPrefix) && c.Name == template.Name && c.Resource == s.opts.Issuer+template.ResourcePath && c.AuthMethod == "none" && len(c.Redirects) == 1 && c.Redirects[0] == template.RedirectURI
}

func (s *Server[B]) clientResourceAllowed(id, resource string) bool {
	c := s.store.state.Clients[id]
	if c == nil {
		return false
	}
	if c.Owner == "" && !strings.HasPrefix(id, ownedClientPrefix) {
		return c.Resource == ""
	}
	return s.matchesOwnedClient(c) && c.Resource == resource
}

func (s *Server[B]) ownedOperation(ctx context.Context, owner string) (OwnedClient, error) {
	if err := ctx.Err(); err != nil {
		return OwnedClient{}, err
	}
	if s.closed {
		return OwnedClient{}, ErrClosed
	}
	template, ok := s.opts.OwnedClients[owner]
	if !ok {
		return OwnedClient{}, ErrOwnedClient
	}
	return template, nil
}

// CreateOwnedClient durably creates one public client from a declared template.
// The returned ID is known before any code/refresh exchange, so lost responses can be retired.
func (s *Server[B]) CreateOwnedClient(ctx context.Context, owner string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	template, err := s.ownedOperation(ctx, owner)
	if err != nil {
		return "", err
	}
	s.store.prune()
	c := &client{ID: randomToken(ownedClientPrefix), Owner: owner, Resource: s.opts.Issuer + template.ResourcePath, Name: template.Name, Redirects: []string{template.RedirectURI}, AuthMethod: "none", CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(requestTTL)}
	if !s.makeClientRoom(c.ID) {
		return "", ErrOwnedClient
	}
	s.store.state.Clients[c.ID] = c
	if err := s.store.save(); err != nil {
		return "", err
	}
	return c.ID, nil
}

// RetireOwnedClient retires one exact declared owner's client and audience.
// Missing clients are idempotent no-ops; other clients are never adopted or removed.
func (s *Server[B]) RetireOwnedClient(ctx context.Context, owner, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.ownedOperation(ctx, owner); err != nil {
		return err
	}
	c := s.store.state.Clients[id]
	if c == nil {
		return nil
	}
	if c.Owner != owner || !s.matchesOwnedClient(c) {
		return ErrOwnedClient
	}
	return s.retireOwnedClients(map[string]*client{id: c})
}

// ResetOwnedClients retires a declared template's orphaned clients before a consumer generation starts.
// It does not retire any other owner, audience, or ordinary OAuth client.
func (s *Server[B]) ResetOwnedClients(ctx context.Context, owner string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.ownedOperation(ctx, owner); err != nil {
		return err
	}
	clients := map[string]*client{}
	for id, c := range s.store.state.Clients {
		if c != nil && c.Owner == owner && s.matchesOwnedClient(c) {
			clients[id] = c
		}
	}
	return s.retireOwnedClients(clients)
}

func (s *Server[B]) reconcileOwnedClients() error {
	clients := map[string]*client{}
	for id, c := range s.store.state.Clients {
		if c != nil && (c.Owner != "" || strings.HasPrefix(id, ownedClientPrefix)) && !s.matchesOwnedClient(c) {
			clients[id] = c
		}
	}
	return s.retireOwnedClients(clients)
}

func (s *Server[B]) retireOwnedClients(clients map[string]*client) error {
	if len(clients) == 0 {
		return nil
	}
	for id, g := range s.store.state.Grants {
		if c := clients[g.ClientID]; c != nil && g.Resource == c.Resource {
			delete(s.store.state.Grants, id)
		}
	}
	for id := range clients {
		delete(s.store.state.Clients, id)
	}
	if err := s.store.save(); err != nil {
		return err
	}
	for id, p := range s.pending {
		if c := clients[p.Query.Get("client_id")]; c != nil && p.Query.Get("resource") == c.Resource {
			delete(s.pending, id)
		}
	}
	return nil
}
