package oauth

import (
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	maxPendingPerPeer       = 64
	maxPendingPerPeerClient = 16
	maxSessionsPerBinding   = 16
)

type peerBudget struct {
	login, registration *rate.Limiter
	touched             time.Time
}

type peerBudgets struct {
	mu      sync.Mutex
	entries map[string]*peerBudget
}

// requestPeer uses only transport identity; proxy trust belongs to the consumer.
func requestPeer(r *http.Request) string {
	host := r.RemoteAddr
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Unmap().String()
	}
	return "unknown"
}

func (b *peerBudgets) forPeer(peer string) *peerBudget {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.entries == nil {
		b.entries = make(map[string]*peerBudget)
	}
	now := time.Now().UTC()
	oldest := ""
	for key, budget := range b.entries {
		if !now.Before(budget.touched.Add(requestTTL)) {
			delete(b.entries, key)
			continue
		}
		if oldest == "" || budget.touched.Before(b.entries[oldest].touched) {
			oldest = key
		}
	}
	if budget := b.entries[peer]; budget != nil {
		budget.touched = now
		return budget
	}
	if len(b.entries) >= maxEntries {
		delete(b.entries, oldest)
	}
	budget := &peerBudget{login: rate.NewLimiter(rate.Every(time.Second), 5), registration: rate.NewLimiter(rate.Every(time.Second), 5), touched: now}
	b.entries[peer] = budget
	return budget
}

// reservePendingSlot runs under Server.mu after validating the client request.
func (s *Server[B]) reservePendingSlot(peer, clientID string) bool {
	peerCount, clientCount := 0, 0
	oldest := ""
	for id, pending := range s.pending {
		if pending.Peer == peer {
			peerCount++
			if pending.Query.Get("client_id") == clientID {
				clientCount++
			}
		}
		if oldest == "" || pending.ExpiresAt.Before(s.pending[oldest].ExpiresAt) {
			oldest = id
		}
	}
	if peerCount >= maxPendingPerPeer || clientCount >= maxPendingPerPeerClient {
		return false
	}
	if len(s.pending) >= maxEntries {
		delete(s.pending, oldest)
	}
	return true
}

// inactiveClient excludes both committed grants and live consent in progress.
func (s *Server[B]) inactiveClient() (string, bool) {
	active := make(map[string]bool)
	for _, grant := range s.store.state.Grants {
		active[grant.ClientID] = true
	}
	now := time.Now().UTC()
	for _, pending := range s.pending {
		if now.Before(pending.ExpiresAt) {
			active[pending.Query.Get("client_id")] = true
		}
	}
	oldest := ""
	for id, candidate := range s.store.state.Clients {
		if active[id] {
			continue
		}
		if candidate == nil {
			return id, true
		}
		if candidate.Owner != "" {
			continue
		}
		if oldest == "" || candidate.CreatedAt.Before(s.store.state.Clients[oldest].CreatedAt) || candidate.CreatedAt.Equal(s.store.state.Clients[oldest].CreatedAt) && id < oldest {
			oldest = id
		}
	}
	return oldest, oldest != ""
}

func (s *Server[B]) makeClientRoom(id string) bool {
	if s.store.state.Clients[id] != nil || len(s.store.state.Clients) < maxEntries {
		return true
	}
	oldest, ok := s.inactiveClient()
	if ok {
		delete(s.store.state.Clients, oldest)
	}
	return ok
}
