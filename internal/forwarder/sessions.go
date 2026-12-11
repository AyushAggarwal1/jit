package forwarder

import (
	"context"
	"net"
	"sync"
	"time"
)

// Sessions tracks the calls that are in flight, so that long-lived ones (exec,
// port-forward, watch, log follow) end when the grant behind them ends. The
// API server authorizes such a call once, when it starts, so deleting the
// RoleBinding does not stop it.
type Sessions struct {
	// Live reports which of the given grants of a user still give access.
	Live func(ctx context.Context, userID string, grantIDs []string) (bool, error)

	mu   sync.Mutex
	next uint64
	open map[uint64]*session
}

type session struct {
	userID   string
	grantIDs []string
	cancel   context.CancelFunc

	mu     sync.Mutex
	conn   net.Conn
	closed bool
}

// Track registers a call made under the given grants. The returned context is
// cancelled when none of those grants is live any more. Call done when the
// call returns.
func (s *Sessions) Track(ctx context.Context, userID string, grantIDs []string) (context.Context, *session, func()) {
	ctx, cancel := context.WithCancel(ctx)
	sess := &session{userID: userID, grantIDs: grantIDs, cancel: cancel}
	s.mu.Lock()
	if s.open == nil {
		s.open = map[uint64]*session{}
	}
	s.next++
	id := s.next
	s.open[id] = sess
	s.mu.Unlock()
	return ctx, sess, func() {
		s.mu.Lock()
		delete(s.open, id)
		s.mu.Unlock()
		cancel()
	}
}

// attach records the client connection of an upgraded call. Cancelling a
// context does not close a hijacked connection, so the session closes it.
func (s *session) attach(conn net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		conn.Close()
		return
	}
	s.conn = conn
}

func (s *session) end() {
	s.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.conn != nil {
		s.conn.Close()
	}
}

// Count returns the number of calls in flight.
func (s *Sessions) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.open)
}

// Reevaluate ends every call whose grants have all ended.
func (s *Sessions) Reevaluate(ctx context.Context) {
	s.mu.Lock()
	open := make([]*session, 0, len(s.open))
	for _, sess := range s.open {
		open = append(open, sess)
	}
	s.mu.Unlock()
	for _, sess := range open {
		live, err := s.Live(ctx, sess.userID, sess.grantIDs)
		if err == nil && !live {
			sess.end()
		}
	}
}

// Run re-evaluates on a timer and whenever kick receives a value.
func (s *Sessions) Run(ctx context.Context, interval time.Duration, kick <-chan struct{}) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		case <-kick:
		}
		s.Reevaluate(ctx)
	}
}
