// Package grants answers questions about the JITGrant objects in the agent's
// namespace. The controller, the forwarder and the agent API all read grants
// through it, so they agree on what "live" means.
package grants

import (
	"context"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	jitv1 "github.com/AyushAggarwal1/k8s-jit/api/v1alpha1"
)

// UserIndex is the cache index on spec.user.id.
const UserIndex = "spec.user.id"

// IndexUser is the index function for UserIndex.
func IndexUser(obj client.Object) []string {
	g, ok := obj.(*jitv1.JITGrant)
	if !ok {
		return nil
	}
	return []string{g.Spec.User.ID}
}

// Ended reports whether a grant no longer gives access: it is revoked, past
// its expiry or being deleted. It reads the spec only, so it is right even
// before the controller has updated the status.
func Ended(g *jitv1.JITGrant, now time.Time) bool {
	return g.Spec.Revoked || !g.DeletionTimestamp.IsZero() || !now.Before(g.Spec.ExpiresAt.Time)
}

// Usable reports whether calls may be forwarded under a grant: it has not
// ended and the controller has created its ServiceAccount and bindings.
func Usable(g *jitv1.JITGrant, now time.Time) bool {
	return !Ended(g, now) && g.Status.Phase == jitv1.PhaseActive && g.Status.ServiceAccount != ""
}

// Covers reports whether a grant gives access to a namespace. An empty
// namespace means a cluster-scoped request, which only a cluster-wide grant covers.
func Covers(g *jitv1.JITGrant, namespace string) bool {
	if g.Spec.ClusterWide {
		return true
	}
	for _, ns := range g.Spec.Namespaces {
		if ns == namespace {
			return true
		}
	}
	return false
}

// Store reads grants from the agent's namespace.
type Store struct {
	Reader    client.Reader
	Namespace string
	Now       func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// ForUser returns every grant of a user, live or not.
func (s *Store) ForUser(ctx context.Context, userID string) ([]jitv1.JITGrant, error) {
	var list jitv1.JITGrantList
	if err := s.Reader.List(ctx, &list, client.InNamespace(s.Namespace), client.MatchingFields{UserIndex: userID}); err != nil {
		return nil, err
	}
	return list.Items, nil
}

// UsableForUser returns the grants under which a user's calls may be forwarded.
func (s *Store) UsableForUser(ctx context.Context, userID string) ([]jitv1.JITGrant, error) {
	all, err := s.ForUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	now := s.now()
	usable := all[:0]
	for i := range all {
		if Usable(&all[i], now) {
			usable = append(usable, all[i])
		}
	}
	return usable, nil
}

// All returns every grant.
func (s *Store) All(ctx context.Context) ([]jitv1.JITGrant, error) {
	var list jitv1.JITGrantList
	if err := s.Reader.List(ctx, &list, client.InNamespace(s.Namespace)); err != nil {
		return nil, err
	}
	return list.Items, nil
}
