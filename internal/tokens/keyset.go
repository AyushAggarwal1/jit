// Package tokens verifies what the token service signs: the access tokens
// users present on every call, and the grant instructions the control plane
// sends to the agent.
package tokens

import (
	"context"
	"fmt"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// FetchFunc loads the token service's current public keys.
type FetchFunc func(ctx context.Context) (*jose.JSONWebKeySet, error)

// KeySet caches the token service's public keys and reloads them when a token
// names a key it has not seen, so signing keys can rotate without a restart.
type KeySet struct {
	fetch       FetchFunc
	minInterval time.Duration
	now         func() time.Time

	mu        sync.Mutex
	keys      *jose.JSONWebKeySet
	lastFetch time.Time
}

// NewKeySet returns a KeySet that loads keys with fetch.
func NewKeySet(fetch FetchFunc) *KeySet {
	return &KeySet{fetch: fetch, minInterval: 30 * time.Second, now: time.Now}
}

// StaticKeySet returns a KeySet with fixed keys.
func StaticKeySet(keys jose.JSONWebKeySet) *KeySet {
	return &KeySet{keys: &keys, now: time.Now}
}

// Refresh reloads the keys.
func (k *KeySet) Refresh(ctx context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.refreshLocked(ctx)
}

func (k *KeySet) refreshLocked(ctx context.Context) error {
	if k.fetch == nil {
		return nil
	}
	k.lastFetch = k.now()
	keys, err := k.fetch(ctx)
	if err != nil {
		return fmt.Errorf("load token signing keys: %w", err)
	}
	if len(keys.Keys) == 0 {
		return fmt.Errorf("load token signing keys: the key set is empty")
	}
	for _, key := range keys.Keys {
		if !key.IsPublic() || !key.Valid() {
			return fmt.Errorf("load token signing keys: key %q is not a valid public key", key.KeyID)
		}
	}
	k.keys = keys
	return nil
}

// Key returns the public key with the given ID.
func (k *KeySet) Key(ctx context.Context, kid string) (*jose.JSONWebKey, error) {
	if kid == "" {
		return nil, fmt.Errorf("token has no key ID")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if key := k.find(kid); key != nil {
		return key, nil
	}
	// An unknown key ID may mean the signing key rotated. Reload, but not more
	// often than minInterval, so bad tokens cannot make the agent hammer the
	// token service.
	if k.fetch != nil && k.now().Sub(k.lastFetch) >= k.minInterval {
		if err := k.refreshLocked(ctx); err != nil {
			return nil, err
		}
		if key := k.find(kid); key != nil {
			return key, nil
		}
	}
	return nil, fmt.Errorf("token is signed with unknown key %q", kid)
}

func (k *KeySet) find(kid string) *jose.JSONWebKey {
	if k.keys == nil {
		return nil
	}
	if found := k.keys.Key(kid); len(found) == 1 {
		return &found[0]
	}
	return nil
}
