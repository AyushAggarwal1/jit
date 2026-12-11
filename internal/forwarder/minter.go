package forwarder

import (
	"context"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	// maxTokenLifetime is the longest ServiceAccount token the agent asks for.
	maxTokenLifetime = time.Hour
	// minTokenLifetime is the shortest lifetime the API server accepts.
	minTokenLifetime = 10 * time.Minute
	// refreshBefore is how long before expiry a cached token is replaced.
	refreshBefore = 2 * time.Minute
)

// Minter gets short-lived tokens for user ServiceAccounts from the TokenRequest
// API and keeps them in memory only.
type Minter struct {
	Client    kubernetes.Interface
	Namespace string

	mu     sync.Mutex
	cache  map[string]cachedToken
	flight singleflight.Group
}

type cachedToken struct {
	token   string
	expires time.Time
}

// Token returns a token for a ServiceAccount. notAfter is when the user's
// access ends; the token is asked to live no longer than that, within the
// limits of the API server.
func (m *Minter) Token(ctx context.Context, serviceAccount string, notAfter time.Time) (string, error) {
	now := time.Now()
	m.mu.Lock()
	if c, ok := m.cache[serviceAccount]; ok && c.expires.Sub(now) > refreshBefore {
		m.mu.Unlock()
		return c.token, nil
	}
	m.mu.Unlock()

	v, err, _ := m.flight.Do(serviceAccount, func() (any, error) {
		lifetime := notAfter.Sub(now)
		if lifetime > maxTokenLifetime {
			lifetime = maxTokenLifetime
		}
		if lifetime < minTokenLifetime {
			lifetime = minTokenLifetime
		}
		seconds := int64(lifetime.Seconds())
		// The request context is not used: other callers share this result.
		reqCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		tr, err := m.Client.CoreV1().ServiceAccounts(m.Namespace).CreateToken(reqCtx, serviceAccount,
			&authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &seconds}},
			metav1.CreateOptions{})
		if err != nil {
			return "", fmt.Errorf("request token for ServiceAccount %s: %w", serviceAccount, err)
		}
		m.mu.Lock()
		if m.cache == nil {
			m.cache = map[string]cachedToken{}
		}
		m.cache[serviceAccount] = cachedToken{token: tr.Status.Token, expires: tr.Status.ExpirationTimestamp.Time}
		m.mu.Unlock()
		return tr.Status.Token, nil
	})
	if err != nil {
		return "", err
	}
	return v.(string), nil
}

// Forget drops the cached token of a ServiceAccount, or of all when name is empty.
func (m *Minter) Forget(serviceAccount string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if serviceAccount == "" {
		m.cache = nil
		return
	}
	delete(m.cache, serviceAccount)
}
