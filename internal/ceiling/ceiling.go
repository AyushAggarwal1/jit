// Package ceiling holds the limit the customer sets at install time on what
// can ever be granted. The control plane can ask for less, never for more.
package ceiling

import (
	"fmt"
	"path"
	"time"
)

// Ceiling is the install-time limit on grants.
type Ceiling struct {
	// AllowedRoles are the ClusterRoles that may be bound.
	AllowedRoles []string
	// AllowedNamespaces are glob patterns. Empty means every namespace.
	AllowedNamespaces []string
	// DeniedNamespaces are glob patterns that win over AllowedNamespaces.
	DeniedNamespaces []string
	// AgentNamespace is always denied.
	AgentNamespace string
	// AllowClusterWide permits ClusterRoleBindings.
	AllowClusterWide bool
	// MaxDuration limits how far in the future a grant may expire. Zero means no limit.
	MaxDuration time.Duration
}

// RoleAllowed reports whether a ClusterRole may be bound.
func (c Ceiling) RoleAllowed(role string) bool {
	for _, r := range c.AllowedRoles {
		if r == role {
			return true
		}
	}
	return false
}

// NamespaceAllowed reports whether access to a namespace may be granted.
func (c Ceiling) NamespaceAllowed(ns string) bool {
	if ns == "" || ns == c.AgentNamespace {
		return false
	}
	if matchAny(c.DeniedNamespaces, ns) {
		return false
	}
	return len(c.AllowedNamespaces) == 0 || matchAny(c.AllowedNamespaces, ns)
}

// Check returns an error when a grant exceeds the ceiling.
func (c Ceiling) Check(role string, namespaces []string, clusterWide bool, expiresAt, now time.Time) error {
	if !c.RoleAllowed(role) {
		return fmt.Errorf("role %q is not in this cluster's list of grantable roles", role)
	}
	if clusterWide {
		if !c.AllowClusterWide {
			return fmt.Errorf("cluster-wide grants are not enabled on this cluster")
		}
		if len(namespaces) > 0 {
			return fmt.Errorf("a cluster-wide grant must not list namespaces")
		}
	} else {
		if len(namespaces) == 0 {
			return fmt.Errorf("a grant must name at least one namespace")
		}
		for _, ns := range namespaces {
			if !c.NamespaceAllowed(ns) {
				return fmt.Errorf("namespace %q is not grantable on this cluster", ns)
			}
		}
	}
	if c.MaxDuration > 0 && expiresAt.Sub(now) > c.MaxDuration {
		return fmt.Errorf("expiry is more than %s away, the longest this cluster allows", c.MaxDuration)
	}
	return nil
}

func matchAny(patterns []string, s string) bool {
	for _, p := range patterns {
		if ok, err := path.Match(p, s); err == nil && ok {
			return true
		}
	}
	return false
}
