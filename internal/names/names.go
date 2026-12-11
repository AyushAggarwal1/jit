// Package names holds the object names, labels and annotations the agent uses.
package names

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const (
	// ManagedByLabel marks every object the agent creates.
	ManagedByLabel = "jit.accuknox.com/managed-by"
	// ManagedByValue is the value of ManagedByLabel.
	ManagedByValue = "jit-agent"
	// GrantIDLabel ties a binding to its grant.
	GrantIDLabel = "jit.accuknox.com/grant-id"
	// UserHashLabel ties a ServiceAccount or binding to its user.
	UserHashLabel = "jit.accuknox.com/user-hash"
	// UserAnnotation holds the full user ID, which may not fit a label.
	UserAnnotation = "jit.accuknox.com/user"
	// UserEmailAnnotation holds the user's email for cluster admins to read.
	UserEmailAnnotation = "jit.accuknox.com/user-email"
	// RequestableLabel marks a ClusterRole users may be granted.
	RequestableLabel = "jit.accuknox.com/requestable"
	// MaxDurationAnnotation on a ClusterRole is reported in the inventory.
	MaxDurationAnnotation = "jit.accuknox.com/max-duration"
	// DescriptionAnnotation on a ClusterRole is reported in the inventory.
	DescriptionAnnotation = "jit.accuknox.com/description"
	// Finalizer makes sure bindings are deleted before a JITGrant goes away.
	Finalizer = "jit.accuknox.com/cleanup"

	// ServiceAccountPrefix starts the name of every user ServiceAccount. The
	// admission policies in the Helm chart match on it.
	ServiceAccountPrefix = "jit-u-"
	// BindingPrefix starts the name of every binding the agent creates.
	BindingPrefix = "jit-"
)

// UserHash is a short, label-safe digest of a user ID.
func UserHash(userID string) string {
	sum := sha256.Sum256([]byte(userID))
	return hex.EncodeToString(sum[:])[:12]
}

// ServiceAccount returns the ServiceAccount name for a user: a readable part
// taken from the email or ID, and a digest that makes it unique.
func ServiceAccount(userID, email string) string {
	readable := email
	if readable == "" {
		readable = userID
	}
	if i := strings.IndexByte(readable, '@'); i > 0 {
		readable = readable[:i]
	}
	readable = sanitize(readable, 30)
	if readable == "" {
		return ServiceAccountPrefix + UserHash(userID)
	}
	return ServiceAccountPrefix + readable + "-" + UserHash(userID)
}

// Binding returns the name of the RoleBinding or ClusterRoleBinding of a grant.
func Binding(grantID string) string {
	return BindingPrefix + grantID
}

// ManagedLabels are the labels on every object the agent creates.
func ManagedLabels(userID string) map[string]string {
	return map[string]string{
		ManagedByLabel: ManagedByValue,
		UserHashLabel:  UserHash(userID),
	}
}

func sanitize(s string, max int) string {
	var b strings.Builder
	lastDash := true
	for _, r := range strings.ToLower(s) {
		if b.Len() >= max {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		default:
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}
