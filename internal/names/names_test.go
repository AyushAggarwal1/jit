package names

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/util/validation"
)

func TestServiceAccount(t *testing.T) {
	cases := [][2]string{
		{"u-123", "Asha.Rao+ops@example.com"},
		{"auth0|5f7c8ec7c33c6c004bbafe82", ""},
		{"u", "@"},
		{strings.Repeat("x", 300), strings.Repeat("y", 300) + "@example.com"},
		{"üser", "üser@example.com"},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		name := ServiceAccount(c[0], c[1])
		if errs := validation.IsDNS1123Label(name); len(errs) > 0 {
			t.Errorf("ServiceAccount(%q, %q) = %q is not a valid name: %v", c[0], c[1], name, errs)
		}
		if !strings.HasPrefix(name, ServiceAccountPrefix) {
			t.Errorf("%q lacks the prefix the admission policies match on", name)
		}
		if seen[name] {
			t.Errorf("%q is not unique", name)
		}
		seen[name] = true
	}
	if ServiceAccount("u1", "a@example.com") == ServiceAccount("u2", "a@example.com") {
		t.Error("two users with the same email share a ServiceAccount")
	}
}
