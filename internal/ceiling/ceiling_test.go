package ceiling

import (
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	now := time.Now()
	c := Ceiling{
		AllowedRoles:     []string{"jit-view", "jit-edit"},
		DeniedNamespaces: []string{"kube-*", "vault"},
		AgentNamespace:   "accuknox-jit",
		MaxDuration:      8 * time.Hour,
	}
	hour := now.Add(time.Hour)
	tests := []struct {
		name        string
		c           Ceiling
		role        string
		namespaces  []string
		clusterWide bool
		expires     time.Time
		ok          bool
	}{
		{"allowed", c, "jit-view", []string{"shop"}, false, hour, true},
		{"role not listed", c, "cluster-admin", []string{"shop"}, false, hour, false},
		{"denied namespace", c, "jit-view", []string{"shop", "vault"}, false, hour, false},
		{"denied by pattern", c, "jit-view", []string{"kube-system"}, false, hour, false},
		{"agent namespace", c, "jit-view", []string{"accuknox-jit"}, false, hour, false},
		{"no namespace", c, "jit-view", nil, false, hour, false},
		{"too long", c, "jit-view", []string{"shop"}, false, now.Add(9 * time.Hour), false},
		{"cluster-wide off", c, "jit-view", nil, true, hour, false},
		{"cluster-wide on", Ceiling{AllowedRoles: c.AllowedRoles, AllowClusterWide: true}, "jit-view", nil, true, hour, true},
		{"cluster-wide with namespaces", Ceiling{AllowedRoles: c.AllowedRoles, AllowClusterWide: true}, "jit-view", []string{"shop"}, true, hour, false},
		{"allow list", Ceiling{AllowedRoles: c.AllowedRoles, AllowedNamespaces: []string{"team-*"}}, "jit-view", []string{"team-a"}, false, hour, true},
		{"outside allow list", Ceiling{AllowedRoles: c.AllowedRoles, AllowedNamespaces: []string{"team-*"}}, "jit-view", []string{"shop"}, false, hour, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.c.Check(tt.role, tt.namespaces, tt.clusterWide, tt.expires, now)
			if (err == nil) != tt.ok {
				t.Fatalf("Check() error = %v, want ok = %v", err, tt.ok)
			}
		})
	}
}
