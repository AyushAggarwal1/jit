package agentapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	jitv1 "github.com/AyushAggarwal1/k8s-jit/api/v1alpha1"
	"github.com/AyushAggarwal1/k8s-jit/internal/ceiling"
	"github.com/AyushAggarwal1/k8s-jit/internal/tokens"
)

type fixture struct {
	t      *testing.T
	api    *API
	signer *tokens.Signer
	c      client.Client
}

func newFixture(t *testing.T) *fixture {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scheme := runtime.NewScheme()
	_ = jitv1.AddToScheme(scheme)
	c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&jitv1.JITGrant{}).Build()
	return &fixture{
		t: t, c: c,
		signer: tokens.NewSigner(key, jose.ES256, "k1", "iss", "tenant", "cluster"),
		api: &API{
			Client: c, Namespace: "accuknox-jit", Log: logr.Discard(),
			Ceiling: ceiling.Ceiling{AllowedRoles: []string{"jit-view"}, DeniedNamespaces: []string{"kube-system"}, MaxDuration: 8 * time.Hour},
			Verifier: &tokens.Verifier{
				Keys:   tokens.StaticKeySet(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1"}}}),
				Issuer: "iss", Tenant: "tenant", Cluster: "cluster",
			},
		},
	}
}

func (f *fixture) post(raw string) (int, GrantView) {
	f.t.Helper()
	body, _ := json.Marshal(map[string]string{"instruction": raw})
	rec := httptest.NewRecorder()
	f.api.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/agent/v1/grants", bytes.NewReader(body)))
	var v GrantView
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	return rec.Code, v
}

func (f *fixture) apply(ins tokens.Instruction) (int, GrantView) {
	f.t.Helper()
	raw, err := f.signer.Instruction(ins)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.post(raw)
}

func (f *fixture) stored(id string) *jitv1.JITGrant {
	var g jitv1.JITGrant
	if err := f.c.Get(context.Background(), types.NamespacedName{Namespace: "accuknox-jit", Name: id}, &g); err != nil {
		return nil
	}
	return &g
}

func provision(rev int64, ttl time.Duration) tokens.Instruction {
	return tokens.Instruction{
		ID: "g-1", Action: tokens.ActionProvision, Revision: rev, User: tokens.InstructionUser{ID: "u1", Email: "u1@example.com"},
		Role: "jit-view", Namespaces: []string{"shop"}, ExpiresAt: time.Now().Add(ttl).Unix(),
	}
}

func TestProvisionExtendRevoke(t *testing.T) {
	f := newFixture(t)
	if code, _ := f.apply(provision(1, time.Hour)); code != http.StatusOK {
		t.Fatalf("provision: status %d", code)
	}
	g := f.stored("g-1")
	if g == nil || g.Spec.User.ID != "u1" || g.Spec.Role != "jit-view" {
		t.Fatalf("stored grant = %+v", g)
	}
	firstExpiry := g.Spec.ExpiresAt

	// An extension: a newer revision moves the expiry.
	if code, _ := f.apply(provision(2, 2*time.Hour)); code != http.StatusOK {
		t.Fatalf("extend: status %d", code)
	}
	if !f.stored("g-1").Spec.ExpiresAt.After(firstExpiry.Time) {
		t.Fatal("expiry did not move")
	}
	// The older instruction arrives again: refused, expiry stays.
	extended := f.stored("g-1").Spec.ExpiresAt
	if code, _ := f.apply(provision(1, time.Hour)); code != http.StatusConflict {
		t.Fatalf("stale revision: status %d, want 409", code)
	}
	if !f.stored("g-1").Spec.ExpiresAt.Equal(&extended) {
		t.Fatal("a stale instruction changed the expiry")
	}

	if code, _ := f.apply(tokens.Instruction{ID: "g-1", Action: tokens.ActionRevoke}); code != http.StatusOK {
		t.Fatalf("revoke: status %d", code)
	}
	if !f.stored("g-1").Spec.Revoked {
		t.Fatal("grant is not marked revoked")
	}
	// A revoked grant cannot come back, whatever the revision.
	if code, _ := f.apply(provision(3, time.Hour)); code != http.StatusConflict {
		t.Fatalf("provision after revoke: status %d, want 409", code)
	}
}

func TestRevokeBeforeProvisionArrives(t *testing.T) {
	f := newFixture(t)
	if code, _ := f.apply(tokens.Instruction{ID: "g-1", Action: tokens.ActionRevoke}); code != http.StatusOK {
		t.Fatalf("revoke: status %d", code)
	}
	if code, _ := f.apply(provision(1, time.Hour)); code != http.StatusConflict {
		t.Fatalf("late provision: status %d, want 409", code)
	}
	if f.stored("g-1") != nil {
		t.Fatal("a revoked grant was stored")
	}
}

func TestRefused(t *testing.T) {
	f := newFixture(t)
	change := func(fn func(*tokens.Instruction)) tokens.Instruction {
		i := provision(1, time.Hour)
		fn(&i)
		return i
	}
	tests := []struct {
		name string
		ins  tokens.Instruction
		code int
	}{
		{"role outside the ceiling", change(func(i *tokens.Instruction) { i.Role = "cluster-admin" }), http.StatusForbidden},
		{"denied namespace", change(func(i *tokens.Instruction) { i.Namespaces = []string{"kube-system"} }), http.StatusForbidden},
		{"cluster-wide", change(func(i *tokens.Instruction) { i.ClusterWide, i.Namespaces = true, nil }), http.StatusForbidden},
		{"too long", provision(1, 48*time.Hour), http.StatusForbidden},
		{"already expired", provision(1, -time.Minute), http.StatusUnprocessableEntity},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if code, _ := f.apply(tt.ins); code != tt.code {
				t.Fatalf("status %d, want %d", code, tt.code)
			}
			if f.stored("g-1") != nil {
				t.Fatal("a refused grant was stored")
			}
		})
	}

	t.Run("different user for an existing grant", func(t *testing.T) {
		if code, _ := f.apply(provision(1, time.Hour)); code != http.StatusOK {
			t.Fatalf("status %d", code)
		}
		if code, _ := f.apply(change(func(i *tokens.Instruction) { i.Revision, i.User.ID = 2, "mallory" })); code != http.StatusConflict {
			t.Fatalf("status %d, want 409", code)
		}
	})
	t.Run("not signed by the token service", func(t *testing.T) {
		other := newFixture(t)
		raw, _ := other.signer.Instruction(provision(1, time.Hour))
		if code, _ := f.post(raw); code != http.StatusUnauthorized {
			t.Fatalf("status %d, want 401", code)
		}
	})
	t.Run("a user access token", func(t *testing.T) {
		raw, _ := f.signer.Access("u1", "", "g-1", time.Hour)
		if code, _ := f.post(raw); code != http.StatusUnauthorized {
			t.Fatalf("status %d, want 401", code)
		}
	})
}
