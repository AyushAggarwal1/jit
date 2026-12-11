package tokens

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func newPair(t *testing.T, kid string) (*Signer, *Verifier) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := NewSigner(key, jose.ES256, kid, "iss", "tenant", "cluster")
	v := &Verifier{
		Keys:   StaticKeySet(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: kid, Algorithm: "ES256"}}}),
		Issuer: "iss", Tenant: "tenant", Cluster: "cluster",
	}
	return s, v
}

func provision() Instruction {
	return Instruction{
		ID: "g-1", Action: ActionProvision, Revision: 1, User: InstructionUser{ID: "u1"},
		Role: "jit-view", Namespaces: []string{"shop"}, ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}
}

func TestAccessToken(t *testing.T) {
	ctx := context.Background()
	s, v := newPair(t, "k1")
	tok, err := s.Access("u1", "u1@example.com", "g-1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c, err := v.VerifyAccess(ctx, tok)
	if err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if c.Subject != "u1" || c.Grant != "g-1" {
		t.Fatalf("unexpected claims: %+v", c)
	}

	cases := map[string]func() (string, *Verifier){
		"expired": func() (string, *Verifier) {
			tok, _ := s.Access("u1", "", "", -time.Hour)
			return tok, v
		},
		"other cluster": func() (string, *Verifier) {
			other := *v
			other.Cluster = "elsewhere"
			return tok, &other
		},
		"other tenant": func() (string, *Verifier) {
			other := *v
			other.Tenant = "elsewhere"
			return tok, &other
		},
		"other issuer": func() (string, *Verifier) {
			other := *v
			other.Issuer = "someone-else"
			return tok, &other
		},
		"signed by another key with the same key ID": func() (string, *Verifier) {
			s2, _ := newPair(t, "k1")
			tok, _ := s2.Access("u1", "", "", time.Hour)
			return tok, v
		},
		"unknown key ID": func() (string, *Verifier) {
			s2, _ := newPair(t, "k2")
			tok, _ := s2.Access("u1", "", "", time.Hour)
			return tok, v
		},
		"tampered payload": func() (string, *Verifier) {
			parts := strings.Split(tok, ".")
			parts[1] = parts[1][:len(parts[1])-2] + "AA"
			return strings.Join(parts, "."), v
		},
		"an instruction presented as an access token": func() (string, *Verifier) {
			ins, _ := s.Instruction(provision())
			return ins, v
		},
		"no subject": func() (string, *Verifier) {
			tok, _ := s.Access("", "", "", time.Hour)
			return tok, v
		},
		"unsigned": func() (string, *Verifier) {
			return "eyJhbGciOiJub25lIiwidHlwIjoiaml0LWFjY2Vzcytqd3QifQ.eyJzdWIiOiJ1MSJ9.", v
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			raw, ver := mk()
			if _, err := ver.VerifyAccess(ctx, raw); err == nil {
				t.Fatal("token was accepted")
			}
		})
	}
}

func TestInstruction(t *testing.T) {
	ctx := context.Background()
	s, v := newPair(t, "k1")
	raw, err := s.Instruction(provision())
	if err != nil {
		t.Fatal(err)
	}
	ins, err := v.VerifyInstruction(ctx, raw)
	if err != nil {
		t.Fatalf("valid instruction rejected: %v", err)
	}
	if ins.ID != "g-1" || ins.Role != "jit-view" {
		t.Fatalf("unexpected instruction: %+v", ins)
	}

	t.Run("an access token presented as an instruction", func(t *testing.T) {
		tok, _ := s.Access("u1", "", "g-1", time.Hour)
		if _, err := v.VerifyInstruction(ctx, tok); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("replayed after it expired", func(t *testing.T) {
		late := *v
		late.Now = func() time.Time { return time.Now().Add(MaxInstructionLifetime) }
		if _, err := late.VerifyInstruction(ctx, raw); err == nil {
			t.Fatal("accepted")
		}
	})
	bad := map[string]func(*Instruction){
		"bad grant ID":   func(i *Instruction) { i.ID = "Not_A_Name" },
		"no user":        func(i *Instruction) { i.User.ID = "" },
		"no role":        func(i *Instruction) { i.Role = "" },
		"no revision":    func(i *Instruction) { i.Revision = 0 },
		"unknown action": func(i *Instruction) { i.Action = "delete-everything" },
	}
	for name, mutate := range bad {
		t.Run(name, func(t *testing.T) {
			i := provision()
			mutate(&i)
			raw, _ := s.Instruction(i)
			if _, err := v.VerifyInstruction(ctx, raw); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	t.Run("revoke needs only an ID", func(t *testing.T) {
		raw, _ := s.Instruction(Instruction{ID: "g-1", Action: ActionRevoke})
		if _, err := v.VerifyInstruction(ctx, raw); err != nil {
			t.Fatal(err)
		}
	})
}

func TestKeySetReloadsOnUnknownKey(t *testing.T) {
	ctx := context.Background()
	s1, v1 := newPair(t, "k1")
	s2, v2 := newPair(t, "k2")
	current := v1.Keys.keys
	fetches := 0
	now := time.Now()
	ks := NewKeySet(func(context.Context) (*jose.JSONWebKeySet, error) { fetches++; return current, nil })
	ks.now = func() time.Time { return now }
	v := &Verifier{Keys: ks, Issuer: "iss", Tenant: "tenant", Cluster: "cluster"}

	tok1, _ := s1.Access("u1", "", "", time.Hour)
	if _, err := v.VerifyAccess(ctx, tok1); err != nil {
		t.Fatalf("first key: %v", err)
	}
	// The signing key rotates.
	current = v2.Keys.keys
	tok2, _ := s2.Access("u1", "", "", time.Hour)
	if _, err := v.VerifyAccess(ctx, tok2); err == nil {
		t.Fatal("reloaded keys before the minimum interval passed")
	}
	now = now.Add(time.Minute)
	if _, err := v.VerifyAccess(ctx, tok2); err != nil {
		t.Fatalf("rotated key: %v", err)
	}
	if fetches != 2 {
		t.Fatalf("fetched %d times, want 2", fetches)
	}
}
