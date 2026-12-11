package tokens

import (
	"crypto"
	"encoding/json"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Signer mints tokens the way the token service does. The agent never signs
// anything; this exists for the development gateway and for tests.
type Signer struct {
	Issuer  string
	Tenant  string
	Cluster string
	Now     func() time.Time

	key jose.SigningKey
}

// NewSigner returns a Signer for a private key, for example ECDSA P-256 with jose.ES256.
func NewSigner(key crypto.Signer, alg jose.SignatureAlgorithm, kid, issuer, tenant, cluster string) *Signer {
	return &Signer{
		Issuer: issuer, Tenant: tenant, Cluster: cluster, Now: time.Now,
		key: jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: key, KeyID: kid}},
	}
}

func (s *Signer) sign(typ string, claims any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signer, err := jose.NewSigner(s.key, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		return "", err
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}

// Access mints a user access token.
func (s *Signer) Access(userID, email, grantID string, ttl time.Duration) (string, error) {
	now := s.Now()
	return s.sign(AccessTokenType, AccessClaims{
		Claims: jwt.Claims{
			Issuer:   s.Issuer,
			Subject:  userID,
			Audience: jwt.Audience{AccessAudience},
			IssuedAt: jwt.NewNumericDate(now),
			Expiry:   jwt.NewNumericDate(now.Add(ttl)),
		},
		Tenant: s.Tenant, Cluster: s.Cluster, Grant: grantID, Email: email,
	})
}

// Instruction mints a grant instruction valid for two minutes.
func (s *Signer) Instruction(g Instruction) (string, error) {
	now := s.Now()
	return s.sign(InstructionType, instructionClaims{
		Claims: jwt.Claims{
			Issuer:   s.Issuer,
			Audience: jwt.Audience{InstructionAudience},
			IssuedAt: jwt.NewNumericDate(now),
			Expiry:   jwt.NewNumericDate(now.Add(2 * time.Minute)),
		},
		Tenant: s.Tenant, Cluster: s.Cluster, Grant: g,
	})
}
