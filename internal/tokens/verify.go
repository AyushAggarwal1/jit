package tokens

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	// AccessTokenType is the "typ" header of a user access token.
	AccessTokenType = "jit-access+jwt"
	// InstructionType is the "typ" header of a grant instruction. Both kinds
	// are signed with the same key, so the type is what stops a user from
	// presenting an access token as an instruction.
	InstructionType = "jit-grant+jwt"

	// AccessAudience is the audience of a user access token.
	AccessAudience = "accuknox-jit"
	// InstructionAudience is the audience of a grant instruction.
	InstructionAudience = "accuknox-jit-agent"

	// ActionProvision creates a grant or moves its expiry.
	ActionProvision = "provision"
	// ActionRevoke ends a grant at once.
	ActionRevoke = "revoke"

	// MaxInstructionLifetime is the longest an instruction may be valid. A
	// short life limits how long a captured instruction can be replayed.
	MaxInstructionLifetime = 10 * time.Minute

	leeway = 30 * time.Second
)

// Algorithms the agent accepts. Symmetric algorithms and "none" are never accepted.
var algorithms = []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.EdDSA, jose.RS256, jose.PS256}

var grantIDPattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,51}[a-z0-9])?$`)

// ValidGrantID reports whether id can name the grant's objects in the cluster.
func ValidGrantID(id string) bool { return grantIDPattern.MatchString(id) }

// AccessClaims are the claims of a user access token.
type AccessClaims struct {
	jwt.Claims
	// Tenant and Cluster name the one cluster the token is good for.
	Tenant  string `json:"tenant"`
	Cluster string `json:"cluster"`
	// Grant, when set, ties the token to one grant: it stops working when that
	// grant ends, even if the user holds another grant on the cluster.
	Grant string `json:"grant,omitempty"`
	Email string `json:"email,omitempty"`
}

// InstructionUser identifies the person a grant is for.
type InstructionUser struct {
	ID    string `json:"id"`
	Email string `json:"email,omitempty"`
}

// Instruction is the grant the control plane asks the agent to apply.
type Instruction struct {
	ID          string          `json:"id"`
	Action      string          `json:"action"`
	Revision    int64           `json:"rev"`
	User        InstructionUser `json:"user"`
	Role        string          `json:"role"`
	Namespaces  []string        `json:"namespaces,omitempty"`
	ClusterWide bool            `json:"clusterWide,omitempty"`
	// ExpiresAt is the grant's expiry in Unix seconds.
	ExpiresAt int64 `json:"expiresAt"`
}

// Expiry returns the grant's expiry time.
func (i Instruction) Expiry() time.Time { return time.Unix(i.ExpiresAt, 0) }

type instructionClaims struct {
	jwt.Claims
	Tenant  string      `json:"tenant"`
	Cluster string      `json:"cluster"`
	Grant   Instruction `json:"grant"`
}

// Verifier checks tokens for one cluster.
type Verifier struct {
	Keys *KeySet
	// Issuer is the expected "iss" claim.
	Issuer string
	// Tenant and Cluster are this agent's identity. Tokens for any other
	// cluster are rejected.
	Tenant  string
	Cluster string
	Now     func() time.Time
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// verify checks the signature, type, issuer, audience and validity period, and
// decodes the claims into dest.
func (v *Verifier) verify(ctx context.Context, raw, typ, audience string, std *jwt.Claims, dest any) error {
	tok, err := jwt.ParseSigned(raw, algorithms)
	if err != nil {
		return fmt.Errorf("malformed token: %w", err)
	}
	if len(tok.Headers) != 1 {
		return errors.New("token must have exactly one signature")
	}
	hdr := tok.Headers[0]
	if got, _ := hdr.ExtraHeaders[jose.HeaderType].(string); got != typ {
		return fmt.Errorf("token type is %q, want %q", got, typ)
	}
	key, err := v.Keys.Key(ctx, hdr.KeyID)
	if err != nil {
		return err
	}
	if err := tok.Claims(key, dest); err != nil {
		return fmt.Errorf("token signature is not valid: %w", err)
	}
	if std.Expiry == nil {
		return errors.New("token has no expiry")
	}
	expected := jwt.Expected{
		Issuer:      v.Issuer,
		AnyAudience: jwt.Audience{audience},
		Time:        v.now(),
	}
	if err := std.ValidateWithLeeway(expected, leeway); err != nil {
		return fmt.Errorf("token is not valid: %w", err)
	}
	return nil
}

func (v *Verifier) checkCluster(tenant, cluster string) error {
	if v.Tenant == "" || v.Cluster == "" {
		return errors.New("agent has no identity yet")
	}
	if tenant != v.Tenant || cluster != v.Cluster {
		return errors.New("token is for a different cluster")
	}
	return nil
}

// VerifyAccess checks a user access token.
func (v *Verifier) VerifyAccess(ctx context.Context, raw string) (*AccessClaims, error) {
	var c AccessClaims
	if err := v.verify(ctx, raw, AccessTokenType, AccessAudience, &c.Claims, &c); err != nil {
		return nil, err
	}
	if err := v.checkCluster(c.Tenant, c.Cluster); err != nil {
		return nil, err
	}
	if c.Subject == "" {
		return nil, errors.New("token has no subject")
	}
	return &c, nil
}

// VerifyInstruction checks a grant instruction and returns the grant in it.
func (v *Verifier) VerifyInstruction(ctx context.Context, raw string) (*Instruction, error) {
	var c instructionClaims
	if err := v.verify(ctx, raw, InstructionType, InstructionAudience, &c.Claims, &c); err != nil {
		return nil, err
	}
	if err := v.checkCluster(c.Tenant, c.Cluster); err != nil {
		return nil, err
	}
	if c.IssuedAt == nil {
		return nil, errors.New("instruction has no issue time")
	}
	if c.Expiry.Time().Sub(c.IssuedAt.Time()) > MaxInstructionLifetime {
		return nil, fmt.Errorf("instruction is valid for longer than %s", MaxInstructionLifetime)
	}
	g := c.Grant
	if !ValidGrantID(g.ID) {
		return nil, fmt.Errorf("grant ID %q is not valid: use lower-case letters, digits and dashes, 53 characters at most", g.ID)
	}
	switch g.Action {
	case ActionRevoke:
	case ActionProvision:
		if g.User.ID == "" || g.Role == "" || g.ExpiresAt == 0 {
			return nil, errors.New("a provision instruction needs a user, a role and an expiry")
		}
		if g.Revision < 1 {
			return nil, errors.New("a provision instruction needs a revision of 1 or more")
		}
	default:
		return nil, fmt.Errorf("unknown instruction action %q", g.Action)
	}
	return &g, nil
}
