// Package forwarder sends a user's Kubernetes API call to the API server as
// the user's ServiceAccount. It is the only place where the user's access
// token is exchanged for a cluster credential.
package forwarder

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/proxy"
	"k8s.io/client-go/rest"

	jitv1 "github.com/AyushAggarwal1/k8s-jit/api/v1alpha1"
	"github.com/AyushAggarwal1/k8s-jit/internal/grants"
	"github.com/AyushAggarwal1/k8s-jit/internal/tokens"
)

// Forwarder is an http.Handler for Kubernetes API calls that arrive through
// the tunnel. The request path is the API server path.
type Forwarder struct {
	Verifier *tokens.Verifier
	Grants   *grants.Store
	Minter   *Minter
	Sessions *Sessions
	// AgentNamespace is refused outright. It holds the agent's certificate and
	// the user ServiceAccounts, and no JIT role should ever reach into it.
	AgentNamespace string
	Log            logr.Logger

	target    *url.URL
	transport http.RoundTripper
}

// New returns a Forwarder that talks to the API server described by cfg. Only
// the address and CA of cfg are used: each call carries its own credential.
func New(cfg *rest.Config) (*Forwarder, error) {
	anon := rest.AnonymousClientConfig(cfg)
	// Upgraded connections (exec, port-forward) need HTTP/1.1.
	anon.NextProtos = []string{"http/1.1"}
	transport, err := rest.TransportFor(anon)
	if err != nil {
		return nil, fmt.Errorf("build API server transport: %w", err)
	}
	target, _, err := rest.DefaultServerUrlFor(cfg)
	if err != nil {
		return nil, fmt.Errorf("parse API server address: %w", err)
	}
	return &Forwarder{target: target, transport: transport}, nil
}

// Headers that must never reach the API server from outside: they would let a
// caller choose an identity.
var strippedHeaders = []string{
	"Authorization",
	"Impersonate-User", "Impersonate-Group", "Impersonate-Uid",
	"X-Remote-User", "X-Remote-Group",
}

var strippedPrefixes = []string{"Impersonate-Extra-", "X-Remote-Extra-"}

func (f *Forwarder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	raw := bearer(r)
	if raw == "" {
		writeStatus(w, http.StatusUnauthorized, metav1.StatusReasonUnauthorized, "no access token")
		return
	}
	claims, err := f.Verifier.VerifyAccess(ctx, raw)
	if err != nil {
		writeStatus(w, http.StatusUnauthorized, metav1.StatusReasonUnauthorized, "access token rejected: "+err.Error())
		return
	}
	user := claims.Subject

	usable, err := f.Grants.UsableForUser(ctx, user)
	if err != nil {
		f.Log.Error(err, "list grants", "user", user)
		writeStatus(w, http.StatusInternalServerError, metav1.StatusReasonInternalError, "the agent could not read its grants")
		return
	}
	if claims.Grant != "" {
		// The token is tied to one grant. It is dead when that grant is.
		found := false
		for i := range usable {
			if usable[i].Spec.GrantID == claims.Grant {
				found = true
				break
			}
		}
		if !found {
			usable = nil
		}
	}
	if len(usable) == 0 {
		writeStatus(w, http.StatusForbidden, metav1.StatusReasonForbidden, "no active just-in-time grant on this cluster; request access in the console")
		return
	}

	namespace := NamespaceOf(r.URL.Path)
	if f.AgentNamespace != "" && namespace == f.AgentNamespace {
		writeStatus(w, http.StatusForbidden, metav1.StatusReasonForbidden, fmt.Sprintf("namespace %q belongs to the access agent and is not reachable through just-in-time access", namespace))
		return
	}

	// The call lives as long as a grant that covers it. RBAC decides whether
	// the call is allowed at all; this only decides when to cut it off.
	covering := usable[:0:0]
	for i := range usable {
		if grants.Covers(&usable[i], namespace) {
			covering = append(covering, usable[i])
		}
	}
	if len(covering) == 0 {
		covering = usable
	}
	// A user's grants share one ServiceAccount. Take it from a grant that
	// covers the call, in case two grants ever name different accounts.
	serviceAccount := covering[0].Status.ServiceAccount
	token, err := f.Minter.Token(ctx, serviceAccount, latestExpiry(usable))
	if err != nil {
		f.Log.Error(err, "mint ServiceAccount token", "user", user)
		writeStatus(w, http.StatusServiceUnavailable, metav1.StatusReasonServiceUnavailable, "the agent could not get a cluster credential for this grant")
		return
	}

	ctx, sess, done := f.Sessions.Track(ctx, user, grantIDs(covering))
	defer done()

	out := r.Clone(ctx)
	for _, h := range strippedHeaders {
		out.Header.Del(h)
	}
	for name := range out.Header {
		for _, p := range strippedPrefixes {
			if strings.HasPrefix(name, p) {
				out.Header.Del(name)
			}
		}
	}
	out.Header.Set("Authorization", "Bearer "+token)

	location := *f.target
	location.Path = singleJoiningSlash(f.target.Path, r.URL.Path)
	location.RawQuery = r.URL.RawQuery

	rec := &recorder{ResponseWriter: w, sess: sess}
	h := proxy.NewUpgradeAwareHandler(&location, f.transport, false, false, responder{})
	h.UseLocationHost = true
	h.ServeHTTP(rec, out)

	if rec.status == http.StatusUnauthorized {
		// The API server no longer knows the token, most likely because the
		// ServiceAccount was replaced. Get a new one for the next call.
		f.Minter.Forget(serviceAccount)
	}
}

func latestExpiry(gs []jitv1.JITGrant) time.Time {
	var t time.Time
	for i := range gs {
		if gs[i].Spec.ExpiresAt.After(t) {
			t = gs[i].Spec.ExpiresAt.Time
		}
	}
	return t
}

func grantIDs(gs []jitv1.JITGrant) []string {
	ids := make([]string, 0, len(gs))
	for i := range gs {
		ids = append(ids, gs[i].Spec.GrantID)
	}
	return ids
}

// LiveFunc returns the function Sessions uses to decide whether a call may go on.
func LiveFunc(store *grants.Store) func(ctx context.Context, userID string, ids []string) (bool, error) {
	return func(ctx context.Context, userID string, ids []string) (bool, error) {
		usable, err := store.UsableForUser(ctx, userID)
		if err != nil {
			return false, err
		}
		for i := range usable {
			for _, id := range ids {
				if usable[i].Spec.GrantID == id {
					return true, nil
				}
			}
		}
		return false, nil
	}
}

// NamespaceOf returns the namespace a Kubernetes API path addresses, or "" for
// cluster-scoped and discovery paths.
func NamespaceOf(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	var rest []string
	switch {
	case len(parts) >= 2 && parts[0] == "api":
		rest = parts[2:] // api/v1/...
	case len(parts) >= 3 && parts[0] == "apis":
		rest = parts[3:] // apis/group/version/...
	default:
		return ""
	}
	if len(rest) > 0 && rest[0] == "watch" { // legacy watch prefix
		rest = rest[1:]
	}
	if len(rest) >= 2 && rest[0] == "namespaces" {
		return rest[1]
	}
	return ""
}

func bearer(r *http.Request) string {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) > len(prefix) && strings.EqualFold(h[:len(prefix)], prefix) {
		return strings.TrimSpace(h[len(prefix):])
	}
	return ""
}

func singleJoiningSlash(a, b string) string {
	switch aslash, bslash := strings.HasSuffix(a, "/"), strings.HasPrefix(b, "/"); {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}

// writeStatus answers in the Kubernetes Status format, which kubectl prints as
// a readable error.
func writeStatus(w http.ResponseWriter, code int, reason metav1.StatusReason, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(metav1.Status{
		TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"},
		Status:   metav1.StatusFailure,
		Message:  message,
		Reason:   reason,
		Code:     int32(code),
	})
}

type responder struct{}

func (responder) Error(w http.ResponseWriter, _ *http.Request, err error) {
	writeStatus(w, http.StatusBadGateway, metav1.StatusReasonServiceUnavailable, "the agent could not reach the Kubernetes API server: "+err.Error())
}

// recorder notes the response status and hands a hijacked connection to the
// session, so the session can close it when the grant ends.
type recorder struct {
	http.ResponseWriter
	sess   *session
	status int
}

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *recorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("connection cannot be upgraded")
	}
	conn, rw, err := hj.Hijack()
	if err == nil {
		r.sess.attach(conn)
	}
	return conn, rw, err
}
