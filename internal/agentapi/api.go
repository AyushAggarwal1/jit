// Package agentapi is the small HTTP API the gateway calls through the tunnel
// to hand grants to the agent and to read its state.
//
//	POST /agent/v1/grants            apply a signed grant instruction
//	GET  /agent/v1/grants            list grants
//	GET  /agent/v1/grants/{id}       read one grant
//	GET  /agent/v1/inventory         Kubernetes version, grantable namespaces and roles
//	GET  /agent/v1/healthz           liveness of the tunnel path
//
// Reads are open to whoever holds the tunnel, which is the gateway. Writes are
// not: a grant instruction must be signed by the token service, so a gateway
// that has been taken over cannot create access.
package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	jitv1 "github.com/AyushAggarwal1/k8s-jit/api/v1alpha1"
	"github.com/AyushAggarwal1/k8s-jit/internal/ceiling"
	"github.com/AyushAggarwal1/k8s-jit/internal/names"
	"github.com/AyushAggarwal1/k8s-jit/internal/tokens"
)

const (
	maxWait = 60 * time.Second
	// tombstoneFor is how long the agent remembers a revoke for a grant it
	// never stored. It only has to outlast MaxInstructionLifetime.
	tombstoneFor = 2 * tokens.MaxInstructionLifetime
)

// API serves the agent API.
type API struct {
	Client client.Client
	// Kube reads namespaces, ClusterRoles and the server version directly.
	Kube      kubernetes.Interface
	Verifier  *tokens.Verifier
	Ceiling   ceiling.Ceiling
	Namespace string
	ClusterID string
	Version   string
	Log       logr.Logger
	Now       func() time.Time

	mu         sync.Mutex
	tombstones map[string]time.Time
}

func (a *API) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// GrantView is a grant as the agent reports it.
type GrantView struct {
	ID             string             `json:"id"`
	Phase          jitv1.GrantPhase   `json:"phase"`
	Message        string             `json:"message,omitempty"`
	Revision       int64              `json:"rev"`
	User           jitv1.GrantUser    `json:"user"`
	Role           string             `json:"role"`
	Namespaces     []string           `json:"namespaces,omitempty"`
	ClusterWide    bool               `json:"clusterWide,omitempty"`
	ExpiresAt      time.Time          `json:"expiresAt"`
	Revoked        bool               `json:"revoked,omitempty"`
	ServiceAccount string             `json:"serviceAccount,omitempty"`
	RoleBindings   []jitv1.BindingRef `json:"roleBindings,omitempty"`
	ActivatedAt    *time.Time         `json:"activatedAt,omitempty"`
	EndedAt        *time.Time         `json:"endedAt,omitempty"`
}

func view(g *jitv1.JITGrant) GrantView {
	v := GrantView{
		ID: g.Spec.GrantID, Phase: g.Status.Phase, Message: g.Status.Message, Revision: g.Spec.Revision,
		User: g.Spec.User, Role: g.Spec.Role, Namespaces: g.Spec.Namespaces, ClusterWide: g.Spec.ClusterWide,
		ExpiresAt: g.Spec.ExpiresAt.Time.UTC(), Revoked: g.Spec.Revoked,
		ServiceAccount: g.Status.ServiceAccount, RoleBindings: g.Status.RoleBindings,
	}
	if v.Phase == "" {
		v.Phase = jitv1.PhasePending
	}
	if g.Status.ActivatedAt != nil {
		t := g.Status.ActivatedAt.Time.UTC()
		v.ActivatedAt = &t
	}
	if g.Status.EndedAt != nil {
		t := g.Status.EndedAt.Time.UTC()
		v.EndedAt = &t
	}
	return v
}

// Handler returns the routes of the agent API.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /agent/v1/grants", a.applyGrant)
	mux.HandleFunc("GET /agent/v1/grants", a.listGrants)
	mux.HandleFunc("GET /agent/v1/grants/{id}", a.getGrant)
	mux.HandleFunc("GET /agent/v1/inventory", a.inventory)
	mux.HandleFunc("GET /agent/v1/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "cluster": a.ClusterID, "version": a.Version})
	})
	return mux
}

type applyRequest struct {
	// Instruction is a compact JWS signed by the token service.
	Instruction string `json:"instruction"`
}

type apiError struct {
	code int
	msg  string
}

func (e *apiError) Error() string { return e.msg }

func errf(code int, format string, args ...any) *apiError {
	return &apiError{code: code, msg: fmt.Sprintf(format, args...)}
}

func (a *API) applyGrant(w http.ResponseWriter, r *http.Request) {
	var req applyRequest
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil || json.Unmarshal(body, &req) != nil || req.Instruction == "" {
		writeError(w, http.StatusBadRequest, `the body must be JSON with an "instruction" field`)
		return
	}
	ins, err := a.Verifier.VerifyInstruction(r.Context(), req.Instruction)
	if err != nil {
		a.Log.Info("grant instruction rejected", "error", err.Error())
		writeError(w, http.StatusUnauthorized, "instruction rejected: "+err.Error())
		return
	}

	var grant *jitv1.JITGrant
	switch ins.Action {
	case tokens.ActionProvision:
		grant, err = a.provision(r.Context(), ins)
	case tokens.ActionRevoke:
		grant, err = a.revoke(r.Context(), ins)
	}
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) {
			a.Log.Info("grant instruction refused", "grant", ins.ID, "action", ins.Action, "reason", ae.msg)
			writeError(w, ae.code, ae.msg)
			return
		}
		a.Log.Error(err, "apply grant instruction", "grant", ins.ID, "action", ins.Action)
		writeError(w, http.StatusInternalServerError, "the agent could not store the grant")
		return
	}
	a.Log.Info("grant instruction applied", "grant", ins.ID, "action", ins.Action, "rev", ins.Revision, "user", ins.User.ID)
	if grant == nil { // revoke of a grant the agent never had
		writeJSON(w, http.StatusOK, GrantView{ID: ins.ID, Phase: jitv1.PhaseRevoked, Revoked: true})
		return
	}

	// Optionally wait until the controller has acted, so the caller gets the
	// outcome in one round trip.
	if wait, _ := time.ParseDuration(r.URL.Query().Get("wait")); wait > 0 {
		if wait > maxWait {
			wait = maxWait
		}
		grant = a.waitSettled(r.Context(), grant, wait)
	}
	writeJSON(w, http.StatusOK, view(grant))
}

func (a *API) provision(ctx context.Context, ins *tokens.Instruction) (*jitv1.JITGrant, error) {
	now := a.now()
	expiry := ins.Expiry()
	if !expiry.After(now) {
		return nil, errf(http.StatusUnprocessableEntity, "the grant has already expired")
	}
	if err := a.Ceiling.Check(ins.Role, ins.Namespaces, ins.ClusterWide, expiry, now); err != nil {
		return nil, errf(http.StatusForbidden, "this cluster does not allow the grant: %s", err)
	}
	a.mu.Lock()
	until, revoked := a.tombstones[ins.ID]
	a.mu.Unlock()
	if revoked && now.Before(until) {
		return nil, errf(http.StatusConflict, "grant %s was revoked", ins.ID)
	}

	key := types.NamespacedName{Namespace: a.Namespace, Name: ins.ID}
	var out *jitv1.JITGrant
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var existing jitv1.JITGrant
		err := a.Client.Get(ctx, key, &existing)
		if apierrors.IsNotFound(err) {
			fresh := &jitv1.JITGrant{
				ObjectMeta: metav1.ObjectMeta{Namespace: a.Namespace, Name: ins.ID, Finalizers: []string{names.Finalizer}},
				Spec: jitv1.JITGrantSpec{
					GrantID:     ins.ID,
					User:        jitv1.GrantUser{ID: ins.User.ID, Email: ins.User.Email},
					Role:        ins.Role,
					Namespaces:  ins.Namespaces,
					ClusterWide: ins.ClusterWide,
					ExpiresAt:   metav1.NewTime(expiry),
					Revision:    ins.Revision,
				},
			}
			if err := a.Client.Create(ctx, fresh); err != nil {
				if apierrors.IsAlreadyExists(err) {
					return apierrors.NewConflict(jitv1.GroupVersion.WithResource("jitgrants").GroupResource(), ins.ID, err)
				}
				if apierrors.IsInvalid(err) {
					return errf(http.StatusUnprocessableEntity, "the grant is not valid: %s", err)
				}
				return err
			}
			out = fresh
			return nil
		}
		if err != nil {
			return err
		}
		switch {
		case existing.Spec.Revoked || !existing.DeletionTimestamp.IsZero():
			// A revoke is final. This also stops a captured instruction from
			// bringing a revoked grant back.
			return errf(http.StatusConflict, "grant %s was revoked", ins.ID)
		case existing.Spec.User.ID != ins.User.ID || existing.Spec.Role != ins.Role || existing.Spec.ClusterWide != ins.ClusterWide:
			return errf(http.StatusConflict, "grant %s exists for a different user, role or scope; those cannot change", ins.ID)
		case ins.Revision < existing.Spec.Revision:
			return errf(http.StatusConflict, "instruction revision %d is older than the stored revision %d", ins.Revision, existing.Spec.Revision)
		case ins.Revision == existing.Spec.Revision:
			out = &existing // the same instruction again
			return nil
		}
		// A newer revision: an extension moves the expiry, and may change the namespaces.
		existing.Spec.ExpiresAt = metav1.NewTime(expiry)
		existing.Spec.Namespaces = ins.Namespaces
		existing.Spec.Revision = ins.Revision
		if err := a.Client.Update(ctx, &existing); err != nil {
			return err
		}
		out = &existing
		return nil
	})
	return out, err
}

func (a *API) revoke(ctx context.Context, ins *tokens.Instruction) (*jitv1.JITGrant, error) {
	// Remember the revoke even when the grant is not here, in case its
	// provision instruction is still on the way.
	a.mu.Lock()
	if a.tombstones == nil {
		a.tombstones = map[string]time.Time{}
	}
	now := a.now()
	for id, until := range a.tombstones {
		if now.After(until) {
			delete(a.tombstones, id)
		}
	}
	a.tombstones[ins.ID] = now.Add(tombstoneFor)
	a.mu.Unlock()

	key := types.NamespacedName{Namespace: a.Namespace, Name: ins.ID}
	var out *jitv1.JITGrant
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var existing jitv1.JITGrant
		if err := a.Client.Get(ctx, key, &existing); err != nil {
			return client.IgnoreNotFound(err)
		}
		out = &existing
		if existing.Spec.Revoked {
			return nil
		}
		existing.Spec.Revoked = true
		return a.Client.Update(ctx, &existing)
	})
	return out, err
}

// waitSettled polls until the controller has acted on the current spec.
func (a *API) waitSettled(ctx context.Context, grant *jitv1.JITGrant, wait time.Duration) *jitv1.JITGrant {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	key := client.ObjectKeyFromObject(grant)
	wantGeneration := grant.Generation
	for {
		var cur jitv1.JITGrant
		if err := a.Client.Get(ctx, key, &cur); err == nil {
			grant = &cur
			settled := cur.Status.ObservedGeneration >= wantGeneration &&
				cur.Status.Phase != "" && cur.Status.Phase != jitv1.PhasePending
			if settled {
				return grant
			}
		}
		select {
		case <-ctx.Done():
			return grant
		case <-deadline.C:
			return grant
		case <-tick.C:
		}
	}
}

func (a *API) listGrants(w http.ResponseWriter, r *http.Request) {
	var list jitv1.JITGrantList
	if err := a.Client.List(r.Context(), &list, client.InNamespace(a.Namespace)); err != nil {
		writeError(w, http.StatusInternalServerError, "the agent could not read its grants")
		return
	}
	views := make([]GrantView, 0, len(list.Items))
	for i := range list.Items {
		views = append(views, view(&list.Items[i]))
	}
	sort.Slice(views, func(i, j int) bool { return views[i].ID < views[j].ID })
	writeJSON(w, http.StatusOK, map[string]any{"grants": views})
}

func (a *API) getGrant(w http.ResponseWriter, r *http.Request) {
	var g jitv1.JITGrant
	err := a.Client.Get(r.Context(), types.NamespacedName{Namespace: a.Namespace, Name: r.PathValue("id")}, &g)
	if apierrors.IsNotFound(err) {
		writeError(w, http.StatusNotFound, "no such grant")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the agent could not read the grant")
		return
	}
	writeJSON(w, http.StatusOK, view(&g))
}

// RoleInfo describes a ClusterRole users may be granted.
type RoleInfo struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	MaxDuration string `json:"maxDuration,omitempty"`
}

// Inventory is what the console needs to offer this cluster in a request form.
type Inventory struct {
	ClusterID         string     `json:"clusterId"`
	AgentVersion      string     `json:"agentVersion"`
	KubernetesVersion string     `json:"kubernetesVersion"`
	Namespaces        []string   `json:"namespaces"`
	Roles             []RoleInfo `json:"roles"`
	ClusterWideGrants bool       `json:"clusterWideGrants"`
	MaxGrantDuration  string     `json:"maxGrantDuration,omitempty"`
}

func (a *API) inventory(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	inv := Inventory{
		ClusterID: a.ClusterID, AgentVersion: a.Version,
		Namespaces: []string{}, Roles: []RoleInfo{},
		ClusterWideGrants: a.Ceiling.AllowClusterWide,
	}
	if a.Ceiling.MaxDuration > 0 {
		inv.MaxGrantDuration = a.Ceiling.MaxDuration.String()
	}
	if v, err := a.Kube.Discovery().ServerVersion(); err == nil {
		inv.KubernetesVersion = v.GitVersion
	}
	nsList, err := a.Kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the agent could not list namespaces")
		return
	}
	for i := range nsList.Items {
		ns := &nsList.Items[i]
		if ns.Status.Phase == corev1.NamespaceActive && a.Ceiling.NamespaceAllowed(ns.Name) {
			inv.Namespaces = append(inv.Namespaces, ns.Name)
		}
	}
	sort.Strings(inv.Namespaces)
	roles, err := a.Kube.RbacV1().ClusterRoles().List(ctx, metav1.ListOptions{LabelSelector: names.RequestableLabel + "=true"})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the agent could not list ClusterRoles")
		return
	}
	for i := range roles.Items {
		inv.Roles = append(inv.Roles, roleInfo(&roles.Items[i], a.Ceiling)...)
	}
	sort.Slice(inv.Roles, func(i, j int) bool { return inv.Roles[i].Name < inv.Roles[j].Name })
	writeJSON(w, http.StatusOK, inv)
}

func roleInfo(role *rbacv1.ClusterRole, c ceiling.Ceiling) []RoleInfo {
	if !c.RoleAllowed(role.Name) {
		return nil
	}
	return []RoleInfo{{
		Name:        role.Name,
		Description: role.Annotations[names.DescriptionAnnotation],
		MaxDuration: role.Annotations[names.MaxDurationAnnotation],
	}}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
