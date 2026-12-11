package controller

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	jitv1 "github.com/AyushAggarwal1/k8s-jit/api/v1alpha1"
	"github.com/AyushAggarwal1/k8s-jit/internal/ceiling"
	"github.com/AyushAggarwal1/k8s-jit/internal/grants"
	"github.com/AyushAggarwal1/k8s-jit/internal/names"
)

const agentNS = "accuknox-jit"

type env struct {
	t   *testing.T
	c   client.Client
	r   *Reconciler
	now time.Time
}

func newEnv(t *testing.T, objs ...client.Object) *env {
	t.Helper()
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = jitv1.AddToScheme(scheme)
	objs = append(objs,
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "jit-view", Labels: map[string]string{names.RequestableLabel: "true"}}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "unlabelled"}},
	)
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).
		WithStatusSubresource(&jitv1.JITGrant{}).
		WithIndex(&jitv1.JITGrant{}, grants.UserIndex, grants.IndexUser).Build()
	e := &env{t: t, c: c, now: time.Now()}
	e.r = &Reconciler{
		Client: c, APIReader: c, Namespace: agentNS, Retention: time.Hour,
		Ceiling: ceiling.Ceiling{AllowedRoles: []string{"jit-view", "unlabelled", "missing"}, DeniedNamespaces: []string{"kube-system"}, AgentNamespace: agentNS, MaxDuration: 8 * time.Hour},
		Now:     func() time.Time { return e.now },
	}
	return e
}

func (e *env) grant(id, user string, namespaces []string, ttl time.Duration) *jitv1.JITGrant {
	e.t.Helper()
	g := &jitv1.JITGrant{
		ObjectMeta: metav1.ObjectMeta{Namespace: agentNS, Name: id},
		Spec: jitv1.JITGrantSpec{
			GrantID: id, User: jitv1.GrantUser{ID: user, Email: user + "@example.com"},
			Role: "jit-view", Namespaces: namespaces, ExpiresAt: metav1.NewTime(e.now.Add(ttl)), Revision: 1,
		},
	}
	if err := e.c.Create(context.Background(), g); err != nil {
		e.t.Fatal(err)
	}
	return g
}

// reconcile runs until the controller asks to come back later or is done.
func (e *env) reconcile(id string) reconcile.Result {
	e.t.Helper()
	req := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: agentNS, Name: id}}
	var res reconcile.Result
	var err error
	for i := 0; i < 5; i++ {
		before := e.get(id)
		if res, err = e.r.Reconcile(context.Background(), req); err != nil {
			e.t.Fatalf("reconcile %s: %v", id, err)
		}
		after := e.get(id)
		if before == nil || after == nil || before.ResourceVersion == after.ResourceVersion {
			break
		}
	}
	return res
}

func (e *env) get(id string) *jitv1.JITGrant {
	var g jitv1.JITGrant
	if err := e.c.Get(context.Background(), types.NamespacedName{Namespace: agentNS, Name: id}, &g); err != nil {
		return nil
	}
	return &g
}

func (e *env) exists(obj client.Object, ns, name string) bool {
	e.t.Helper()
	err := e.c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: name}, obj)
	if err != nil && !apierrors.IsNotFound(err) {
		e.t.Fatal(err)
	}
	return err == nil
}

func namespace(name string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

func TestGrantLifecycle(t *testing.T) {
	e := newEnv(t, namespace("shop"), namespace("pay"))
	e.grant("g-1", "u1", []string{"shop", "pay"}, time.Hour)
	res := e.reconcile("g-1")

	g := e.get("g-1")
	if g.Status.Phase != jitv1.PhaseActive {
		t.Fatalf("phase = %q (%s), want Active", g.Status.Phase, g.Status.Message)
	}
	if res.RequeueAfter <= 0 || res.RequeueAfter > time.Hour {
		t.Fatalf("expiry timer = %s, want up to 1h", res.RequeueAfter)
	}
	sa := names.ServiceAccount("u1", "u1@example.com")
	if g.Status.ServiceAccount != sa || !e.exists(&corev1.ServiceAccount{}, agentNS, sa) {
		t.Fatalf("ServiceAccount %s not created", sa)
	}
	for _, ns := range []string{"shop", "pay"} {
		var rb rbacv1.RoleBinding
		if !e.exists(&rb, ns, "jit-g-1") {
			t.Fatalf("no RoleBinding in %s", ns)
		}
		if rb.RoleRef.Kind != "ClusterRole" || rb.RoleRef.Name != "jit-view" {
			t.Fatalf("roleRef = %+v", rb.RoleRef)
		}
		if len(rb.Subjects) != 1 || rb.Subjects[0].Name != sa || rb.Subjects[0].Namespace != agentNS {
			t.Fatalf("subjects = %+v", rb.Subjects)
		}
	}

	// The grant expires: the agent's own timer fires.
	e.now = e.now.Add(time.Hour + time.Second)
	res = e.reconcile("g-1")
	g = e.get("g-1")
	if g.Status.Phase != jitv1.PhaseExpired || g.Status.EndedAt == nil {
		t.Fatalf("phase = %q, want Expired", g.Status.Phase)
	}
	if e.exists(&rbacv1.RoleBinding{}, "shop", "jit-g-1") || e.exists(&rbacv1.RoleBinding{}, "pay", "jit-g-1") {
		t.Fatal("RoleBindings survived expiry")
	}
	if e.exists(&corev1.ServiceAccount{}, agentNS, sa) {
		t.Fatal("ServiceAccount survived expiry")
	}
	if res.RequeueAfter <= 0 {
		t.Fatal("no timer set to delete the ended grant")
	}

	// After the retention time the record goes too.
	e.now = e.now.Add(time.Hour + time.Second)
	e.reconcile("g-1")
	e.reconcile("g-1")
	if e.get("g-1") != nil {
		t.Fatal("ended grant was not deleted after retention")
	}
}

func TestOverlappingGrantsShareServiceAccount(t *testing.T) {
	e := newEnv(t, namespace("shop"), namespace("pay"))
	e.grant("g-1", "u1", []string{"shop"}, time.Hour)
	e.grant("g-2", "u1", []string{"pay"}, 2*time.Hour)
	e.reconcile("g-1")
	e.reconcile("g-2")
	sa := names.ServiceAccount("u1", "u1@example.com")

	e.now = e.now.Add(time.Hour + time.Second)
	e.reconcile("g-1")
	if e.exists(&rbacv1.RoleBinding{}, "shop", "jit-g-1") {
		t.Fatal("binding of the expired grant remains")
	}
	if !e.exists(&rbacv1.RoleBinding{}, "pay", "jit-g-2") || !e.exists(&corev1.ServiceAccount{}, agentNS, sa) {
		t.Fatal("the other grant lost its binding or the shared ServiceAccount")
	}

	e.now = e.now.Add(time.Hour)
	e.reconcile("g-2")
	if e.exists(&corev1.ServiceAccount{}, agentNS, sa) {
		t.Fatal("ServiceAccount remains after the user's last grant ended")
	}
}

func TestRevoke(t *testing.T) {
	e := newEnv(t, namespace("shop"))
	e.grant("g-1", "u1", []string{"shop"}, time.Hour)
	e.reconcile("g-1")
	g := e.get("g-1")
	g.Spec.Revoked = true
	if err := e.c.Update(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	e.reconcile("g-1")
	if got := e.get("g-1").Status.Phase; got != jitv1.PhaseRevoked {
		t.Fatalf("phase = %q, want Revoked", got)
	}
	if e.exists(&rbacv1.RoleBinding{}, "shop", "jit-g-1") {
		t.Fatal("RoleBinding survived the revoke")
	}
}

func TestDeletedGrantIsCleanedUp(t *testing.T) {
	e := newEnv(t, namespace("shop"))
	e.grant("g-1", "u1", []string{"shop"}, time.Hour)
	e.reconcile("g-1")
	if err := e.c.Delete(context.Background(), e.get("g-1")); err != nil {
		t.Fatal(err)
	}
	e.reconcile("g-1")
	if e.get("g-1") != nil {
		t.Fatal("finalizer was not removed")
	}
	if e.exists(&rbacv1.RoleBinding{}, "shop", "jit-g-1") || e.exists(&corev1.ServiceAccount{}, agentNS, names.ServiceAccount("u1", "u1@example.com")) {
		t.Fatal("access survived deleting the grant")
	}
}

func TestDriftIsRepaired(t *testing.T) {
	e := newEnv(t, namespace("shop"))
	e.grant("g-1", "u1", []string{"shop"}, time.Hour)
	e.reconcile("g-1")
	ctx := context.Background()

	var rb rbacv1.RoleBinding
	e.exists(&rb, "shop", "jit-g-1")
	rb.Subjects = append(rb.Subjects, rbacv1.Subject{Kind: "User", APIGroup: rbacv1.GroupName, Name: "mallory"})
	if err := e.c.Update(ctx, &rb); err != nil {
		t.Fatal(err)
	}
	e.reconcile("g-1")
	e.exists(&rb, "shop", "jit-g-1")
	if len(rb.Subjects) != 1 {
		t.Fatalf("extra subject was not removed: %+v", rb.Subjects)
	}

	if err := e.c.Delete(ctx, &rb); err != nil {
		t.Fatal(err)
	}
	e.reconcile("g-1")
	if !e.exists(&rbacv1.RoleBinding{}, "shop", "jit-g-1") {
		t.Fatal("deleted RoleBinding was not created again")
	}
}

func TestNamespacesShrinkOnNewRevision(t *testing.T) {
	e := newEnv(t, namespace("shop"), namespace("pay"))
	e.grant("g-1", "u1", []string{"shop", "pay"}, time.Hour)
	e.reconcile("g-1")
	g := e.get("g-1")
	g.Spec.Namespaces = []string{"shop"}
	if err := e.c.Update(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	e.reconcile("g-1")
	if e.exists(&rbacv1.RoleBinding{}, "pay", "jit-g-1") {
		t.Fatal("binding in a namespace the grant no longer names remains")
	}
}

func TestRefusals(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*jitv1.JITGrant)
		phase  jitv1.GrantPhase
	}{
		{"role outside the ceiling", func(g *jitv1.JITGrant) { g.Spec.Role = "cluster-admin" }, jitv1.PhaseFailed},
		{"denied namespace", func(g *jitv1.JITGrant) { g.Spec.Namespaces = []string{"kube-system"} }, jitv1.PhaseFailed},
		{"agent namespace", func(g *jitv1.JITGrant) { g.Spec.Namespaces = []string{agentNS} }, jitv1.PhaseFailed},
		{"cluster-wide not enabled", func(g *jitv1.JITGrant) { g.Spec.ClusterWide, g.Spec.Namespaces = true, nil }, jitv1.PhaseFailed},
		{"longer than the ceiling", func(g *jitv1.JITGrant) { g.Spec.ExpiresAt = metav1.NewTime(time.Now().Add(48 * time.Hour)) }, jitv1.PhaseFailed},
		{"role without the requestable label", func(g *jitv1.JITGrant) { g.Spec.Role = "unlabelled" }, jitv1.PhasePending},
		{"role that does not exist", func(g *jitv1.JITGrant) { g.Spec.Role = "missing" }, jitv1.PhasePending},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, namespace("shop"), namespace("kube-system"), namespace(agentNS))
			g := e.grant("g-1", "u1", []string{"shop"}, time.Hour)
			tt.mutate(g)
			if err := e.c.Update(context.Background(), g); err != nil {
				t.Fatal(err)
			}
			e.reconcile("g-1")
			got := e.get("g-1")
			if got.Status.Phase != tt.phase || got.Status.Message == "" {
				t.Fatalf("phase = %q, message = %q; want %s with a message", got.Status.Phase, got.Status.Message, tt.phase)
			}
			var rbs rbacv1.RoleBindingList
			if err := e.c.List(context.Background(), &rbs); err != nil {
				t.Fatal(err)
			}
			if len(rbs.Items) != 0 {
				t.Fatalf("created %d RoleBindings for a refused grant", len(rbs.Items))
			}
		})
	}
}
