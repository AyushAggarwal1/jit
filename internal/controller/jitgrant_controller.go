// Package controller turns JITGrant objects into a ServiceAccount and
// RoleBindings, and deletes them when the grant ends.
package controller

import (
	"context"
	"fmt"
	"sort"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	jitv1 "github.com/AyushAggarwal1/k8s-jit/api/v1alpha1"
	"github.com/AyushAggarwal1/k8s-jit/internal/ceiling"
	"github.com/AyushAggarwal1/k8s-jit/internal/grants"
	"github.com/AyushAggarwal1/k8s-jit/internal/names"
)

// retryPending is how often a grant that waits for something in the cluster,
// such as a namespace that does not exist yet, is tried again.
const retryPending = 30 * time.Second

// Reconciler provisions and removes access for JITGrant objects.
type Reconciler struct {
	Client client.Client
	// APIReader reads ClusterRoles without caching every role in the cluster.
	APIReader client.Reader
	// Namespace is the agent's namespace. Grants and ServiceAccounts live here.
	Namespace string
	Ceiling   ceiling.Ceiling
	// Retention is how long an ended grant stays visible before it is deleted.
	Retention time.Duration
	// OnChange is called whenever access may have changed, so open streams
	// and cached tokens can be dropped.
	OnChange func(serviceAccount string)
	Now      func() time.Time
}

func (r *Reconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Reconciler) changed(serviceAccount string) {
	if r.OnChange != nil {
		r.OnChange(serviceAccount)
	}
}

// Reconcile brings the cluster in line with one grant.
func (r *Reconciler) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	logger := log.FromContext(ctx)

	var grant jitv1.JITGrant
	if err := r.Client.Get(ctx, req.NamespacedName, &grant); err != nil {
		if apierrors.IsNotFound(err) {
			// The grant is gone. Remove bindings that still carry its ID.
			r.changed("")
			return reconcile.Result{}, r.deleteBindings(ctx, req.Name, nil)
		}
		return reconcile.Result{}, err
	}
	now := r.now()
	sa := names.ServiceAccount(grant.Spec.User.ID, grant.Spec.User.Email)

	if !grant.DeletionTimestamp.IsZero() {
		if err := r.removeAccess(ctx, &grant, sa); err != nil {
			return reconcile.Result{}, err
		}
		if controllerutil.RemoveFinalizer(&grant, names.Finalizer) {
			// Not found: an earlier pass already removed it and the cache is behind.
			return reconcile.Result{}, client.IgnoreNotFound(r.Client.Update(ctx, &grant))
		}
		return reconcile.Result{}, nil
	}
	if controllerutil.AddFinalizer(&grant, names.Finalizer) {
		// The update triggers the next reconcile.
		return reconcile.Result{}, r.Client.Update(ctx, &grant)
	}

	// Ended: revoked or past expiry. Remove access, keep the record for a while.
	if grants.Ended(&grant, now) {
		if err := r.removeAccess(ctx, &grant, sa); err != nil {
			return reconcile.Result{}, err
		}
		phase := jitv1.PhaseExpired
		if grant.Spec.Revoked {
			phase = jitv1.PhaseRevoked
		}
		if grant.Status.Phase != phase || grant.Status.EndedAt == nil {
			logger.Info("grant ended, access removed", "grant", grant.Name, "phase", phase, "user", grant.Spec.User.ID)
			ended := metav1.NewTime(now)
			status := jitv1.JITGrantStatus{Phase: phase, EndedAt: &ended, ActivatedAt: grant.Status.ActivatedAt}
			if err := r.setStatus(ctx, &grant, status); err != nil {
				return reconcile.Result{}, err
			}
		}
		deleteAt := grant.Status.EndedAt.Add(r.Retention)
		if !now.Before(deleteAt) {
			return reconcile.Result{}, client.IgnoreNotFound(r.Client.Delete(ctx, &grant))
		}
		return reconcile.Result{RequeueAfter: deleteAt.Sub(now)}, nil
	}

	// The API handler checks the ceiling before it stores a grant. Check again
	// here: this is the code that creates the bindings.
	if err := r.Ceiling.Check(grant.Spec.Role, grant.Spec.Namespaces, grant.Spec.ClusterWide, grant.Spec.ExpiresAt.Time, now); err != nil {
		if rmErr := r.removeAccess(ctx, &grant, sa); rmErr != nil {
			return reconcile.Result{}, rmErr
		}
		return reconcile.Result{RequeueAfter: grant.Spec.ExpiresAt.Sub(now)},
			r.setStatus(ctx, &grant, jitv1.JITGrantStatus{Phase: jitv1.PhaseFailed, Message: err.Error()})
	}

	untilExpiry := grant.Spec.ExpiresAt.Sub(now)
	pending := func(msg string) (reconcile.Result, error) {
		status := grant.Status
		status.Phase, status.Message = jitv1.PhasePending, msg
		after := retryPending
		if untilExpiry < after {
			after = untilExpiry
		}
		return reconcile.Result{RequeueAfter: after}, r.setStatus(ctx, &grant, status)
	}

	var role rbacv1.ClusterRole
	if err := r.APIReader.Get(ctx, types.NamespacedName{Name: grant.Spec.Role}, &role); err != nil {
		if apierrors.IsNotFound(err) {
			return pending(fmt.Sprintf("ClusterRole %q does not exist", grant.Spec.Role))
		}
		return reconcile.Result{}, err
	}
	if role.Labels[names.RequestableLabel] != "true" {
		return pending(fmt.Sprintf("ClusterRole %q does not carry the label %s=true", grant.Spec.Role, names.RequestableLabel))
	}

	if err := r.ensureServiceAccount(ctx, &grant, sa); err != nil {
		return reconcile.Result{}, err
	}
	status := jitv1.JITGrantStatus{ServiceAccount: sa, ActivatedAt: grant.Status.ActivatedAt}
	subject := rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: sa, Namespace: r.Namespace}
	roleRef := rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: grant.Spec.Role}
	bindingName := names.Binding(grant.Spec.GrantID)

	keep := map[string]bool{}
	var missing []string
	if grant.Spec.ClusterWide {
		if err := r.ensureClusterRoleBinding(ctx, &grant, bindingName, subject, roleRef); err != nil {
			return reconcile.Result{}, err
		}
		status.ClusterRoleBinding = bindingName
	} else {
		namespaces := append([]string(nil), grant.Spec.Namespaces...)
		sort.Strings(namespaces)
		for _, ns := range namespaces {
			keep[ns] = true
			err := r.ensureRoleBinding(ctx, &grant, ns, bindingName, subject, roleRef)
			if apierrors.IsNotFound(err) {
				missing = append(missing, ns)
				continue
			}
			if err != nil {
				return reconcile.Result{}, err
			}
			status.RoleBindings = append(status.RoleBindings, jitv1.BindingRef{Namespace: ns, Name: bindingName})
		}
	}
	// Remove bindings the grant no longer asks for.
	if err := r.deleteBindings(ctx, grant.Spec.GrantID, keep); err != nil {
		return reconcile.Result{}, err
	}
	if !grant.Spec.ClusterWide {
		if err := r.deleteClusterRoleBinding(ctx, grant.Spec.GrantID); err != nil {
			return reconcile.Result{}, err
		}
	}
	if len(missing) > 0 {
		grant.Status.RoleBindings, grant.Status.ServiceAccount = status.RoleBindings, sa
		return pending(fmt.Sprintf("namespaces do not exist: %v", missing))
	}

	status.Phase = jitv1.PhaseActive
	if grant.Status.Phase != jitv1.PhaseActive || status.ActivatedAt == nil {
		t := metav1.NewTime(now)
		status.ActivatedAt = &t
		logger.Info("grant active", "grant", grant.Name, "user", grant.Spec.User.ID, "role", grant.Spec.Role,
			"namespaces", grant.Spec.Namespaces, "clusterWide", grant.Spec.ClusterWide, "expiresAt", grant.Spec.ExpiresAt.Time)
	}
	if err := r.setStatus(ctx, &grant, status); err != nil {
		return reconcile.Result{}, err
	}
	// The agent's own timer: come back when the grant expires.
	return reconcile.Result{RequeueAfter: untilExpiry}, nil
}

func (r *Reconciler) setStatus(ctx context.Context, grant *jitv1.JITGrant, status jitv1.JITGrantStatus) error {
	status.ObservedGeneration = grant.Generation
	if equality.Semantic.DeepEqual(grant.Status, status) {
		return nil
	}
	grant.Status = status
	if err := r.Client.Status().Update(ctx, grant); err != nil {
		return client.IgnoreNotFound(err)
	}
	r.changed(status.ServiceAccount)
	return nil
}

func (r *Reconciler) ensureServiceAccount(ctx context.Context, grant *jitv1.JITGrant, name string) error {
	var existing corev1.ServiceAccount
	err := r.Client.Get(ctx, types.NamespacedName{Namespace: r.Namespace, Name: name}, &existing)
	if err == nil {
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return err
	}
	noAutomount := false
	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: r.Namespace,
			Name:      name,
			Labels:    names.ManagedLabels(grant.Spec.User.ID),
			Annotations: map[string]string{
				names.UserAnnotation:      grant.Spec.User.ID,
				names.UserEmailAnnotation: grant.Spec.User.Email,
			},
		},
		AutomountServiceAccountToken: &noAutomount,
	}
	if err := r.Client.Create(ctx, sa); err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create ServiceAccount %s: %w", name, err)
	}
	// A token cached for an earlier ServiceAccount of the same name is dead.
	r.changed(name)
	return nil
}

func (r *Reconciler) bindingMeta(grant *jitv1.JITGrant, namespace, name string) metav1.ObjectMeta {
	labels := names.ManagedLabels(grant.Spec.User.ID)
	labels[names.GrantIDLabel] = grant.Spec.GrantID
	return metav1.ObjectMeta{
		Namespace: namespace,
		Name:      name,
		Labels:    labels,
		Annotations: map[string]string{
			names.UserAnnotation:      grant.Spec.User.ID,
			names.UserEmailAnnotation: grant.Spec.User.Email,
		},
	}
}

func (r *Reconciler) ensureRoleBinding(ctx context.Context, grant *jitv1.JITGrant, namespace, name string, subject rbacv1.Subject, roleRef rbacv1.RoleRef) error {
	want := &rbacv1.RoleBinding{
		ObjectMeta: r.bindingMeta(grant, namespace, name),
		Subjects:   []rbacv1.Subject{subject},
		RoleRef:    roleRef,
	}
	var have rbacv1.RoleBinding
	err := r.Client.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &have)
	switch {
	case apierrors.IsNotFound(err):
	case err != nil:
		return err
	case equality.Semantic.DeepEqual(have.Subjects, want.Subjects) && have.RoleRef == want.RoleRef:
		return nil
	default:
		// Someone changed the binding. A roleRef cannot be updated, so replace it.
		if err := r.Client.Delete(ctx, &have); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	if err := r.Client.Create(ctx, want); err != nil && !apierrors.IsAlreadyExists(err) {
		if apierrors.IsNotFound(err) {
			return err // the namespace does not exist
		}
		return fmt.Errorf("create RoleBinding %s/%s: %w", namespace, name, err)
	}
	return nil
}

func (r *Reconciler) ensureClusterRoleBinding(ctx context.Context, grant *jitv1.JITGrant, name string, subject rbacv1.Subject, roleRef rbacv1.RoleRef) error {
	want := &rbacv1.ClusterRoleBinding{
		ObjectMeta: r.bindingMeta(grant, "", name),
		Subjects:   []rbacv1.Subject{subject},
		RoleRef:    roleRef,
	}
	var have rbacv1.ClusterRoleBinding
	err := r.Client.Get(ctx, types.NamespacedName{Name: name}, &have)
	switch {
	case apierrors.IsNotFound(err):
	case err != nil:
		return err
	case equality.Semantic.DeepEqual(have.Subjects, want.Subjects) && have.RoleRef == want.RoleRef:
		return nil
	default:
		if err := r.Client.Delete(ctx, &have); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	if err := r.Client.Create(ctx, want); err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create ClusterRoleBinding %s: %w", name, err)
	}
	return nil
}

// deleteBindings deletes the RoleBindings of a grant, except those in the
// namespaces listed in keep.
func (r *Reconciler) deleteBindings(ctx context.Context, grantID string, keep map[string]bool) error {
	var list rbacv1.RoleBindingList
	if err := r.Client.List(ctx, &list, client.MatchingLabels{
		names.ManagedByLabel: names.ManagedByValue,
		names.GrantIDLabel:   grantID,
	}); err != nil {
		return err
	}
	for i := range list.Items {
		rb := &list.Items[i]
		if keep[rb.Namespace] {
			continue
		}
		if err := r.Client.Delete(ctx, rb); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete RoleBinding %s/%s: %w", rb.Namespace, rb.Name, err)
		}
	}
	return nil
}

func (r *Reconciler) deleteClusterRoleBinding(ctx context.Context, grantID string) error {
	if !r.Ceiling.AllowClusterWide {
		// Without cluster-wide grants the agent has no access to
		// ClusterRoleBindings, and none can exist.
		return nil
	}
	crb := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: names.Binding(grantID)}}
	var have rbacv1.ClusterRoleBinding
	if err := r.Client.Get(ctx, client.ObjectKeyFromObject(crb), &have); err != nil {
		return client.IgnoreNotFound(err)
	}
	if have.Labels[names.ManagedByLabel] != names.ManagedByValue || have.Labels[names.GrantIDLabel] != grantID {
		return nil
	}
	return client.IgnoreNotFound(r.Client.Delete(ctx, &have))
}

// removeAccess deletes everything a grant created. The ServiceAccount goes
// only when no other grant of the same user still needs it; deleting it
// invalidates every token minted for it.
func (r *Reconciler) removeAccess(ctx context.Context, grant *jitv1.JITGrant, sa string) error {
	if err := r.deleteBindings(ctx, grant.Spec.GrantID, nil); err != nil {
		return err
	}
	if err := r.deleteClusterRoleBinding(ctx, grant.Spec.GrantID); err != nil {
		return err
	}
	var all jitv1.JITGrantList
	if err := r.Client.List(ctx, &all, client.InNamespace(r.Namespace), client.MatchingFields{grants.UserIndex: grant.Spec.User.ID}); err != nil {
		return err
	}
	now := r.now()
	for i := range all.Items {
		other := &all.Items[i]
		// The account name includes the email, so compare names, not just users.
		if other.Name != grant.Name && !grants.Ended(other, now) &&
			names.ServiceAccount(other.Spec.User.ID, other.Spec.User.Email) == sa {
			r.changed(sa)
			return nil
		}
	}
	err := r.Client.Delete(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: r.Namespace, Name: sa}})
	r.changed(sa)
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete ServiceAccount %s: %w", sa, err)
	}
	return nil
}

// SetupWithManager registers the controller. It also watches the objects the
// agent creates, so a binding someone deletes or edits is put back.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	byGrantLabel := handler.EnqueueRequestsFromMapFunc(func(_ context.Context, obj client.Object) []reconcile.Request {
		id := obj.GetLabels()[names.GrantIDLabel]
		if id == "" {
			return nil
		}
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: r.Namespace, Name: id}}}
	})
	byServiceAccount := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		userID := obj.GetAnnotations()[names.UserAnnotation]
		if userID == "" {
			return nil
		}
		var list jitv1.JITGrantList
		if err := r.Client.List(ctx, &list, client.InNamespace(r.Namespace), client.MatchingFields{grants.UserIndex: userID}); err != nil {
			return nil
		}
		reqs := make([]reconcile.Request, 0, len(list.Items))
		for i := range list.Items {
			reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
		}
		return reqs
	})
	b := ctrl.NewControllerManagedBy(mgr).
		For(&jitv1.JITGrant{}).
		Watches(&rbacv1.RoleBinding{}, byGrantLabel).
		Watches(&corev1.ServiceAccount{}, byServiceAccount)
	if r.Ceiling.AllowClusterWide {
		b = b.Watches(&rbacv1.ClusterRoleBinding{}, byGrantLabel)
	}
	return b.Complete(r)
}
