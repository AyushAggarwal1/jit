package controller

import (
	"context"
	"time"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	jitv1 "github.com/AyushAggarwal1/k8s-jit/api/v1alpha1"
	"github.com/AyushAggarwal1/k8s-jit/internal/grants"
	"github.com/AyushAggarwal1/k8s-jit/internal/names"
)

// Sweeper deletes user ServiceAccounts that no live grant needs. The
// reconciler deletes them when a grant ends; the sweeper catches the ones left
// behind when the agent stopped between two steps. Orphaned bindings need no
// sweep: the controller is handed every labelled binding at startup and
// deletes those whose grant is gone.
type Sweeper struct {
	Client    client.Client
	Namespace string
	Interval  time.Duration
	OnChange  func(serviceAccount string)
}

// Start runs the sweeper until the context ends. The manager starts it once
// the caches are filled and this replica is the leader.
func (s *Sweeper) Start(ctx context.Context) error {
	ticker := time.NewTicker(s.Interval)
	defer ticker.Stop()
	for {
		if err := s.sweep(ctx); err != nil {
			log.FromContext(ctx).Error(err, "sweep of unused ServiceAccounts failed")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (s *Sweeper) sweep(ctx context.Context) error {
	var sas corev1.ServiceAccountList
	if err := s.Client.List(ctx, &sas, client.InNamespace(s.Namespace), client.MatchingLabels{names.ManagedByLabel: names.ManagedByValue}); err != nil {
		return err
	}
	now := time.Now()
	for i := range sas.Items {
		sa := &sas.Items[i]
		// Leave a new account alone: its grant may not be in the cache yet.
		if now.Sub(sa.CreationTimestamp.Time) < time.Minute {
			continue
		}
		var list jitv1.JITGrantList
		if err := s.Client.List(ctx, &list, client.InNamespace(s.Namespace), client.MatchingFields{grants.UserIndex: sa.Annotations[names.UserAnnotation]}); err != nil {
			return err
		}
		needed := false
		for j := range list.Items {
			g := &list.Items[j]
			if !grants.Ended(g, now) && names.ServiceAccount(g.Spec.User.ID, g.Spec.User.Email) == sa.Name {
				needed = true
				break
			}
		}
		if needed {
			continue
		}
		log.FromContext(ctx).Info("deleting ServiceAccount no live grant needs", "serviceAccount", sa.Name)
		if err := s.Client.Delete(ctx, sa); client.IgnoreNotFound(err) != nil {
			return err
		}
		if s.OnChange != nil {
			s.OnChange(sa.Name)
		}
	}
	return nil
}
