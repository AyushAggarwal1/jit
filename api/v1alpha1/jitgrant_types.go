package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// GrantPhase is the agent-side state of a grant.
type GrantPhase string

const (
	// PhasePending means the agent has the grant but has not finished creating
	// the ServiceAccount and bindings. Status.Message says what it waits for.
	PhasePending GrantPhase = "Pending"
	// PhaseActive means the ServiceAccount and every binding exist.
	PhaseActive GrantPhase = "Active"
	// PhaseExpired means the expiry time passed and the bindings are deleted.
	PhaseExpired GrantPhase = "Expired"
	// PhaseRevoked means the grant was ended early and the bindings are deleted.
	PhaseRevoked GrantPhase = "Revoked"
	// PhaseFailed means the grant can never be provisioned on this cluster, for
	// example because it exceeds the ceiling the customer set at install time.
	PhaseFailed GrantPhase = "Failed"
)

// GrantUser identifies the person a grant is for.
type GrantUser struct {
	// ID is the stable user identifier. It is the "sub" claim of the user's
	// access tokens.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	ID string `json:"id"`
	// Email is shown to cluster admins. It is not used for any decision.
	// +optional
	Email string `json:"email,omitempty"`
}

// JITGrantSpec is the grant as the control plane issued it.
type JITGrantSpec struct {
	// GrantID is the control plane's ID for this grant. It equals the object name.
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]{0,51}[a-z0-9])?$`
	GrantID string `json:"grantID"`
	// User is the person the grant is for.
	User GrantUser `json:"user"`
	// Role is the name of the ClusterRole the user is bound to.
	// +kubebuilder:validation:MinLength=1
	Role string `json:"role"`
	// Namespaces receive one RoleBinding each.
	// +optional
	// +listType=set
	Namespaces []string `json:"namespaces,omitempty"`
	// ClusterWide binds the role with a ClusterRoleBinding instead. The agent
	// refuses it unless cluster-wide grants were enabled at install time.
	// +optional
	ClusterWide bool `json:"clusterWide,omitempty"`
	// ExpiresAt is when the agent deletes the bindings.
	ExpiresAt metav1.Time `json:"expiresAt"`
	// Revision is the revision of the instruction that last wrote this spec.
	// The agent ignores instructions with a lower revision.
	// +optional
	Revision int64 `json:"revision,omitempty"`
	// Revoked ends the grant at once. It is never reset.
	// +optional
	Revoked bool `json:"revoked,omitempty"`
}

// BindingRef names a RoleBinding the grant owns.
type BindingRef struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

// JITGrantStatus is what the agent did with the grant.
type JITGrantStatus struct {
	// +optional
	Phase GrantPhase `json:"phase,omitempty"`
	// Message explains a Pending or Failed phase.
	// +optional
	Message string `json:"message,omitempty"`
	// ServiceAccount is the user's ServiceAccount in the agent's namespace.
	// +optional
	ServiceAccount string `json:"serviceAccount,omitempty"`
	// RoleBindings lists the bindings that exist for this grant.
	// +optional
	// +listType=atomic
	RoleBindings []BindingRef `json:"roleBindings,omitempty"`
	// ClusterRoleBinding is set for a cluster-wide grant.
	// +optional
	ClusterRoleBinding string `json:"clusterRoleBinding,omitempty"`
	// ActivatedAt is when the grant last became Active.
	// +optional
	ActivatedAt *metav1.Time `json:"activatedAt,omitempty"`
	// EndedAt is when the agent removed the access.
	// +optional
	EndedAt *metav1.Time `json:"endedAt,omitempty"`
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// JITGrant is the agent's local copy of one just-in-time access grant. The
// agent enforces expiry from this object, so access ends on time even when the
// platform is unreachable.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=jg
// +kubebuilder:printcolumn:name="User",type=string,JSONPath=`.spec.user.email`
// +kubebuilder:printcolumn:name="Role",type=string,JSONPath=`.spec.role`
// +kubebuilder:printcolumn:name="Namespaces",type=string,JSONPath=`.spec.namespaces`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Expires",type=string,JSONPath=`.spec.expiresAt`
type JITGrant struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   JITGrantSpec   `json:"spec,omitempty"`
	Status JITGrantStatus `json:"status,omitempty"`
}

// JITGrantList is a list of JITGrant.
//
// +kubebuilder:object:root=true
type JITGrantList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []JITGrant `json:"items"`
}

func init() {
	SchemeBuilder.Register(&JITGrant{}, &JITGrantList{})
}
