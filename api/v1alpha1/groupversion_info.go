// Package v1alpha1 contains the JITGrant API, the agent's local record of a
// just-in-time access grant.
// +kubebuilder:object:generate=true
// +groupName=jit.accuknox.com
package v1alpha1

import (
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/scheme"
)

var (
	// GroupVersion is the group and version of the JITGrant API.
	GroupVersion = schema.GroupVersion{Group: "jit.accuknox.com", Version: "v1alpha1"}

	// SchemeBuilder registers the types of this group with a scheme.
	SchemeBuilder = &scheme.Builder{GroupVersion: GroupVersion}

	// AddToScheme adds the types of this group to a scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)
