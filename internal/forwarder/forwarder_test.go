package forwarder

import "testing"

func TestNamespaceOf(t *testing.T) {
	tests := map[string]string{
		"/api/v1/namespaces/shop/pods":                         "shop",
		"/api/v1/namespaces/shop/pods/web-1/exec":              "shop",
		"/api/v1/namespaces/shop":                              "shop",
		"/api/v1/watch/namespaces/shop/pods":                   "shop",
		"/apis/apps/v1/namespaces/shop/deployments":            "shop",
		"/apis/metrics.k8s.io/v1beta1/namespaces/shop/pods":    "shop",
		"/api/v1/namespaces":                                   "",
		"/api/v1/nodes":                                        "",
		"/api/v1/pods":                                         "",
		"/apis/apps/v1/deployments":                            "",
		"/apis":                                                "",
		"/version":                                             "",
		"/openapi/v3/apis/apps/v1":                             "",
		"/apis/rbac.authorization.k8s.io/v1/clusterroles/view": "",
	}
	for path, want := range tests {
		if got := NamespaceOf(path); got != want {
			t.Errorf("NamespaceOf(%q) = %q, want %q", path, got, want)
		}
	}
}
