# Roles and the ceiling

Two things decide what a grant can give: the **roles** that exist on the
cluster, and the **ceiling** the cluster owner sets in Helm values. The
platform can ask for less than the ceiling, never for more.

## Shipped roles

| Role | Gives | Default |
| --- | --- | --- |
| `jit-view` | What the built-in `view` role gives: read workloads, configuration and logs. No Secrets | On |
| `jit-debug` | `jit-view`, plus exec, attach, port-forward and debug containers | On |
| `jit-edit` | What the built-in `edit` role gives: change workloads and configuration, read Secrets, exec | On |
| `jit-admin` | `jit-edit`, plus read-only access to Roles, RoleBindings, quotas and limits | Off |

The roles are aggregated from the cluster's built-in roles, so rules that
operators add to `view` and `edit` for their own resources are included. They
are defined in `charts/jit-agent/templates/jit-roles.yaml`.

`jit-admin` deliberately cannot write RBAC. The built-in `admin` role can
create RoleBindings, which would let a user leave access behind after the
grant ends.

A grant binds the role in the named namespaces only. A user with `jit-edit` in
`shop` has no rights in `pay`.

```sh
kubectl get clusterroles -l jit.accuknox.com/requestable=true     # what can be requested
kubectl get clusterrole jit-debug -o yaml                         # the exact rules
```

## The ceiling

| Value | Default | Effect |
| --- | --- | --- |
| `ceiling.roles.*` | view, debug, edit | Which roles can be granted |
| `ceiling.roles.additional` | none | Your own roles |
| `ceiling.allowedNamespaces` | all | Glob patterns, for example `team-*` |
| `ceiling.deniedNamespaces` | `kube-system`, `kube-public`, `kube-node-lease` | Wins over the allow list |
| `ceiling.clusterWideGrants` | off | Allow a role across the whole cluster |
| `ceiling.maxGrantDuration` | `24h` | Longest time until expiry |

The agent's own namespace is always denied.

Examples:

```sh
# Only team namespaces, eight hours at most
helm upgrade jit-agent ./charts/jit-agent -n accuknox-jit --reuse-values \
  --set 'ceiling.allowedNamespaces={team-*}' --set ceiling.maxGrantDuration=8h

# Read-only cluster: no exec, no edits
helm upgrade jit-agent ./charts/jit-agent -n accuknox-jit --reuse-values \
  --set ceiling.roles.debug=false --set ceiling.roles.edit=false
```

A grant outside the ceiling is refused with a 403 and a message that names the
reason. Nothing is created.

## Your own roles

A custom role is an ordinary ClusterRole with one label, plus its name in the
ceiling.

**1. Create the role with the label.**

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: pod-restarter
  labels:
    jit.accuknox.com/requestable: "true"
  annotations:
    jit.accuknox.com/description: "Read pods and logs, restart deployments."
    jit.accuknox.com/max-duration: "2h"
rules:
  - apiGroups: [""]
    resources: ["pods", "pods/log"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["apps"]
    resources: ["deployments"]
    verbs: ["get", "list", "patch"]
```

The two annotations are optional. They are reported in the agent's inventory
for the platform to show; the agent does not enforce `max-duration`.

**2. Add its name to the ceiling.**

```sh
helm upgrade jit-agent ./charts/jit-agent -n accuknox-jit --reuse-values \
  --set 'ceiling.roles.additional={pod-restarter}'
```

Both steps are needed:

| Missing | Result |
| --- | --- |
| Name not in `ceiling.roles.additional` | Grant refused with 403; the cluster's RBAC would refuse the binding too |
| Label not on the role | Grant accepted but stays `Pending`, with a message naming the label |

Kubernetes RBAC cannot select roles by label, which is why the names are
listed. The label is the role owner's sign-off on that one role.

### What to keep out of a custom role

- **Write access to Roles or RoleBindings.** The user could create access that
  outlives the grant.
- **The `impersonate`, `escalate` and `bind` verbs.** They give rights the
  role does not list.
- **Rights in the agent's namespace.** The forwarder refuses those calls anyway.
- **Cluster-scoped resources** such as nodes. They take effect only in a
  cluster-wide grant.

## Cluster-wide grants

Off by default. With `ceiling.clusterWideGrants=true` the agent may create
ClusterRoleBindings to the listed roles, and a grant can then cover every
namespace, including ones the deny list names, and cluster-scoped resources
the role lists. Turn it on only when a namespaced grant cannot do the job.
