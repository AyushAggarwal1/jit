# k8s-jit

Just-in-time access to Kubernetes clusters. This repository holds the **cluster
agent**: the part that is installed in a customer cluster. The design is in
`Kubernetes JIT access architecture (Teleport replacement).docx`.

The agent is one binary with three jobs:

| Part | What it does | Code |
| --- | --- | --- |
| Tunnel client | Dials out to the access gateway on port 443 with a client certificate and keeps the connection open. The cluster accepts no inbound connection. | `internal/tunnel`, `internal/identity` |
| Grant controller | Turns each approved grant into one ServiceAccount per user and one RoleBinding per namespace, and deletes them at expiry on its own timer. | `internal/controller`, `api/v1alpha1` |
| Forwarder | Verifies the user's token on every call, swaps in a short-lived token of the user's ServiceAccount, and sends the call to the API server. | `internal/forwarder`, `internal/tokens` |

The Helm chart in `charts/jit-agent` installs the agent together with the JIT
ClusterRoles, the agent's RBAC and the admission policies that fence it in.

Not in this repository: the access API, the console screens and the production
gateway. `cmd/devgateway` is a small stand-in for them, for development and
tests only. [docs/agent-protocol.md](docs/agent-protocol.md) is the contract
the platform side has to implement.

## Install

Kubernetes 1.30 or later for the admission policies; the agent itself runs on 1.26.

```sh
helm install jit-agent ./charts/jit-agent -n accuknox-jit --create-namespace \
  --set platform.controlPlaneURL=https://jit.example.com \
  --set platform.gatewayURL=wss://gateway.example.com/v1/agents/connect \
  --set platform.tokenIssuer=https://jit.example.com \
  --set enrollment.token=<one-time token from the console>
```

Use a namespace of its own: the admission policies allow no other pod in it.

```sh
kubectl -n accuknox-jit logs deploy/jit-agent     # "enrolled", then "tunnel connected"
kubectl -n accuknox-jit get jitgrants             # grants on this cluster
kubectl -n accuknox-jit delete jitgrant <id>      # a cluster admin can end a grant at once
```

### The ceiling

The customer decides in Helm values what can ever be granted. The platform can
ask for less, never for more.

| Value | Default | Meaning |
| --- | --- | --- |
| `ceiling.roles.view`, `.debug`, `.edit` | `true` | Ship and allow `jit-view`, `jit-debug`, `jit-edit` |
| `ceiling.roles.admin` | `false` | Ship and allow `jit-admin` |
| `ceiling.roles.additional` | `[]` | Your own ClusterRoles; each must also carry the label `jit.accuknox.com/requestable=true` |
| `ceiling.allowedNamespaces` | `[]` (all) | Glob patterns that may be granted |
| `ceiling.deniedNamespaces` | `kube-system`, `kube-public`, `kube-node-lease` | Never granted. The agent's namespace is always denied |
| `ceiling.clusterWideGrants` | `false` | Allow ClusterRoleBindings |
| `ceiling.maxGrantDuration` | `24h` | Longest time until expiry |

The ceiling is enforced three times: by the agent when a grant arrives, by the
controller before it creates a binding, and by the cluster itself. The agent's
ClusterRole has the `bind` verb for the listed roles only, so the API server
refuses any other binding whatever the agent asks for.

### What the agent may do

`charts/jit-agent/templates/rbac.yaml` and `admission-policies.yaml` are the
whole of its reach:

- In its own namespace: create and delete ServiceAccounts, request their
  tokens, manage JITGrant objects, and read and update the one Secret that
  holds its certificate.
- In every namespace: create and delete RoleBindings. RBAC limits the roles it
  can bind; an admission policy limits it to bindings that carry its label,
  point at a JIT role and name JIT ServiceAccounts.
- Read namespaces and ClusterRoles for the console's inventory.
- No impersonation, no other Secrets, no ClusterRoleBindings unless
  `ceiling.clusterWideGrants` is on.

Admission policies (ValidatingAdmissionPolicy), which apply to cluster admins too:

| Policy | Rule |
| --- | --- |
| `bindings` | Only the agent may create or change a binding to a JIT role or a JIT ServiceAccount; the agent may create no other kind |
| `pods` | Only the agent's pods may run in its namespace, so no workload can mount a JIT ServiceAccount |
| `tokens` | Only the agent may request a token for a JIT ServiceAccount |
| `token-secrets` | No long-lived ServiceAccount token Secret in the agent's namespace |
| `grants` | Only the agent may write JITGrant objects. Deleting one is allowed and revokes the grant |

On clusters older than 1.30 the chart installs without the policies and says
so in its notes. An admission webhook for those clusters is not built yet.

## How a grant becomes access

1. The gateway posts a grant instruction, signed by the token service, to the
   agent through the tunnel. The agent checks the signature and the ceiling
   and stores a `JITGrant` object.
2. The controller creates the ServiceAccount `jit-u-<user>-<hash>` in the
   agent's namespace and a RoleBinding `jit-<grant id>` in each namespace.
3. On each call the forwarder verifies the user's token, finds the user's
   active grants, and forwards the call with a ServiceAccount token from the
   TokenRequest API. That token lives an hour at most and only in memory.
4. At expiry, or on a revoke, the controller deletes the RoleBindings, and the
   ServiceAccount when the user has no other grant. The forwarder closes
   exec, port-forward, watch and log-follow sessions opened under the grant.

Expiry runs from the `JITGrant` object in the cluster, so it happens on time
when the gateway or the platform cannot be reached, and after an agent restart.

## Develop

```sh
make test          # unit tests
make build         # bin/jit-agent, bin/devgateway
make generate      # after changing api/: deepcopy code and the CRD
make e2e           # full test on a local kind cluster (docker, kind, kubectl, helm)
```

`hack/e2e-kind.sh` starts a kind cluster, deploys the development gateway and
the chart, and drives kubectl through gateway, tunnel and agent: get, logs,
exec, port-forward, watch, the admission policies, revoke with open sessions,
expiry while the gateway is down, reconnect and restart. `KEEP=1` leaves the
cluster up.

## Documentation

| Page | Covers |
| --- | --- |
| [Architecture](docs/architecture.md) | Parts, flows, security model |
| [Installation](docs/installation.md) | Install, values, upgrade, uninstall |
| [Roles and the ceiling](docs/roles.md) | Shipped roles, limits, custom roles |
| [Operations](docs/operations.md) | Grants, logs, metrics, troubleshooting |
| [Development gateway](docs/dev-gateway.md) | Trying the agent on real clusters; multi-cluster; admin API |
| [Agent protocol](docs/agent-protocol.md) | What the platform side must implement |
| [Development](docs/development.md) | Build, test, code layout |

## Not built yet

- The production gateway, access API and console (other deliverables in the design).
- Session recording and the CLI credential helper (phase 2), per-call policy (phase 3).
- An admission webhook for clusters older than Kubernetes 1.30.
- Testing against EKS, GKE, AKS, OpenShift and Rancher, and with SPDY-only
  kubectl versions older than 1.31.
