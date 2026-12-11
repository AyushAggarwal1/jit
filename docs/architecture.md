# Architecture

Every kubectl call travels from the engineer to the access gateway, through a
tunnel the agent opened, to the cluster's own API server. The agent is the
only part that runs in the customer cluster.

```mermaid
flowchart TB
  subgraph eng[Engineer]
    kubectl[kubectl, Helm, k9s]
  end
  subgraph plat[Platform]
    api[Access API and token service]
    gw[Access gateway]
  end
  subgraph cluster[Customer cluster]
    agent[JIT agent]
    apiserver[Kubernetes API server]
    rbac[ServiceAccount and RoleBindings]
  end
  kubectl -- "call + user token" --> gw
  api -- "signed grant" --> gw
  agent == "outbound tunnel, port 443" ==> gw
  gw -- "through the tunnel" --> agent
  agent -- "call + ServiceAccount token" --> apiserver
  agent -- "creates, deletes" --> rbac
```

The thick arrow is the only connection the cluster makes. It is outbound.

## The agent's three parts

| Part | Job | Package |
| --- | --- | --- |
| Tunnel client | Enrols once, keeps a client certificate fresh, holds the tunnel open and reconnects | `internal/identity`, `internal/tunnel` |
| Grant controller | Creates a ServiceAccount per user and a RoleBinding per namespace for each grant; deletes them when the grant ends | `internal/controller` |
| Forwarder | Checks the user's token on every call and forwards the call as the user's ServiceAccount | `internal/forwarder`, `internal/tokens` |

They ship as one binary and one pod.

## What happens, step by step

### Onboarding a cluster

1. An admin registers the cluster on the platform and gets a one-time enrolment token.
2. Helm installs the agent, the JIT roles and the admission policies.
3. The agent creates a key pair, presents the token, and receives a client
   certificate bound to its cluster ID. It stores both in a Secret.
4. The agent opens the tunnel with that certificate.
5. The platform reads the agent's inventory: Kubernetes version, grantable
   namespaces and roles.

### From request to access

1. Someone approves a request on the platform.
2. The token service signs a grant instruction: user, role, namespaces, expiry.
3. The gateway hands it to the agent through the tunnel.
4. The agent checks the signature and the ceiling, then stores a `JITGrant` object.
5. The controller creates the ServiceAccount `jit-u-<user>-<hash>` in the
   agent's namespace and a RoleBinding `jit-<grant id>` in each namespace.
6. The agent reports the grant as `Active`. The user gets a kubeconfig.

### One kubectl call

1. kubectl sends the call to the gateway with the user's token.
2. The gateway forwards it into the cluster's tunnel.
3. The agent verifies the token, finds the user's active grants, and replaces
   the token with a ServiceAccount token from the Kubernetes TokenRequest API.
4. The API server authorizes the call through RBAC and answers.

Kubernetes RBAC makes the decision. The agent decides only whether the caller
has a live grant, and which ServiceAccount stands for them.

### Expiry and revoke

1. At the expiry time the controller deletes the RoleBindings. This runs on a
   timer inside the cluster, from the stored `JITGrant`.
2. It deletes the ServiceAccount when the user has no other live grant. That
   invalidates every token ever issued for it.
3. The forwarder closes exec, port-forward, watch and log-follow sessions that
   were opened under the grant, within about five seconds.
4. A revoke runs the same steps at once. A revoked grant can never be brought back.

## Objects the agent creates

| Object | Where | Name | Lifetime |
| --- | --- | --- | --- |
| `JITGrant` | Agent's namespace | The grant ID | Until 24 h after the grant ends |
| ServiceAccount | Agent's namespace | `jit-u-<user>-<12 hex>` | While the user has a live grant |
| RoleBinding | Each granted namespace | `jit-<grant id>` | While the grant is live |
| ClusterRoleBinding | Cluster | `jit-<grant id>` | Cluster-wide grants only |

All carry the label `jit.accuknox.com/managed-by=jit-agent`. Bindings also
carry `jit.accuknox.com/grant-id`. The user's ID and email are in annotations.

One user's overlapping grants share one ServiceAccount; each grant owns its
own RoleBindings.

## Grant phases

| Phase | Meaning |
| --- | --- |
| `Pending` | Stored, not usable yet. The message says what it waits for: a namespace or a role that does not exist |
| `Active` | The ServiceAccount and every binding exist |
| `Failed` | Can never be provisioned on this cluster, for example it exceeds the ceiling |
| `Expired` | Expiry passed; access removed |
| `Revoked` | Ended early; access removed |

## Credentials

| Credential | Held by | Lifetime | Purpose |
| --- | --- | --- | --- |
| Enrolment token | Helm values, then a Secret | Used once | Proves the agent belongs to a registered cluster |
| Agent certificate | Secret `<release>-identity` | Set by the platform; renewed after two thirds of its life | Mutual TLS on the tunnel |
| User access token | The user's kubeconfig | Until the grant ends | Checked by the agent on every call |
| ServiceAccount token | Agent memory only | 10 minutes to 1 hour | The only credential the API server sees |
| Token signing key (public half) | Agent memory | Reloaded every 15 minutes | Verifies user tokens and grant instructions |

Cluster credentials never leave the cluster.

## Security model

### What the agent may do

The agent's reach is written in two chart files that a security team can read
in a few minutes: `templates/rbac.yaml` and `templates/admission-policies.yaml`.

- In its own namespace: create and delete ServiceAccounts, request their
  tokens, manage `JITGrant` objects, read and update the one Secret that holds
  its certificate.
- In every namespace: create and delete RoleBindings, limited to the listed
  JIT roles.
- Read namespaces and ClusterRoles.
- It cannot impersonate, read other Secrets, or create ClusterRoleBindings
  unless cluster-wide grants are switched on.

### Three layers enforce the ceiling

| Layer | Enforced by | Stops |
| --- | --- | --- |
| Agent API | The agent, when a grant arrives | Grants outside the allowed roles, namespaces or duration |
| Controller | The agent, before it creates a binding | The same, for a `JITGrant` that got in another way |
| Cluster | RBAC `bind` verb and admission policies | Any other binding, even if the agent itself were taken over |

### Admission policies

These apply to everyone, cluster admins included.

| Policy | Rule |
| --- | --- |
| `bindings` | Only the agent may create or change a binding to a JIT role or a JIT ServiceAccount. The agent may create no other kind of binding, and may delete only its own |
| `pods` | Only the agent's pods may run in its namespace, so no workload can mount a JIT ServiceAccount |
| `tokens` | Only the agent may request a token for a JIT ServiceAccount |
| `token-secrets` | No long-lived ServiceAccount token Secret in the agent's namespace |
| `grants` | Only the agent may write `JITGrant` objects. Anyone with delete rights may delete one, which revokes it |

### If a part is compromised

| Compromised | Attacker gets | Limited by |
| --- | --- | --- |
| A user's kubeconfig | That user's granted role until expiry | Short grants; revoke |
| The gateway | Sight of traffic in transit; replay of a valid user token | Grant instructions are signed by the token service, so the gateway cannot create or extend access |
| The token service | The ability to create grants | The ceiling in Helm values, enforced in the cluster |
| The agent | The union of the JIT roles on that one cluster | `bind` limited to listed roles; admission policies; no impersonation |

### Other protections

- **Tunnel scope:** the gateway can reach one thing through the tunnel, the
  agent itself. It cannot dial other addresses in the cluster network.
- **Token types:** access tokens and grant instructions share a signing key
  but carry different types and audiences. Neither is accepted as the other.
- **Tenancy:** every token names one tenant and one cluster. The agent rejects
  tokens for any other.
- **Header stripping:** the forwarder removes `Authorization`, `Impersonate-*`
  and `X-Remote-*` headers before the call reaches the API server.
- **The agent's namespace:** the forwarder refuses calls into it, whatever the
  role allows.
- **Replay:** a grant instruction is valid for at most 10 minutes, carries a
  revision number, and cannot revive a revoked grant.
- **Drift:** a binding that someone deletes or edits is put back.

## When something is unreachable

| Down | Effect |
| --- | --- |
| Gateway or platform | No kubectl through the gateway, no new grants. Existing grants still expire on time |
| Agent | The cluster shows as disconnected and no call gets through, so access cannot be used. Bindings of grants that expire meanwhile stay until the agent is back; it removes them at startup |
| Kubernetes API server | Calls fail with 502; nothing else to do |

Customers should keep a break-glass route to the cluster that does not depend
on this system.
