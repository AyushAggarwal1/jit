# Installation

The agent is installed with Helm, once per cluster. Each cluster needs its own
enrolment token from the platform.

## Requirements

| Need | Detail |
| --- | --- |
| Kubernetes | 1.30 or later for the admission policies. The agent runs on 1.26 and later without them |
| Rights | cluster-admin, to install ClusterRoles, the CRD and the policies |
| Network | Outbound HTTPS (port 443, or the port in your URLs) from the agent pod to the platform. No inbound access |
| Image | The agent image in a registry the cluster can pull from |
| Namespace | One of its own. The policies allow no other pod in it |
| From the platform | Control-plane URL, gateway URL, token issuer, and an enrolment token for this cluster |

## Build and push the image

```sh
docker build --build-arg VERSION=0.1.0 -t <registry>/jit-agent:0.1.0 .
docker push <registry>/jit-agent:0.1.0
```

## Install

```sh
helm install jit-agent ./charts/jit-agent -n accuknox-jit --create-namespace \
  --set image.repository=<registry>/jit-agent --set image.tag=0.1.0 \
  --set platform.controlPlaneURL=https://jit.example.com \
  --set platform.gatewayURL=wss://gateway.example.com/v1/agents/connect \
  --set platform.tokenIssuer=https://jit.example.com \
  --set enrollment.token=<token for this cluster>
```

Add `--set-file platform.caBundle=ca.crt` when the platform uses a private CA,
and `--set 'imagePullSecrets[0].name=<secret>'` for a private registry.

## Check

```sh
kubectl -n accuknox-jit get pods
kubectl -n accuknox-jit logs deploy/jit-agent
```

The log shows `enrolled`, then `tunnel connected`. Until the agent is
enrolled the pod is running but not ready. [Operations](operations.md#troubleshooting)
lists what to do when it stays that way.

## What the chart installs

| Object | Purpose |
| --- | --- |
| Deployment `jit-agent` | The agent: non-root, read-only filesystem, no capabilities |
| ServiceAccount, ClusterRole, Role and their bindings | The agent's own rights |
| ClusterRoles `jit-view`, `jit-debug`, `jit-edit`, `jit-admin` | The roles users can be granted |
| CRD `jitgrants.jit.accuknox.com` | The agent's record of each grant |
| Secret `<release>-identity` | Empty at install; the agent stores its certificate here |
| Secret `<release>-enrollment` | The enrolment token |
| Five ValidatingAdmissionPolicies | The guardrails |
| NetworkPolicy | Allows inbound traffic to the probe and metrics ports only |

## Values

### Platform and enrolment

| Value | Default | Meaning |
| --- | --- | --- |
| `platform.controlPlaneURL` | required | Token service: enrolment, renewal, signing keys. `https://` |
| `platform.gatewayURL` | required | Tunnel endpoint. `wss://.../v1/agents/connect` |
| `platform.tokenIssuer` | required | Expected issuer of tokens and grant instructions |
| `platform.caBundle` | empty | PEM CA for the two URLs; empty uses public CAs |
| `enrollment.token` | required | Enrolment token for this cluster |
| `enrollment.existingSecret` | empty | Use an existing Secret with the token under the key `token` instead |

### Ceiling

See [Roles and the ceiling](roles.md) for what these mean in practice.

| Value | Default | Meaning |
| --- | --- | --- |
| `ceiling.roles.view`, `.debug`, `.edit` | `true` | Install and allow the shipped role |
| `ceiling.roles.admin` | `false` | Install and allow `jit-admin` |
| `ceiling.roles.additional` | `[]` | Names of your own ClusterRoles |
| `ceiling.allowedNamespaces` | `[]` | Glob patterns that may be granted; empty means all not denied |
| `ceiling.deniedNamespaces` | `kube-system`, `kube-public`, `kube-node-lease` | Glob patterns never granted |
| `ceiling.clusterWideGrants` | `false` | Allow grants through ClusterRoleBindings |
| `ceiling.maxGrantDuration` | `24h` | Longest time until expiry |

### Guardrails and the rest

| Value | Default | Meaning |
| --- | --- | --- |
| `guardrails.admissionPolicies` | `auto` | `auto` installs the policies when the cluster supports them; `true` requires them; `false` skips them |
| `guardrails.networkPolicy` | `true` | Install the NetworkPolicy |
| `grantRetention` | `24h` | How long an ended grant stays listed. At least 20 minutes |
| `replicas` | `1` | More than one turns on leader election for the controller |
| `crds.install` | `true` | Install the CRD with the chart |
| `logLevel` | `info` | `info` or `debug` |
| `image.*`, `imagePullSecrets`, `resources`, `nodeSelector`, `tolerations`, `affinity`, `podAnnotations`, `podLabels`, `priorityClassName`, `extraArgs`, `extraEnv` | | The usual |

## Upgrade

```sh
helm upgrade jit-agent ./charts/jit-agent -n accuknox-jit --reuse-values --set <changes>
```

The agent keeps its certificate across upgrades and restarts, and does not
enrol again. Live grants keep working: they are stored in the cluster.

List values such as `ceiling.roles.additional` are replaced, not merged, so
name every entry each time.

## Uninstall

End the grants first, while the agent is still running, so it removes the
access it created:

```sh
kubectl -n accuknox-jit delete jitgrants --all      # waits until the agent has cleaned up
helm uninstall jit-agent -n accuknox-jit
kubectl delete namespace accuknox-jit
```

If the agent was removed first, clean up by hand:

```sh
kubectl delete rolebindings -A -l jit.accuknox.com/managed-by=jit-agent
kubectl delete clusterrolebindings -l jit.accuknox.com/managed-by=jit-agent
```

`JITGrant` objects carry a finalizer that only the agent removes. Without the
agent, deleting them, the CRD or the namespace waits forever. Once the chart
is uninstalled (its admission policy otherwise blocks the change), clear the
finalizer on what is left:

```sh
kubectl -n accuknox-jit get jitgrants -o name | xargs -r -I{} \
  kubectl -n accuknox-jit patch {} --type=merge -p '{"metadata":{"finalizers":[]}}'
```

## Enrolling again

The agent enrols again only when its stored certificate is missing or expired.
To force it, for example after the platform's CA changed:

```sh
kubectl -n accuknox-jit delete secret jit-agent-identity
helm upgrade jit-agent ./charts/jit-agent -n accuknox-jit --reuse-values \
  --set enrollment.token=<new token>
kubectl -n accuknox-jit rollout restart deploy/jit-agent
```

## Clusters older than 1.30

With `guardrails.admissionPolicies: auto` the chart installs without the
policies and says so in its notes. RBAC still limits which roles the agent can
bind. What is lost: nothing stops a cluster admin from binding a JIT role by
hand or running a pod in the agent's namespace. An admission webhook for these
clusters is not built.
