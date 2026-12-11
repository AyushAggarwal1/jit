# Operations

Day-to-day work on a cluster that runs the agent: seeing who has access,
ending it, watching the agent, and fixing what goes wrong. The commands assume
the release is named `jit-agent` in the namespace `accuknox-jit`.

## Who has access right now

```sh
kubectl -n accuknox-jit get jitgrants
```

```
NAME   USER               ROLE        NAMESPACES   PHASE    EXPIRES
demo   asha@example.com   jit-debug   ["shop"]     Active   2026-12-11T18:00:00Z
```

Ended grants stay in the list for 24 hours (`grantRetention`) as `Expired` or
`Revoked`.

```sh
kubectl -n accuknox-jit describe jitgrant demo                        # details and status message
kubectl get rolebindings -A -l jit.accuknox.com/managed-by=jit-agent  # every binding the agent holds
kubectl -n accuknox-jit get sa -l jit.accuknox.com/managed-by=jit-agent
```

Cluster audit logs show the ServiceAccount name, not the person. The
ServiceAccount's annotation `jit.accuknox.com/user` and the `JITGrant` give the
mapping.

## Ending a grant from inside the cluster

A cluster admin can end any grant without the platform:

```sh
kubectl -n accuknox-jit delete jitgrant demo
```

The agent removes the bindings, deletes the ServiceAccount if it was the
user's last grant, and closes the user's open sessions. The platform is not
told; it sees the grant as gone the next time it lists them.

## Health and metrics

| Endpoint | Port | Meaning |
| --- | --- | --- |
| `/healthz` | 8081 | The process is alive |
| `/readyz` | 8081 | The agent is enrolled and its controller is running |
| `/metrics` | 8080 | Prometheus metrics |

| Metric | Meaning |
| --- | --- |
| `jit_agent_tunnel_connected` | 1 while the tunnel to the gateway is up |
| `jit_agent_calls_in_flight` | User calls being forwarded now, long-lived sessions included |
| `controller_runtime_reconcile_total{controller="jitgrant"}` | Grant reconciles, by result |
| `controller_runtime_reconcile_errors_total{controller="jitgrant"}` | Failed reconciles; should stay flat |

Worth alerting on: `jit_agent_tunnel_connected == 0` for more than a few
minutes, and a rising reconcile error count.

## Log lines to know

| Line | Meaning |
| --- | --- |
| `enrolled` | First start: the agent received its certificate |
| `loaded agent identity` | Later starts: it reused the stored certificate |
| `tunnel connected` / `tunnel is down, reconnecting` | Tunnel state; reconnects back off from 1 to 30 seconds |
| `grant instruction applied` | A grant or revoke arrived and was stored |
| `grant instruction rejected` / `refused` | Bad signature, or outside the ceiling; the reason follows |
| `grant active` | ServiceAccount and bindings are in place |
| `grant ended, access removed` | Expiry or revoke completed |
| `renewed agent certificate` | Routine renewal |

Set `logLevel=debug` for more.

## Troubleshooting

### The pod does not start or is not ready

| Symptom | Cause | Fix |
| --- | --- | --- |
| `ImagePullBackOff` | Wrong image name, or a private registry without a pull secret | Check `image.repository` and `image.tag`; set `imagePullSecrets` |
| Running, not ready, log repeats `agent has no identity yet` with `connection refused` or a timeout | The pod cannot reach `platform.controlPlaneURL` | Check egress rules and DNS from the cluster; test with a throwaway pod: `kubectl run t --rm -it --image=busybox:1.36 --restart=Never -- nc -zv <host> 443` |
| Same, with `enrolment token rejected` or status 401 | Wrong or already-used token | Get a new token; see [Enrolling again](installation.md#enrolling-again) |
| Same, with `certificate signed by unknown authority` | The platform uses a private CA | Set `platform.caBundle` |
| Pod creation is denied with `Only the just-in-time access agent may run in namespace` | Another workload is being started in the agent's namespace, or the agent's Deployment was edited to use a different ServiceAccount | Keep other workloads out of the namespace; change the agent through the chart |

### The agent is up but the tunnel is not

| Symptom | Cause | Fix |
| --- | --- | --- |
| `tunnel is down, reconnecting` with a dial error | Gateway unreachable | Check `platform.gatewayURL` and egress |
| Reconnects with status 401 | The gateway does not accept the certificate: cluster removed on the platform, or the CA changed | [Enrol again](installation.md#enrolling-again) |
| Connects and drops every minute or so | A proxy or load balancer in between closes idle or long WebSocket connections | Allow long-lived WebSockets to the gateway; use a TCP (layer 4) path |

### A grant does not become active

```sh
kubectl -n accuknox-jit get jitgrant <id> -o jsonpath='{.status.phase}{"  "}{.status.message}{"\n"}'
```

| Phase and message | Fix |
| --- | --- |
| `Pending`: `namespaces do not exist` | Create the namespace, or correct the request. The agent retries every 30 seconds |
| `Pending`: `ClusterRole ... does not exist` | Create the role or correct the request |
| `Pending`: `does not carry the label` | Label the role `jit.accuknox.com/requestable=true` |
| `Failed`: a ceiling message | The grant exceeds the ceiling; widen it in Helm values or request less |
| Refused with 403 before anything is stored | Same: outside the ceiling |
| Refused with 409 | The grant ID was revoked before, exists for another user or role, or the instruction is older than the stored one |
| Refused with 401 | The instruction's signature, issuer, cluster or validity is wrong. Check `platform.tokenIssuer` and the clocks on both sides |

### kubectl errors for the user

| Error | Meaning |
| --- | --- |
| `no active just-in-time grant on this cluster` | The grant expired or was revoked, or the token belongs to another grant |
| `access token rejected: ...` (Unauthorized) | Expired or malformed token, wrong cluster, or a signing key the agent does not know |
| `forbidden: User "system:serviceaccount:accuknox-jit:jit-u-..." cannot ...` | The role does not allow this action, or the namespace is not in the grant. This is Kubernetes RBAC answering |
| `namespace ... belongs to the access agent` | Calls into the agent's namespace are always refused |
| `the agent of cluster ... is not connected` (from the gateway) | The tunnel is down; see above |
| A running `exec` or `logs -f` ends by itself | The grant behind it expired or was revoked |

### helm upgrade fails

| Error | Fix |
| --- | --- |
| `conflict with "clusterrole-aggregation-controller": .rules` on the `jit-*` roles | The release was installed from a chart version that set `rules` on the aggregated roles. Uninstall and install the current chart |
| A policy denies a change to the agent's own objects | Make the change through the chart, not by hand |

### After the agent was down

Nothing to do. On start it removes the bindings of grants that expired while
it was away, and deletes ServiceAccounts no live grant needs within five
minutes.

## Clocks

Expiry, token validity and instruction validity all depend on time. Keep the
cluster nodes and the platform on NTP. The agent tolerates 30 seconds of skew
when it checks tokens.
