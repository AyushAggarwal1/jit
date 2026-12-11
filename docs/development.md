# Development

## Layout

| Path | Holds |
| --- | --- |
| `cmd/agent` | The agent's entry point: flags and wiring |
| `cmd/devgateway` | The development gateway |
| `api/v1alpha1` | The `JITGrant` type; the CRD is generated from it |
| `internal/identity` | Enrolment, certificate storage and renewal |
| `internal/tunnel` | Tunnel client and reconnect loop |
| `internal/tokens` | Verification of user tokens and grant instructions; a signer for tests and the dev gateway |
| `internal/agentapi` | The HTTP API the gateway calls through the tunnel |
| `internal/controller` | The `JITGrant` reconciler and the ServiceAccount sweeper |
| `internal/forwarder` | The Kubernetes API proxy, token minting and session cut-off |
| `internal/grants` | Shared rules for when a grant is live |
| `internal/ceiling` | The install-time limit on grants |
| `internal/names` | Object names, labels and annotations |
| `charts/jit-agent` | The Helm chart |
| `hack/e2e-kind.sh` | The end-to-end test |

## Build and test

Needs Go 1.27, Docker, and for the end-to-end test kind, kubectl and Helm.

```sh
make test          # unit tests
make build         # bin/jit-agent and bin/devgateway
make image         # agent image
make dev-image     # dev gateway image
make lint-chart
make generate      # after changing api/: deepcopy code and the CRD in the chart
make e2e           # end-to-end test on a local kind cluster
```

## The end-to-end test

`hack/e2e-kind.sh` creates a kind cluster, deploys the dev gateway and the
chart into it, and runs real kubectl calls through gateway, tunnel and agent.
It takes about three minutes and does not touch your own kubeconfig.

| Variable | Effect |
| --- | --- |
| `KEEP=1` | Leave the cluster up; the script prints its kubeconfig path |
| `SKIP_BUILD=1` | Reuse the images from the last run |
| `KIND=/path/to/kind` | Use a specific kind binary |

What it covers:

| Area | Checks |
| --- | --- |
| Onboarding | Enrolment, tunnel, inventory |
| Grants | Provisioning, shared ServiceAccount, extension, stale revisions |
| kubectl | get, logs, exec, exec with stdin, port-forward, watch |
| RBAC | Other namespaces, Secrets, deletes and cluster-scoped resources are forbidden |
| Tokens | Missing grant, wrong grant, tampered, garbage, token and instruction swapped |
| Multi-cluster | Registry, per-cluster routes, token of another cluster rejected |
| Ceiling | Role, namespace and duration limits |
| Admission policies | Each of the five, tried as cluster admin |
| Drift | A deleted RoleBinding is put back |
| Revoke | Open exec, watch and log-follow sessions are closed |
| Expiry | Bindings deleted on time while the gateway is down |
| Recovery | Gateway restart, agent restart, `helm upgrade` |

## Agent flags

The chart sets these from values; they matter when running the binary directly.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--namespace` | `$POD_NAMESPACE` | The agent's namespace |
| `--control-plane-url` | required | Token service base URL |
| `--gateway-url` | required | Tunnel endpoint, `wss://` |
| `--token-issuer` | required | Expected token issuer |
| `--allowed-roles` | required | Comma-separated ClusterRoles |
| `--platform-ca-file` | system roots | CA for the platform |
| `--enrollment-token-file` | `/var/run/secrets/jit-agent/enrollment/token` | Enrolment token |
| `--identity-secret` | `jit-agent-identity` | Secret for the certificate; must exist |
| `--allowed-namespaces` | all | Comma-separated glob patterns |
| `--denied-namespaces` | `kube-system,kube-public,kube-node-lease` | Comma-separated glob patterns |
| `--allow-cluster-wide` | `false` | Allow ClusterRoleBindings |
| `--max-grant-duration` | `24h` | 0 disables the limit |
| `--grant-retention` | `24h` | At least 20 minutes |
| `--metrics-bind-address` | `:8080` | `0` disables metrics |
| `--health-probe-bind-address` | `:8081` | Probes |
| `--leader-elect` | `false` | Needed with more than one replica |
| `--zap-log-level` | `info` | Log level |

## Fixed timings

| What | Value | Where |
| --- | --- | --- |
| Clock skew tolerated for tokens | 30 s | `internal/tokens/verify.go` |
| Longest validity of a grant instruction | 10 min | `internal/tokens/verify.go` |
| Signing key reload | Every 15 min, and on an unknown key at most every 30 s | `cmd/agent/main.go`, `internal/tokens/keyset.go` |
| ServiceAccount token lifetime | 10 min to 1 h, replaced 2 min before it ends | `internal/forwarder/minter.go` |
| Check of open sessions against grants | Every 5 s, and at once on a change | `cmd/agent/main.go` |
| Retry of a pending grant | 30 s | `internal/controller/jitgrant_controller.go` |
| Sweep of unused ServiceAccounts | 5 min | `cmd/agent/main.go` |
| Certificate renewal | After two thirds of its life; retry every minute | `internal/identity/identity.go` |
| Tunnel reconnect | 1 s rising to 30 s, with jitter | `internal/tunnel/tunnel.go` |

## Changing things

| To change | Edit | Then |
| --- | --- | --- |
| The `JITGrant` fields | `api/v1alpha1/jitgrant_types.go` | `make generate` |
| A shipped role | `charts/jit-agent/templates/jit-roles.yaml` | `make lint-chart`, `make e2e` |
| An admission policy | `charts/jit-agent/templates/admission-policies.yaml` | `make e2e`; add a check to the script |
| The wire format | `internal/tokens`, `internal/agentapi` | Update [agent-protocol.md](agent-protocol.md) and the dev gateway |
| What the agent may do | `charts/jit-agent/templates/rbac.yaml` | Keep it minimal; customers review this file |
