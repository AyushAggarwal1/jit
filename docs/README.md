# Documentation

The JIT agent gives engineers short-lived access to a Kubernetes cluster. It
runs inside the cluster, dials out to an access gateway, and creates and
removes the access itself. Nothing in the cluster is reachable from outside,
and no access exists except while a grant is live.

| Read this | When you want to |
| --- | --- |
| [Architecture](architecture.md) | Understand the parts, the flows and the security model |
| [Installation](installation.md) | Install, configure, upgrade or remove the agent on a cluster |
| [Roles and the ceiling](roles.md) | Decide what can be granted, and add your own roles |
| [Operations](operations.md) | See and end grants, read logs and metrics, fix problems |
| [Development gateway](dev-gateway.md) | Try the agent on real clusters before the production gateway exists |
| [Agent protocol](agent-protocol.md) | Build the platform side: enrolment, tokens, grant instructions |
| [Development](development.md) | Build, test and change the code |

## Status

| Part | State |
| --- | --- |
| Cluster agent (tunnel client, grant controller, forwarder) | Built and tested |
| Helm chart, JIT roles, admission policies | Built and tested |
| Development gateway (multi-cluster) | Built; for trials only |
| Production gateway, access API, console | Not in this repository |
| Session recording, CLI credential helper | Not built (phase 2 of the design) |

Tested on kind (Kubernetes 1.37) by the end-to-end suite, and by hand on k3s
1.36 through a Tailscale Funnel. Not yet tested on EKS, GKE, AKS, OpenShift or
Rancher, with kubectl older than 1.31, or with more than one agent replica.
