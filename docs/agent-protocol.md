# Agent protocol

What the platform must implement for the agent to work. The design document
names the parts (token service, access gateway) but not the wire format, so the
format below was chosen while building the agent. `cmd/devgateway` implements
all of it and is the reference.

The agent makes two kinds of outbound connection, both on port 443, and accepts
none.

| To | Flag | Used for |
| --- | --- | --- |
| Token service | `--control-plane-url` | Enrolment, certificate renewal, signing keys |
| Access gateway | `--gateway-url` | The tunnel |

The two are separate on purpose. The agent trusts the signing keys it fetches
from the token service; if the gateway served them, a gateway that had been
taken over could mint tokens.

## 1. Enrolment and renewal (token service)

`POST /v1/agents/enroll`, authenticated with `Authorization: Bearer <one-time enrolment token>`.

```json
{ "csr": "-----BEGIN CERTIFICATE REQUEST-----\n...", "agentVersion": "0.1.0" }
```

Response `200`:

```json
{ "clusterId": "c-123", "tenantId": "t-9", "certificate": "-----BEGIN CERTIFICATE-----\n..." }
```

- The CSR carries an ECDSA P-256 public key. Ignore its subject; set the
  subject from the enrolment token's cluster.
- `certificate` is the leaf, followed by any intermediates.
- The agent stores the key, the certificate and both IDs in the Secret
  `<release>-identity`.

`POST /v1/agents/renew` takes the same body and returns the same response. It
is authenticated by the agent's current certificate (mutual TLS). The agent
calls it after two thirds of the certificate's life, with a new key each time.
If the certificate expires before a renewal succeeds, the agent enrols again,
which needs a new enrolment token.

`GET /v1/agents/keys` (mutual TLS) returns the token signing keys as a JWK Set.
The agent reloads it every 15 minutes, and at once when a token names a key ID
it does not know (at most every 30 seconds).

## 2. Tunnel (gateway)

The agent opens a WebSocket to `--gateway-url` with its client certificate and
speaks the [rancher/remotedialer](https://github.com/rancher/remotedialer)
protocol. Request headers: `X-JIT-Cluster-ID`, `X-JIT-Agent-Version`. The
gateway must take the cluster ID from the certificate, not from the header.

Through the tunnel the gateway dials exactly one address: `tcp` `jit-agent:80`.
The agent refuses any other. On that connection the agent serves plain
HTTP/1.1 with two path prefixes, described next.

## 3. Kubernetes calls: `/k8s/<API server path>`

The gateway forwards the user's request unchanged, including upgrades
(WebSocket and SPDY), with the user's access token in `Authorization: Bearer`.

Access token: a JWS signed by the token service.

| Where | Value |
| --- | --- |
| Header `typ` | `jit-access+jwt` |
| Header `kid` | A key in the JWK Set |
| Header `alg` | `ES256`, `ES384`, `EdDSA`, `RS256` or `PS256` |
| `iss` | The value of `--token-issuer` |
| `aud` | `accuknox-jit` |
| `sub` | Stable user ID |
| `exp` | Required |
| `tenant`, `cluster` | Must equal the agent's IDs |
| `grant` | Optional grant ID. When set, the token dies with that grant |
| `email` | Optional, informational |

The agent answers `401` for a token it cannot verify and `403` when the user
has no active grant, both as Kubernetes `Status` objects, so kubectl prints the
message.

## 4. Agent API: `/agent/v1/...`

| Method and path | Purpose |
| --- | --- |
| `POST /agent/v1/grants[?wait=30s]` | Apply a signed grant instruction |
| `GET /agent/v1/grants` | List grants and their state |
| `GET /agent/v1/grants/{id}` | One grant |
| `GET /agent/v1/inventory` | Kubernetes version, grantable namespaces and roles, the ceiling |
| `GET /agent/v1/healthz` | Checks the tunnel path end to end |

`POST /agent/v1/grants` takes `{"instruction": "<JWS>"}`. With `wait`, the
agent answers once the grant is `Active` or `Failed`, or when the wait (60 s at
most) is over. The response is the grant:

```json
{
  "id": "g-7f3a", "phase": "Active", "rev": 1,
  "user": {"id": "u-123", "email": "asha@example.com"},
  "role": "jit-debug", "namespaces": ["shop"],
  "expiresAt": "2026-12-11T18:00:00Z",
  "serviceAccount": "jit-u-asha-0d3c1f9a2b7e",
  "roleBindings": [{"namespace": "shop", "name": "jit-g-7f3a"}]
}
```

Grant instruction: a JWS signed with the same key as access tokens.

| Where | Value |
| --- | --- |
| Header `typ` | `jit-grant+jwt` |
| `iss` | The value of `--token-issuer` |
| `aud` | `accuknox-jit-agent` |
| `iat`, `exp` | Required, at most 10 minutes apart |
| `tenant`, `cluster` | Must equal the agent's IDs |
| `grant.id` | Lower-case letters, digits and dashes, 53 characters at most |
| `grant.action` | `provision` or `revoke` |
| `grant.rev` | Integer from 1, raised for every change to the grant |
| `grant.user` | `{"id": ..., "email": ...}`; `id` must equal the access token's `sub` |
| `grant.role` | ClusterRole name |
| `grant.namespaces` | List, or `grant.clusterWide: true` |
| `grant.expiresAt` | Unix seconds |

A revoke needs only `grant.id` and `grant.action`.

How the agent applies an instruction:

| Case | Result |
| --- | --- |
| New grant ID | Stored and provisioned |
| Same ID, higher `rev` | Expiry and namespaces updated (an extension) |
| Same ID, same `rev` | No change; current state returned |
| Same ID, lower `rev` | `409` |
| Same ID, different user, role or scope | `409` |
| Grant was revoked | `409`; a revoke is final |
| Exceeds the cluster's ceiling | `403` |
| Signature, type, audience, cluster or validity wrong | `401` |

Status codes other than `200` carry `{"error": "..."}`.

Grant instructions are signed so that the gateway only carries them. With the
gateway's access alone, nobody can create or extend a grant.

## 5. Grant phases reported by the agent

| Phase | Meaning | Platform state |
| --- | --- | --- |
| `Pending` | Stored; waiting for the controller, a namespace or a role. `message` says which | Provisioning |
| `Active` | ServiceAccount and all bindings exist | Active |
| `Failed` | Can never be provisioned here. `message` says why | Failed |
| `Expired` | Expiry passed; bindings deleted | Expired |
| `Revoked` | Ended early; bindings deleted | Revoked |

Ended grants stay listed for `grantRetention` (24 h by default), then the
agent deletes the record.
