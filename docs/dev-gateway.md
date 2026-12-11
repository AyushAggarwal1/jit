# Development gateway

`cmd/devgateway` stands in for the platform: token service, access gateway and
a minimal access API in one process. Use it to try the agent on real clusters
before the production gateway exists. One gateway serves any number of
clusters.

**For trials only.** Compared with the production design it:

- keeps its CA key, signing key and enrolment tokens in plain files;
- has an admin API with no sign-in, which must stay on localhost;
- does not check tokens itself (the agent does) and writes no access log;
- accepts an enrolment token more than once;
- is a single process with no replicas.

## 1. Choose the address

Agents and kubectl users both connect to the gateway's **public URL**. Pick a
host name that the clusters, and anyone you give a kubeconfig to, can reach.

| Where the gateway runs | Address |
| --- | --- |
| A VM with a public name | `https://gw.example.com` |
| Your laptop, clusters elsewhere | A raw TCP tunnel to it, for example Tailscale Funnel (below) |
| Same network as the clusters | The host's name or IP on that network, with the port |

The connection must reach the gateway as raw TLS. A tunnel or load balancer
that terminates TLS (an HTTP tunnel, a layer-7 ingress) strips the agent's
client certificate, and the tunnel will not come up.

## 2. Start it

```sh
docker build --build-arg CMD=devgateway -t jit-devgateway .

mkdir -p ~/jit-gw/keys ~/jit-gw/state && cd ~/jit-gw
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/keys:/keys" jit-devgateway \
  init --dir /keys --hosts localhost,127.0.0.1,gw.example.com

docker run -d --name jit-gw --restart unless-stopped --user "$(id -u):$(id -g)" \
  -v "$PWD/keys:/keys:ro" -v "$PWD/state:/state" \
  -p 443:8443 -p 127.0.0.1:8444:8444 jit-devgateway \
  serve --dir /keys --state-file /state/clusters.json \
  --listen :8443 --admin-listen :8444 \
  --tenant-id my-tenant --public-url https://gw.example.com
```

- `init` creates a private CA, the server certificate for the names in
  `--hosts`, and the token signing key. Run it once. Running it again makes a
  new CA, and every agent then has to [enrol again](installation.md#enrolling-again).
- `keys/ca.crt` is what agents and kubeconfigs trust. It is not secret.
  `ca.key` and `signing.key` are.
- `state/clusters.json` holds the registered clusters and their tokens.

### With Tailscale Funnel

Funnel gives a laptop a stable public name without a public IP.

```sh
sudo tailscale funnel --bg --tcp 443 tcp://localhost:8443
tailscale funnel status        # shows <machine>.<tailnet>.ts.net
```

Use the plain `--tcp` mode, not `https` or `--tls-terminated-tcp`. Publish the
gateway on localhost (`-p 127.0.0.1:8443:8443`), put the `ts.net` name in
`--hosts`, and use `https://<machine>.<tailnet>.ts.net` as `--public-url`.

A cluster that runs on the same machine as the gateway (kind, minikube) cannot
use the Funnel name: there it resolves to the machine's own Tailscale address,
which containers cannot reach.

### Flags of `serve`

| Flag | Default | Meaning |
| --- | --- | --- |
| `--dir` | required | Directory written by `init` |
| `--state-file` | `DIR/clusters.json` | Cluster registry; must be writable |
| `--listen` | `:8443` | TLS address for agents and kubectl |
| `--admin-listen` | `127.0.0.1:8444` | Admin API, plain HTTP, no sign-in |
| `--public-url` | `https://localhost:8443` | Address written into kubeconfigs and returned for Helm |
| `--tenant-id` | `dev-tenant` | Tenant of clusters registered without one |
| `--issuer` | `https://jit.dev.local` | Issuer of the tokens; the agents' `platform.tokenIssuer` |
| `--agent-cert-ttl` | `24h` | Lifetime of agent certificates |
| `--admin-allowed-hosts` | none | Extra host names the admin address answers to; IP addresses and `localhost` always work |
| `--cluster-id`, `--enrollment-token` | none | Register one cluster at startup and make it the default for the short admin paths |

## 3. Add a cluster

```sh
curl -s -X POST http://127.0.0.1:8444/dev/clusters -d '{"id":"prod-eu"}'
```

The answer holds the enrolment token and the Helm values:

```json
{
  "id": "prod-eu",
  "tenant": "my-tenant",
  "enrollmentToken": "…",
  "helmValues": {
    "platform.controlPlaneURL": "https://gw.example.com",
    "platform.gatewayURL": "wss://gw.example.com/v1/agents/connect",
    "platform.tokenIssuer": "https://jit.dev.local",
    "enrollment.token": "…"
  },
  "caBundle": "-----BEGIN CERTIFICATE-----…"
}
```

Install the agent on that cluster with those values and the CA:

```sh
helm install jit-agent ./charts/jit-agent -n accuknox-jit --create-namespace \
  --set image.repository=<registry>/jit-agent --set image.tag=0.1.0 \
  --set platform.controlPlaneURL=https://gw.example.com \
  --set platform.gatewayURL=wss://gw.example.com/v1/agents/connect \
  --set platform.tokenIssuer=https://jit.dev.local \
  --set-file platform.caBundle=$HOME/jit-gw/keys/ca.crt \
  --set enrollment.token=<enrollmentToken>
```

Repeat for each cluster with a new ID. Then:

```sh
curl -s http://127.0.0.1:8444/dev/clusters
# {"clusters":[{"id":"prod-eu","tenant":"my-tenant","connected":true,...}]}
```

## 4. Grant, use, revoke

```sh
# Grant: asha gets jit-debug in "shop" for 30 minutes
curl -s -X POST http://127.0.0.1:8444/dev/clusters/prod-eu/grants \
  -d '{"id":"demo","user":"asha","email":"asha@example.com","role":"jit-debug","namespaces":["shop"],"ttl":"30m"}' \
  | python3 -c "import json,sys; print(json.load(sys.stdin)['kubeconfig'])" > asha.kubeconfig

# Use
kubectl --kubeconfig asha.kubeconfig -n shop get pods
kubectl --kubeconfig asha.kubeconfig -n shop exec -it <pod> -- sh

# Extend: same id, higher rev, new ttl counted from now
curl -s -X POST http://127.0.0.1:8444/dev/clusters/prod-eu/grants \
  -d '{"id":"demo","user":"asha","email":"asha@example.com","role":"jit-debug","namespaces":["shop"],"ttl":"2h","rev":2}'

# Revoke
curl -s -X POST http://127.0.0.1:8444/dev/clusters/prod-eu/grants/demo/revoke
```

The kubeconfig can be handed to someone else as it is: it points at the public
URL and trusts the gateway's CA. It contains the user's token, which works
until the grant ends, so send it the way you would send a password.

An extension returns a new kubeconfig with a token for the new period. The old
token stops at its original time.

## Console

The gateway serves a small web console on the admin address:
<http://127.0.0.1:8444/>. It does in a browser what the calls above do with
curl, as a stand-in for the real console screens.

| In the console | What happens |
| --- | --- |
| Register a cluster | Adds it and shows the Helm command for its agent, with a link to `ca.crt`. An offline cluster shows the command again |
| Request access | Pick user, role, namespaces and duration from what the cluster's agent reports. The grant is created at once; there is no approval step |
| Kubeconfig | Shown once after a grant or an extension, to download or copy. The gateway keeps no copy |
| Grants table | Every grant on the cluster with its state and time left; `+30 min` extends, `Revoke` ends it |
| Remove cluster | Takes the cluster off the gateway |

The page refreshes every five seconds. Like the admin API it has no sign-in,
so it is reachable only where the admin address is: keep that on localhost.
Requests from other web sites are refused, and the admin address answers only
to an IP address, `localhost`, or a name listed in `--admin-allowed-hosts`.

## Admin API

All paths are under the `--admin-listen` address.

| Call | Does |
| --- | --- |
| `GET /dev/clusters` | List clusters and whether each agent is connected |
| `POST /dev/clusters` | Register a cluster. Body: `{"id": "...", "tenant": "..."}`; `tenant` is optional |
| `DELETE /dev/clusters/<id>` | Remove a cluster. A connected agent stays until its tunnel drops |
| `GET /dev/clusters/<id>/enrollment` | The enrolment token and Helm values of a cluster, as returned when it was registered |
| `GET /dev/ca.crt` | The gateway's CA certificate |
| `GET /dev/clusters/<id>/status` | One cluster's connection state |
| `POST /dev/clusters/<id>/grants` | Create or extend a grant; returns the grant, a token and a kubeconfig |
| `POST /dev/clusters/<id>/grants/<grant>/revoke` | Revoke a grant |
| `GET /dev/clusters/<id>/agent/grants` | The agent's list of grants |
| `GET /dev/clusters/<id>/agent/grants/<grant>` | One grant |
| `GET /dev/clusters/<id>/agent/inventory` | Kubernetes version, grantable namespaces and roles |
| `POST /dev/clusters/<id>/token` | Mint a user token with no grant, for testing what the agent rejects. Body: `{"User": "...", "Grant": "...", "TTL": "10m"}` |

Grant body:

| Field | Required | Meaning |
| --- | --- | --- |
| `user` | yes | Stable user ID; becomes the token's subject |
| `role` | yes | ClusterRole name |
| `namespaces` | yes, unless `clusterWide` | List of namespaces |
| `ttl` | yes | Duration from now, such as `30m` or `2h` |
| `id` | no | Grant ID; lower-case letters, digits and dashes, 53 at most. Generated when empty |
| `email` | no | Shown to cluster admins; defaults to `user` |
| `rev` | no | Revision; default 1. Raise it to change an existing grant |
| `clusterWide` | no | Bind across the cluster instead of per namespace |

When the gateway was started with `--cluster-id`, the same calls also exist
without the cluster in the path (`/dev/grants`, `/dev/status`, ...) and act on
that cluster.

## Stop

```sh
docker rm -f jit-gw
sudo tailscale funnel --tcp=443 off      # if you used Funnel
```

Grants already on the clusters still expire on time.
