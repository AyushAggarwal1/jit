#!/usr/bin/env bash
# End-to-end test of the agent on a local kind cluster.
#
# It starts a cluster, deploys the development gateway (a stand-in for the
# AccuKnox platform) and the agent's Helm chart, and then drives real kubectl
# calls through gateway -> tunnel -> agent -> API server.
#
#   hack/e2e-kind.sh            # build images, run, delete the cluster
#   KEEP=1 hack/e2e-kind.sh     # leave the cluster up afterwards
#   SKIP_BUILD=1 ...            # reuse the images built earlier
#
# Needs docker, kind, kubectl, helm, curl and python3. Your own kubeconfig is
# not touched: the test cluster's kubeconfig lives in a temporary directory.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CLUSTER=${CLUSTER:-jit-e2e}
KIND=${KIND:-kind}
AGENT_IMG=accuknox/jit-agent:e2e
GW_IMG=accuknox/jit-devgateway:e2e
NS=accuknox-jit
WORK=$(mktemp -d)
ADMIN="$WORK/admin.kubeconfig"
GW=https://127.0.0.1:18443
DEV=http://127.0.0.1:18444
PASS=0
FAIL=0

k() { kubectl --kubeconfig "$ADMIN" "$@"; }
say() { printf '\n== %s\n' "$*"; }
ok() { PASS=$((PASS + 1)); printf '  ok    %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$1"; [ -z "${2:-}" ] || printf '        %s\n' "$(printf '%s' "$2" | head -c 600)"; }

# expect "description" <ok|fail> [pattern] -- command...
# Runs the command; checks whether it succeeded and, if given, that its output
# matches the pattern.
expect() {
  local desc=$1 want=$2 pattern="" out rc=0
  shift 2
  if [ "$1" != "--" ]; then pattern=$1; shift; fi
  shift
  out=$("$@" 2>&1) || rc=$?
  if { [ "$want" = ok ] && [ $rc -ne 0 ]; } || { [ "$want" = fail ] && [ $rc -eq 0 ]; }; then
    bad "$desc" "exit $rc: $out"; return 0
  fi
  if [ -n "$pattern" ] && ! grep -Eqi -- "$pattern" <<<"$out"; then
    bad "$desc" "output does not match /$pattern/: $out"; return 0
  fi
  ok "$desc"
}

json() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {'d': d}))" "$1"; }
dev() { curl -sS -m 60 "$@"; }

# grant ID USER ROLE NAMESPACES TTL [REV] [OUT]
# Prints the HTTP status; writes $WORK/OUT.json and $WORK/OUT.kubeconfig (OUT defaults to ID).
grant() {
  local out=${7:-$1} body
  body=$(python3 -c "import json,sys; print(json.dumps({'id': sys.argv[1], 'user': sys.argv[2], 'email': sys.argv[2]+'@example.com', 'role': sys.argv[3], 'namespaces': [n for n in sys.argv[4].split(',') if n], 'ttl': sys.argv[5], 'rev': int(sys.argv[6])}))" "$1" "$2" "$3" "$4" "$5" "${6:-1}")
  dev -o "$WORK/$out.json" -w '%{http_code}' -X POST "$DEV/dev/grants" -d "$body"
  python3 -c "import json,sys; d=json.load(open(sys.argv[1])); open(sys.argv[2],'w').write(d.get('kubeconfig',''))" "$WORK/$out.json" "$WORK/$out.kubeconfig" 2>/dev/null || true
}
as() { local cfg=$1; shift; kubectl --kubeconfig "$WORK/$cfg.kubeconfig" --request-timeout=20s "$@"; }

cleanup() {
  jobs -p | xargs -r kill 2>/dev/null || true
  if [ "${KEEP:-}" = 1 ]; then
    echo; echo "cluster kept: export KUBECONFIG=$ADMIN   (delete with: $KIND delete cluster --name $CLUSTER)"
  else
    "$KIND" delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

# The gateway is a NodePort that kind maps to localhost. (kubectl port-forward
# is not used: it gives up when one forwarded connection breaks.)
gateway_up() {
  for _ in $(seq 1 100); do dev "$DEV/dev/status" >/dev/null 2>&1 && return 0; sleep 0.3; done
  echo "the dev gateway is not reachable on $DEV"; exit 1
}

wait_connected() {
  for _ in $(seq 1 90); do
    [ "$(dev "$DEV/dev/status" 2>/dev/null | json "d['connected']" 2>/dev/null)" = True ] && return 0
    sleep 1
  done
  return 1
}

# ---------------------------------------------------------------- setup
say "images"
if [ "${SKIP_BUILD:-}" != 1 ]; then
  docker build -q --build-arg VERSION=e2e -t "$AGENT_IMG" "$ROOT"
  docker build -q --build-arg CMD=devgateway -t "$GW_IMG" "$ROOT"
fi

say "kind cluster $CLUSTER"
"$KIND" delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
cat >"$WORK/kind.yaml" <<YAML
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
    extraPortMappings:
      - {containerPort: 30443, hostPort: 18443, listenAddress: "127.0.0.1"}
      - {containerPort: 30444, hostPort: 18444, listenAddress: "127.0.0.1"}
YAML
"$KIND" create cluster --name "$CLUSTER" --kubeconfig "$ADMIN" --config "$WORK/kind.yaml" --wait 120s
"$KIND" load docker-image --name "$CLUSTER" "$AGENT_IMG" "$GW_IMG"

say "development gateway"
mkdir -p "$WORK/keys"
docker run --rm --user "$(id -u):$(id -g)" -v "$WORK/keys:/keys" "$GW_IMG" init --dir /keys \
  --hosts localhost,127.0.0.1,devgateway.jit-dev.svc
ENROLL_TOKEN=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
k create namespace jit-dev
k -n jit-dev create secret generic devgateway-keys --from-file="$WORK/keys"
k -n jit-dev apply -f - <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: devgateway}
spec:
  replicas: 1
  selector: {matchLabels: {app: devgateway}}
  template:
    metadata: {labels: {app: devgateway}}
    spec:
      containers:
        - name: devgateway
          image: $GW_IMG
          imagePullPolicy: Never
          args: ["serve", "--dir=/keys", "--state-file=/state/clusters.json", "--listen=:8443", "--admin-listen=:8444",
                 "--cluster-id=e2e-cluster", "--tenant-id=e2e-tenant",
                 "--enrollment-token=$ENROLL_TOKEN", "--public-url=$GW",
                 "--agent-cert-ttl=${AGENT_CERT_TTL:-24h}"]
          volumeMounts: [{name: keys, mountPath: /keys, readOnly: true}, {name: state, mountPath: /state}]
      securityContext: {fsGroup: 65532}
      volumes: [{name: keys, secret: {secretName: devgateway-keys}}, {name: state, emptyDir: {}}]
---
apiVersion: v1
kind: Service
metadata: {name: devgateway}
spec:
  type: NodePort
  selector: {app: devgateway}
  ports: [{name: tls, port: 8443, nodePort: 30443}, {name: admin, port: 8444, nodePort: 30444}]
YAML
k -n jit-dev rollout status deploy/devgateway --timeout=120s

say "workloads to reach"
for ns in shop pay; do
  k create namespace $ns
  k -n $ns run web --image=busybox:1.36 --restart=Never --port=8080 -- sh -c \
    "mkdir /www && echo hello-from-$ns > /www/index.html && echo web-started && exec httpd -f -p 8080 -h /www"
done

say "agent (Helm chart)"
helm --kubeconfig "$ADMIN" install jit-agent "$ROOT/charts/jit-agent" -n $NS --create-namespace \
  --set image.repository=accuknox/jit-agent --set image.tag=e2e --set image.pullPolicy=Never \
  --set platform.controlPlaneURL=https://devgateway.jit-dev.svc:8443 \
  --set platform.gatewayURL=wss://devgateway.jit-dev.svc:8443/v1/agents/connect \
  --set platform.tokenIssuer=https://jit.dev.local \
  --set-file platform.caBundle="$WORK/keys/ca.crt" \
  --set enrollment.token="$ENROLL_TOKEN" \
  --set guardrails.admissionPolicies=true \
  --set ceiling.maxGrantDuration=8h >/dev/null
k -n $NS rollout status deploy/jit-agent --timeout=180s
k -n shop wait --for=condition=Ready pod/web --timeout=180s
k -n pay wait --for=condition=Ready pod/web --timeout=180s
gateway_up

# ---------------------------------------------------------------- tests
say "onboarding"
if wait_connected; then ok "agent enrolled and opened the tunnel"; else bad "agent did not connect" "$(k -n $NS logs deploy/jit-agent --tail=30)"; fi
expect "identity is stored in the Secret" ok "e2e-cluster" -- bash -c "kubectl --kubeconfig $ADMIN -n $NS get secret jit-agent-identity -o jsonpath='{.data.cluster-id}' | base64 -d"
INV=$(dev "$DEV/dev/agent/inventory")
expect "inventory lists grantable namespaces" ok "True" -- json "'shop' in d['namespaces'] and 'pay' in d['namespaces']" <<<"$INV"
expect "inventory hides kube-system and the agent's namespace" ok "True" -- json "'kube-system' not in d['namespaces'] and '$NS' not in d['namespaces']" <<<"$INV"
expect "inventory lists the JIT roles" ok "True" -- json "[r['name'] for r in d['roles']] == ['jit-debug', 'jit-edit', 'jit-view']" <<<"$INV"

say "request to grant"
expect "grant is provisioned" ok "200" -- grant asha asha jit-debug shop 30m
expect "agent confirms the grant as Active" ok "Active" -- json "d['grant']['phase']" <"$WORK/asha.json"
SA=$(json "d['grant']['serviceAccount']" <"$WORK/asha.json")
expect "ServiceAccount is named after the user" ok "^jit-u-asha-" -- echo "$SA"
expect "ServiceAccount exists in the agent's namespace" ok -- k -n $NS get sa "$SA"
expect "RoleBinding exists in the granted namespace" ok "jit-debug" -- k -n shop get rolebinding jit-asha -o jsonpath='{.roleRef.name}'
expect "no RoleBinding elsewhere" fail -- k -n pay get rolebinding jit-asha
expect "cluster admin can list grants with kubectl" ok "asha@example.com.*jit-debug.*Active" -- k -n $NS get jitgrants

say "kubectl through the gateway and the tunnel"
expect "get pods" ok "web" -- as asha -n shop get pods
expect "the API server sees the user's ServiceAccount" ok "system:serviceaccount:$NS:$SA" -- as asha auth whoami
expect "logs" ok "web-started" -- as asha -n shop logs web
expect "exec" ok "hello-from-shop" -- as asha -n shop exec web -- cat /www/index.html
expect "exec with stdin" ok "42" -- bash -c "echo 'echo \$((6*7))' | kubectl --kubeconfig $WORK/asha.kubeconfig -n shop exec -i web -- sh"
as asha -n shop port-forward pod/web 18080:8080 >"$WORK/upf.log" 2>&1 &
UPF=$!
sleep 2
expect "port-forward" ok "hello-from-shop" -- curl -sS -m 10 http://127.0.0.1:18080/index.html
kill $UPF 2>/dev/null || true
expect "watch delivers events" ok "web" -- timeout 8 kubectl --kubeconfig "$WORK/asha.kubeconfig" -n shop get pods -w --request-timeout=5s

say "Kubernetes RBAC decides"
expect "another namespace is forbidden" fail "forbidden" -- as asha -n pay get pods
expect "Secrets are not in the debug role" fail "forbidden" -- as asha -n shop get secrets
expect "the debug role cannot delete pods" fail "forbidden" -- as asha -n shop delete pod web
expect "cluster-scoped resources are forbidden" fail "forbidden" -- as asha get nodes
expect "the agent's namespace is refused by the agent" fail "belongs to the access agent" -- as asha -n $NS get secrets
expect "impersonation headers are stripped" ok "system:serviceaccount:$NS:$SA" -- as asha auth whoami --as=system:admin --as-group=system:masters

say "tokens the agent rejects"
dev -X POST "$DEV/dev/token" -d '{"User":"nobody","TTL":"10m"}' | json "d['kubeconfig']" >"$WORK/nobody.kubeconfig"
expect "valid token, no grant" fail "no active just-in-time grant" -- as nobody -n shop get pods
dev -X POST "$DEV/dev/token" -d '{"User":"asha","Grant":"some-other-grant","TTL":"10m"}' | json "d['kubeconfig']" >"$WORK/wronggrant.kubeconfig"
expect "token tied to a grant that does not exist" fail "no active just-in-time grant" -- as wronggrant -n shop get pods
sed 's/token: \(.*\)..../token: \1AAAA/' "$WORK/asha.kubeconfig" >"$WORK/tampered.kubeconfig"
expect "tampered token" fail "Unauthorized|rejected" -- as tampered -n shop get pods
sed 's/token: .*/token: not-a-token/' "$WORK/asha.kubeconfig" >"$WORK/garbage.kubeconfig"
expect "garbage token" fail "Unauthorized|rejected" -- as garbage -n shop get pods
INSTR=$(json "d['instruction']" <"$WORK/asha.json")
TOKEN=$(json "d['token']" <"$WORK/asha.json")
expect "a user token is not accepted as a grant instruction" ok "401" -- dev -o /dev/null -w '%{http_code}' -X POST "$DEV/dev/raw-instruction" -d "{\"instruction\":\"$TOKEN\"}"
sed "s/token: .*/token: $INSTR/" "$WORK/asha.kubeconfig" >"$WORK/instr.kubeconfig"
expect "a grant instruction is not accepted as a user token" fail "Unauthorized|rejected" -- as instr -n shop get pods

say "one gateway, many clusters"
expect "a second cluster can be registered" ok "201" -- dev -o "$WORK/other.json" -w '%{http_code}' -X POST "$DEV/dev/clusters" -d '{"id":"other-cluster"}'
expect "it gets its own enrolment token" ok "^48$" -- json "len(d['enrollmentToken'])" <"$WORK/other.json"
expect "registering the same ID again is refused" ok "409" -- dev -o /dev/null -w '%{http_code}' -X POST "$DEV/dev/clusters" -d '{"id":"other-cluster"}'
expect "both clusters are listed, one connected" ok "\\[\\('e2e-cluster', True\\), \\('other-cluster', False\\)\\]" -- bash -c "curl -sS $DEV/dev/clusters | python3 -c \"import json,sys; print([(c['id'], c['connected']) for c in json.load(sys.stdin)['clusters']])\""
expect "grants are addressed per cluster" ok "200" -- dev -o /dev/null -w '%{http_code}' "$DEV/dev/clusters/e2e-cluster/agent/grants"
expect "a cluster with no agent connected gives a clear error" ok "not connected" -- dev -X POST "$DEV/dev/clusters/other-cluster/grants" -d '{"user":"asha","role":"jit-view","namespaces":["shop"],"ttl":"5m"}'
dev -X POST "$DEV/dev/clusters/other-cluster/token" -d '{"User":"asha","TTL":"10m"}' | json "d['kubeconfig']" | sed 's#/clusters/other-cluster#/clusters/e2e-cluster#' >"$WORK/crosscluster.kubeconfig"
expect "a token minted for another cluster is rejected by this cluster's agent" fail "different cluster" -- as crosscluster -n shop get pods
expect "kubeconfigs point at the gateway's public URL" ok "server: $GW/clusters/e2e-cluster" -- cat "$WORK/asha.kubeconfig"

say "the ceiling set at install time"
expect "role outside the ceiling is refused" ok "403" -- grant c1 asha cluster-admin shop 10m
expect "role disabled in values (jit-admin) is refused" ok "403" -- grant c2 asha jit-admin shop 10m
expect "kube-system is refused" ok "403" -- grant c3 asha jit-view kube-system 10m
expect "the agent's namespace is refused" ok "403" -- grant c4 asha jit-view $NS 10m
expect "a grant longer than the ceiling is refused" ok "403" -- grant c5 asha jit-view shop 9h
expect "refused grants leave nothing behind" ok "^1$" -- bash -c "kubectl --kubeconfig $ADMIN -n $NS get jitgrants --no-headers | wc -l"

say "guardrails (admission policies), tried as cluster admin"
expect "admin cannot bind a JIT role by hand" fail "Only the just-in-time access agent" -- k -n shop create rolebinding sneaky --clusterrole=jit-edit --user=mallory
expect "admin cannot bind a JIT ServiceAccount to another role" fail "Only the just-in-time access agent" -- k create clusterrolebinding sneaky --clusterrole=cluster-admin --serviceaccount=$NS:$SA
expect "admin cannot change the agent's RoleBinding" fail "Only the just-in-time access agent" -- k -n shop patch rolebinding jit-asha --type=json -p '[{"op":"add","path":"/subjects/-","value":{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"mallory"}}]'
expect "no other pod may run in the agent's namespace" fail "Only the just-in-time access agent may run" -- k -n $NS run intruder --image=busybox:1.36 --overrides="{\"spec\":{\"serviceAccountName\":\"$SA\"}}" -- sleep 1
expect "admin cannot mint a token for a JIT ServiceAccount" fail "Only the just-in-time access agent may request tokens" -- k -n $NS create token "$SA"
expect "no long-lived token Secret for a JIT ServiceAccount" fail "not allowed" -- k -n $NS apply -f - <<YAML
apiVersion: v1
kind: Secret
metadata: {name: forever, annotations: {kubernetes.io/service-account.name: "$SA"}}
type: kubernetes.io/service-account-token
YAML
expect "admin cannot write a JITGrant" fail "Only the just-in-time access agent may write" -- k -n $NS apply -f - <<YAML
apiVersion: jit.accuknox.com/v1alpha1
kind: JITGrant
metadata: {name: forged}
spec:
  grantID: forged
  user: {id: mallory}
  role: jit-edit
  namespaces: [shop]
  expiresAt: "2099-01-01T00:00:00Z"
YAML
expect "ordinary bindings are unaffected" ok -- k -n shop create rolebinding ordinary --clusterrole=view --user=someone

say "drift repair"
k -n shop delete rolebinding jit-asha >/dev/null
sleep 3
expect "a deleted RoleBinding is put back" ok -- k -n shop get rolebinding jit-asha
expect "access still works" ok "web" -- as asha -n shop get pods

say "overlapping grants and extension"
expect "second grant for the same user" ok "200" -- grant asha2 asha jit-view pay 30m
expect "both grants share one ServiceAccount" ok "^$SA$" -- json "d['grant']['serviceAccount']" <"$WORK/asha2.json"
expect "second namespace is reachable" ok "web" -- as asha2 -n pay get pods
OLD_EXP=$(k -n $NS get jitgrant asha2 -o jsonpath='{.spec.expiresAt}')
expect "an extension (newer revision) is accepted" ok "200" -- grant asha2 asha jit-view pay 60m 2
expect "the expiry moved" fail -- test "$OLD_EXP" = "$(k -n $NS get jitgrant asha2 -o jsonpath='{.spec.expiresAt}')"
NEW_EXP=$(k -n $NS get jitgrant asha2 -o jsonpath='{.spec.expiresAt}')
expect "an older revision is refused" ok "409" -- grant asha2 asha jit-view pay 5m 1 stale
expect "the older revision changed nothing" ok -- test "$NEW_EXP" = "$(k -n $NS get jitgrant asha2 -o jsonpath='{.spec.expiresAt}')"

say "revoke cuts open sessions"
as asha -n shop exec web -- sleep 300 >"$WORK/exec.log" 2>&1 &
EXEC_PID=$!
kubectl --kubeconfig "$WORK/asha.kubeconfig" -n shop get pods -w >"$WORK/watch.log" 2>&1 &
WATCH_PID=$!
kubectl --kubeconfig "$WORK/asha.kubeconfig" -n shop logs -f web >"$WORK/follow.log" 2>&1 &
FOLLOW_PID=$!
sleep 4
expect "exec, watch and log-follow sessions are open" ok -- bash -c "kill -0 $EXEC_PID && kill -0 $WATCH_PID && kill -0 $FOLLOW_PID"
expect "revoke" ok "Revoked" -- bash -c "curl -sS -m 60 -X POST $DEV/dev/grants/asha/revoke"
sleep 8
expect "the open exec session was closed" fail -- kill -0 $EXEC_PID
expect "the open watch was closed" fail -- kill -0 $WATCH_PID
expect "the open log follow was closed" fail -- kill -0 $FOLLOW_PID
kill $EXEC_PID $WATCH_PID $FOLLOW_PID 2>/dev/null || true
expect "calls with the revoked grant's token are refused" fail "no active just-in-time grant" -- as asha -n shop get pods
expect "the RoleBinding is gone" fail "not found" -- k -n shop get rolebinding jit-asha
expect "the ServiceAccount stays for the user's other grant" ok -- k -n $NS get sa "$SA"
expect "the other grant still works" ok "web" -- as asha2 -n pay get pods
expect "a revoked grant cannot be provisioned again" ok "409" -- grant asha asha jit-debug shop 30m 5
expect "revoking the last grant" ok "Revoked" -- bash -c "curl -sS -m 60 -X POST $DEV/dev/grants/asha2/revoke"
sleep 2
expect "the ServiceAccount is deleted with the last grant" fail "not found" -- k -n $NS get sa "$SA"

say "expiry on the agent's own timer, with the platform unreachable"
expect "short grant" ok "200" -- grant short ravi jit-view shop 25s
expect "it works" ok "web" -- as short -n shop get pods
as short -n shop get pods -w >"$WORK/watch2.log" 2>&1 &
WATCH2=$!
k -n jit-dev scale deploy/devgateway --replicas=0 >/dev/null
sleep 32
expect "RoleBinding deleted at expiry while the gateway is down" fail "not found" -- k -n shop get rolebinding jit-short
expect "ServiceAccount deleted at expiry" ok "^0$" -- bash -c "kubectl --kubeconfig $ADMIN -n $NS get sa -l jit.accuknox.com/managed-by=jit-agent --no-headers 2>/dev/null | wc -l"
expect "the grant shows as Expired" ok "Expired" -- k -n $NS get jitgrant short -o jsonpath='{.status.phase}'
kill $WATCH2 2>/dev/null || true

say "reconnect and restart"
k -n jit-dev scale deploy/devgateway --replicas=1 >/dev/null
k -n jit-dev rollout status deploy/devgateway --timeout=120s >/dev/null
gateway_up
if wait_connected; then ok "agent reconnected after the gateway came back"; else bad "agent did not reconnect" "$(k -n $NS logs deploy/jit-agent --tail=20)"; fi
expect "expired token is refused after reconnect" fail "rejected|no active" -- as short -n shop get pods
expect "grant before restart" ok "200" -- grant keep meera jit-edit shop,pay 30m
k -n $NS delete pod -l app.kubernetes.io/name=jit-agent --wait=true >/dev/null
k -n $NS rollout status deploy/jit-agent --timeout=120s >/dev/null
if wait_connected; then ok "restarted agent reconnected with its stored certificate"; else bad "restarted agent did not connect" "$(k -n $NS logs deploy/jit-agent --tail=20)"; fi
expect "it did not enrol again" ok "loaded agent identity" -- k -n $NS logs deploy/jit-agent
expect "the grant survives the restart" ok "web" -- as keep -n pay get pods
expect "the edit role reads Secrets" ok -- as keep -n shop get secrets
expect "the edit role cannot write RBAC" fail "forbidden" -- as keep -n shop create rolebinding x --clusterrole=view --user=y
expect "deleting the JITGrant as admin revokes it" ok -- k -n $NS delete jitgrant keep --wait=true
sleep 2
expect "access is gone" fail "no active just-in-time grant" -- as keep -n pay get pods
expect "bindings are gone" ok "^0$" -- bash -c "kubectl --kubeconfig $ADMIN get rolebindings -A -l jit.accuknox.com/managed-by=jit-agent --no-headers 2>/dev/null | wc -l"

say "helm upgrade"
expect "the chart upgrades in place" ok "deployed|upgraded" -- helm --kubeconfig "$ADMIN" upgrade jit-agent "$ROOT/charts/jit-agent" -n $NS --reuse-values --set logLevel=debug
k -n $NS rollout status deploy/jit-agent --timeout=120s >/dev/null
if wait_connected; then ok "the upgraded agent reconnected without enrolling again"; else bad "upgraded agent did not connect" "$(k -n $NS logs deploy/jit-agent --tail=20)"; fi
expect "the JIT roles kept their aggregated rules" ok "pods" -- k get clusterrole jit-view -o jsonpath='{.rules[*].resources}'

say "agent log"
k -n $NS logs deploy/jit-agent --tail=12 | cut -c1-220

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
