#!/usr/bin/env bash
# The IF-01 feed outside a mesh, as in the IONOS demonstrator cluster's backends' namespace, proved on a
# throwaway kind cluster (deployment/helm/feed-bridge, exposure tls-proxy; docs/environments/ionos.md,
# "The IF-01 feed").
#
#   1 a kind cluster (kindnet, which enforces NetworkPolicy) and a local registry, both named for this
#     run (if01feed-<random>); cert-manager from scripts/dev/kind-cert-manager-up.sh;
#   2 the backends' namespace ztd-observability as the ztd chart renders it on the demonstrator
#     role: default deny both ways, DNS to kube-dns, and the lane between the backends (every pod of
#     the namespace but the bridge's to every other); the entry's log volume otel-entry-logs,
#     written by a stand-in for the entry, as user 10001 with owner-only files, in the format the
#     pinned collector writes (one OTLP JSON logs request per line, internal/feedforward/testdata),
#     with a rotated backup of zone A; each record stamped ztd.source=collector as the node
#     collector stamps what it reads from a pod's log file, except two that stand for records a
#     workload pushed over OTLP to the zone gateway (scripts/verify-if01-central-feed/stamp.sh
#     proves the stamping with the pinned collector);
#   3 the bridge from the working tree in tls-proxy mode, with the forwarder approving guard-a and
#     policy-a for zone A, guard-b for zone B, all from ztd-data; the ORCE from deployment/helm/orce
#     (release orce in ztd-orce, the image ORCE_IMAGE) with its feed values, the copy of the bridge's
#     ca.crt in ztd-orce as its CA;
#   4 the checks below, then everything of this run removed (KEEP=1 keeps the cluster and registry).
#
# Checks (verdict.txt, PASS or FAIL each):
#   reader-reads-snapshot     a curl pod of ztd-orce labelled as the ORCE, with the bridge's CA only,
#                             reads /v2/snapshot of zone A's guard run over TLS 1.3 and the events
#                             0..2 in order from /v2/events (the backup first, then the current file)
#   orce-feed-environment     the ORCE's process (PID 1 of its container, node, the image's entrypoint)
#                             carries FACIS_IF01_BASE_URL and NODE_EXTRA_CA_CERTS as the chart set them,
#                             and the mounted ca.crt is the bridge's (same SHA-256)
#   orce-reads-feed           Node.js in the ORCE's container reads /v2/snapshot of zone A's guard run
#                             at FACIS_IF01_BASE_URL over TLS 1.3, trusting what the chart gave it
#   runbook-verify            the JavaScript of the Verify in docs/environments/ionos.md (The IF-01 feed,
#                             step 5), as the runbook gives it, run in the chart's pod, prints the output
#                             the runbook states: 400 TLSv1.3 from_seq required. Before anything is set up,
#                             the run stops if the runbook's command or stated output differs from these
#   orce-needs-the-ca         the same read without NODE_EXTRA_CA_CERTS is refused by Node.js for the
#                             certificate: the mounted CA is what it trusts, not a skipped check
#   ca-only-for-the-feed      Node.js in the ORCE's container, trusting the CA through NODE_EXTRA_CA_CERTS
#                             only, accepts a server certificate the CA signed for the feed's name, and
#                             refuses one it signed for another host and one for an IP address: the
#                             CA's name constraints hold (permitted names, every IP address excluded)
#   server-certificate-names  the bridge's server certificate names the Service's two fully qualified
#                             names and nothing else
#   certificate-verified      the curl reader's request without the CA is refused by curl
#   tls12-refused             the same request limited to TLS 1.2 fails the handshake
#   outsider-refused          a pod with the ORCE's labels in another namespace cannot connect
#   unlabelled-refused        a pod of ztd-orce without the ORCE's labels cannot connect
#   partial-refused           a pod of ztd-orce with the first of the ORCE's two labels only cannot connect
#   backend-peer-refused      a pod of the backends' namespace, with egress to the bridge, cannot connect
#   reader-cannot-write       POST /ingest, POST /v2/snapshot, GET /healthz and GET /ingest from the reader: 404 from Envoy
#   impostor-refused          zone B's event claiming guard-a is not in the feed, counted zone_mismatch
#   unapproved-refused        zone A's connector-a event is not in the feed, counted unapproved_source
#   pushed-refused            two guard-a events in zone A's file claiming namespace ztd-data, one
#                             stamped workload (as the gateway stamps OTLP), one without a stamp, are
#                             not in the feed, counted unstamped 2
#   restart-no-duplicates     the forwarder's container killed and restarted; one event appended; the
#                             restarted forwarder posts that event only, and the feed holds 0..3 once each
#
# Environment: ZTD_EVIDENCE_DIR (required, an empty or new directory outside the repository);
# ORCE_IMAGE (required, <repository>@sha256:<digest>, the first-party ORCE image, linux/amd64, which
# the kind node pulls itself: a public package, and on an arm64 host Docker's amd64 emulation).
# Needs docker, kind, kubectl, helm, jq, OpenSSL 3, htpasswd, python3 (with PyYAML). Exit status: the
# number of failed checks, or 125 when the set-up is refused or fails.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env

die() { echo "kind.sh: $*" >&2; exit 125; }
[ -n "${ZTD_EVIDENCE_DIR:-}" ] || die "ZTD_EVIDENCE_DIR is required"
mkdir -p "$ZTD_EVIDENCE_DIR"
EVID=$(cd "$ZTD_EVIDENCE_DIR" && pwd)
case $EVID/ in "$root"/*) die "the run directory is inside the repository";; esac
[ -z "$(ls -A "$EVID")" ] || die "$EVID is not empty"
[[ "${ORCE_IMAGE:-}" =~ ^[^@]+@sha256:[a-f0-9]{64}$ ]] || die "ORCE_IMAGE must be <repository>@sha256:<digest>"
for tool in docker kind kubectl helm jq openssl htpasswd python3; do
  command -v "$tool" >/dev/null || die "$tool is required"
done
# OpenSSL 3: LibreSSL (macOS's /usr/bin/openssl) has no x509 -ext, and the runbook states OpenSSL 3's
# output (subject=CN=..., the constraints' lines) that the evidence of this run is compared with.
grep -qE '^OpenSSL ([3-9]|[1-9][0-9])\.' <<<"$(openssl version)" || die "openssl must be OpenSSL 3 or later: $(openssl version)"

# The runbook's Verify (docs/environments/ionos.md, The IF-01 feed, step 5): its JavaScript, which the
# check runbook-verify runs in the chart's pod, and the output the runbook states. The runbook's block
# is a list item's, indented three spaces; checked here, before anything is set up.
runbook_verify='
const q = require("https").get(process.env.FACIS_IF01_BASE_URL + "/v2/events?run_id=verify", {timeout: 20000}, (r) => {
  const tls = r.socket.getProtocol(); let b = "";
  r.on("data", (d) => { b += d; }).on("end", () => console.log(r.statusCode, tls, b.trim()));
});
q.on("timeout", () => q.destroy(new Error("timeout"))).on("error", (e) => console.log(e.code || e.message));'
runbook_expect="400 TLSv1.3 from_seq required"
runbook=$(cat docs/environments/ionos.md) || die "reading docs/environments/ionos.md"
# The command, its JavaScript, the end of its block and the sentence that states the output, in one run.
[[ "$runbook" == *"   kubectl -n ztd-orce exec deploy/orce -c orce -- node -e '$(printf '%s' "$runbook_verify" | sed 's/^./   &/')'
   \`\`\`

   \`$runbook_expect\` is the feed reached and trusted"* ]] \
  || die "the Verify in docs/environments/ionos.md (command or stated output) is not the one runbook-verify runs"

run=$(openssl rand -hex 3)
cluster=if01feed-$run reg_name=if01feed-registry-$run
host_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
host_reg=127.0.0.1:$host_port reg=$reg_name:5000
work=$(mktemp -d)
export KUBECONFIG=$work/kubeconfig
owned=false
# shellcheck disable=SC2317,SC2329 # invoked by the EXIT trap
cleanup() {
  rm -rf "$work/keys" # the bridge CA's key and the test certificates' keys, whatever KEEP says
  if [ "$owned" = true ] && [ -z "${KEEP:-}" ]; then
    kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
    docker rm -f "$reg_name" >/dev/null 2>&1 || true
  elif [ "$owned" = true ]; then
    echo "kept: cluster $cluster (kubeconfig $work/kubeconfig), registry $reg_name"
    return
  fi
  rm -rf "$work"
}
trap cleanup EXIT
step() { echo; echo "== $*"; }
k() { kubectl "$@"; }
failures=0
verdict() { # verdict <check> <PASS|FAIL> <detail>
  echo "$2  $1  $3" | tee -a "$EVID/verdict.txt"
  [ "$2" = PASS ] || failures=$((failures + 1))
}
until_true() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 1; done; return 1; }

# --- 1. cluster, registry, image, cert-manager --------------------------------------------------------
step "Cluster $cluster and registry $reg_name"
for c in $(kind get clusters 2>/dev/null); do [ "$c" != "$cluster" ] || die "kind cluster $cluster exists"; done
docker inspect "$reg_name" >/dev/null 2>&1 && die "registry $reg_name exists"
owned=true
kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --kubeconfig "$KUBECONFIG" --wait 120s --config - >/dev/null <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
EOF
docker run -d --name "$reg_name" --network kind -p "$host_reg:5000" "$REGISTRY_IMAGE" >/dev/null
for node in $(kind get nodes --name "$cluster"); do
  docker exec "$node" mkdir -p "/etc/containerd/certs.d/$reg"
  printf '[host."http://%s"]\n' "$reg" | docker exec -i "$node" cp /dev/stdin "/etc/containerd/certs.d/$reg/hosts.toml"
done
until_true 20 curl -sf -o /dev/null "http://$host_reg/v2/" || die "registry not answering"

step "The feed-bridge image (bridge and forwarder) from the working tree"
docker build -q -f deployment/docker/feed-bridge/Dockerfile -t "$host_reg/feed-bridge:if01feed" . >/dev/null || die "the image does not build"
docker push -q "$host_reg/feed-bridge:if01feed" >/dev/null
digest=$(docker image inspect --format '{{index .RepoDigests 0}}' "$host_reg/feed-bridge:if01feed" | sed 's/.*@//')

step "cert-manager $CERT_MANAGER_CHART_VERSION"
KUBE_CONTEXT=kind-$cluster scripts/dev/kind-cert-manager-up.sh >"$EVID/cert-manager.txt" 2>&1 || { tail -3 "$EVID/cert-manager.txt" >&2; die "cert-manager"; }

# --- 2. the backends' namespace, the entry's volume and files, the readers ---------------------------
step "ztd-observability with the demonstrator's policies, the entry's volume and its files"
ns=ztd-observability
k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Namespace
metadata: {name: $ns}
---
apiVersion: v1
kind: Namespace
metadata: {name: ztd-orce}
---
apiVersion: v1
kind: Namespace
metadata: {name: if01feed-outsider}
---
# As deployment/helm/ztd/templates/observability.yaml renders them on the demonstrator role.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny, namespace: $ns}
spec: {podSelector: {}, policyTypes: [Ingress, Egress]}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: allow-dns-egress, namespace: $ns}
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}, podSelector: {matchLabels: {k8s-app: kube-dns}}}]
      ports: [{port: 53, protocol: UDP}, {port: 53, protocol: TCP}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: allow-between-backends, namespace: $ns}
spec:
  podSelector: {matchExpressions: [{key: app.kubernetes.io/name, operator: NotIn, values: [ztd-feed-bridge]}]}
  policyTypes: [Ingress, Egress]
  ingress: [{from: [{podSelector: {matchExpressions: [{key: app.kubernetes.io/name, operator: NotIn, values: [ztd-feed-bridge]}]}}]}]
  egress: [{to: [{podSelector: {matchExpressions: [{key: app.kubernetes.io/name, operator: NotIn, values: [ztd-feed-bridge]}]}}]}]
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: otel-entry-logs, namespace: $ns}
spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 100Mi}}}
---
# The entry's stand-in: writes the files as the entry's user, owner-only.
apiVersion: v1
kind: Pod
metadata: {name: entry-writer, namespace: $ns}
spec:
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, fsGroup: 10001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: writer
      image: $CURL_IMAGE
      command: [sleep, "86400"]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: logs, mountPath: /var/lib/ztd-logs}]
  volumes: [{name: logs, persistentVolumeClaim: {claimName: otel-entry-logs}}]
EOF
k -n "$ns" wait --for=condition=Ready pod/entry-writer --timeout=180s >/dev/null || die "entry writer not ready"

# entry_lines <zone> <spec>...: record lines of the entry's file of that zone, one per spec
# "namespace|source|run|seq[|stamp]" (an IF-01 v2 decision event; ztd.source is stamp, collector by
# default, "-" for none) or "namespace|text" (a plain line, stamped collector).
entry_lines() {
  python3 - "$@" <<'PY'
import json, sys
zone = sys.argv[1]
s = lambda v: {"stringValue": v}
for spec in sys.argv[2:]:
    parts = spec.split("|")
    ns, stamp = parts[0], parts[4] if len(parts) > 4 else "collector"
    if len(parts) == 2:
        body, attrs = parts[1], []
    else:
        source, run, seq = parts[1], parts[2], int(parts[3])
        body = json.dumps({"version": 2, "run_id": run, "seq": seq, "ts": "2026-12-04T09:00:%02d.000Z" % seq,
            "source": source, "kind": "decision", "correlation_id": "corr-%s-%d" % (run, seq),
            "payload": {"state": "allowed", "rule_id": "allow-reader", "caller_spiffe_id": "spiffe://%s.trust.invalid/ns/ztd-data/sa/caller" % zone,
                        "token_subject": "not_evaluated", "resource": "GET /demo", "bundle_revision": "r1"}}, separators=(",", ":"))
        attrs = [{"key": "ztd.if01", "value": {"boolValue": True}}, {"key": "run_id", "value": s(run)}, {"key": "seq", "value": {"doubleValue": seq}}]
    res = [{"key": "k8s.namespace.name", "value": s(ns)}, {"key": "k8s.pod.name", "value": s("producer")},
        {"key": "k8s.container.name", "value": s("producer")}, {"key": "zone", "value": s(zone)}]
    if stamp != "-":
        res.append({"key": "ztd.source", "value": s(stamp)})
    print(json.dumps({"resourceLogs": [{"resource": {"attributes": res},
        "scopeLogs": [{"scope": {}, "logRecords": [{"timeUnixNano": "1796374800000000000", "body": s(body),
            "attributes": attrs + [{"key": "log.iostream", "value": s("stdout")}]}]}]}]}, separators=(",", ":")))
PY
}
entry_size() { # entry_size <file>: its size in bytes, 0 when it does not exist
  # shellcheck disable=SC2016 # expanded by the pod's shell
  k -n "$ns" exec entry-writer -- sh -c 'f="/var/lib/ztd-logs/$1"; if [ -f "$f" ]; then wc -c <"$f"; else echo 0; fi' sh "$1" | tr -d ' \r\n'
}
# write <file>: stdin appended to the entry's file, as the entry's user, owner-only. The lines travel
# as an argument, base64, not over the exec's stdin: a kubectl client may close that stream before
# its bytes arrive and leave the file empty without an error (seen with kubectl 1.37). The file must
# then have grown by exactly the bytes sent, or the run stops here instead of failing a later check.
write() {
  local bytes before after
  cat >"$work/lines"
  bytes=$(wc -c <"$work/lines" | tr -d ' ')
  [ "$bytes" -gt 0 ] || die "no lines to write to $1"
  before=$(entry_size "$1") || die "reading the size of $1 failed"
  # shellcheck disable=SC2016 # expanded by the pod's shell
  k -n "$ns" exec entry-writer -- sh -c 'umask 077; printf %s "$2" | base64 -d >> "/var/lib/ztd-logs/$1"' sh "$1" "$(base64 <"$work/lines" | tr -d '\n')" \
    || die "writing $1 failed"
  after=$(entry_size "$1") || die "reading the size of $1 failed"
  [ "$((after - before))" = "$bytes" ] || die "$1 grew by $((after - before)) bytes, not the $bytes sent"
}
entry_lines zone-a "ztd-data|guard-a|kind-guard-a|0" "ztd-data|guard-a|kind-guard-a|1" | write zone-a-2026-12-04T09-00-00.000.jsonl
entry_lines zone-a "ztd-data|plain text line" "ztd-data|guard-a|kind-guard-a|2" "ztd-data|connector-a|kind-unapproved|0" \
  "ztd-data|guard-a|kind-pushed|0|workload" "ztd-data|guard-a|kind-unstamped|0|-" | write zone-a.jsonl
entry_lines zone-b "ztd-data|guard-b|kind-guard-b|0" "ztd-data|guard-a|kind-impostor|0" "ztd-data|guard-b|kind-guard-b|1" | write zone-b.jsonl
k -n "$ns" exec entry-writer -- ls -ln /var/lib/ztd-logs >"$EVID/entry-files.txt"

# --- 3. the bridge in tls-proxy mode -----------------------------------------------------------------
step "The bridge, its Envoy and the forwarder (exposure tls-proxy)"
cat >"$EVID/values.yaml" <<EOF
exposure: tls-proxy
image: {repository: $reg/feed-bridge, digest: "$digest"}
tlsProxy:
  image: {repository: docker.io/envoyproxy/envoy, digest: "${ENVOY_IMAGE##*@}"}
  readers: [{namespace: ztd-orce, podLabels: {app.kubernetes.io/name: orce, app.kubernetes.io/instance: orce}}]
forwarder:
  zones:
    zone-a: [guard-a@ztd-data, policy-a@ztd-data]
    zone-b: [guard-b@ztd-data]
EOF
helm install ztd-feed-bridge deployment/helm/feed-bridge -n "$ns" -f "$EVID/values.yaml" --wait --timeout 5m >"$EVID/install.txt" 2>&1 \
  || { k -n "$ns" get pods,certificates >&2 || true; tail -3 "$EVID/install.txt" >&2; die "the bridge did not become ready"; }
k -n "$ns" get secret ztd-feed-bridge-ca -o jsonpath='{.data.ca\.crt}' | base64 -d >"$EVID/ca.crt"

step "Readers: a curl stand-in with the ORCE's labels, beside it a pod without labels and one with the first label only, an outsider with the ORCE's labels, a peer in the backends' namespace"
k -n ztd-orce create configmap feed-ca --from-file=ca.crt="$EVID/ca.crt" >/dev/null
client() { # client <name> <namespace> <labels, a YAML flow mapping>
  k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: $2, labels: $3}
spec:
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 100, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: c
      image: $CURL_IMAGE
      command: [sleep, "86400"]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: ca, mountPath: /ca}]
  volumes: [{name: ca, configMap: {name: feed-ca, optional: true}}]
EOF
}
client curl-reader ztd-orce '{app.kubernetes.io/name: orce, app.kubernetes.io/instance: orce}'
client unlabelled ztd-orce '{}'
client name-only ztd-orce '{app.kubernetes.io/name: orce}'
client outsider if01feed-outsider '{app.kubernetes.io/name: orce, app.kubernetes.io/instance: orce}'
client backend-peer "$ns" '{app.kubernetes.io/name: backend-peer}'
# The peer's own egress to the bridge is open, so what refuses it is the bridge's side.
k apply -f - >/dev/null <<YAML || die "the peer's egress policy"
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: backend-peer-to-bridge, namespace: $ns}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: backend-peer}}
  policyTypes: [Egress]
  egress: [{to: [{podSelector: {matchLabels: {app.kubernetes.io/name: ztd-feed-bridge}}}], ports: [{port: 8443, protocol: TCP}]}]
YAML
for p in ztd-orce/curl-reader ztd-orce/unlabelled ztd-orce/name-only if01feed-outsider/outsider "$ns/backend-peer"; do
  k -n "${p%/*}" wait --for=condition=Ready "pod/${p#*/}" --timeout=120s >/dev/null || die "pod $p not ready"
done
feed=https://ztd-feed-bridge.$ns.svc:8443
as() { local p=$1; shift; k -n "${p%/*}" exec "${p#*/}" -- "$@"; }

step "The ORCE from its chart, with the feed's address and the copy of the feed's CA (ca.crt only)"
k -n ztd-orce create secret generic if01-feed-ca --from-file=ca.crt="$EVID/ca.crt" >/dev/null || die "the CA Secret for the ORCE"
k -n ztd-orce create serviceaccount orce >/dev/null || die "the ORCE's ServiceAccount"
hash=$(htpasswd -bnBC 8 "" "$(openssl rand -hex 16)" | tr -d ':\n') || die "htpasswd"
k -n ztd-orce create secret generic orce-credentials --from-literal=ORCE_ADMIN_USER=admin \
  --from-literal=ORCE_ADMIN_PASSWORD_HASH="$hash" --from-literal=ORCE_HTTP_USER=bdd \
  --from-literal=ORCE_HTTP_PASSWORD_HASH="$hash" --from-literal=ORCE_READ_TOKEN="$(openssl rand -hex 16)" >/dev/null \
  || die "the ORCE's credentials Secret"
helm install orce deployment/helm/orce -n ztd-orce --wait --timeout 10m --set-string ingress.host=orce.example.org \
  --set-string image.repository="${ORCE_IMAGE%@*}" --set-string image.digest="${ORCE_IMAGE#*@}" \
  --set-string feed.baseUrl="$feed" --set-string feed.caSecret=if01-feed-ca >"$EVID/orce-install.txt" 2>&1 \
  || { k -n ztd-orce get pods >&2 || true; tail -3 "$EVID/orce-install.txt" >&2; die "the ORCE did not become ready"; }
# read_feed: GET /v2/snapshot of zone A's guard run at FACIS_IF01_BASE_URL with Node.js's own https,
# one JSON line: the status, the TLS protocol and the body, or the error's code.
read_feed='const u = process.env.FACIS_IF01_BASE_URL + "/v2/snapshot?run_id=kind-guard-a";
require("https").get(u, {timeout: 20000}, (r) => { const tls = r.socket.getProtocol(); let b = "";
  r.on("data", (d) => { b += d; }); r.on("end", () => console.log(JSON.stringify({status: r.statusCode, tls, body: JSON.parse(b)}))); })
  .on("timeout", function () { this.destroy(new Error("timeout")); })
  .on("error", (e) => { console.log(JSON.stringify({error: e.code || e.message})); process.exitCode = 3; });'
# The chart's pod by a label only the chart sets: the Deployment's selector (app.kubernetes.io/name, kept
# from the hand-installed ORCE) also matches the stand-ins above, so exec deploy/orce could land in one.
# Exactly one running pod that is not being deleted, or no verdict at all.
orce_pod=$(k -n ztd-orce get pods -l app.kubernetes.io/part-of=facis-ztd,app.kubernetes.io/instance=orce \
  --field-selector=status.phase=Running -o json | jq -r '.items[] | select(.metadata.deletionTimestamp == null) | .metadata.name') \
  || die "listing the ORCE's pods"
[ -n "$orce_pod" ] && [ "$(printf '%s\n' "$orce_pod" | wc -l | tr -d ' ')" = 1 ] || die "expected one running ORCE pod, found '$orce_pod'"
orce() { k -n ztd-orce exec "$orce_pod" -c orce -- "$@"; }

# --- 4. the checks -----------------------------------------------------------------------------------
step "Checks"
snapshot() { as ztd-orce/curl-reader curl -sS --cacert /ca/ca.crt "$feed/v2/snapshot?run_id=$1"; }
at_seq() { grep -q "\"as_of_seq\":$1" <<<"$(snapshot kind-guard-a 2>/dev/null)"; }
until_true 30 at_seq 2 || true
snapshot kind-guard-a >"$EVID/snapshot-kind-guard-a.json" 2>&1 || true
as ztd-orce/curl-reader curl -sS -N --max-time 3 --cacert /ca/ca.crt "$feed/v2/events?run_id=kind-guard-a&from_seq=0" >"$EVID/events-kind-guard-a.txt" 2>/dev/null || true
as ztd-orce/curl-reader curl -sS -v -o /dev/null --cacert /ca/ca.crt "$feed/v2/snapshot?run_id=kind-guard-a" 2>"$EVID/tls-handshake.txt" || true
ids=$({ grep '^id: ' "$EVID/events-kind-guard-a.txt" || true; } | cut -d' ' -f2 | paste -sd, -)
if jq -e '.version == 2 and .as_of_seq == 2 and .panels["guard-a"].state == "allowed"' "$EVID/snapshot-kind-guard-a.json" >/dev/null 2>&1 \
   && [ "$ids" = "0,1,2" ] && grep -q 'SSL connection using TLSv1.3' "$EVID/tls-handshake.txt"; then
  verdict reader-reads-snapshot PASS "as_of_seq 2, panel guard-a allowed; /v2/events ids $ids; $(grep -o 'SSL connection using [^ ]*' "$EVID/tls-handshake.txt" | head -1)"
else verdict reader-reads-snapshot FAIL "snapshot $(head -c 300 "$EVID/snapshot-kind-guard-a.json"); ids '$ids'"; fi

# The executable, not the command line: Node-RED renames its process title (node-red) once started.
orce cat /proc/1/cmdline 2>/dev/null | tr '\0' ' ' >"$EVID/orce-pid1.txt" || true
pid1_exe=$(orce readlink /proc/1/exe 2>/dev/null) || pid1_exe=""
orce cat /proc/1/environ 2>/dev/null | tr '\0' '\n' | grep -E '^(FACIS_IF01_BASE_URL|NODE_EXTRA_CA_CERTS)=' | sort >"$EVID/orce-environment.txt" || true
mounted=$(orce sha256sum /etc/ztd/if01-feed/ca.crt 2>/dev/null | cut -d' ' -f1) || mounted=""
bridge=$(openssl dgst -sha256 -r "$EVID/ca.crt" | cut -d' ' -f1) || bridge=""
if [ "$(cat "$EVID/orce-environment.txt")" = "FACIS_IF01_BASE_URL=$feed
NODE_EXTRA_CA_CERTS=/etc/ztd/if01-feed/ca.crt" ] && [ -n "$mounted" ] && [ "$mounted" = "$bridge" ] \
   && [ "${pid1_exe##*/}" = node ]; then
  verdict orce-feed-environment PASS "PID 1 $pid1_exe ($(cut -c1-60 "$EVID/orce-pid1.txt" | sed 's/ *$//')): $(paste -sd' ' "$EVID/orce-environment.txt"); the mounted ca.crt is the bridge's (sha256 $bridge)"
else verdict orce-feed-environment FAIL "PID 1 '${pid1_exe:-unread}' ('$(cut -c1-60 "$EVID/orce-pid1.txt" | sed 's/ *$//')'); $(paste -sd' ' "$EVID/orce-environment.txt"); mounted ca.crt sha256 '$mounted', the bridge's '$bridge'"; fi

# Each exec's output apart from kubectl's own messages (such as the exit code of a refused read).
orce node -e "$read_feed" >"$EVID/orce-read.json" 2>"$EVID/orce-read.stderr.txt" || true
if jq -e '.status == 200 and .tls == "TLSv1.3" and .body.as_of_seq >= 2 and .body.panels["guard-a"].state == "allowed"' "$EVID/orce-read.json" >/dev/null 2>&1; then
  verdict orce-reads-feed PASS "$(jq -c '{status, tls, as_of_seq: .body.as_of_seq, guard_a: .body.panels["guard-a"].state}' "$EVID/orce-read.json")"
else verdict orce-reads-feed FAIL "$(head -c 300 "$EVID/orce-read.json") $(head -c 200 "$EVID/orce-read.stderr.txt")"; fi

# The runbook's Verify (its JavaScript and stated output, checked against the runbook at the start), in
# the chart's pod: the runbook's own exec deploy/orce could land in a stand-in here (see orce_pod).
orce node -e "$runbook_verify" >"$EVID/runbook-verify.txt" 2>"$EVID/runbook-verify.stderr.txt" || true
if [ "$(cat "$EVID/runbook-verify.txt")" = "$runbook_expect" ]; then
  verdict runbook-verify PASS "$(cat "$EVID/runbook-verify.txt")"
else verdict runbook-verify FAIL "$(head -c 300 "$EVID/runbook-verify.txt") $(head -c 200 "$EVID/runbook-verify.stderr.txt")"; fi

# Node.js's codes for a certificate whose issuer it does not trust; anything else is not this refusal.
orce env -u NODE_EXTRA_CA_CERTS node -e "$read_feed" >"$EVID/orce-read-without-ca.json" 2>"$EVID/orce-read-without-ca.stderr.txt" || true
case $(jq -r '.error // empty' "$EVID/orce-read-without-ca.json" 2>/dev/null) in
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY|UNABLE_TO_VERIFY_LEAF_SIGNATURE|SELF_SIGNED_CERT_IN_CHAIN)
    verdict orce-needs-the-ca PASS "without NODE_EXTRA_CA_CERTS: $(jq -r .error "$EVID/orce-read-without-ca.json")";;
  *) verdict orce-needs-the-ca FAIL "$(head -c 300 "$EVID/orce-read-without-ca.json") $(head -c 200 "$EVID/orce-read-without-ca.stderr.txt")";;
esac

# The CA's name constraints, as Node.js in the ORCE applies them: three server certificates signed with
# the CA's key (read from its Secret into $work/keys and deleted after the probe with the test
# certificates' keys, or by cleanup when the run stops before), for the feed's name, for another host and for an IP address, each
# served on the ORCE container's loopback and connected to with the trust the chart gave the process
# (no ca option: NODE_EXTRA_CA_CERTS beside Node's own roots). They are valid from an hour before this
# host's clock, so a kind node whose clock is behind it does not refuse them as not yet valid.
openssl x509 -in "$EVID/ca.crt" -noout -ext nameConstraints >"$EVID/ca-name-constraints.txt" 2>&1 || true
(umask 077 && mkdir "$work/keys") || die "the keys' directory"
k -n "$ns" get secret ztd-feed-bridge-ca -o jsonpath='{.data.tls\.key}' | base64 -d >"$work/keys/ca.key" || die "the CA's key"
at() { # at <seconds from now>: that time in the form openssl ca takes, with GNU or BSD date
  date -u -d "@$(( $(date +%s) + $1 ))" +%Y%m%d%H%M%SZ 2>/dev/null || date -u -r "$(( $(date +%s) + $1 ))" +%Y%m%d%H%M%SZ
}
mkdir "$work/issued" || die "the test CA's directory"
: >"$work/index.txt"
openssl rand -hex 8 >"$work/serial" || die "the test CA's serial"
printf '[ca]\ndefault_ca = d\n[d]\ndatabase = %s/index.txt\nserial = %s/serial\nnew_certs_dir = %s/issued\ndefault_md = sha256\npolicy = p\nunique_subject = no\n[p]\ncommonName = supplied\n' \
  "$work" "$work" "$work" >"$work/ca.cnf"
leaf() { # leaf <file stem> <subjectAltName>: keys/<stem>.key and <stem>.crt in $work, signed by the CA
  openssl ecparam -name prime256v1 -genkey -noout -out "$work/keys/$1.key" \
    && openssl req -new -key "$work/keys/$1.key" -subj "/CN=$1" -out "$work/$1.csr" \
    && printf 'subjectAltName=%s\n' "$2" >"$work/$1.ext" \
    && openssl ca -batch -config "$work/ca.cnf" -cert "$EVID/ca.crt" -keyfile "$work/keys/ca.key" -notext \
         -startdate "$(at -3600)" -enddate "$(at 86400)" -extfile "$work/$1.ext" -in "$work/$1.csr" -out "$work/$1.crt" 2>/dev/null
}
other="other-host.example.org"
leaf feed "DNS:ztd-feed-bridge.$ns.svc" || die "signing the test certificate for the feed's name"
leaf other "DNS:$other" || die "signing the test certificate for $other"
leaf ip "IP:127.0.0.1" || die "signing the test certificate for 127.0.0.1"
b64() { base64 <"$1" | tr -d '\n'; }
probe='const tls = require("tls"), net = require("net");
const args = process.argv.slice(1), out = {};
const attempt = (name, key, cert) => new Promise((done) => {
  const srv = tls.createServer({key, cert}, (s) => s.end()).listen(0, "127.0.0.1", () => {
    const c = tls.connect({port: srv.address().port, host: "127.0.0.1", servername: net.isIP(name) ? undefined : name, timeout: 20000},
      () => { c.end(); srv.close(); done("accepted"); });
    c.on("timeout", () => c.destroy(new Error("timeout")));
    c.on("error", (e) => { srv.close(); done(e.message); });
  });
});
(async () => {
  for (let i = 0; i < args.length; i += 4) out[args[i]] = await attempt(args[i + 1], Buffer.from(args[i + 2], "base64"), Buffer.from(args[i + 3], "base64"));
  console.log(JSON.stringify(out));
})();'
orce node -e "$probe" feed "ztd-feed-bridge.$ns.svc" "$(b64 "$work/keys/feed.key")" "$(b64 "$work/feed.crt")" \
  other "$other" "$(b64 "$work/keys/other.key")" "$(b64 "$work/other.crt")" \
  ip 127.0.0.1 "$(b64 "$work/keys/ip.key")" "$(b64 "$work/ip.crt")" >"$EVID/ca-only-for-the-feed.json" 2>"$EVID/ca-only-for-the-feed.stderr.txt" || true
rm -rf "$work/keys"
if jq -e '.feed == "accepted" and .other == "permitted subtree violation" and .ip == "excluded subtree violation"' "$EVID/ca-only-for-the-feed.json" >/dev/null 2>&1; then
  verdict ca-only-for-the-feed PASS "the feed's name accepted; $other refused ($(jq -r .other "$EVID/ca-only-for-the-feed.json")); 127.0.0.1 refused ($(jq -r .ip "$EVID/ca-only-for-the-feed.json")); $(paste -sd' ' "$EVID/ca-name-constraints.txt" | tr -s ' ')"
else verdict ca-only-for-the-feed FAIL "$(head -c 300 "$EVID/ca-only-for-the-feed.json") $(head -c 200 "$EVID/ca-only-for-the-feed.stderr.txt")"; fi

k -n "$ns" get secret ztd-feed-bridge-tls -o jsonpath='{.data.tls\.crt}' | base64 -d \
  | openssl x509 -noout -ext subjectAltName >"$EVID/server-names.txt" 2>&1 || true
if [ "$(sed 1d "$EVID/server-names.txt" | tr -d ' ')" = "DNS:ztd-feed-bridge.$ns.svc,DNS:ztd-feed-bridge.$ns.svc.cluster.local" ]; then
  verdict server-certificate-names PASS "$(sed 1d "$EVID/server-names.txt" | tr -s ' ')"
else verdict server-certificate-names FAIL "$(head -c 300 "$EVID/server-names.txt")"; fi

# A refusal counts only as curl's own error (60 certificate, 35 handshake, 28 with "Failed to connect":
# the connection timed out, not the name lookup): an exec that failed for another reason, such as a
# pod that does not exist, is not a refusal.
refused_with() { # refused_with <output> <the start of curl's error line>
  case $1 in *"$2"*) return 0;; esac
  return 1
}
if code=$(as ztd-orce/curl-reader curl -sS -o /dev/null "$feed/v2/snapshot?run_id=kind-guard-a" 2>&1); then
  verdict certificate-verified FAIL "accepted without the CA: $code"
elif refused_with "$code" "curl: (60)"; then verdict certificate-verified PASS "without the CA: $(echo "$code" | tr '\n' ' ' | head -c 160)"
else verdict certificate-verified FAIL "not curl's certificate error: $(echo "$code" | tr '\n' ' ' | head -c 160)"; fi

if out=$(as ztd-orce/curl-reader curl -sS -o /dev/null --tls-max 1.2 --cacert /ca/ca.crt "$feed/v2/snapshot?run_id=kind-guard-a" 2>&1); then
  verdict tls12-refused FAIL "a TLS 1.2 handshake succeeded"
elif refused_with "$out" "curl: (35)"; then verdict tls12-refused PASS "TLS 1.2 at most: $(echo "$out" | tr '\n' ' ' | head -c 160)"
else verdict tls12-refused FAIL "not curl's handshake error: $(echo "$out" | tr '\n' ' ' | head -c 160)"; fi

for pair in "outsider-refused if01feed-outsider/outsider" "unlabelled-refused ztd-orce/unlabelled" "partial-refused ztd-orce/name-only" \
            "backend-peer-refused $ns/backend-peer"; do
  name=${pair% *} pod=${pair#* }
  if out=$(as "$pod" curl -sS -k -o /dev/null --connect-timeout 5 --max-time 8 "$feed/v2/snapshot?run_id=kind-guard-a" 2>&1); then
    verdict "$name" FAIL "$pod reached the feed"
  elif refused_with "$out" "curl: (28) Failed to connect"; then verdict "$name" PASS "$pod: $(echo "$out" | tr '\n' ' ' | head -c 160)"
  else verdict "$name" FAIL "$pod: not curl's connection error: $(echo "$out" | tr '\n' ' ' | head -c 160)"; fi
done

codes=""
for req in "POST /ingest" "POST /v2/snapshot?run_id=kind-guard-a" "GET /healthz" "GET /ingest"; do
  c=$(as ztd-orce/curl-reader curl -sS -o /dev/null -w '%{http_code}' --cacert /ca/ca.crt -X "${req% *}" "$feed${req#* }" 2>/dev/null || echo error)
  codes="$codes ${req%%\?*}=$c"
done
if [ "$(echo "$codes" | grep -o '=404' | wc -l | tr -d ' ')" = 4 ]; then verdict reader-cannot-write PASS "${codes# }"
else verdict reader-cannot-write FAIL "${codes# }"; fi

counters() { # the forwarder's last counters line
  k -n "$ns" logs deploy/ztd-feed-bridge -c forwarder 2>/dev/null | jq -c 'select(.msg == "feed forwarder counters") | .counters' | tail -1
}
c=$(counters) || c=""
for spec in "impostor-refused zone_mismatch 1 kind-impostor" "unapproved-refused unapproved_source 1 kind-unapproved" \
            "pushed-refused unstamped 2 kind-pushed kind-unstamped"; do
  read -r check reason count runids <<<"$spec"
  statuses="" want=""
  for runid in $runids; do
    want="$want 404"
    statuses="$statuses $(as ztd-orce/curl-reader curl -sS -o /dev/null -w '%{http_code}' --cacert /ca/ca.crt "$feed/v2/snapshot?run_id=$runid" 2>/dev/null || echo error)"
  done
  n=$(echo "$c" | jq -r --arg r "$reason" '.refused[$r] // 0')
  if [ "$statuses" = "$want" ] && [ "$n" = "$count" ]; then
    verdict "$check" PASS "/v2/snapshot of $runids:$statuses; forwarder refused.$reason = $n"
  else verdict "$check" FAIL "/v2/snapshot of $runids:$statuses; counters $c"; fi
done

# Restart: SIGTERM to the forwarder's process from an ephemeral container in its process namespace,
# as the forwarder's user; the container restarts, its emptyDir checkpoint stays.
pod=$(k -n "$ns" get pod -l app.kubernetes.io/name=ztd-feed-bridge -o jsonpath='{.items[0].metadata.name}')
before=$(k -n "$ns" get pod "$pod" -o jsonpath='{.status.containerStatuses[?(@.name=="forwarder")].restartCount}')
echo '{"securityContext": {"runAsUser": 10001, "runAsGroup": 10001, "runAsNonRoot": true, "allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}}}' >"$work/debug.json"
k -n "$ns" debug "pod/$pod" --target=forwarder --image="$CURL_IMAGE" --profile=restricted --custom="$work/debug.json" -c stopper -- kill -TERM 1 >"$EVID/restart.txt" 2>&1 || true
restarted() { [ "$(k -n "$ns" get pod "$pod" -o jsonpath='{.status.containerStatuses[?(@.name=="forwarder")].restartCount}')" -gt "$before" ] \
  && [ "$(k -n "$ns" get pod "$pod" -o jsonpath='{.status.containerStatuses[?(@.name=="forwarder")].ready}')" = true ]; }
if until_true 60 restarted; then
  k -n "$ns" logs "$pod" -c forwarder --previous >"$EVID/forwarder-before-restart.log" 2>&1 || true
  entry_lines zone-a "ztd-data|guard-a|kind-guard-a|3" | write zone-a.jsonl
  until_true 30 at_seq 3 || true
  sleep 2
  after=$(counters) || after=""
  as ztd-orce/curl-reader curl -sS -N --max-time 3 --cacert /ca/ca.crt "$feed/v2/events?run_id=kind-guard-a&from_seq=0" >"$EVID/events-after-restart.txt" 2>/dev/null || true
  ids=$({ grep '^id: ' "$EVID/events-after-restart.txt" || true; } | cut -d' ' -f2 | paste -sd, -)
  if [ "$ids" = "0,1,2,3" ] && [ "$(echo "$after" | jq -r '.accepted')" = 1 ] && [ "$(echo "$after" | jq -r '.replays')" = 0 ] \
     && ! grep -q '"kind":"gap"' "$EVID/events-after-restart.txt"; then
    verdict restart-no-duplicates PASS "restart count $before -> $((before + 1)); after the restart the forwarder posted 1 event (counters $after); /v2/events ids $ids, no gap"
  else verdict restart-no-duplicates FAIL "ids '$ids'; counters after the restart $after"; fi
else
  verdict restart-no-duplicates FAIL "the forwarder did not restart ($(tail -2 "$EVID/restart.txt" | tr '\n' ' '))"
fi

# --- evidence ----------------------------------------------------------------------------------------
k -n "$ns" logs "$pod" -c forwarder >"$EVID/forwarder.log" 2>&1 || true
k -n "$ns" logs "$pod" -c envoy >"$EVID/envoy-access.log" 2>&1 || true
{ k -n "$ns" get pods,certificates,networkpolicies -o wide; echo; k get pods -n ztd-orce --show-labels; k get pods -n if01feed-outsider --show-labels
  echo; k -n ztd-orce get deployment orce -o jsonpath='{.spec.template.spec.containers[0].image}{"\n"}'; } >"$EVID/objects.txt" 2>&1 || true
{
  echo "run: $run (cluster $cluster)"
  echo "commit: $(git rev-parse HEAD)$(git diff --quiet HEAD -- . || echo ' (with uncommitted changes)')"
  echo "kind: $(kind version)"
  echo "kubectl: $(kubectl version --client -o json | jq -r .clientVersion.gitVersion)"
  echo "docker: $(docker version --format '{{.Server.Version}} {{.Server.Arch}}')"
  echo "node image: $KIND_NODE_IMAGE"
  echo "cert-manager chart: $CERT_MANAGER_CHART_VERSION"
  echo "envoy: $ENVOY_IMAGE"
  echo "feed-bridge image: $digest (built from the working tree)"
  echo "orce image: $ORCE_IMAGE"
} >"$EVID/run.txt"
echo
echo "$failures failed check(s); evidence in $EVID"
exit "$failures"
