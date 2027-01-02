#!/usr/bin/env bash
# The attested-channel gateway between two zones (ZT-28, ZT-65): two kind clusters, zone A and zone
# B, each a participant zone installed by scripts/install-zone (umbrella, SPIRE, Istio, zone-policy),
# plus the zone's enrolment server (release ztd-estserver, deployment/helm/estserver), its attester
# (release ztd-cmcd, deployment/helm/cmcd), which fetches the signed metadata from that server, and
# the gateway (release ztd-atls-gateway, deployment/helm/atls-gateway), all built from the working tree. Each zone's
# evidence is provisioned the way the pipeline does it (docs/attestation-provisioning.md): rendered
# from deployment/attestation/<zone>.json and signed by the pipeline's own signing step
# (scripts/attestation-provision/sign.sh) under a metadata CA created for the run, then delivered by
# the installer, which verifies it against that CA and Git before it writes the zone's Secret. Then:
#
#   startup     each gateway role verified its own zone's evidence against Git before serving
#   fetch       each zone's attester fetched its metadata from its enrolment server, trusting that
#               server's certificate for the fetch only (cmcd's roots are the metadata CA alone),
#               and a data-plane pod gets nothing from the server
#   A -> B      a caller in zone A reaches an echo in zone B through A's egress and B's ingress over a
#               mutually attested channel: one HTTP answer, both ends recording the same channel
#               binding, TLS 1.3, the peer identity each expected
#   B -> A      the same the other way
#   plain TLS   a TLS client without the zone PKI and without attestation, reaching B's entry from
#               outside the mesh, is refused at the handshake, and the refusal is recorded
#   attester    with zone A's cmcd scaled to zero, a new call from A is refused (attester
#               unavailable); the attester back, the next call goes through
#   no server   zone A's attester started while its enrolment server is away: it waits and is not
#               Ready, a new call from A is refused; the server back, the next call goes through
#   tamper      zone A's attestation configuration changed in place (a different rootfs digest):
#               the restarted ingress's new pod refuses to serve (exit status 2, evidence_rejected)
#               and is never Ready, so the rollout keeps the verified pod; restored, it serves again
#   TRAIN       both gateways carry the train block: each zone's resolver (scripts/train-resolve/fake_tcr.py
#               over the publisher's TSPA stand-in, one pod under the lane atls-gateway-to-tcr) holds the
#               peer gateway's measurement, published by the deployment of that gateway
#               (LIFECYCLE_PUBLISH_RECORD, scripts/lifecycle.sh); both ends of
#               the A -> B and B -> A channels record that entry for their peer. Then, with zone B's
#               resolver changed: another value (CHAN-MEASUREMENT-MISMATCH), no entry
#               (CHAN-MEASUREMENT-UNPUBLISHED, and the removal served from the cache until the window
#               ends), no trust list behind the pointer (CHAN-ZONE-UNKNOWN), the resolver away
#               (CHAN-TRUST-UNREACHABLE): zone B's ingress refuses A -> B and its egress refuses
#               B -> A, each recording the code, and nothing reaches the echo; restored, both ways
#               go through again
#
#   scripts/verify-atls-gateway/verify.sh --kind [--out DIR]
#       DIR (default .dev/verify-atls-gateway) receives verdict.txt, the gateways' decision records,
#       the installer logs and environment.json. KEEP=1 keeps the two clusters and the registry.
#   scripts/verify-atls-gateway/verify.sh --kind --publication [--out DIR]
#       The publication before the deployment (ZT-35), on zone A alone, installed the same way, with no
#       channel: a first install and an upgrade of both roles go ahead only once the gateway's
#       measurement is proven in TRAIN. Each is first refused without a measurement record, with a write
#       TRAIN refuses or ignores, with a list that does not read back as written, with the record of
#       another configuration and, for the form of a framework with one writer (LIFECYCLE_VERIFY_RECORD),
#       before that writer's publication and, during the upgrade, on the publication of the other version,
#       and the new version built again on the new version's; the gateway then goes back to its first version on a publication of its own. After every refusal the
#       release, the pods of both roles and the attester, installed by the same run, are what they were. DIR
#       (default .dev/verify-train-publication) also receives publication.jsonl, one line per attempt. Its
#       cluster and registry have names of their own, whatever ATLS_CLUSTER_PREFIX and ATLS_REGISTRY_NAME say.
#
# Needs docker, kind, kubectl, helm, cilium, jq, openssl, curl, sha256sum, go, python3 with PyYAML. The two clusters
# (ztd-atls-a, ztd-atls-b) and the registry (kind-registry-atls, on 127.0.0.1:5007) are this run's; an existing one
# refuses the run. ATLS_CLUSTER_PREFIX, ATLS_REGISTRY_NAME and ATLS_HOST_REGISTRY name others, to run beside them;
# the train-tamper scripts work on the names above only.
# Exit status: the number of failed checks; 125 refused.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env

mode="" out="" publication=false
while [ $# -gt 0 ]; do
  case "$1" in
    --kind) mode=kind; shift ;;
    --publication) publication=true; shift ;;
    --out) out=$2; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 125 ;;
  esac
done
[ "$mode" = kind ] || { echo "refused: --kind" >&2; exit 125; }
if [ "$publication" = true ]; then out=${out:-.dev/verify-train-publication}; fi
out=${out:-.dev/verify-atls-gateway}
[ ! -e "$out" ] || [ -z "$(ls -A "$out")" ] || { echo "refused: $out is not empty" >&2; exit 125; }
mkdir -p "$out"
out="$(cd "$out" && pwd)"
for tool in docker kind kubectl helm cilium jq openssl curl sha256sum go python3; do
  command -v "$tool" >/dev/null || { echo "refused: $tool is required" >&2; exit 125; }
done
python3 -c 'import yaml' 2>/dev/null || { echo "refused: python3 with PyYAML is required" >&2; exit 125; }
case "$(helm version --short 2>/dev/null)" in v4.*) ;; *) echo "refused: scripts/install-zone needs Helm 4 (found $(helm version --short 2>/dev/null))" >&2; exit 125 ;; esac

zones=(a b) cluster_prefix=${ATLS_CLUSTER_PREFIX:-ztd-atls} reg_name=${ATLS_REGISTRY_NAME:-kind-registry-atls} host_reg=${ATLS_HOST_REGISTRY:-127.0.0.1:5007}
if [ "$publication" = true ]; then
  zones=(a) cluster_prefix=ztd-publication reg_name=kind-registry-publication host_reg=${ATLS_HOST_REGISTRY:-127.0.0.1:5008}
fi
cluster_of() { echo "$cluster_prefix-$1"; }
ingress_node_port=30443
# The resolver stand-in's image (the one deployment/helm/tspa-republish pins), port and framework. The
# cache window is short here; the documented 300 s is measured by scripts/verify-train-resolve.
tcr_image=docker.io/library/python@sha256:e5fa639e49b85986c4481e28faa2564b45aa8021413f31026c3856e5911618b1
tcr_port=8087 train_framework=train.test train_ttl=20
work="$(mktemp -d)"
failures=0
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
pass() { echo "PASS  $*" | tee -a "$out/verdict.txt"; }
fail() { echo "FAIL  $*" | tee -a "$out/verdict.txt"; failures=$((failures + 1)); }
step() { echo; echo "== $*"; }
owned_clusters=() registry_owned=false tspa_pf=""

# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
  local z
  if [ -n "$tspa_pf" ]; then kill "$tspa_pf" 2>/dev/null || true; fi
  for z in "${zones[@]}"; do
    [ -f "$work/kubeconfig-$z" ] || continue
    kubectl --kubeconfig "$work/kubeconfig-$z" -n ztd-data logs -l app.kubernetes.io/name=atls-gateway --all-containers --prefix --tail=-1 \
      >"$out/gateway-pods-$z.log" 2>/dev/null || true
    kubectl --kubeconfig "$work/kubeconfig-$z" -n ztd-mgmt logs -l app.kubernetes.io/name=cmcd -c cmcd --tail=200 \
      >"$out/cmcd-$z.log" 2>/dev/null || true
    kubectl --kubeconfig "$work/kubeconfig-$z" -n ztd-mgmt logs -l app.kubernetes.io/name=estserver -c estserver --tail=200 \
      >"$out/estserver-$z.log" 2>/dev/null || true
  done
  if [ -n "${KEEP:-}" ]; then
    echo "kept: $(for z in "${zones[@]}"; do printf 'cluster %s, ' "$(cluster_of "$z")"; done)registry $reg_name; kubeconfigs under $out"
    cp "$work"/kubeconfig-* "$out/" 2>/dev/null || true
    rm -rf "$work"
    return
  fi
  for z in "${owned_clusters[@]+"${owned_clusters[@]}"}"; do kind delete cluster --name "$(cluster_of "$z")" >/dev/null 2>&1 || true; done
  if [ "$registry_owned" = true ]; then docker rm -f "$reg_name" >/dev/null 2>&1 || true; fi
  rm -rf "$work"
}
trap cleanup EXIT
set -E
trap 'echo "verify-atls-gateway: command failed at line $LINENO: $BASH_COMMAND" >&2' ERR

k() { local z=$1; shift; kubectl --kubeconfig "$work/kubeconfig-$z" "$@"; }
node_ip() { docker inspect -f '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "$(cluster_of "$1")-worker"; }
peer_of() { [ "$1" = a ] && echo b || echo a; }
# list_of ZONE: the zone whose TRAIN stand-in holds ZONE's gateway: its peer's, which asks for it, or,
# with one zone, its own.
list_of() { if [ "$publication" = true ]; then echo "$1"; else peer_of "$1"; fi; }
# peer_address ZONE: where ZONE's egress dials. With one zone there is no peer, and no call is made.
peer_address() { if [ "$publication" = true ]; then echo 192.0.2.1; else node_ip "$(peer_of "$1")"; fi; }
# events ZONE ROLE: the decisions a gateway role recorded, one JSON object per line, from every pod
# of the role that exists (a rollout has two for a while; a Deployment's log would show one of them).
events() { k "$1" -n ztd-data logs -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=$2" -c atls-gateway --tail=-1 2>/dev/null | grep '^{' || true; }
# await ZONE ROLE JQ [SECONDS]: wait until a recorded decision matches JQ.
await() {
  local deadline=$(($(date +%s) + ${4:-60}))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if events "$1" "$2" | jq -e "select($3)" >/dev/null 2>&1; then return 0; fi
    sleep 2
  done
  return 1
}

# finish: the run's environment and its verdict.
finish() {
  jq -n --arg proof "${1:-verify-atls-gateway}" --arg started "$started" --arg ended "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg commit "$(git rev-parse HEAD)" \
    --arg dirty "$([ -z "$(git status --porcelain)" ] && echo false || echo true)" --arg cmc "$cmc_version" \
    --arg k8s "$(kubectl --kubeconfig "$work/kubeconfig-a" version -o json 2>/dev/null | jq -r .serverVersion.gitVersion)" \
    --arg kind_node "$KIND_NODE_IMAGE" --arg go "$(go version | awk '{print $3}')" --argjson failures "$failures" \
    --arg gateway "$digest_gateway" --arg cmcd "$digest_cmcd" --arg estserver "$digest_estserver" --arg platform "$platform" \
    '{proof: $proof, started: $started, ended: $ended, commit: $commit, dirty: ($dirty == "true"), cmc_version: $cmc,
      kubernetes: $k8s, kind_node_image: $kind_node, go: $go, platform: $platform, images: {"atls-gateway": $gateway, cmcd: $cmcd, estserver: $estserver}, failures: $failures}' \
    >"$out/environment.json"
  echo
  if [ "$failures" -eq 0 ]; then
    echo "verdict: all checks passed" | tee -a "$out/verdict.txt"
  else
    echo "verdict: $failures check(s) failed" | tee -a "$out/verdict.txt"
  fi
  exit "$failures"
}

# --- 0. refuse to touch what is not ours -------------------------------------------------------
for z in "${zones[@]}"; do
  if kind get clusters 2>/dev/null | grep -Fxq "$(cluster_of "$z")"; then
    echo "refused: kind cluster $(cluster_of "$z") exists" >&2; exit 125
  fi
done
if docker inspect "$reg_name" >/dev/null 2>&1; then echo "refused: registry $reg_name exists" >&2; exit 125; fi

# --- 1. tools and images from the working tree ---------------------------------------------------
step "The gateway, attester and enrolment server images, and the provisioning tools, from the working tree"
cmc=github.com/Fraunhofer-AISEC/cmc
cmc_version=$(go list -m -f '{{.Version}}' "$cmc")
mkdir -p "$work/bin"
# The signing step's tools, as the pipeline builds them: metatool and attestation-provision.
scripts/attestation-provision/sign.sh --build-tools "$work/bin" >/dev/null
# Built for the platform the kind nodes run, the Docker server's own (linux/amd64 on the runners and
# the zones, linux/arm64 on an Apple-silicon workstation); the release builds are linux/amd64.
platform=linux/$(docker version -f '{{.Server.Arch}}')
for image in atls-gateway cmcd estserver; do
  docker build -q --platform "$platform" -f "deployment/docker/$image/Dockerfile" -t "$host_reg/$image:atls" . >/dev/null
done
# Built on every run: the admission charts are packaged from the checkout, and an archive of an earlier
# state of them is refused below.
helm repo add gatekeeper https://open-policy-agent.github.io/gatekeeper/charts >/dev/null 2>&1 || true
helm dependency build deployment/helm/ztd >/dev/null
scripts/ci/verify-chart-dependencies.sh deployment/helm/ztd >/dev/null

# --- 2. the PKIs of the run ------------------------------------------------------------------------
# cert NAME SUBJECT ISSUER EXTENSIONS: a P-256 key and certificate for NAME, signed by ISSUER ("self").
pki=$work/pki; mkdir -p "$pki"
cert() {
  local name=$1 subject=$2 issuer=$3
  printf '[req]\ndistinguished_name=dn\n[dn]\n[v3]\n%s\n' "$4" >"$pki/$name.cnf"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out "$pki/$name.key" 2>/dev/null
  if [ "$issuer" = self ]; then
    openssl req -new -x509 -sha256 -days 2 -key "$pki/$name.key" -subj "$subject" -config "$pki/$name.cnf" -extensions v3 -out "$pki/$name.pem" 2>/dev/null
  else
    openssl req -new -sha256 -key "$pki/$name.key" -subj "$subject" -config "$pki/$name.cnf" -out "$pki/$name.csr" 2>/dev/null
    openssl x509 -req -sha256 -days 2 -in "$pki/$name.csr" -CA "$pki/$issuer.pem" -CAkey "$pki/$issuer.key" -CAcreateserial \
      -extfile "$pki/$name.cnf" -extensions v3 -out "$pki/$name.pem" 2>/dev/null
  fi
}
ca_ext=$'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign'
leaf_ext=$'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature'
step "PKIs of the run: the metadata CA and pipeline signer; the zone PKI issuing both gateways' identities"
cert metadata-ca "/CN=ztd attestation metadata CA" self "$ca_ext"
cert signer "/CN=ztd pipeline metadata signer" metadata-ca "$leaf_ext"
cert zone-ca "/CN=ztd zone PKI" self "$ca_ext"
for z in "${zones[@]}"; do
  cert "gateway-$z" "/CN=zone-$z gateway" zone-ca "$leaf_ext"$'\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=URI:spiffe://zone-'"$z"'/gateway'
done
# A client holding a certificate outside the zone PKI, speaking TLS and no attestation.
cert stranger-ca "/CN=not the zone PKI" self "$ca_ext"
cert stranger "/CN=stranger" stranger-ca "$leaf_ext"$'\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:spiffe://zone-a/gateway'

# --- 3. the two zones ---------------------------------------------------------------------------
# zone_up ZONE: a kind cluster with Cilium as the zones run it (cni.exclusive=false), one worker.
zone_up() {
  local z=$1 cluster
  cluster=$(cluster_of "$z")
  export KUBECONFIG="$work/kubeconfig-$z"
  owned_clusters+=("$z")   # before creating: a half-created cluster is this run's to delete
  kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --wait 0s --config - <<EOF >"$out/kind-create-$z.txt" 2>&1
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking: {disableDefaultCNI: true}
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
nodes:
  - role: control-plane
  - role: worker
EOF
  chmod 600 "$KUBECONFIG"
  local node
  for node in $(kind get nodes --name "$cluster"); do
    docker exec "$node" mkdir -p "/etc/containerd/certs.d/$reg_name:5000"
    printf '[host."http://%s:5000"]\n' "$reg_name" | docker exec -i "$node" cp /dev/stdin "/etc/containerd/certs.d/$reg_name:5000/hosts.toml"
  done
  helm repo add cilium https://helm.cilium.io/ >/dev/null 2>&1 || true
  helm repo update cilium >/dev/null
  helm upgrade --install cilium cilium/cilium --version 1.20.2 -n kube-system --kube-context "kind-$cluster" \
    --set cni.exclusive=false --set ipam.mode=kubernetes --set image.pullPolicy=IfNotPresent --set operator.replicas=1 \
    --wait --timeout 10m >"$out/cilium-install-$z.txt" 2>&1
  kubectl wait --for=condition=Ready nodes --all --timeout=5m >/dev/null
  unset KUBECONFIG
}
step "Two kind zones with Cilium"
for z in "${zones[@]}"; do zone_up "$z"; done
# The registry joins kind's Docker network, which exists once the first cluster does (a fresh host has
# none); both zones' nodes were pointed at it by name when they were created.
docker run -d --name "$reg_name" --network kind -p "$host_reg:5000" "$REGISTRY_IMAGE" >/dev/null
registry_owned=true
for _ in $(seq 1 30); do curl -sf -o /dev/null "http://$host_reg/v2/" && break; sleep 1; done
for image in atls-gateway cmcd estserver; do docker push -q "$host_reg/$image:atls" >/dev/null; done
# digest_of IMAGE: the digest the registry holds for the pushed image.
digest_of() { docker image inspect --format '{{index .RepoDigests 0}}' "$host_reg/$1:atls" | sed 's/.*@//'; }
digest_gateway=$(digest_of atls-gateway) digest_cmcd=$(digest_of cmcd) digest_estserver=$(digest_of estserver)
kind_subnet=$(docker network inspect kind -f '{{json .IPAM.Config}}' | jq -r '[.[] | .Subnet | select(contains(":") | not)][0] // empty')
[ -n "$kind_subnet" ] || { echo "no IPv4 subnet on the kind network" >&2; exit 1; }
for z in "${zones[@]}"; do echo "zone $z: worker $(node_ip "$z")"; done

# --- 4. each zone's evidence, provisioned as the pipeline does it ------------------------------------
# provision ZONE: the pipeline's signing step on the zone's file in Git, with the run's signer under
# the run's metadata CA; it leaves the zone's material in $work/material/zone-ZONE.
provision() {
  local z=$1
  scripts/attestation-provision/sign.sh --key "$pki/signer.key" --cert "$pki/signer.pem" --ca "$pki/metadata-ca.pem" \
    --zone "deployment/attestation/zone-$z.json" --out "$work/material" --signed-at "$started" --bin "$work/bin" \
    >>"$out/sign-$z.log" 2>&1 || { fail "zone $z: the signing step: $(tail -3 "$out/sign-$z.log")"; exit "$failures"; }
}
step "Each zone's evidence from deployment/attestation/<zone>.json, signed by the run's pipeline signer"
for z in "${zones[@]}"; do provision "$z"; done

# --- 5. the zone files and the base releases ----------------------------------------------------------
zone_file() {
  local z=$1 peer
  peer=$(peer_of "$z")
  python3 - deployment/helm/ztd/ci/values.yaml "$work/zone-$z.yaml" "$z" "$peer" "$(peer_address "$z")" "$ingress_node_port" "$kind_subnet" \
    "$reg_name:5000/atls-gateway@$digest_gateway" "$reg_name:5000/cmcd@$digest_cmcd" "$pki/zone-ca.pem" "$pki/metadata-ca.pem" \
    "$reg_name:5000/estserver@$digest_estserver" "$tcr_port" "$train_ttl" "$(cluster_of "$z")-worker" <<'PY'
import sys, yaml
src, dst, z, peer, peer_ip, node_port, subnet, gw_image, cmcd_image, zone_ca, metadata_ca, est_image, tcr_port, train_ttl, worker = sys.argv[1:]
zone = yaml.safe_load(open(src))
zone["zone"]["name"] = f"zone-{z}"
image = lambda ref: {"repository": ref.split("@")[0], "digest": ref.split("@")[1]}
zone["estserver"] = {"install": True, "namespace": "ztd-mgmt", "values": {
    "image": image(est_image), "metadataConfigMap": "attestation-metadata", "tlsSecret": "estserver-tls"}}
zone["cmcd"] = {"install": True, "namespace": "ztd-mgmt", "values": {"image": image(cmcd_image), "materialSecret": "cmcd-material"}}
zone["atlsGateway"] = {"install": True, "namespace": "ztd-data", "values": {
    "image": image(gw_image), "tlsSecret": "atls-gateway-tls", "trustCaCert": open(zone_ca).read(),
    "attestation": {"metadataCaCert": open(metadata_ca).read(), "timeoutSeconds": 60},
    "train": {"enabled": True, "tcr": f"http://tcr.ztd-mgmt.svc.cluster.local:{tcr_port}", "ttlSeconds": int(train_ttl), "resolveTimeoutSeconds": 5},
    # The entry on the zone's worker, its source address kept: the peer's egress leaves its node with
    # that node's address, and the lane admits the kind network the two zones share.
    "nodeSelector": {"kubernetes.io/hostname": worker},
    "ingress": {"enabled": True, "peerIdentity": f"spiffe://zone-{peer}/gateway",
                "upstream": {"name": "ztd-echo", "port": 8080},
                "service": {"type": "NodePort", "port": 443, "nodePort": int(node_port), "externalTrafficPolicy": "Local"},
                "sourceRanges": [subnet]},
    "egress": {"enabled": True, "callers": [{"serviceAccount": "ztd-caller", "podSelector": {"app.kubernetes.io/name": "ztd-caller"}}],
               "peer": {"name": f"zone-{peer}", "address": peer_ip, "port": int(node_port), "identity": f"spiffe://zone-{peer}/gateway"}}}}
yaml.safe_dump(zone, open(dst, "w"), sort_keys=False)
PY
  cp "$work/zone-$z.yaml" "$out/zone-$z.yaml"
}
step "The base releases of each zone through scripts/install-zone (umbrella, SPIRE, Istio, zone-policy)"
for z in "${zones[@]}"; do
  zone_file "$z"
  if ZONE_VALUES="$work/zone-$z.yaml" KUBE_CONTEXT="kind-$(cluster_of "$z")" KUBECONFIG="$work/kubeconfig-$z" \
      scripts/install-zone/install.sh install ztd spire-crds spire istio-base istiod istio-cni zone-policy >"$out/install-base-$z.txt" 2>&1; then
    pass "zone $z: base releases installed (umbrella, SPIRE, Istio sidecar mode, zone-policy)"
  else
    fail "zone $z: base releases: $(tail -3 "$out/install-base-$z.txt")"; exit "$failures"
  fi
done

# --- 5b. each zone's TRAIN resolver -------------------------------------------------------------------
# One pod in the management plane under the label and account the umbrella's lane atls-gateway-to-tcr
# names: the TCR stand-in (port 8087, what the gateway asks) and, on the pod's loopback, the TSPA
# stand-in whose list it reads. The list is the pod's memory, so a replaced pod starts empty.
# It resolves both zones: the peer's, for each channel, and its own, which the zone's gateway asks for its
# own measurement before it serves.
train_secret=$(openssl rand -hex 16)
tcr_up() {
  local z=$1
  k "$z" -n ztd-mgmt create configmap train-stand-in --from-file=scripts/train-resolve/fake_tcr.py \
    --from-file=scripts/train-publish/fake_tspa.py --from-file=scripts/train-publish/tsp-schema.json >/dev/null
  k "$z" -n ztd-mgmt create secret generic train-stand-in --from-literal=secret="$train_secret" >/dev/null
  k "$z" -n ztd-mgmt apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ServiceAccount
metadata: {name: tcr}
automountServiceAccountToken: false
---
apiVersion: v1
kind: Service
metadata: {name: tcr}
spec: {selector: {app.kubernetes.io/name: tcr}, ports: [{name: http, port: $tcr_port, targetPort: $tcr_port}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: ztd-tcr}
spec:
  strategy: {type: Recreate}
  selector: {matchLabels: {app.kubernetes.io/name: tcr}}
  template:
    metadata:
      labels: {app.kubernetes.io/name: tcr, spiffe.io/spire-managed-identity: "true"}
      annotations: {sidecar.istio.io/nativeSidecar: "true"}
    spec:
      serviceAccountName: tcr
      automountServiceAccountToken: false
      terminationGracePeriodSeconds: 2
      securityContext: {runAsNonRoot: true, runAsUser: 65532, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: tcr
          image: $tcr_image
          env: [{name: POINTER, value: zone-$(peer_of "$z")}]
          command: [python3, /srv/fake_tcr.py, --bind, 0.0.0.0, --port, "$tcr_port", --tspa, "http://127.0.0.1:16003/tspa-service", --pointer, "\$(POINTER)=$train_framework", --pointer, "zone-$z=$train_framework", --log, /tmp/tcr.jsonl]
          ports: [{name: http, containerPort: $tcr_port}]
          readinessProbe: {httpGet: {path: /actuator/health, port: $tcr_port}}
          volumeMounts: [{name: srv, mountPath: /srv, readOnly: true}, {name: tmp, mountPath: /tmp}]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
        - name: tspa
          image: $tcr_image
          env: [{name: FAKE_TSPA_SECRET, valueFrom: {secretKeyRef: {name: train-stand-in, key: secret}}}]
          command: [python3, /srv/fake_tspa.py, --port, "16003"]
          volumeMounts: [{name: srv, mountPath: /srv, readOnly: true}]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumes:
        - {name: srv, configMap: {name: train-stand-in}}
        - {name: tmp, emptyDir: {}}
EOF
  k "$z" -n ztd-mgmt rollout status deploy/ztd-tcr --timeout=240s >/dev/null \
    || { k "$z" -n ztd-mgmt describe pods -l app.kubernetes.io/name=tcr >"$out/tcr-pods-$z.txt" 2>&1 || true; return 1; }
}
# tspa_open ZONE: a port-forward to the zone's TSPA stand-in, with the publisher's environment; the
# trust list is created when the pod's is new. tspa_close ends it.
tspa_open() {
  local z=$1 port=""
  : >"$work/pf.log"
  kubectl --kubeconfig "$work/kubeconfig-$z" -n ztd-mgmt port-forward deploy/ztd-tcr :16003 >"$work/pf.log" 2>&1 &
  tspa_pf=$!
  for _ in $(seq 1 60); do
    port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$work/pf.log" | head -1)
    [ -n "$port" ] && curl -sf --max-time 2 -o /dev/null "http://127.0.0.1:$port/tspa-service/actuator/health" && break
    sleep 1
  done
  [ -n "$port" ] || { echo "no port-forward to zone $z's TSPA stand-in: $(cat "$work/pf.log")" >&2; tspa_close; return 1; }
  export TSPA_URL="http://127.0.0.1:$port/tspa-service" TSPA_FRAMEWORK=$train_framework OIDC_CLIENT_ID=publisher OIDC_CLIENT_SECRET=$train_secret
  export OIDC_TOKEN_URL="http://127.0.0.1:$port/realms/test/protocol/openid-connect/token"
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "$TSPA_URL/tspa/v1/$train_framework/trust-list")" = 404 ]; then
    curl -sS -o /dev/null -X PUT -H 'Authorization: Bearer enrolltf-token' -H 'Content-Type: application/json' \
      --data-binary '{"TrustServiceStatusList":{"FrameworkInformation":{"FrameworkName":{"Name":"'"$train_framework"'"}}}}' \
      "$TSPA_URL/tspa/v1/init/json/$train_framework/trust-list"
  fi
}
tspa_close() { kill "$tspa_pf" 2>/dev/null || true; wait "$tspa_pf" 2>/dev/null || true; tspa_pf=""; }
# record ZONE FILE [VALUE] [MATERIAL]: the measurement record of ZONE's gateway, from the material the
# signing step made of the zone file, or with VALUE in place of its template hash.
record() {
  local material=${4:-$work/material}
  jq -n --slurpfile m "$material/zone-$1/measurements.json" --slurpfile e "$material/zone-$1/expected.json" \
    --arg z "zone-$1" --arg img "$reg_name:5000/atls-gateway@$digest_gateway" --arg commit "$(git rev-parse HEAD)" --arg v "${3:-}" '
    ($m[0].events[] | select(.name == "atls-gateway") | .ctrData) as $c
    | {component: "atls-gateway", zone: $z, serviceTypeIdentifier: "spiffe://\($z)/gateway", image: $img,
       measurement: {type: "TEEM-sha256", value: (if $v == "" then $e[0].template_hashes["atls-gateway"] else $v end),
                     configSha256: $c.configSha256, rootfsSha256: $c.rootfsSha256},
       source: {commit: $commit, tool: "scripts/attestation-provision/sign.sh"}}' >"$2"
}
# published ZONE: the UUID of the entry the publisher last wrote in ZONE's list (the peer gateway's).
published() { sed -n 's/^EVENT_JSON=//p' "$out/train-publish-$1.txt" | tail -1 | jq -r .uuid; }
# train_write ZONE ACTION [VALUE]: the publisher's ACTION on the peer gateway's entry in ZONE's list.
train_write() {
  local z=$1 action=$2 rc=0
  record "$(peer_of "$z")" "$work/record.json" "${3:-}"
  tspa_open "$z" || return 1
  scripts/train-publish/publish.sh "$action" --record "$work/record.json" --out "$work/train-publish-$z" >>"$out/train-publish-$z.txt" 2>&1 || rc=$?
  tspa_close
  return "$rc"
}
step "Each zone's TRAIN resolver (the TCR stand-in), its trust list empty"
for z in "${zones[@]}"; do
  tcr_up "$z"
  if tspa_open "$z"; then tspa_close; else fail "zone $z: no TSPA stand-in"; exit "$failures"; fi
done

# --- 6. the material, then the attester and the gateway ---------------------------------------------------
# install_releases ZONE LOG RELEASE...: the installer, with the zone's file and the run's material and CA.
material=$work/material config_dir=$root/deployment/attestation
install_releases() {
  local z=$1 log=$2; shift 2
  ZONE_VALUES="$work/zone-$z.yaml" KUBE_CONTEXT="kind-$(cluster_of "$z")" KUBECONFIG="$work/kubeconfig-$z" \
    ATTESTATION_MATERIAL="$material" ATTESTATION_CONFIG_DIR="$config_dir" ATTESTATION_CA="$pki/metadata-ca.pem" \
    ATTESTATION_PROVISION="$work/bin/attestation-provision" scripts/install-zone/install.sh install "$@" >"$log" 2>&1
}
# install_gateway ZONE LOG: the gateway's release, its own measurement published by the same deployment
# into the list that answers for it (list_of), before anything is rolled out.
install_gateway() {
  local z=$1 log=$2 rc=0 list
  list=$(list_of "$z")
  record "$z" "$out/record-$z.json" "" "$material"
  # One TRAIN answers both zones; here each zone has a stand-in of its own, and the gateway asks its zone's
  # for its own measurement before it serves, so that one holds the entry too.
  if [ "$list" != "$z" ]; then
    tspa_open "$z" || return 1
    scripts/train-publish/publish.sh publish --record "$out/record-$z.json" --out "$work/train-own-$z" >>"$out/train-own-$z.txt" 2>&1 || rc=$?
    tspa_close
    [ "$rc" = 0 ] || return "$rc"
  fi
  tspa_open "$list" || return 1
  LIFECYCLE_PUBLISH_RECORD="$out/record-$z.json" install_releases "$z" "$log" ztd-atls-gateway || rc=$?
  tspa_close
  # The publisher's evidence, in the form train_write keeps.
  sed -nE 's/^TRAIN (publish|prune): /EVENT_JSON=/p' "$log" >>"$out/train-publish-$list.txt"
  return "$rc"
}
if [ "$publication" = true ]; then
  # shellcheck source=scripts/verify-atls-gateway/publication.sh disable=SC1091
  . scripts/verify-atls-gateway/publication.sh
  finish verify-train-publication
fi
step "Each zone's material verified and delivered, then the attester and the gateway, all through scripts/install-zone"
for z in "${zones[@]}"; do
  k "$z" create namespace ztd-publications >/dev/null   # the operator's, as on a zone: scripts/lifecycle.sh marks there
  k "$z" -n ztd-data create secret tls atls-gateway-tls --cert="$pki/gateway-$z.pem" --key="$pki/gateway-$z.key" >/dev/null
  if install_releases "$z" "$out/install-attester-$z.txt" ztd-estserver ztd-cmcd && install_gateway "$z" "$out/install-gateway-$z.txt" &&
      grep -q "^attestation-material: zone-$z -> " "$out/install-attester-$z.txt"; then
    pass "zone $z: the signed material verified and delivered by the installer, then ztd-estserver and ztd-cmcd (management plane) and ztd-atls-gateway (data plane, both roles) installed from the zone file"
    if sed -n 's/^TRAIN publish: //p' "$out/install-gateway-$z.txt" | jq -es --arg v "$(jq -r .measurement.value "$out/record-$z.json")" \
        'length == 2 and all(.outcome == "published" and (.after | index($v) != null))' >/dev/null; then
      pass "zone $z: the gateway's deployment published its measurement ($(jq -r '.measurement.value[:12]' "$out/record-$z.json")…) into zone $(list_of "$z")'s list, read back, before it rolled out, under $(jq -r .serviceTypeIdentifier "$out/record-$z.json")"
    else
      fail "zone $z: the gateway was deployed without its publication: $(grep '^TRAIN' "$out/install-gateway-$z.txt")"
    fi
  else
    fail "zone $z: the delivery of the material, the attester release or the gateway release: $(tail -3 "$out/install-attester-$z.txt" "$out/install-gateway-$z.txt" 2>/dev/null)"
    k "$z" -n ztd-data get pods -o wide >>"$out/install-gateway-$z.txt" 2>&1 || true
    k "$z" -n ztd-data describe pods -l app.kubernetes.io/name=atls-gateway >>"$out/install-gateway-$z.txt" 2>&1 || true
    k "$z" -n ztd-data logs -l app.kubernetes.io/name=atls-gateway --all-containers --prefix --tail=50 >>"$out/install-gateway-$z.txt" 2>&1 || true
    exit "$failures"
  fi
  for role in ingress egress; do
    # Both roles run under the shared account atls-gateway, the principal the lane to cmcd admits: a
    # role started only if that lane (atls-gateway-to-cmcd) carried its startup check.
    accounts=$(k "$z" -n ztd-data get pods -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=$role" \
      -o jsonpath='{range .items[*]}{.spec.serviceAccountName}{"\n"}{end}' 2>/dev/null | sort -u | tr '\n' ' ')
    if [ "$accounts" = "atls-gateway " ]; then
      pass "zone $z $role: the role's pods run under the shared account atls-gateway"
    else
      fail "zone $z $role: the role's pods run under '${accounts% }', not atls-gateway alone"
    fi
    if await "$z" "$role" '.decision == "started" and .reason == "evidence_verified"' 120; then
      pass "zone $z $role: the startup check verified the zone's own evidence against Git before serving (over the lane atls-gateway-to-cmcd)"
    else
      fail "zone $z $role: no startup decision recorded: $(events "$z" "$role" | tail -3)"
    fi
  done
done

# --- 6b. the metadata fetch -------------------------------------------------------------------------
# Each attester fetched its metadata from its enrolment server: the server logged the request (it
# logs fetches at debug level), the attester's roots are the metadata CA alone, and its system pool,
# the one it fetches with, is the server's certificate. (That a data-plane workload gets nothing
# from the server is checked once the zone's caller exists, before the calls.)
step "Each attester's metadata fetch from its enrolment server, and the server closed to the data plane"
for z in "${zones[@]}"; do
  if k "$z" -n ztd-mgmt logs -l app.kubernetes.io/name=estserver -c estserver --tail=-1 2>/dev/null | grep -q '/metadata-signed/manifest.json'; then
    pass "zone $z: the attester fetched the signed metadata from the zone's enrolment server"
  else
    fail "zone $z: the enrolment server logged no fetch of the signed metadata"
  fi
  cfg=$(k "$z" -n ztd-mgmt get configmap ztd-cmcd -o jsonpath='{.data.cmcd\.json}')
  env_file=$(k "$z" -n ztd-mgmt get deploy ztd-cmcd -o jsonpath='{.spec.template.spec.containers[?(@.name=="cmcd")].env[?(@.name=="SSL_CERT_FILE")].value}')
  if [ "$(jq -c '[.rootCas, .allowSystemCerts, (.metadata[0] | startswith("https://estserver."))]' <<<"$cfg")" = '[["/etc/cmcd/material/metadata-ca.pem"],true,true]' ] \
      && [ "$env_file" = /etc/cmcd/material/estserver-ca.pem ]; then
    pass "zone $z: the attester's only root is the metadata CA; the server's certificate is its fetch trust alone"
  else
    fail "zone $z: the attester's trust is not split as designed: $(jq -c '{rootCas, allowSystemCerts, metadata}' <<<"$cfg") SSL_CERT_FILE=$env_file"
  fi
  # A new server certificate must start new pods of both releases: their pods carry its digest.
  cert_sha=$(k "$z" -n ztd-mgmt get secret cmcd-material -o jsonpath='{.data.estserver-ca\.pem}' | base64 -d | openssl dgst -sha256 -r | cut -d" " -f1)
  annotated=$(for d in ztd-estserver ztd-cmcd; do
    k "$z" -n ztd-mgmt get deploy "$d" -o jsonpath='{.spec.template.metadata.annotations.ztd\.facis\.io/estserver-cert-sha256}'; echo; done | sort -u)
  if [ -n "$cert_sha" ] && [ "$annotated" = "$cert_sha" ]; then
    pass "zone $z: the server's and the attester's pods carry the digest of the server certificate they use"
  else
    fail "zone $z: the pods do not carry the server certificate's digest ($cert_sha): $(echo $annotated)"
  fi
done

# --- 7. the fixtures: an echo and a caller in each data plane ---------------------------------------
# The echo answers HTTP with the request it saw; the caller is the one principal the egress admits.
# Both are meshed (the plane namespace injects the proxy) and registered with SPIRE by the label.
fixtures() {
  local z=$1 td
  td=$(python3 -c 'import sys,yaml;print(yaml.safe_load(open(sys.argv[1]))["zone"]["trustDomain"])' "$work/zone-$z.yaml")
  k "$z" -n ztd-data apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ServiceAccount
metadata: {name: ztd-echo}
automountServiceAccountToken: false
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: ztd-caller}
automountServiceAccountToken: false
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: ztd-echo}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: ztd-echo}}
  template:
    metadata:
      labels: {app.kubernetes.io/name: ztd-echo, spiffe.io/spire-managed-identity: "true"}
      annotations: {sidecar.istio.io/nativeSidecar: "true"}
    spec:
      serviceAccountName: ztd-echo
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 65532, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: echo
          image: registry.k8s.io/e2e-test-images/agnhost:2.53
          args: [netexec, --http-port=8080]
          ports: [{name: http, containerPort: 8080}]
          readinessProbe: {httpGet: {path: /, port: 8080}}
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
---
# The upstream's port is a TCP port of the mesh (name tcp-…): the ingress forwards the peer's bytes as
# they are, and an HTTP port would make its sidecar route by the request's Host header, which names
# the peer zone's egress, not this upstream.
apiVersion: v1
kind: Service
metadata: {name: ztd-echo}
spec: {selector: {app.kubernetes.io/name: ztd-echo}, ports: [{name: tcp-http, port: 8080, targetPort: 8080}]}
---
# The echo admits the gateway's account, sa/atls-gateway, shared by both roles (the mesh default deny
# admits nothing else); the egress role opens no connection to it.
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: {name: ztd-echo-from-gateway}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: ztd-echo}}
  action: ALLOW
  rules:
    - from: [{source: {principals: ["$td/ns/ztd-data/sa/atls-gateway"]}}]
      to: [{operation: {ports: ["8080"]}}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: ztd-caller}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: ztd-caller}}
  template:
    metadata:
      labels: {app.kubernetes.io/name: ztd-caller, spiffe.io/spire-managed-identity: "true"}
      annotations: {sidecar.istio.io/nativeSidecar: "true"}
    spec:
      serviceAccountName: ztd-caller
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 65532, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: caller
          image: $CURL_IMAGE
          command: [sleep, infinity]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
EOF
  k "$z" -n ztd-data rollout status deploy/ztd-echo --timeout=240s >/dev/null
  k "$z" -n ztd-data rollout status deploy/ztd-caller --timeout=240s >/dev/null
}
step "An echo and a caller in each zone's data plane"
for z in "${zones[@]}"; do fixtures "$z"; done

# call ZONE PATH: an HTTP call from the zone's caller through its egress; prints "<status> <body>".
call() {
  k "$1" -n ztd-data exec deploy/ztd-caller -c caller -- \
    curl -s -m 20 -o /dev/stderr -w '%{http_code}' "http://ztd-atls-gateway-egress:8080$2" 2>"$work/body" || true
  printf ' %s' "$(tr -d '\n' <"$work/body" | head -c 200)"
}

# The enrolment server, closed to the data plane: the zone's caller, a meshed data-plane workload,
# asks it for the metadata. curl must have run (it prints the status it got, 000 when no answer
# came) and got no metadata.
for z in "${zones[@]}"; do
  probe=$(k "$z" -n ztd-data exec deploy/ztd-caller -c caller -- \
    curl -sk -m 10 -o /dev/null -w 'status=%{http_code}' https://estserver.ztd-mgmt.svc.cluster.local:9000/metadata-signed/manifest.json 2>&1 || true)
  echo "zone $z: data-plane probe of the enrolment server: $probe" | tee -a "$out/calls.txt"
  if [[ "$probe" == *status=* ]] && [[ "$probe" != *status=200* ]]; then
    pass "zone $z: the zone's data-plane caller asked the enrolment server for the metadata and got none ($probe)"
  else
    fail "zone $z: the data-plane probe of the enrolment server did not run, or got the metadata: $probe"
  fi
done

# --- 8. a call each way over the attested channel -----------------------------------------------------------
step "A call each way: caller -> egress -> (attested channel) -> peer ingress -> peer echo"
for z in "${zones[@]}"; do
  peer=$(peer_of "$z")
  result=$(call "$z" "/echo?msg=from-zone-$z")
  echo "zone $z -> zone $peer: $result" | tee -a "$out/calls.txt"
  if [[ "$result" == 200\ * ]] && [[ "$result" == *"from-zone-$z"* ]]; then
    pass "zone $z -> zone $peer: the caller's HTTP request was answered by the peer zone's echo (200)"
  else
    fail "zone $z -> zone $peer: the call did not go through: $result"
  fi
  left=$(events "$z" egress | jq -c 'select(.decision == "established")' | tail -1)
  right=$(events "$peer" ingress | jq -c 'select(.decision == "established")' | tail -1)
  echo "$left" >>"$out/established-$z-egress.json"; echo "$right" >>"$out/established-$peer-ingress.json"
  if [ -n "$left" ] && [ -n "$right" ] && [ "$(jq -r .binding <<<"$left")" = "$(jq -r .binding <<<"$right")" ] \
      && [ "$(jq -r .reason <<<"$left")" = mutual_attestation ] && [ "$(jq -r .reason <<<"$right")" = mutual_attestation ] \
      && [ "$(jq -r .tlsVersion <<<"$left")" = 772 ] && [ "$(jq -r .tlsVersion <<<"$right")" = 772 ] \
      && [ "$(jq -r .peer <<<"$left")" = "spiffe://zone-$peer/gateway" ] && [ "$(jq -r .peer <<<"$right")" = "spiffe://zone-$z/gateway" ]; then
    pass "zone $z -> zone $peer: both ends recorded one channel (mutual attestation, TLS 1.3, the same binding $(jq -r '.binding[:16]' <<<"$left")…, the peer identity each expected)"
  else
    fail "zone $z -> zone $peer: the two ends' records differ: $left | $right"
  fi
  # Both ends asked their own resolver and recorded the entry the publisher wrote in its list.
  vouched() { jq -e --arg u "$(published "$2")" '$u != "" and .train.entryUUID == $u and .train.expectedCount == 1' <<<"$1" >/dev/null 2>&1; }
  if vouched "$left" "$z" && vouched "$right" "$peer"; then
    pass "zone $z -> zone $peer: both ends recorded the TRAIN entry that vouched for their peer ($(jq -r '.train.entryUUID[:8]' <<<"$left")…, $(jq -r '.train.entryUUID[:8]' <<<"$right")…)"
  else
    fail "zone $z -> zone $peer: an end established the channel without a TRAIN entry: $left | $right"
  fi
done
for z in "${zones[@]}"; do
  peer=$(peer_of "$z")
  k "$z" -n ztd-mgmt exec deploy/ztd-tcr -c tcr -- cat /tmp/tcr.jsonl >"$out/tcr-$z.jsonl" 2>/dev/null || true
  if jq -e --arg i "spiffe://zone-$peer/gateway" --arg p "zone-$peer" 'select(.path == "/tcr/v1/resolve" and .body.issuer == $i and .body.trustSchemePointers == [$p])' "$out/tcr-$z.jsonl" >/dev/null 2>&1; then
    pass "zone $z: its resolver was asked for spiffe://zone-$peer/gateway behind the pointer zone-$peer"
  else
    fail "zone $z: its resolver saw no such request: $(tail -2 "$out/tcr-$z.jsonl")"
  fi
done

# --- 9. a plain TLS client at B's entry -----------------------------------------------------------------
step "A TLS client outside the zone PKI, without attestation, at zone B's entry"
ip_b=$(node_ip b)
before=$(events b ingress | jq -c 'select(.decision == "refused")' | wc -l | tr -d ' ')
k a create namespace ztd-stranger >/dev/null 2>&1 || true
k a -n ztd-stranger create secret generic stranger --from-file=cert.pem="$pki/stranger.pem" --from-file=key.pem="$pki/stranger.key" >/dev/null 2>&1 || true
stranger_out=$(k a -n ztd-stranger run stranger --rm -i --restart=Never --quiet --pod-running-timeout=3m --image "$CURL_IMAGE" \
  --overrides='{"spec":{"volumes":[{"name":"s","secret":{"secretName":"stranger"}}],"containers":[{"name":"stranger","image":"'"$CURL_IMAGE"'","command":["curl","-sS","-m","25","-k","-o","/dev/null","-w","status=%{http_code}","--cert","/s/cert.pem","--key","/s/key.pem","https://'"$ip_b:$ingress_node_port"'/"],"volumeMounts":[{"name":"s","mountPath":"/s"}]}]}}' 2>&1 || true)
echo "stranger: $stranger_out" | tee -a "$out/calls.txt"
# The refusal expected of a TLS 1.3 client whose certificate is not the zone PKI's: not any refusal
# recorded since the count was taken, the identity one.
stranger_reason='atls: peer certificate identity rejected'
if [[ "$stranger_out" != *"status=2"* ]] && [[ "$stranger_out" != *"status=3"* ]] && await b ingress '.decision == "refused"' 30 \
    && [ "$(events b ingress | jq -c 'select(.decision == "refused")' | wc -l | tr -d ' ')" -gt "$before" ] \
    && [ "$(events b ingress | jq -c 'select(.decision == "refused")' | tail -n +"$((before + 1))" | jq -r 'select(.reason == "'"$stranger_reason"'") | .reason' | head -1)" = "$stranger_reason" ]; then
  pass "zone B entry: the stranger's TLS got no application answer and the ingress recorded the refusal ($stranger_reason)"
else
  fail "zone B entry: the stranger was not refused as recorded ($(events b ingress | jq -r 'select(.decision == "refused") | .reason' | tail -n +"$((before + 1))" | tr '\n' ';')): $stranger_out"
fi
k a delete namespace ztd-stranger --wait=false >/dev/null 2>&1 || true

# --- 10. zone A's attester away, then back ------------------------------------------------------------------
step "Zone A's attester scaled to zero: a new handshake is refused; back, the next call goes through"
before_away=$(events a egress | jq -c 'select(.decision == "refused" and .reason == "atls: local attester unavailable")' | wc -l | tr -d ' ')
k a -n ztd-mgmt scale deploy/ztd-cmcd --replicas=0 >/dev/null
k a -n ztd-mgmt wait --for=delete pod -l app.kubernetes.io/name=cmcd --timeout=120s >/dev/null 2>&1 || true
# A new connection: the egress pool does not reuse the caller's finished stream.
result=$(call a "/echo?msg=attester-away")
echo "zone a -> zone b with A's cmcd away: $result" | tee -a "$out/calls.txt"
if [[ "$result" != 200\ * ]] && await a egress '.decision == "refused" and .reason == "atls: local attester unavailable"' 30 \
    && [ "$(events a egress | jq -c 'select(.decision == "refused" and .reason == "atls: local attester unavailable")' | wc -l | tr -d ' ')" -gt "$before_away" ]; then
  pass "zone A: with its attester away the egress refused the new channel (atls: local attester unavailable), and the caller got no answer"
else
  fail "zone A: a channel was established without the zone's attester, or no refusal was recorded: $result"
fi
k a -n ztd-mgmt scale deploy/ztd-cmcd --replicas=1 >/dev/null
k a -n ztd-mgmt rollout status deploy/ztd-cmcd --timeout=180s >/dev/null
sleep 3
result=$(call a "/echo?msg=attester-back")
echo "zone a -> zone b with A's cmcd back: $result" | tee -a "$out/calls.txt"
if [[ "$result" == 200\ * ]] && [[ "$result" == *attester-back* ]]; then
  pass "zone A: with its attester back the next call went through"
else
  fail "zone A: the call did not recover after the attester came back: $result"
fi

# --- 10b. zone A's enrolment server away, then back ----------------------------------------------------------
# cmcd fetches its metadata once, at start. Started while its server is away, it waits for the
# metadata and is not Ready, so the zone has no attester; the server back, it starts with the
# metadata and the next call goes through. The running attester is stopped first: a rolling restart
# would keep it serving, with the metadata it already holds, until the new pod is Ready.
step "Zone A's attester started while its enrolment server is away: it waits, a call is refused; the server back, calls go through"
before_away=$(events a egress | jq -c 'select(.decision == "refused" and .reason == "atls: local attester unavailable")' | wc -l | tr -d ' ')
k a -n ztd-mgmt scale deploy/ztd-cmcd --replicas=0 >/dev/null
k a -n ztd-mgmt wait --for=delete pod -l app.kubernetes.io/name=cmcd --timeout=120s >/dev/null 2>&1 || true
k a -n ztd-mgmt scale deploy/ztd-estserver --replicas=0 >/dev/null
k a -n ztd-mgmt wait --for=delete pod -l app.kubernetes.io/name=estserver --timeout=120s >/dev/null 2>&1 || true
k a -n ztd-mgmt scale deploy/ztd-cmcd --replicas=1 >/dev/null
# The wait starts once the pod's sidecar is ready, some fifteen seconds after the scale-up on an idle
# workstation and later on a busy one; the pod is read as soon as it waits or is Ready, within 180 s.
attester_state() {
  k a -n ztd-mgmt get pods -l app.kubernetes.io/name=cmcd -o json | jq -c '[.items[] | select(.metadata.deletionTimestamp == null)
    | {waiting: ([.status.initContainerStatuses // [] | .[] | select(.name == "wait-for-metadata" and .state.running != null)] | length),
       ready: ([.status.conditions // [] | .[] | select(.type == "Ready" and .status == "True")] | length)}]'
}
for _ in $(seq 1 90); do
  attester=$(attester_state)
  jq -e 'length == 1 and (.[0].waiting == 1 or .[0].ready == 1)' <<<"$attester" >/dev/null && break
  sleep 2
done
result=$(call a "/echo?msg=estserver-away")
echo "zone a -> zone b with A's attester started while its enrolment server is away ($attester): $result" | tee -a "$out/calls.txt"
if [ "$(jq '[.[] | select(.waiting == 1 and .ready == 0)] | length' <<<"$attester")" -eq 1 ] && [ "$(jq length <<<"$attester")" -eq 1 ] \
    && [[ "$result" != 200\ * ]] && await a egress '.decision == "refused" and .reason == "atls: local attester unavailable"' 30 \
    && [ "$(events a egress | jq -c 'select(.decision == "refused" and .reason == "atls: local attester unavailable")' | wc -l | tr -d ' ')" -gt "$before_away" ]; then
  pass "zone A: started while its enrolment server was away, the attester waited for the metadata and was not Ready; the new channel was refused (atls: local attester unavailable)"
else
  fail "zone A: the attester did not wait for its enrolment server, or a channel was established without it: $attester $result"
fi
k a -n ztd-mgmt scale deploy/ztd-estserver --replicas=1 >/dev/null
k a -n ztd-mgmt rollout status deploy/ztd-estserver --timeout=180s >/dev/null
k a -n ztd-mgmt rollout status deploy/ztd-cmcd --timeout=180s >/dev/null
sleep 3
result=$(call a "/echo?msg=estserver-back")
echo "zone a -> zone b with A's enrolment server back: $result" | tee -a "$out/calls.txt"
if [[ "$result" == 200\ * ]] && [[ "$result" == *estserver-back* ]]; then
  pass "zone A: with its enrolment server back the attester started with the metadata and the next call went through"
else
  fail "zone A: the call did not recover after the enrolment server came back: $result"
fi

# --- 11. zone A's configuration tampered in place --------------------------------------------------------------
step "Zone A's attestation configuration changed in place: the restarted ingress refuses to serve; restored, it serves"
# The pod verified at install is replaced by the rollout once the restored pod is Ready; its record
# is kept now and the later pods' records are appended, so decisions-a-ingress.jsonl holds all of them.
events a ingress >"$work/decisions-a-ingress.jsonl"
verified_pods=$(k a -n ztd-data get pods -l app.kubernetes.io/component=ingress -o jsonpath='{.items[*].metadata.name}')
original=$(k a -n ztd-data get configmap ztd-atls-gateway-attestation -o jsonpath='{.data.zone\.json}')
tampered=$(printf 'facis-ztd zone-a atls-gateway rootfs 2' | openssl dgst -sha256 -r | cut -d' ' -f1)
jq -n --arg z "$(jq --arg d "$tampered" '.components[0].rootfs_sha256 = $d' <<<"$original")" '{data: {"zone.json": $z}}' \
  | k a -n ztd-data patch configmap ztd-atls-gateway-attestation --type merge -p "$(cat)" >/dev/null
k a -n ztd-data rollout restart deploy/ztd-atls-gateway-ingress >/dev/null
tamper_ok=false
for _ in $(seq 1 60); do
  pod=$(k a -n ztd-data get pods -l app.kubernetes.io/component=ingress --sort-by=.metadata.creationTimestamp -o jsonpath='{.items[-1].metadata.name}' 2>/dev/null || true)
  [ -n "$pod" ] || { sleep 2; continue; }
  code=$(k a -n ztd-data get pod "$pod" -o jsonpath='{.status.containerStatuses[?(@.name=="atls-gateway")].lastState.terminated.exitCode}' 2>/dev/null || true)
  if [ "$code" = 2 ] && k a -n ztd-data logs "$pod" -c atls-gateway --previous 2>/dev/null | grep -q '"reason":"evidence_rejected"'; then
    tamper_ok=true; break
  fi
  sleep 2
done
k a -n ztd-data logs "$pod" -c atls-gateway --previous >"$out/tampered-ingress-a.log" 2>/dev/null || true
grep '^{' "$out/tampered-ingress-a.log" >>"$work/decisions-a-ingress.jsonl" || true
# The new pod never became Ready, so the rollout kept the verified pod: the entry stayed up on the
# configuration it was verified against.
verified_pod_kept=$(k a -n ztd-data get pods -l app.kubernetes.io/component=ingress -o jsonpath='{range .items[*]}{.status.containerStatuses[?(@.name=="atls-gateway")].ready}{" "}{end}' 2>/dev/null | tr ' ' '\n' | grep -c true || true)
if [ "$tamper_ok" = true ] && [ "$verified_pod_kept" -ge 1 ]; then
  pass "zone A ingress: with the configuration changed under it, the new pod exited 2, recorded evidence_rejected and was never Ready; the rollout kept the verified pod serving"
else
  fail "zone A ingress: the tampered configuration did not stop the new pod, or no verified pod stayed Ready (last exit code '$code', ready pods $verified_pod_kept)"
fi
jq -n --arg z "$original" '{data: {"zone.json": $z}}' | k a -n ztd-data patch configmap ztd-atls-gateway-attestation --type merge -p "$(cat)" >/dev/null
k a -n ztd-data rollout restart deploy/ztd-atls-gateway-ingress >/dev/null
k a -n ztd-data rollout status deploy/ztd-atls-gateway-ingress --timeout=240s >/dev/null
# The restored pod is Ready; the call below must be its, not the draining verified pod's.
for p in $verified_pods; do k a -n ztd-data wait --for=delete "pod/$p" --timeout=120s >/dev/null 2>&1 || true; done
result=$(call b "/echo?msg=after-restore")
echo "zone b -> zone a after the restore: $result" | tee -a "$out/calls.txt"
if [[ "$result" == 200\ * ]] && [[ "$result" == *after-restore* ]]; then
  pass "zone A ingress: restored to the configuration in Git it serves again (zone B's call answered)"
else
  fail "zone A ingress: did not serve after the restore: $result"
fi

# --- 12. TRAIN does not vouch for the peer ---------------------------------------------------------------
# Zone B's resolver is the one changed, so that both roles refuse: its ingress the channel A -> B, its
# egress the channel B -> A. Every case starts after the cache window of the case before it.
# echo_saw ZONE TEXT: "yes" or "no", and "unread" when the log could not be read (never a "no").
echo_saw() {
  local log
  log=$(k "$1" -n ztd-data logs deploy/ztd-echo -c echo --tail=-1 2>/dev/null) || { echo unread; return; }
  case "$log" in *"$2"*) echo yes ;; *) echo no ;; esac
}
refusals() { events b "$1" | jq -c --arg c "$2" 'select(.decision == "refused" and .code == $c)' | wc -l | tr -d ' '; }
# refused_both CODE LABEL: a call each way; zone B's role refuses with CODE, records the peer and
# establishes nothing, the caller gets no answer and the echo behind the channel sees no request.
refused_both() {
  local code=$1 label=$2 dir z role target before est result rec
  for dir in "a ingress b" "b egress a"; do
    read -r z role target <<<"$dir"
    before=$(refusals "$role" "$code")
    est=$(events b "$role" | jq -c 'select(.decision == "established")' | wc -l | tr -d ' ')
    result=$(call "$z" "/echo?msg=train-$label-from-$z")
    echo "zone $z -> zone $target, $label: $result" | tee -a "$out/calls.txt"
    rec=""
    for _ in $(seq 1 15); do
      [ "$(refusals "$role" "$code")" -gt "$before" ] && { rec=$(events b "$role" | jq -c --arg c "$code" 'select(.decision == "refused" and .code == $c)' | tail -1); break; }
      sleep 2
    done
    echo "$rec" >>"$out/train-refusals.jsonl"
    if [[ "$result" == 000\ * ]] && [ -n "$rec" ] \
        && [ "$(jq -r .reason <<<"$rec")" = "atls: peer rejected by verifier" ] && [ "$(jq -r .peer <<<"$rec")" = "spiffe://zone-a/gateway" ] \
        && [ "$(events b "$role" | jq -c 'select(.decision == "established")' | wc -l | tr -d ' ')" = "$est" ] \
        && [ "$(echo_saw "$target" "train-$label-from-$z")" = no ]; then
      pass "zone $z -> zone $target, $label: zone B's $role refused ($code), established nothing, the caller got no answer and the echo no request"
    else
      fail "zone $z -> zone $target, $label: not refused as recorded ($code): call '$result', record '$rec'"
    fi
  done
}
# The negative checks read the echo's log for a request that must be absent: a request that must be
# there is looked for first.
step "TRAIN negatives: the echo's log names the requests it answered"
if [ "$(echo_saw b "from-zone-a")" = yes ] && [ "$(echo_saw a "from-zone-b")" = yes ]; then
  pass "the echo logs show the accepted calls' requests, so an absent one is a request that never came"
else
  fail "the echo logs do not show the accepted calls: the negative checks below would prove nothing"
fi
window() { sleep $((train_ttl + 2)); }

step "TRAIN negatives: zone B's list holds another value for zone A's gateway"
other=$(printf 'another gateway' | openssl dgst -sha256 -r | cut -d' ' -f1)
train_write b prune "$other" || fail "zone B: the other value was not written: $(tail -2 "$out/train-publish-b.txt")"
window
refused_both CHAN-MEASUREMENT-MISMATCH mismatch

step "TRAIN negatives: zone B's list loses the entry; a cached resolution is served until its window ends"
train_write b prune || fail "zone B: the published value was not restored: $(tail -2 "$out/train-publish-b.txt")"
window
uuid=$(published b) del=none
# The forward is opened first: the window measured below is the cache's, not the forward's start.
if [ -n "$uuid" ] && tspa_open b; then
  call b "/echo?msg=warm" >/dev/null   # zone B's egress resolves now
  del=$(curl -sS -o /dev/null -w '%{http_code}' -X DELETE -H 'Authorization: Bearer enrolltf-token' "$TSPA_URL/tspa/v1/$train_framework/trust-list/tsp/$uuid") || true
  tspa_close
fi
result=$(call b "/echo?msg=inside-window")
echo "zone b -> zone a inside the window after the deletion ($del): $result" | tee -a "$out/calls.txt"
cached=$(events b egress | jq -c 'select(.decision == "established")' | tail -1)
if [ "$del" = 200 ] && [[ "$result" == 200\ * ]] && [ "$(jq -r .train.fromCache <<<"$cached")" = true ]; then
  pass "zone B egress: the entry deleted, a call inside the $train_ttl s window is still served, from the cache"
else
  fail "zone B egress: the deletion or the call inside the window is not as expected ($del, $result): $cached"
fi
window
refused_both CHAN-MEASUREMENT-UNPUBLISHED unpublished

step "TRAIN negatives: no trust list behind zone A's pointer in zone B's resolver"
k b -n ztd-mgmt set env deploy/ztd-tcr -c tcr POINTER=zone-elsewhere >/dev/null
k b -n ztd-mgmt rollout status deploy/ztd-tcr --timeout=240s >/dev/null
window
refused_both CHAN-ZONE-UNKNOWN zone-unknown

step "TRAIN negatives: zone B's resolver away"
k b -n ztd-mgmt scale deploy/ztd-tcr --replicas=0 >/dev/null
k b -n ztd-mgmt wait --for=delete pod -l app.kubernetes.io/name=tcr --timeout=120s >/dev/null 2>&1 || true
window
refused_both CHAN-TRUST-UNREACHABLE unreachable

step "Zone B's resolver back, the measurement published again: both ways go through"
k b -n ztd-mgmt set env deploy/ztd-tcr -c tcr POINTER=zone-a >/dev/null
k b -n ztd-mgmt scale deploy/ztd-tcr --replicas=1 >/dev/null
k b -n ztd-mgmt rollout status deploy/ztd-tcr --timeout=240s >/dev/null
train_write b publish || fail "zone B: the measurement was not published again: $(tail -2 "$out/train-publish-b.txt")"
window
for z in "${zones[@]}"; do
  result=$(call "$z" "/echo?msg=train-restored-$z")
  echo "zone $z -> zone $(peer_of "$z") after the restore: $result" | tee -a "$out/calls.txt"
  if [[ "$result" == 200\ * ]] && [[ "$result" == *train-restored-$z* ]]; then
    pass "zone $z -> zone $(peer_of "$z"): with the measurement published again the call went through"
  else
    fail "zone $z -> zone $(peer_of "$z"): the call did not recover: $result"
  fi
done

# --- records ------------------------------------------------------------------------------------------
for z in "${zones[@]}"; do
  for role in ingress egress; do
    if [ "$z-$role" = a-ingress ]; then
      # The verified pod's record (taken before the tamper), the tampered pod's, then the pods that
      # came after: no pod's lines twice.
      cp "$work/decisions-a-ingress.jsonl" "$out/decisions-a-ingress.jsonl"
      for p in $(k a -n ztd-data get pods -l app.kubernetes.io/component=ingress -o jsonpath='{.items[*].metadata.name}'); do
        case " $verified_pods " in *" $p "*) continue ;; esac
        k a -n ztd-data logs "pod/$p" -c atls-gateway --tail=-1 2>/dev/null | grep '^{' >>"$out/decisions-a-ingress.jsonl" || true
      done
    else
      events "$z" "$role" >"$out/decisions-$z-$role.jsonl" || true
    fi
  done
  k "$z" get nodes -o wide >"$out/nodes-$z.txt" 2>/dev/null || true
  k "$z" -n ztd-data get pods,svc,networkpolicy,ciliumnetworkpolicy,peerauthentication,authorizationpolicy -o wide >"$out/data-plane-$z.txt" 2>/dev/null || true
  k "$z" -n ztd-mgmt get pods,svc,networkpolicy -o wide >"$out/management-plane-$z.txt" 2>/dev/null || true
done
finish
