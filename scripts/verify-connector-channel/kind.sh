#!/usr/bin/env bash
# The Connector's zone gateway inside the attested channel, on two kind zones (A -> B): sets up the
# composition and runs verify.sh on it (README.md beside this file).
#
#   1 the two zones of scripts/verify-atls-gateway/verify.sh (kind clusters with Cilium, the participant
#     zone's releases, each zone's evidence, cmcd and the attested gateway), run with KEEP=1: its own
#     checks pass first, and its clusters, registry, zone files and kubeconfigs are this run's;
#   2 the images the composition adds, built from the working tree: the connector (admit-peers, the
#     entry's TRAIN allow list) and the TSPA;
#   3 zone B: its M3 namespace ztd-m3-b (scripts/verify-connector-routing/fixtures/m3-namespace.yaml,
#     with its stand-in Participant), the attested gateway moved there (ingress only, upstream the entry
#     on its TLS port), the umbrella's lanes following it, a trust list published by a TSPA of the run
#     (namespace ztd-train: Keycloak, the TSPA, the issuer's DID document over HTTPS), and the entry
#     ztd-edge behind the channel with the allow list on;
#   4 zone A: the attested gateway reduced to its egress, admitting the zone gateways, and two zone
#     gateways in the channel mode: ztd-connector-gateway, whose client certificate the trust list names,
#     and ztd-unlisted-gateway, whose certificate (same CA) it does not,
#     each capped at 60 connections to the one attested egress (egress.channel.maxConnections), below its 128;
#   5 verify.sh, then everything removed (KEEP=1 keeps the clusters and the registry).
#
# Environment: ZTD_EVIDENCE_DIR (required, an empty or new directory outside the repository).
# Needs what scripts/verify-atls-gateway/verify.sh needs, and curl. Exit status: verify.sh's (the number
# of failed checks), or 125 when the set-up is refused or fails.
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
for tool in docker kind kubectl helm cilium jq openssl go python3 curl; do
  command -v "$tool" >/dev/null || die "$tool is required"
done

clusters=(ztd-atls-a ztd-atls-b) reg_name=kind-registry-atls host_reg=${ATLS_HOST_REGISTRY:-127.0.0.1:5007}
for c in "${clusters[@]}"; do
  if kind get clusters 2>/dev/null | grep -Fxq "$c"; then die "kind cluster $c exists"; fi
done
if docker inspect "$reg_name" >/dev/null 2>&1; then die "registry $reg_name exists"; fi

atls=$EVID/atls-gateway
work=$(mktemp -d)
owned=false
# shellcheck disable=SC2317,SC2329 # invoked by the EXIT trap
cleanup() {
  if [ "$owned" = true ] && [ -z "${KEEP:-}" ]; then
    for c in "${clusters[@]}"; do kind delete cluster --name "$c" >/dev/null 2>&1 || true; done
    docker rm -f "$reg_name" >/dev/null 2>&1 || true
    rm -f "$atls"/kubeconfig-*
  elif [ "$owned" = true ]; then
    echo "kept: clusters ${clusters[*]}, registry $reg_name; kubeconfigs under $atls"
  fi
  rm -rf "$work"
}
trap cleanup EXIT
step() { echo; echo "== $*"; }

# --- 1. the two zones and the attested gateway between them --------------------------------------------
step "The two zones of the attested-channel proof (scripts/verify-atls-gateway, kept for this run)"
owned=true   # from here the clusters and the registry, once created, are this run's
if ! KEEP=1 scripts/verify-atls-gateway/verify.sh --kind --out "$atls" >"$EVID/verify-atls-gateway.txt" 2>&1; then
  tail -5 "$EVID/verify-atls-gateway.txt" >&2
  die "the two-zone proof of the attested gateway did not pass: the composition needs it"
fi
k() { local z=$1; shift; kubectl --kubeconfig "$atls/kubeconfig-$z" "$@"; }
install_zone() { # ZONE ZONE-FILE RELEASE...
  local z=$1 file=$2; shift 2
  ZONE_VALUES=$file KUBE_CONTEXT="kind-ztd-atls-$z" KUBECONFIG="$atls/kubeconfig-$z" \
    scripts/install-zone/install.sh install "$@" >>"$EVID/install-$z.txt" 2>&1 \
    || { tail -5 "$EVID/install-$z.txt" >&2; die "zone $z: install.sh install $*"; }
}
td=$(python3 -c 'import sys,yaml;print(yaml.safe_load(open(sys.argv[1]))["zone"]["trustDomain"])' "$atls/zone-b.yaml")
node_ip() { docker inspect -f '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "ztd-atls-$1-worker"; }

# --- 2. the images the composition adds -----------------------------------------------------------------
step "The connector (admit-peers) and the TSPA images, from the working tree"
platform=linux/$(docker version -f '{{.Server.Arch}}')
for image in connector tspa; do
  docker build -q --platform "$platform" -f "deployment/docker/$image/Dockerfile" -t "$host_reg/$image:channel" . >/dev/null \
    || die "the $image image does not build"
  docker push -q "$host_reg/$image:channel" >/dev/null
done
digest_of() { docker image inspect --format '{{index .RepoDigests 0}}' "$host_reg/$1:channel" | sed 's/.*@//'; }
connector_ref="$reg_name:5000/connector@$(digest_of connector)" tspa_ref="$reg_name:5000/tspa@$(digest_of tspa)"
envoy_repo=${ENVOY_IMAGE%%:*} envoy_digest=${ENVOY_IMAGE##*@}

# --- 3. the PKIs and the trust list's signing key of the run ----------------------------------------------
step "The run's PKIs: the entry's CA, the counter-connectors' CA, the DID host's CA; the trust list's key"
pki=$work/pki; mkdir -p "$pki"
ca() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=$1" \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' \
  -keyout "$pki/$1.key" -out "$pki/$1.crt" 2>/dev/null; }
leaf() { # CA NAME SAN
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" -keyout "$pki/$2.key" -out "$pki/$2.csr" 2>/dev/null
  openssl x509 -req -in "$pki/$2.csr" -CA "$pki/$1.crt" -CAkey "$pki/$1.key" -CAcreateserial -days 2 \
    -extfile <(printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth,clientAuth\n' "$3") -out "$pki/$2.crt" 2>/dev/null
}
server_name=ztd-edge.ztd-m3-b.svc.cluster.local
did_host=ztd-did.ztd-train.svc.cluster.local
did=did:web:$did_host key_id=trust-list-1 framework=facis-ztd.local
listed=did:web:connector-a.facis-ztd.local unlisted=did:web:connector-x.facis-ztd.local
ca edge-ca; ca peers-ca; ca trust-ca
leaf edge-ca edge "DNS:$server_name"
leaf peers-ca listed "URI:$listed"
leaf peers-ca unlisted "URI:$unlisted"
leaf trust-ca did-host "DNS:$did_host"
b64url() { base64 | tr -d '\n=' | tr '+/' '-_'; }
openssl genpkey -algorithm ed25519 -out "$pki/sign.pem" 2>/dev/null || die "openssl cannot generate Ed25519 keys"
d=$(openssl pkey -in "$pki/sign.pem" -outform DER 2>/dev/null | tail -c 32 | b64url)
x=$(openssl pkey -in "$pki/sign.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | b64url)
jq -n --arg d "$d" --arg x "$x" --arg kid "$key_id" '{kty: "OKP", crv: "Ed25519", d: $d, x: $x, kid: $kid, use: "sig"}' >"$pki/signing-key.jwk"
jq -n --arg did "$did" --arg vm "$did#$key_id" --arg x "$x" \
  '{"@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"], id: $did,
    verificationMethod: [{id: $vm, type: "JsonWebKey2020", controller: $did, publicKeyJwk: {kty: "OKP", crv: "Ed25519", x: $x}}],
    assertionMethod: [$vm]}' >"$pki/did.json"
unset d

# --- 4. zone B: the M3 namespace, the attested ingress beside the entry, the trust list, the entry ------------
step "Zone B: ztd-m3-b with its stand-in Participant; the attested gateway moved there, ingress only"
# The gateway's zone certificate moves with it: the Secret, read before the release is removed.
k b -n ztd-data get secret atls-gateway-tls -o json \
  | jq '{apiVersion, kind, type, data, metadata: {name: .metadata.name, namespace: "ztd-m3-b"}}' >"$work/gateway-b-tls.json" \
  || die "zone B: no gateway certificate to move"
helm --kubeconfig "$atls/kubeconfig-b" -n ztd-data uninstall ztd-atls-gateway --wait >/dev/null
# The entry Service is kept on uninstall (resource-policy keep); its node port moves with the release.
k b -n ztd-data delete service ztd-atls-gateway-ingress --ignore-not-found >/dev/null
sed -e 's/__NS__/ztd-m3-b/g' -e "s#__TD__#$td#g" scripts/verify-connector-routing/fixtures/m3-namespace.yaml | k b apply -f - >/dev/null
k b -n ztd-m3-b rollout status deploy/ztd-participant --timeout=240s >/dev/null || die "zone B: the stand-in Participant is not ready"
k b apply -f "$work/gateway-b-tls.json" >/dev/null
k b -n ztd-data delete secret atls-gateway-tls --ignore-not-found >/dev/null
python3 - "$atls/zone-b.yaml" "$work/zone-b.yaml" <<'PY'
import sys, yaml
zone = yaml.safe_load(open(sys.argv[1]))
g = zone["atlsGateway"]
g["namespace"] = "ztd-m3-b"
g["values"]["egress"] = {"enabled": False}
g["values"]["ingress"]["upstream"] = {"name": "ztd-edge", "port": 8443, "protocol": "tls"}
yaml.safe_dump(zone, open(sys.argv[2], "w"), sort_keys=False)
PY
cp "$work/zone-b.yaml" "$EVID/zone-b.yaml"
install_zone b "$work/zone-b.yaml" ztd zone-policy ztd-atls-gateway

step "Zone B: a trust list naming one counter-connector, published by the run's TSPA (ztd-train)"
curl -fsSL https://raw.githubusercontent.com/eclipse-xfsc/train-trust-framework-manager/ecd5fdc1b01d4aac2e0cbcb1d44dff1ac0202c17/keycloak/realm-export.json \
  -o "$work/realm-export.json" || die "the Keycloak test realm cannot be fetched"
uuid=7d3c1e2a-5b6f-4c8d-9e0f-facis0000zt18
jq --arg id "$listed" --arg uuid "$uuid" '.TrustServiceProvider.UUID = $uuid
  | .TrustServiceProvider.TSPName = "ZT Connector A - counter-connector of the zone B entry"
  | .TrustServiceProvider.TSPTradeName = "zt-connector-a"
  | .TrustServiceProvider.TSPServices.TSPService[0] |= (.ServiceName = "zero-trust-connector" | .ServiceTypeIdentifier = $id
      | .ServiceDigitalIdentity.DigitalId.DID = $id)' scripts/verify-tspa-api/payloads/tsp-v1.json >"$work/tsp.json"
tspa_api=http://tspa.ztd-train.svc.cluster.local:16003/tspa-service/tspa/v1
props=$(jq -nc --arg did "$did" --arg key "$key_id" --arg api "$tspa_api/" '{
  spring: {cloud: {kubernetes: {config: {enabled: false}, reload: {enabled: false}}},
           security: {oauth2: {resourceserver: {jwt: {"issuer-uri": "http://keycloak:8080/realms/gxfs-dev-test"}}}}},
  zonemanager: {query: {status: false}},
  tspa: {"signing-key-file": "/var/run/tspa/signing-key.jwk"},
  trustlist: {vc: {issuer: $did, validity: "P30D", signer: {type: "INTERNAL", key: $key}}},
  "well-known": {signer: {type: "INTERNAL", key: $key}},
  storage: {type: {trustlist: "INTERNAL"}},
  request: {get: {mapping: $api}}}')
k b create namespace ztd-train >/dev/null
k b -n ztd-train create configmap keycloak-realm --from-file=realm-export.json="$work/realm-export.json" >/dev/null
k b -n ztd-train create secret generic tspa-signing-key --from-file=signing-key.jwk="$pki/signing-key.jwk" >/dev/null
k b -n ztd-train create secret tls ztd-did-tls --cert="$pki/did-host.crt" --key="$pki/did-host.key" >/dev/null
k b -n ztd-train create configmap ztd-did --from-file=did.json="$pki/did.json" >/dev/null
k b -n ztd-train create configmap tspa-payloads --from-file=init.json=scripts/verify-tspa-api/payloads/trustlist-init.json \
  --from-file=tsp.json="$work/tsp.json" >/dev/null
cat >"$work/did-envoy.yaml" <<'EOF'
static_resources:
  listeners:
    - name: did
      address: {socket_address: {address: 0.0.0.0, port_value: 8443}}
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              common_tls_context:
                tls_certificates: [{certificate_chain: {filename: /tls/tls.crt}, private_key: {filename: /tls/tls.key}}]
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: did
                route_config:
                  virtual_hosts:
                    - name: did
                      domains: ["*"]
                      routes:
                        - match: {path: /.well-known/did.json}
                          direct_response: {status: 200, body: {filename: /static/did.json}}
                http_filters: [{name: envoy.filters.http.router, typed_config: {"@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router}}]
EOF
k b -n ztd-train create configmap ztd-did-envoy --from-file=envoy.yaml="$work/did-envoy.yaml" >/dev/null
k b -n ztd-train apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: keycloak}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: keycloak}}
  template:
    metadata: {labels: {app.kubernetes.io/name: keycloak}}
    spec:
      containers:
        - name: keycloak
          image: quay.io/keycloak/keycloak:26.0.8@sha256:09a381c715ab0b111835b70f2905955274843a219c6f27efb348e4d9f4086858
          args: [start-dev, --import-realm]
          env:
            - {name: KC_BOOTSTRAP_ADMIN_USERNAME, value: admin}
            - {name: KC_BOOTSTRAP_ADMIN_PASSWORD, value: "$(openssl rand -hex 12)"}
          volumeMounts: [{name: realm, mountPath: /opt/keycloak/data/import}]
      volumes: [{name: realm, configMap: {name: keycloak-realm}}]
---
apiVersion: v1
kind: Service
metadata: {name: keycloak}
spec: {selector: {app.kubernetes.io/name: keycloak}, ports: [{name: http, port: 8080}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: tspa}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: tspa}}
  template:
    metadata: {labels: {app.kubernetes.io/name: tspa}}
    spec:
      containers:
        - name: tspa
          image: $tspa_ref
          env: [{name: SPRING_APPLICATION_JSON, value: '$props'}]
          volumeMounts: [{name: key, mountPath: /var/run/tspa, readOnly: true}]
      volumes: [{name: key, secret: {secretName: tspa-signing-key}}]
---
apiVersion: v1
kind: Service
metadata: {name: tspa}
spec: {selector: {app.kubernetes.io/name: tspa}, ports: [{name: http, port: 16003}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: ztd-did}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: ztd-did}}
  template:
    metadata: {labels: {app.kubernetes.io/name: ztd-did}}
    spec:
      containers:
        - name: envoy
          image: $ENVOY_IMAGE
          args: [-c, /etc/gateway/envoy.yaml, --log-level, warning]
          volumeMounts:
            - {name: conf, mountPath: /etc/gateway}
            - {name: tls, mountPath: /tls}
            - {name: static, mountPath: /static}
      volumes:
        - {name: conf, configMap: {name: ztd-did-envoy}}
        - {name: tls, secret: {secretName: ztd-did-tls}}
        - {name: static, configMap: {name: ztd-did}}
---
apiVersion: v1
kind: Service
metadata: {name: ztd-did}
spec: {selector: {app.kubernetes.io/name: ztd-did}, ports: [{name: https, port: 443, targetPort: 8443}]}
EOF
for d in keycloak tspa ztd-did; do
  k b -n ztd-train rollout status "deploy/$d" --timeout=600s >/dev/null || die "zone B: $d is not ready"
done
secret=$(jq -r '.clients[] | select(.clientId == "xfsctest") | .secret' "$work/realm-export.json")
# The publication: a token of the realm's client, the list created, the counter-connector's entry added.
k b -n ztd-train apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: publish}
spec:
  restartPolicy: Never
  containers:
    - name: publish
      image: $CURL_IMAGE
      command:
        - sh
        - -c
        - |
          for i in \$(seq 1 60); do
            token=\$(curl -s -m 20 -d client_id=xfsctest -d client_secret=$secret -d grant_type=client_credentials \\
              http://keycloak:8080/realms/gxfs-dev-test/protocol/openid-connect/token | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')
            [ -n "\$token" ] && curl -sf -m 5 -o /dev/null http://tspa:16003/tspa-service/api/docs && break
            sleep 5
          done
          put() { curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer \$token" -H 'Content-Type: application/json' \\
            --data-binary @"\$2" "$tspa_api\$1"; }
          echo "init \$(put /init/json/$framework/trust-list /p/init.json)"
          echo "tsp \$(put /$framework/trust-list/tsp /p/tsp.json)"
      volumeMounts: [{name: p, mountPath: /p}]
  volumes: [{name: p, configMap: {name: tspa-payloads}}]
EOF
k b -n ztd-train wait --for=jsonpath='{.status.phase}'=Succeeded pod/publish --timeout=600s >/dev/null || die "zone B: the trust list was not published"
k b -n ztd-train logs publish >"$EVID/publish.txt"
if ! grep -qx 'init 201' "$EVID/publish.txt" || ! grep -qx 'tsp 201' "$EVID/publish.txt"; then
  die "zone B: the trust list was not published: $(tr '\n' ' ' <"$EVID/publish.txt")"
fi

step "Zone B: the entry ztd-edge behind the channel, with the TRAIN allow list"
k b -n ztd-m3-b create secret tls ztd-edge-tls --cert="$pki/edge.crt" --key="$pki/edge.key" >/dev/null
python3 - "$work/ztd-edge.yaml" "$td" "$envoy_repo" "$envoy_digest" "$connector_ref" "$tspa_api" "$framework" "$did" \
  "$pki/trust-ca.crt" "$pki/peers-ca.crt" <<'PY'
import sys, yaml
out, td, envoy_repo, envoy_digest, connector, api, framework, did, trust_ca, peers_ca = sys.argv[1:]
train = lambda name, port: {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ztd-train"}},
                                    "podSelector": {"matchLabels": {"app.kubernetes.io/name": name}}}],
                            "ports": [{"protocol": "TCP", "port": port}]}
yaml.safe_dump({
    "name": "ztd-edge", "trustDomain": td, "image": {"repository": envoy_repo, "digest": envoy_digest},
    "ingress": {"enabled": True, "tlsSecret": "ztd-edge-tls", "service": {"type": "ClusterIP"},
                "upstream": {"name": "ztd-participant", "port": 8080}, "behindChannel": {"enabled": True},
                "peerAllowList": {"enabled": True, "image": {"repository": connector.split("@")[0], "digest": connector.split("@")[1]},
                                  "zone": "b", "tspaUrl": api, "framework": framework, "issuerDid": did,
                                  "caCert": open(trust_ca).read(), "clientCaCert": open(peers_ca).read(), "refresh": "10s",
                                  "egress": [train("tspa", 16003), train("ztd-did", 8443)]}}}, open(out, "w"), sort_keys=False)
PY
cp "$work/ztd-edge.yaml" "$EVID/ztd-edge-values.yaml"
helm --kubeconfig "$atls/kubeconfig-b" upgrade --install ztd-edge deployment/helm/connector-gateway -n ztd-m3-b \
  -f "$work/ztd-edge.yaml" --wait --timeout 5m >>"$EVID/install-b.txt" 2>&1 || die "zone B: ztd-edge did not install"

# --- 5. zone A: the attested egress for the zone gateways, and the zone gateways in the channel mode --------
step "Zone A: the attested gateway's egress admitting the zone gateways; two zone gateways in the channel mode"
python3 - "$atls/zone-a.yaml" "$work/zone-a.yaml" <<'PY'
import sys, yaml
zone = yaml.safe_load(open(sys.argv[1]))
v = zone["atlsGateway"]["values"]
v["ingress"] = {"enabled": False}
v["egress"]["callers"] = [{"serviceAccount": n, "podSelector": {"app.kubernetes.io/name": n}}
                          for n in ("ztd-connector-gateway", "ztd-unlisted-gateway")]
yaml.safe_dump(zone, open(sys.argv[2], "w"), sort_keys=False)
PY
cp "$work/zone-a.yaml" "$EVID/zone-a.yaml"
# The two-zone proof's tamper step patched this ConfigMap (and restored it) with kubectl, which then owns
# its data: Helm's server-side apply would conflict on it. Removed, the release recreates it.
k a -n ztd-data delete configmap ztd-atls-gateway-attestation --ignore-not-found >/dev/null
install_zone a "$work/zone-a.yaml" ztd-atls-gateway
k a -n ztd-data delete service ztd-atls-gateway-ingress --ignore-not-found >/dev/null
for gw in ztd-connector-gateway:listed ztd-unlisted-gateway:unlisted; do
  name=${gw%%:*} cert=${gw#*:}
  k a -n ztd-data create secret tls "$name-client-tls" --cert="$pki/$cert.crt" --key="$pki/$cert.key" >/dev/null
  python3 - "$work/$name.yaml" "$name" "$td" "$envoy_repo" "$envoy_digest" "$server_name" "$pki/edge-ca.crt" <<'PY'
import sys, yaml
out, name, td, repo, digest, server_name, edge_ca = sys.argv[1:]
yaml.safe_dump({
    "name": name, "trustDomain": td, "image": {"repository": repo, "digest": digest},
    "egress": {"enabled": True,
               "callers": [{"serviceAccount": "ztd-caller", "podSelector": {"app.kubernetes.io/name": "ztd-caller"}}],
               # Two zone gateways send into the one attested egress, which accepts 128 connections: their
               # caps, plus Envoy's overshoot of one per worker (two each), stay at or below it (124).
               "channel": {"enabled": True, "maxConnections": 60},
               "peer": {"name": "zone-b", "serverName": server_name, "caCert": open(edge_ca).read(),
                        "clientTlsSecret": f"{name}-client-tls"}}}, open(out, "w"), sort_keys=False)
PY
  cp "$work/$name.yaml" "$EVID/$name-values.yaml"
  helm --kubeconfig "$atls/kubeconfig-a" upgrade --install "$name" deployment/helm/connector-gateway -n ztd-data \
    -f "$work/$name.yaml" --wait --timeout 5m >>"$EVID/install-a.txt" 2>&1 || die "zone A: $name did not install"
done

# --- 6. the proof ---------------------------------------------------------------------------------------
step "The proof"
rc=0
ZONE_A_KUBECONFIG="$atls/kubeconfig-a" ZONE_B_KUBECONFIG="$atls/kubeconfig-b" ZTD_EVIDENCE_DIR="$EVID" \
  PEER_ADDRESS="$(node_ip b)" PEER_PORT=30443 SERVER_NAME="$server_name" LISTED="$listed" UNLISTED="$unlisted" \
  IMAGES="connector=$connector_ref tspa=$tspa_ref" \
  scripts/verify-connector-channel/verify.sh || rc=$?
exit "$rc"
