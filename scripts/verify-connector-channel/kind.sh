#!/usr/bin/env bash
# The Connector's zone gateway inside the attested channel, on two kind zones, in both directions: sets up
# A -> B and runs verify.sh on it, then adds B -> A beside it and runs verify.sh --direction b-a
# (README.md beside this file).
#
#   1 the two zones of scripts/verify-atls-gateway/verify.sh (kind clusters with Cilium, the participant
#     zone's releases, each zone's evidence, cmcd and the attested gateway, both roles under its one service
#     account atls-gateway),
#     run with KEEP=1: its own checks pass first, and its clusters, registry, zone files and kubeconfigs
#     are this run's;
#   2 the images the composition adds, built from the working tree: the connector (admit-peers, the
#     entry's TRAIN allow list) and the TSPA;
#   3 A -> B, zone B: its M3 namespace ztd-m3-b (scripts/verify-connector-routing/fixtures/m3-namespace.yaml,
#     with its stand-in Participant), the attested gateway moved there (ingress only, upstream the entry
#     on its TLS port), the umbrella's lanes following it, a trust list naming both zones' listed gateways,
#     published by a TSPA of the run (namespace ztd-train: Keycloak, the TSPA) and read through a read-only
#     stand-in of TRAIN's public entry, tspa-public (GET and HEAD of the list, its VC and the issuer's DID
#     document; every other method or path 404; an access record per request), with a certificate for its
#     one name, PUBLIC_NAME on PUBLIC_PORT; the issuer is its did:web (name and port). Zone B's cluster
#     resolves the name to the stand-in's ClusterIP Service, whose port equals its NodePort (a hosts entry
#     in its CoreDNS); zone A's cluster does not resolve it: zone A's entry reaches it only through the
#     channel. Beside it, for the reader's refusals, a stand-in capped at TLS 1.2 and one serving the run's
#     VC re-signed with an http:// list location (vcsign/), each by a Service of its own. Then the entry
#     ztd-edge behind the channel with the allow list on, reading the list by a selector lane to the
#     stand-in's pods, and ending zone A's trust-list tunnel there (ingress.tunnel);
#   4 A -> B, zone A: the attested gateway reduced to its egress, admitting the zone gateways, and two zone
#     gateways in the channel mode: ztd-connector-gateway, whose client certificate the trust list names,
#     with the trust-list tunnel (egress.tunnel, its caller zone A's entry), and ztd-unlisted-gateway, whose
#     certificate (same CA) it does not, each capped at 60 connections to the one attested egress
#     (egress.channel.maxConnections), with the tunnel's one, below its 128;
#   5 verify.sh --direction a-b, into <run>/a-b;
#   6 B -> A, with the TRAIN allow list: zone A's entry ztd-edge behind the channel in ztd-data (its
#     server certificate under a zone A entry CA of the run), reading the list from the stand-in through the
#     zone gateway's tunnel port (ingress.peerAllowList.proxy; its one lane selects the zone gateway), every
#     minute (refresh 1m, so a read does not open a channel every 10 s), with the stand-in Participant
#     behind it; zone B's stand-in caller ztd-backend in ztd-m3-b; the baseline of the A -> B
#     roles (zone A's egress pods, zone B's ingress pods, A -> B channels held open); one upgrade per zone
#     adding zone A's ingress (NodePort 30443, upstream ztd-edge on 8443) and zone B's egress (its peer zone
#     A's ingress, its callers the two zone gateways); zone B's two zone gateways in the channel mode,
#     ztd-connector-gateway, whose client certificate the list names, and ztd-unlisted-gateway, whose
#     certificate (same CA) it does not, 60 connections each;
#   7 verify.sh --direction b-a, into <run>/b-a; then entry-open-without-list, a measurement recorded in
#     <run>/b-a/entry-open-without-list.txt: zone A's entry upgraded with the allow list off and called from a
#     pod with the attested gateways' shared account and the egress role's labels, without a client
#     certificate, then with the list on again and the same call; then tunnel-port-from-node, a second
#     measurement, in <run>/b-a/tunnel-port-from-node.txt: whether a TCP connection from the zone gateway's
#     own node, and from zone A's other node, to the gateway's pod is made on its tunnel port and on its
#     application port (the CNI's deny of the tunnel port names pods, no host);
#   8 scripts/verify-plane-separation on zone A, into <run>/plane-separation-a: the attested gateway's two rows,
#     atls-gateway-to-cmcd and atls-gateway-to-tcr, shared by both roles, must refuse their impostors and
#     unlabelled callers; then the clusters and the registry removed (KEEP=1 keeps them).
#
# Each direction's set-up artefacts (zone files, release values, installer logs) are under its own
# directory, a-b/ or b-a/, beside its records.
#
# Environment: ZTD_EVIDENCE_DIR (required, an empty or new directory outside the repository).
# Needs what scripts/verify-atls-gateway/verify.sh needs, and curl. Exit status: the number of failed
# checks of both directions plus one when a role row fails, or 125 when the set-up is refused or fails, in either direction.

set -eEuo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env

die() { echo "kind.sh: $*" >&2; exit 125; }
# A set-up command that fails outside a guarded test is an infrastructure failure, never a check's.
trap 'echo "kind.sh: set-up failed at line $LINENO: $BASH_COMMAND" >&2; exit 125' ERR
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
mkdir -p "$EVID/a-b" "$EVID/b-a"
art=$EVID/a-b   # the set-up artefacts (zone files, release values, installer logs) of the direction being set up
work=$(mktemp -d)
owned=false tspa_pf=""
# shellcheck disable=SC2317,SC2329 # invoked by the EXIT trap
cleanup() {
  [ -z "$tspa_pf" ] || kill "$tspa_pf" 2>/dev/null || true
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
    scripts/install-zone/install.sh install "$@" >>"$art/install-$z.txt" 2>&1 \
    || { tail -5 "$art/install-$z.txt" >&2; die "zone $z: install.sh install $*"; }
}
# install_gateway ZONE ZONE-FILE RELEASE...: install_zone, the attested gateway among the releases. Its
# measurement is the one the two-zone proof published, published again for this deployment, which is held
# to a publication of its own (LIFECYCLE_VERIFY_RECORD, scripts/lifecycle.sh): in the other zone's list,
# which its peer asks, and in its own zone's, which the gateway itself asks for its own measurement before
# it serves. Each zone has a TRAIN stand-in of its own here, as in the two-zone proof, and its list is the
# stand-in pod's memory: the entry the two-zone proof published there does not outlive a replaced pod.
install_gateway() {
  local z=$1 peer port="" secret list
  [ "$z" = a ] && peer=b || peer=a
  jq --arg p "$(python3 -c 'import uuid; print(uuid.uuid4())')" '.publication = $p' "$atls/record-$z.json" >"$work/record-$z.json"
  # Its own zone's list first; the peer's port-forward stays open for the install, which verifies there.
  for list in "$z" "$peer"; do
    : >"$work/port-forward.log"   # not the line of the forward before, while the new one has not written yet
    kubectl --kubeconfig "$atls/kubeconfig-$list" -n ztd-mgmt port-forward deploy/ztd-tcr :16003 >"$work/port-forward.log" 2>&1 &
    tspa_pf=$! port=""
    for _ in $(seq 1 60); do
      port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$work/port-forward.log" | head -1)
      [ -z "$port" ] || break
      sleep 1
    done
    [ -n "$port" ] || die "no port-forward to zone $list's trust list"
    secret=$(kubectl --kubeconfig "$atls/kubeconfig-$list" -n ztd-mgmt get secret train-stand-in -o jsonpath='{.data.secret}' | base64 -d)
    TSPA_URL="http://127.0.0.1:$port/tspa-service" TSPA_FRAMEWORK=train.test OIDC_CLIENT_ID=publisher OIDC_CLIENT_SECRET=$secret \
      OIDC_TOKEN_URL="http://127.0.0.1:$port/realms/test/protocol/openid-connect/token" \
      scripts/train-publish/publish.sh publish --record "$work/record-$z.json" --out "$work/publish-$z-in-$list" >>"$art/publish-$z.txt" 2>&1 \
      || die "zone $z: its gateway's measurement was not published in zone $list's list: $(tail -1 "$art/publish-$z.txt")"
    [ "$list" = "$peer" ] || { kill "$tspa_pf" 2>/dev/null || true; wait "$tspa_pf" 2>/dev/null || true; tspa_pf=""; }
  done
  LIFECYCLE_VERIFY_RECORD="$work/record-$z.json" TSPA_URL="http://127.0.0.1:$port/tspa-service" TSPA_FRAMEWORK=train.test install_zone "$@"
  kill "$tspa_pf" 2>/dev/null || true
  tspa_pf=""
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
step "The run's PKIs: the entry's CA, the counter-connectors' CA, the public entry's CA; the trust list's key"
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
# TRAIN's public entry, as kind stands it in: one name and port (the port is the stand-in's NodePort on zone
# B's node and its Service port in zone B), the issuer its did:web.
public_name=tspa-public.kind.invalid public_port=30444
did="did:web:$public_name%3A$public_port" key_id=trust-list-1 framework=facis-ztd.local
public_api=https://$public_name:$public_port/tspa-service/tspa/v1
# The trust list names zone A's listed gateway (A -> B) and zone B's (B -> A); the unlisted certificate,
# same CA, is presented by each zone's ztd-unlisted-gateway.
listed=did:web:connector-a.facis-ztd.local listed_b=did:web:connector-b.facis-ztd.local
unlisted=did:web:connector-x.facis-ztd.local
ca edge-ca; ca peers-ca; ca trust-ca
leaf edge-ca edge "DNS:$server_name"
leaf peers-ca listed "URI:$listed"
leaf peers-ca listed-b "URI:$listed_b"
leaf peers-ca unlisted "URI:$unlisted"
leaf trust-ca public "DNS:$public_name"
# The TSPA reads the list it publishes back from its request.get.mapping, the public entry: its JVM trusts
# the public entry's CA of the run (on the zones the public entry's certificate is a public CA's).
docker run --rm -u "$(id -u):$(id -g)" -v "$pki:/pki" --entrypoint keytool "$host_reg/tspa:channel" -importcert -noprompt \
  -alias trust-ca -file /pki/trust-ca.crt -keystore /pki/tspa-trust.p12 -storetype PKCS12 -storepass changeit >/dev/null 2>&1 \
  || die "the TSPA's truststore cannot be written"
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
cp "$work/zone-b.yaml" "$art/zone-b.yaml"
install_gateway b "$work/zone-b.yaml" ztd zone-policy ztd-atls-gateway

step "Zone B: a trust list naming the two listed counter-connectors, published by the run's TSPA (ztd-train)"
curl -fsSL https://raw.githubusercontent.com/eclipse-xfsc/train-trust-framework-manager/ecd5fdc1b01d4aac2e0cbcb1d44dff1ac0202c17/keycloak/realm-export.json \
  -o "$work/realm-export.json" || die "the Keycloak test realm cannot be fetched"
uuid=7d3c1e2a-5b6f-4c8d-9e0f-facis0000zt18
jq --arg a "$listed" --arg b "$listed_b" --arg uuid "$uuid" '.TrustServiceProvider.UUID = $uuid
  | .TrustServiceProvider.TSPName = "ZT Connectors A and B - counter-connectors of the zone entries"
  | .TrustServiceProvider.TSPTradeName = "zt-connectors"
  | .TrustServiceProvider.TSPServices.TSPService |= [
      (.[0] | .ServiceName = "zero-trust-connector-a" | .ServiceTypeIdentifier = $a | .ServiceDigitalIdentity.DigitalId.DID = $a),
      (.[0] | .ServiceName = "zero-trust-connector-b" | .ServiceTypeIdentifier = $b | .ServiceDigitalIdentity.DigitalId.DID = $b)]' \
  scripts/verify-tspa-api/payloads/tsp-v1.json >"$work/tsp.json"
tspa_api=http://tspa.ztd-train.svc.cluster.local:16003/tspa-service/tspa/v1
props=$(jq -nc --arg did "$did" --arg key "$key_id" --arg api "$public_api/" '{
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
k b -n ztd-train create secret generic tspa-trust --from-file=trust.p12="$pki/tspa-trust.p12" >/dev/null
k b -n ztd-train create secret tls tspa-public-tls --cert="$pki/public.crt" --key="$pki/public.key" >/dev/null
k b -n ztd-train create configmap tspa-public-did --from-file=did.json="$pki/did.json" >/dev/null
k b -n ztd-train create configmap tspa-payloads --from-file=init.json=scripts/verify-tspa-api/payloads/trustlist-init.json \
  --from-file=tsp.json="$work/tsp.json" >/dev/null
# The read-only stand-in of TRAIN's public entry (its zones' counterpart is ztd-train/tspa-public, Caddy):
# TLS 1.3, GET and HEAD of the list and its VC (passed to the TSPA) and of the issuer's DID document (from a
# file); every other method or path, writes and the API included, answers 404.
cat >"$work/public-envoy.yaml" <<EOF
static_resources:
  listeners:
    - name: public
      address: {socket_address: {address: 0.0.0.0, port_value: 8443}}
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              common_tls_context:
                tls_params: {tls_minimum_protocol_version: TLSv1_3}
                tls_certificates: [{certificate_chain: {filename: /tls/tls.crt}, private_key: {filename: /tls/tls.key}}]
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: public
                # One record per request: the address of the connection's direct peer (the reading pod), the
                # method, the path with its query, the status and the TLS version.
                access_log:
                  - name: envoy.access_loggers.stdout
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
                      log_format:
                        json_format: {time: "%START_TIME%", peer: "%DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT%", method: "%REQ(:METHOD)%",
                                      path: "%REQ(:PATH)%", status: "%RESPONSE_CODE%", tls: "%DOWNSTREAM_TLS_VERSION%"}
                route_config:
                  virtual_hosts:
                    - name: public
                      domains: ["*"]
                      routes:
                        - match:
                            path: /.well-known/did.json
                            headers: [{name: ":method", string_match: {safe_regex: {regex: "GET|HEAD"}}}]
                          direct_response: {status: 200, body: {filename: /static/did.json}}
                        - match:
                            path: /tspa-service/tspa/v1/$framework/trust-list
                            headers: [{name: ":method", string_match: {safe_regex: {regex: "GET|HEAD"}}}]
                          route: {cluster: tspa}
                        - match:
                            path: /tspa-service/tspa/v1/$framework/vc/trust-list
                            headers: [{name: ":method", string_match: {safe_regex: {regex: "GET|HEAD"}}}]
                          route: {cluster: tspa}
                        - match: {prefix: /}
                          direct_response: {status: 404}
                http_filters: [{name: envoy.filters.http.router, typed_config: {"@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router}}]
  clusters:
    - name: tspa
      type: STRICT_DNS
      connect_timeout: 5s
      load_assignment:
        cluster_name: tspa
        endpoints: [{lb_endpoints: [{endpoint: {address: {socket_address: {address: tspa.ztd-train.svc.cluster.local, port_value: 16003}}}}]}]
EOF
k b -n ztd-train create configmap tspa-public-envoy --from-file=envoy.yaml="$work/public-envoy.yaml" >/dev/null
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
          env:
            - {name: SPRING_APPLICATION_JSON, value: '$props'}
            - {name: JAVA_TOOL_OPTIONS, value: "-Djavax.net.ssl.trustStore=/var/run/tspa-trust/trust.p12 -Djavax.net.ssl.trustStorePassword=changeit -Djavax.net.ssl.trustStoreType=PKCS12"}
          volumeMounts:
            - {name: key, mountPath: /var/run/tspa, readOnly: true}
            - {name: trust, mountPath: /var/run/tspa-trust, readOnly: true}
      volumes:
        - {name: key, secret: {secretName: tspa-signing-key}}
        - {name: trust, secret: {secretName: tspa-trust}}
---
apiVersion: v1
kind: Service
metadata: {name: tspa}
spec: {selector: {app.kubernetes.io/name: tspa}, ports: [{name: http, port: 16003}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: tspa-public}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: tspa-public}}
  template:
    metadata: {labels: {app.kubernetes.io/name: tspa-public}}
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
        - {name: conf, configMap: {name: tspa-public-envoy}}
        - {name: tls, secret: {secretName: tspa-public-tls}}
        - {name: static, configMap: {name: tspa-public-did}}
---
# Zone B's cluster reaches the stand-in by its ClusterIP on this port (the name resolves to it), zone A by
# zone B's node on the same port.
apiVersion: v1
kind: Service
metadata: {name: tspa-public}
spec:
  type: NodePort
  selector: {app.kubernetes.io/name: tspa-public}
  ports: [{name: https, port: $public_port, nodePort: $public_port, targetPort: 8443}]
EOF
# The public entry's name, in zone B's CoreDNS, to the stand-in's ClusterIP. Zone A's cluster does not resolve it:
# zone A's entry reads it through the zone gateway's tunnel port, whose CONNECT carries the name, never resolved
# in zone A.
# Each step's failure is returned: called with ||, the function runs without errexit and the ERR trap.
coredns_host() { # ZONE ADDRESS
  local cm patched
  [ -n "$2" ] || return 1
  cm=$(k "$1" -n kube-system get configmap coredns -o json) || return 1
  patched=$(python3 -c 'import json, sys
cm = json.load(sys.stdin)
core = cm["data"]["Corefile"]
assert "hosts {" not in core and ".:53 {" in core, "unexpected Corefile"
cm["data"]["Corefile"] = core.replace(".:53 {", ".:53 {\n    hosts {\n        %s %s\n        fallthrough\n    }" % (sys.argv[1], sys.argv[2]), 1)
for key in ("resourceVersion", "uid", "creationTimestamp", "managedFields"):
    cm["metadata"].pop(key, None)
print(json.dumps(cm))' "$2" "$public_name" <<<"$cm") || return 1
  k "$1" apply -f - >/dev/null <<<"$patched" || return 1
  k "$1" -n kube-system rollout restart deploy/coredns >/dev/null || return 1
  k "$1" -n kube-system rollout status deploy/coredns --timeout=180s >/dev/null
}
coredns_host b "$(k b -n ztd-train get service tspa-public -o jsonpath='{.spec.clusterIP}')" || die "zone B: the public entry's name is not resolved"
for d in keycloak tspa tspa-public; do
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
k b -n ztd-train logs publish >"$art/publish.txt"
if ! grep -qx 'init 201' "$art/publish.txt" || ! grep -qx 'tsp 201' "$art/publish.txt"; then
  die "zone B: the trust list was not published: $(tr '\n' ' ' <"$art/publish.txt")"
fi

# The stand-ins of the reader's refusals (verify.sh, trust-list-refusals), beside the public one, each behind a
# ClusterIP Service of its own on PUBLIC_PORT, under the same certificate: tspa-tls12 answers the same reads
# with TLS 1.2 at most; tspa-http-list serves the DID document and the run's VC re-signed with the run's key
# (vcsign/) for an http:// list location. A reader is pointed at either by a host alias of the public name.
# From outside the clusters: a container on kind's network, where the nodes' addresses are reached as from a
# Linux host (Docker Desktop's host does not reach them).
docker run --rm --network kind -v "$pki/trust-ca.crt:/ca.crt:ro" "$CURL_IMAGE" -fsS -m 20 --cacert /ca.crt \
  --resolve "$public_name:$public_port:$(node_ip b)" "$public_api/$framework/vc/trust-list" >"$work/vc.json" \
  || die "zone B: the trust-list VC cannot be read from the public entry"
go run ./scripts/verify-connector-channel/vcsign "$work/vc.json" "$pki/signing-key.jwk" \
  "http://$public_name:$public_port/tspa-service/tspa/v1/$framework/trust-list" >"$work/vc-http.json" \
  || die "the VC cannot be re-signed"
k b -n ztd-train create configmap tspa-http-list-vc --from-file=vc.json="$work/vc-http.json" >/dev/null
python3 - "$work/public-envoy.yaml" "$work/refusals-envoy.yaml" "$framework" <<'PY'
import sys, yaml
src, out, framework = sys.argv[1:]
public = yaml.safe_load(open(src))["static_resources"]
tls12 = yaml.safe_load(yaml.safe_dump(public["listeners"][0]))
tls12["name"], tls12["address"]["socket_address"]["port_value"] = "tls12", 8444
tls12["filter_chains"][0]["transport_socket"]["typed_config"]["common_tls_context"]["tls_params"] = {
    "tls_minimum_protocol_version": "TLSv1_2", "tls_maximum_protocol_version": "TLSv1_2"}
http_list = yaml.safe_load(yaml.safe_dump(public["listeners"][0]))
http_list["name"], http_list["address"]["socket_address"]["port_value"] = "http-list", 8445
hcm = http_list["filter_chains"][0]["filters"][0]["typed_config"]
hcm["route_config"]["virtual_hosts"][0]["routes"] = [
    {"match": {"path": "/.well-known/did.json"}, "direct_response": {"status": 200, "body": {"filename": "/static/did.json"}}},
    {"match": {"path": f"/tspa-service/tspa/v1/{framework}/vc/trust-list"},
     "direct_response": {"status": 200, "body": {"filename": "/vc/vc.json"}}},
    {"match": {"prefix": "/"}, "direct_response": {"status": 404}}]
yaml.safe_dump({"static_resources": {"listeners": [tls12, http_list], "clusters": public["clusters"]}}, open(out, "w"), sort_keys=False)
PY
k b -n ztd-train create configmap tspa-refusals-envoy --from-file=envoy.yaml="$work/refusals-envoy.yaml" >/dev/null
k b -n ztd-train apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: tspa-refusals}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: tspa-refusals}}
  template:
    metadata: {labels: {app.kubernetes.io/name: tspa-refusals}}
    spec:
      containers:
        - name: envoy
          image: $ENVOY_IMAGE
          args: [-c, /etc/gateway/envoy.yaml, --log-level, warning]
          volumeMounts:
            - {name: conf, mountPath: /etc/gateway}
            - {name: tls, mountPath: /tls}
            - {name: static, mountPath: /static}
            - {name: vc, mountPath: /vc}
      volumes:
        - {name: conf, configMap: {name: tspa-refusals-envoy}}
        - {name: tls, secret: {secretName: tspa-public-tls}}
        - {name: static, configMap: {name: tspa-public-did}}
        - {name: vc, configMap: {name: tspa-http-list-vc}}
---
apiVersion: v1
kind: Service
metadata: {name: tspa-tls12}
spec: {selector: {app.kubernetes.io/name: tspa-refusals}, ports: [{name: https, port: $public_port, targetPort: 8444}]}
---
apiVersion: v1
kind: Service
metadata: {name: tspa-http-list}
spec: {selector: {app.kubernetes.io/name: tspa-refusals}, ports: [{name: https, port: $public_port, targetPort: 8445}]}
EOF
k b -n ztd-train rollout status deploy/tspa-refusals --timeout=300s >/dev/null || die "zone B: the refusals' stand-ins are not ready"

step "Zone B: the entry ztd-edge behind the channel, with the TRAIN allow list"
k b -n ztd-m3-b create secret tls ztd-edge-tls --cert="$pki/edge.crt" --key="$pki/edge.key" >/dev/null
python3 - "$work/ztd-edge.yaml" "$td" "$envoy_repo" "$envoy_digest" "$connector_ref" "$public_api" "$framework" "$did" \
  "$pki/trust-ca.crt" "$pki/peers-ca.crt" "$public_name" "$public_port" <<'PY'
import sys, yaml
out, td, envoy_repo, envoy_digest, connector, api, framework, did, trust_ca, peers_ca, public_name, public_port = sys.argv[1:]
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
                                  # The public entry's name resolves to the stand-in's Service here: a lane to its pods,
                                  # which also carries zone A's tunnelled reads.
                                  "egress": [train("tspa-public", 8443)]},
                "tunnel": {"enabled": True, "authority": f"{public_name}:{public_port}", "service": "tspa-public",
                           "namespace": "ztd-train", "port": int(public_port)}}}, open(out, "w"), sort_keys=False)
PY
cp "$work/ztd-edge.yaml" "$art/ztd-edge-values.yaml"
helm --kubeconfig "$atls/kubeconfig-b" upgrade --install ztd-edge deployment/helm/connector-gateway -n ztd-m3-b \
  -f "$work/ztd-edge.yaml" --wait --timeout 5m >>"$art/install-b.txt" 2>&1 || die "zone B: ztd-edge did not install"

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
cp "$work/zone-a.yaml" "$art/zone-a.yaml"
# The two-zone proof's tamper step patched this ConfigMap (and restored it) with kubectl, which then owns
# its data: Helm's server-side apply would conflict on it. Removed, the release recreates it.
k a -n ztd-data delete configmap ztd-atls-gateway-attestation --ignore-not-found >/dev/null
install_gateway a "$work/zone-a.yaml" ztd-atls-gateway
k a -n ztd-data delete service ztd-atls-gateway-ingress --ignore-not-found >/dev/null
for gw in ztd-connector-gateway:listed ztd-unlisted-gateway:unlisted; do
  name=${gw%%:*} cert=${gw#*:}
  k a -n ztd-data create secret tls "$name-client-tls" --cert="$pki/$cert.crt" --key="$pki/$cert.key" >/dev/null
  python3 - "$work/$name.yaml" "$name" "$td" "$envoy_repo" "$envoy_digest" "$server_name" "$pki/edge-ca.crt" \
    "$public_name:$public_port" <<'PY'
import sys, yaml
out, name, td, repo, digest, server_name, edge_ca, authority = sys.argv[1:]
egress = {"enabled": True,
          "callers": [{"serviceAccount": "ztd-caller", "podSelector": {"app.kubernetes.io/name": "ztd-caller"}}],
          # Two zone gateways send into the one attested egress, which accepts 128 connections: their
          # caps, plus Envoy's overshoot of one per worker (two each), and the tunnel's pool of the listed
          # one (one, plus two), stay at or below it (127).
          "channel": {"enabled": True, "maxConnections": 60},
          "peer": {"name": "zone-b", "serverName": server_name, "caCert": open(edge_ca).read(),
                   "clientTlsSecret": f"{name}-client-tls"}}
if name == "ztd-connector-gateway":
    # The trust-list tunnel, its one caller zone A's entry (the chart's default caller), for the public entry.
    egress["tunnel"] = {"enabled": True, "authority": authority}
yaml.safe_dump({"name": name, "trustDomain": td, "image": {"repository": repo, "digest": digest}, "egress": egress},
               open(out, "w"), sort_keys=False)
PY
  cp "$work/$name.yaml" "$art/$name-values.yaml"
  helm --kubeconfig "$atls/kubeconfig-a" upgrade --install "$name" deployment/helm/connector-gateway -n ztd-data \
    -f "$work/$name.yaml" --wait --timeout 5m >>"$art/install-a.txt" 2>&1 || die "zone A: $name did not install"
done

# --- 6. A -> B: the proof -------------------------------------------------------------------------------
step "A -> B: the proof"
rc_ab=0
ZONE_A_KUBECONFIG="$atls/kubeconfig-a" ZONE_B_KUBECONFIG="$atls/kubeconfig-b" ZTD_EVIDENCE_DIR="$EVID/a-b" \
  PEER_ADDRESS="$(node_ip b)" PEER_PORT=30443 SERVER_NAME="$server_name" LISTED="$listed" UNLISTED="$unlisted" \
  PUBLIC_ENTRY="https://$public_name:$public_port" PUBLIC_ADDRESS="$(node_ip b)" PUBLIC_CA="$pki/trust-ca.crt" FRAMEWORK="$framework" \
  IMAGES="connector=$connector_ref tspa=$tspa_ref" \
  scripts/verify-connector-channel/verify.sh --direction a-b || rc_ab=$?
[ "$rc_ab" -ne 125 ] || die "A -> B: verify.sh refused to run"

# --- 7. B -> A: zone A's entry, zone B's caller, the baseline, the two roles, zone B's zone gateway ---------
art=$EVID/b-a
server_name_a=ztd-edge.ztd-data.svc.cluster.local
# Zone A's entry reads through the channel: once a minute, not every 10 s as zone B's in its own cluster.
read_refresh=1m
td_a=$(python3 -c 'import sys,yaml;print(yaml.safe_load(open(sys.argv[1]))["zone"]["trustDomain"])' "$atls/zone-a.yaml")
step "B -> A, zone A: the entry ztd-edge behind the channel (with the allow list) and the stand-in Participant in ztd-data"
ca edge-a-ca
leaf edge-a-ca edge-a "DNS:$server_name_a"
python3 - scripts/verify-connector-routing/fixtures/m3-namespace.yaml ztd-data "$td_a" >"$work/participant-a.yaml" <<'PY'
import sys, yaml
src, ns, td = sys.argv[1:]
# The fixture's stand-in Participant only (its account, Deployment, Service and rules), not the namespace or
# its baseline policies: ztd-data is zone A's data plane, which the umbrella already holds.
docs = [d for d in yaml.safe_load_all(open(src).read().replace("__NS__", ns).replace("__TD__", td)) if d]
keep = [d for d in docs if d["metadata"]["name"] in ("ztd-participant", "ztd-participant-identities")]
print(yaml.safe_dump_all(keep, sort_keys=False))
PY
k a apply -f "$work/participant-a.yaml" >/dev/null
k a -n ztd-data rollout status deploy/ztd-participant --timeout=240s >/dev/null || die "zone A: the stand-in Participant is not ready"
k a -n ztd-data create secret tls ztd-edge-tls --cert="$pki/edge-a.crt" --key="$pki/edge-a.key" >/dev/null
python3 - "$work/ztd-edge-a.yaml" "$td_a" "$envoy_repo" "$envoy_digest" "$connector_ref" "$public_api" "$framework" "$did" \
  "$pki/trust-ca.crt" "$pki/peers-ca.crt" "$read_refresh" <<'PY'
import sys, yaml
out, td, repo, digest, connector, api, framework, did, trust_ca, peers_ca, refresh = sys.argv[1:]
yaml.safe_dump({
    "name": "ztd-edge", "trustDomain": td, "image": {"repository": repo, "digest": digest},
    "ingress": {"enabled": True, "tlsSecret": "ztd-edge-tls", "service": {"type": "ClusterIP"},
                "upstream": {"name": "ztd-participant", "port": 8080},
                "behindChannel": {"enabled": True},
                "peerAllowList": {"enabled": True, "image": {"repository": connector.split("@")[0], "digest": connector.split("@")[1]},
                                  "zone": "a", "tspaUrl": api, "framework": framework, "issuerDid": did,
                                  "caCert": open(trust_ca).read(), "clientCaCert": open(peers_ca).read(), "refresh": refresh,
                                  # Every fetch through the zone gateway's tunnel port, its one lane: the entry has
                                  # no lane out of the cluster.
                                  "proxy": "http://ztd-connector-gateway:8081",
                                  "egress": [{"to": [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "ztd-connector-gateway"}}}],
                                              "ports": [{"protocol": "TCP", "port": 8081}]}]}}}, open(out, "w"), sort_keys=False)
PY
cp "$work/ztd-edge-a.yaml" "$art/ztd-edge-values.yaml"
helm --kubeconfig "$atls/kubeconfig-a" upgrade --install ztd-edge deployment/helm/connector-gateway -n ztd-data \
  -f "$work/ztd-edge-a.yaml" --wait --timeout 5m >>"$art/install-a.txt" 2>&1 || die "zone A: ztd-edge did not install"

step "B -> A, zone B: the stand-in caller ztd-backend in ztd-m3-b, with its lane to the zone gateway"
# ztd-backend holds the listed zone gateway's client certificate (it never uses it through the zone gateway):
# direct-caller-refused's probe mounts the same secret, so the probe and ztd-backend differ in their account alone.
k b -n ztd-m3-b create secret tls ztd-backend-client-tls --cert="$pki/listed-b.crt" --key="$pki/listed-b.key" >/dev/null
k b -n ztd-m3-b apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ServiceAccount
metadata: {name: ztd-backend}
automountServiceAccountToken: false
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: ztd-backend}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: ztd-backend}}
  template:
    metadata:
      labels: {app.kubernetes.io/name: ztd-backend, spiffe.io/spire-managed-identity: "true"}
      annotations: {sidecar.istio.io/nativeSidecar: "true"}
    spec:
      serviceAccountName: ztd-backend
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 65532, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: caller
          image: $CURL_IMAGE
          command: [sleep, infinity]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
          volumeMounts: [{name: tls, mountPath: /tls, readOnly: true}]
      volumes: [{name: tls, secret: {secretName: ztd-backend-client-tls}}]
---
# ztd-m3-b denies by default: the caller's own lane to the zone gateways alone, on 8080 (on kind also the
# unlisted one, for allow-list-refuses); it has no lane of its own to the attested egress (b-a's
# direct-caller-refused shows a direct call fails).
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: ztd-backend-to-zone-gateway}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: ztd-backend}}
  policyTypes: [Egress]
  egress:
    - to:
        - podSelector: {matchLabels: {app.kubernetes.io/name: ztd-connector-gateway}}
        - podSelector: {matchLabels: {app.kubernetes.io/name: ztd-unlisted-gateway}}
      ports: [{protocol: TCP, port: 8080}]
EOF
k b -n ztd-m3-b rollout status deploy/ztd-backend --timeout=240s >/dev/null || die "zone B: ztd-backend is not ready"

step "B -> A: the baseline of the A -> B roles, then zone A's ingress and zone B's egress, one upgrade each"
# A -> B channels held open across the upgrades: zone A's zone gateway keeps the connections of its pool,
# one per Envoy worker, and ten calls leave each worker one.
for i in $(seq 1 10); do
  k a -n ztd-data exec deploy/ztd-caller -c caller -- curl -sf -m 60 -o /dev/null "http://ztd-connector-gateway:8080/echo?msg=warm-$i" \
    || die "A -> B: the warm-up call $i failed"
done
sleep 2
baseline() { # ZONE NAMESPACE ROLE: the role's pod UIDs and its Deployment's generation
  jq -n --arg uids "$(k "$1" -n "$2" get pods -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=$3" \
      -o jsonpath='{range .items[*]}{.metadata.uid}{"\n"}{end}' | sort | paste -sd' ' -)" \
    --arg generation "$(k "$1" -n "$2" get "deploy/ztd-atls-gateway-$3" -o jsonpath='{.metadata.generation}')" \
    '{uids: $uids, generation: $generation}'
}
jq -n --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --argjson a "$(baseline a ztd-data egress)" --argjson b "$(baseline b ztd-m3-b ingress)" \
  '{at: $at, zoneAEgress: $a, zoneBIngress: $b}' >"$art/baseline.json"
sleep 1
python3 - "$atls/zone-a.yaml" "$EVID/a-b/zone-a.yaml" "$work/zone-a-b-a.yaml" <<'PY'
import sys, yaml
first, ab, out = sys.argv[1:]
# Zone A of A -> B with the two-zone proof's ingress back (NodePort 30443 on the worker), its upstream
# now the entry behind the channel, on its TLS port.
zone = yaml.safe_load(open(ab))
ingress = yaml.safe_load(open(first))["atlsGateway"]["values"]["ingress"]
ingress["upstream"] = {"name": "ztd-edge", "port": 8443, "protocol": "tls"}
zone["atlsGateway"]["values"]["ingress"] = ingress
yaml.safe_dump(zone, open(out, "w"), sort_keys=False)
PY
python3 - "$atls/zone-b.yaml" "$EVID/a-b/zone-b.yaml" "$work/zone-b-b-a.yaml" <<'PY'
import sys, yaml
first, ab, out = sys.argv[1:]
# Zone B of A -> B (in ztd-m3-b) with the two-zone proof's egress back (its peer zone A's worker on
# 30443), its callers the two zone gateways: the stand-in caller reaches the channel through them.
zone = yaml.safe_load(open(ab))
egress = yaml.safe_load(open(first))["atlsGateway"]["values"]["egress"]
egress["callers"] = [{"serviceAccount": n, "podSelector": {"app.kubernetes.io/name": n}}
                     for n in ("ztd-connector-gateway", "ztd-unlisted-gateway")]
zone["atlsGateway"]["values"]["egress"] = egress
yaml.safe_dump(zone, open(out, "w"), sort_keys=False)
PY
cp "$work/zone-a-b-a.yaml" "$art/zone-a.yaml"
cp "$work/zone-b-b-a.yaml" "$art/zone-b.yaml"
install_gateway a "$work/zone-a-b-a.yaml" ztd-atls-gateway
install_gateway b "$work/zone-b-b-a.yaml" ztd-atls-gateway

step "B -> A, zone B: the two zone gateways in the channel mode, the listed and the unlisted"
for gw in ztd-connector-gateway:listed-b ztd-unlisted-gateway:unlisted; do
  name=${gw%%:*} cert=${gw#*:}
  k b -n ztd-m3-b create secret tls "$name-client-tls" --cert="$pki/$cert.crt" --key="$pki/$cert.key" >/dev/null
  python3 - "$work/$name-b.yaml" "$name" "$td" "$envoy_repo" "$envoy_digest" "$server_name_a" "$pki/edge-a-ca.crt" <<'PY'
import sys, yaml
out, name, td, repo, digest, server_name, edge_ca = sys.argv[1:]
yaml.safe_dump({
    "name": name, "trustDomain": td, "image": {"repository": repo, "digest": digest},
    "egress": {"enabled": True,
               "callers": [{"serviceAccount": "ztd-backend", "podSelector": {"app.kubernetes.io/name": "ztd-backend"}}],
               # Two zone gateways into the one attested egress, as in zone A: 60 each, plus the overshoot, below 128.
               "channel": {"enabled": True, "maxConnections": 60},
               "peer": {"name": "zone-a", "serverName": server_name, "caCert": open(edge_ca).read(),
                        "clientTlsSecret": f"{name}-client-tls"}}}, open(out, "w"), sort_keys=False)
PY
  cp "$work/$name-b.yaml" "$art/$name-values.yaml"
  helm --kubeconfig "$atls/kubeconfig-b" upgrade --install "$name" deployment/helm/connector-gateway -n ztd-m3-b \
    -f "$work/$name-b.yaml" --wait --timeout 5m >>"$art/install-b.txt" 2>&1 || die "zone B: $name did not install"
done

# --- 8. B -> A: the proof -------------------------------------------------------------------------------
step "B -> A: the proof"
rc_ba=0
ZONE_A_KUBECONFIG="$atls/kubeconfig-a" ZONE_B_KUBECONFIG="$atls/kubeconfig-b" ZTD_EVIDENCE_DIR="$EVID/b-a" \
  PEER_ADDRESS="$(node_ip a)" PEER_PORT=30443 SERVER_NAME="$server_name_a" BASELINE="$art/baseline.json" \
  LISTED="$listed_b" UNLISTED="$unlisted" LISTED_A="$listed" READ_REFRESH=60 ISSUER="$did" TUNNEL_END_NAME="$server_name" \
  PUBLIC_ENTRY="https://$public_name:$public_port" PUBLIC_ADDRESS="$(node_ip b)" PUBLIC_CA="$pki/trust-ca.crt" FRAMEWORK="$framework" \
  IMAGES="connector=$connector_ref tspa=$tspa_ref" \
  scripts/verify-connector-channel/verify.sh --direction b-a || rc_ba=$?
[ "$rc_ba" -ne 125 ] || die "B -> A: verify.sh refused to run"

# --- 8b. entry-open-without-list: what zone A's entry answers without its allow list --------------------
# A measurement for docs/atls-gateway.md ("The two roles of one namespace"), not a check: zone A's entry
# upgraded with the allow list off (it then asks for no client certificate), and called from a pod with the
# attested gateways' shared account atls-gateway and the egress role's labels, without a client certificate,
# by the entry's ClusterIP; then the list switched on again (the run's values) and the same call made.
step "B -> A: entry-open-without-list, zone A's entry without and with its allow list"
open_out=$EVID/b-a/entry-open-without-list.txt
open_probe() { # LABEL: one call of the probe, recorded
  local ip got rc=0
  ip=$(k a -n ztd-data get service ztd-edge -o jsonpath='{.spec.clusterIP}')
  got=$(k a -n ztd-data exec ztd-open-probe -c probe -- curl -sk -m 20 -o /dev/null -w 'status=%{http_code}' \
    --resolve "$server_name_a:8443:$ip" "https://$server_name_a:8443/echo?msg=open-$1" 2>/dev/null) || rc=$?
  echo "$1: the egress-role pod (account atls-gateway, no client certificate) -> ztd-edge:8443: ${got:-status=none} curl-exit=$rc" | tee -a "$open_out"
}
k a -n ztd-data apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ztd-open-probe
  labels: {app.kubernetes.io/name: atls-gateway, app.kubernetes.io/component: egress, app.kubernetes.io/part-of: facis-zero-trust-demonstrator, ztd.facis.io/probe: open, spiffe.io/spire-managed-identity: "true"}
  annotations: {sidecar.istio.io/nativeSidecar: "true"}
spec:
  restartPolicy: Never
  serviceAccountName: atls-gateway
  readinessGates: [{conditionType: ztd.facis.io/never-an-endpoint}]
  containers:
    - {name: probe, image: $CURL_IMAGE, command: [sleep, "900"]}
EOF
open_rc=0
k a -n ztd-data wait --for=condition=ContainersReady pod/ztd-open-probe --timeout=180s >/dev/null || open_rc=1
if helm --kubeconfig "$atls/kubeconfig-a" upgrade ztd-edge deployment/helm/connector-gateway -n ztd-data -f "$work/ztd-edge-a.yaml" \
    --set ingress.peerAllowList.enabled=false --wait --timeout 5m >>"$art/install-a.txt" 2>&1; then
  open_probe list-off
else open_rc=1; echo "list-off: the upgrade failed" | tee -a "$open_out"; fi
if helm --kubeconfig "$atls/kubeconfig-a" upgrade ztd-edge deployment/helm/connector-gateway -n ztd-data -f "$work/ztd-edge-a.yaml" \
    --wait --timeout 5m >>"$art/install-a.txt" 2>&1; then
  sleep 5
  open_probe list-on
else open_rc=1; echo "list-on: the upgrade failed" | tee -a "$open_out"; fi
k a -n ztd-data delete pod ztd-open-probe --ignore-not-found --wait=false >/dev/null 2>&1
# A measurement: when it could not be made, that is recorded, and the run goes on.
[ "$open_rc" -eq 0 ] || echo "entry-open-without-list: the measurement could not be made" | tee -a "$open_out"

# --- 8c. tunnel-port-from-node: what a node's own host reaches of the zone gateway's ports ----------------
# A measurement for docs/architecture.md ("Through the attested channel"), not a check: the deny of the tunnel
# port (ztd-connector-gateway-tunnel-others) selects pods by label and names no host, and Cilium admits a
# node's own host to the pods on it by default. From the zone gateway's own node and from zone A's other
# node, on the host's network, one TCP connection to the gateway's pod on the tunnel port and one on the
# application port, each recorded as made, unanswered in 10 s or refused. A connection that is made ends at
# the pod's sidecar, which requires the entry's identity: the measurement says what the network layer does,
# nothing of the mesh layer. The pod's address is not recorded.
step "B -> A: tunnel-port-from-node, the nodes' hosts at the zone gateway's ports"
node_out=$EVID/b-a/tunnel-port-from-node.txt
gw_pod=$(k a -n ztd-data get pod -l 'app.kubernetes.io/name=ztd-connector-gateway,!ztd.facis.io/probe' \
  --field-selector=status.phase=Running -o json 2>/dev/null | jq -r '.items[0] | "\(.spec.nodeName) \(.status.podIP)"' 2>/dev/null) || true
gw_node=${gw_pod%% *} gw_ip=${gw_pod##* }
node_tcp() { # NODE PORT: one TCP connection from the node's host to the gateway's pod
  local rc=0
  docker exec "$1" timeout 10 bash -c "exec 3<>/dev/tcp/$gw_ip/$2" >/dev/null 2>&1 || rc=$?
  case $rc in 0) echo "made" ;; 124) echo "unanswered in 10 s" ;; *) echo "refused or not attempted (exit $rc)" ;; esac
}
if [ -n "$gw_node" ] && [ -n "$gw_ip" ] && [ "$gw_node" != null ] && [ "$gw_ip" != null ]; then
  echo "the zone gateway's own node, on the host's network, to the gateway's pod: the tunnel port 8081 $(node_tcp "$gw_node" 8081); the application port 8080 $(node_tcp "$gw_node" 8080)" | tee -a "$node_out"
  for other in $(k a get nodes -o jsonpath='{.items[*].metadata.name}' 2>/dev/null); do
    [ "$other" = "$gw_node" ] && continue
    echo "another node of zone A, on the host's network, to the gateway's pod: the tunnel port 8081 $(node_tcp "$other" 8081); the application port 8080 $(node_tcp "$other" 8080)" | tee -a "$node_out"
  done
  echo "Cilium $(k a -n kube-system get daemonset cilium -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null | sed -E 's/@.*$//; s/^.*://'), the version the kind zones are set up with, not the zones' version; a measurement of the network layer, not a check" | tee -a "$node_out"
else
  # A measurement: when it could not be made, that is recorded, and the run goes on.
  echo "tunnel-port-from-node: the measurement could not be made (the zone gateway's pod was not found)" | tee -a "$node_out"
fi

# --- 9. Zone A: the impostors of the attested gateway's rows ----------------------------------------------
# scripts/verify-plane-separation on zone A, both roles running: for each allowMatrix row of the attested
# gateway (atls-gateway-to-cmcd, atls-gateway-to-tcr), a pod with the row's labels under another account (the
# impostor) is refused by the mesh, and one with the shared account atls-gateway but not the row's labels is
# dropped by the network. Both roles use the same two rows, so this step does not tell the roles apart. Only
# those rows count here: the proof's record of every row is kept beside them. The proof refuses to run in
# CI (scripts/lib/proof.sh) and needs istioctl: in CI, or without istioctl, the step is recorded as not run.
roles_rc=0
if [ -n "${CI:-}" ] || ! command -v istioctl >/dev/null; then
  mkdir -p "$EVID/plane-separation-a"
  echo "NOT RUN  role-rows: verify-plane-separation does not run in CI or without istioctl" | tee "$EVID/plane-separation-a/verdict.txt"
  exit $((rc_ab + rc_ba))
fi
step "Zone A: the plane-separation proof's rows of the attested gateway"
ps_rc=0
KUBE_CONTEXT=kind-ztd-atls-a KUBECONFIG="$atls/kubeconfig-a" ZONE_VALUES="$atls/zone-a.yaml" \
  ZTD_EVIDENCE_DIR="$EVID/plane-separation-a" scripts/verify-plane-separation/verify.sh >"$EVID/plane-separation-a.txt" 2>&1 || ps_rc=$?
[ "$ps_rc" -ne 125 ] || die "zone A: verify-plane-separation refused to run"
python3 - "$EVID/plane-separation-a/matrix.csv" >"$EVID/plane-separation-a/roles.txt" <<'PY' || roles_rc=1
import csv, sys
want = {"atls-gateway-to-cmcd", "atls-gateway-to-tcr"}
rows = [r for r in csv.DictReader(open(sys.argv[1])) if r["row"] in want
        and r["probe"].split(" ")[0] in ("impostor", "unlabelled")]
for r in rows:
    print(f'{r["verdict"]:5} {r["row"]}: {r["probe"]} -> {r["destination"]}:{r["port"]}: {r["outcome"].strip()} ({r["layer"]})')
seen = {(r["row"], r["probe"].split(" ")[0]) for r in rows if r["verdict"] == "pass"}
sys.exit(0 if all((w, p) in seen for w in want for p in ("impostor", "unlabelled")) else 1)
PY
if [ "$roles_rc" -eq 0 ]; then echo "PASS  role-rows: zone A's rows atls-gateway-to-cmcd and atls-gateway-to-tcr, shared by both attested roles, refuse their impostors under another account (mesh) and their unlabelled callers under atls-gateway (network); they do not separate the roles"
else echo "FAIL  role-rows: see plane-separation-a/roles.txt"; fi | tee "$EVID/plane-separation-a/verdict.txt"
exit $((rc_ab + rc_ba + roles_rc))
