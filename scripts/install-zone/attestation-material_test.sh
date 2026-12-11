#!/usr/bin/env bash
# The delivery of a zone's attestation material by the zone installer (docs/attestation-provisioning.md),
# against a kubectl that records what it is given and touches no cluster: material signed with a
# key made for the test is verified and delivered byte for byte, from wherever the installer is
# called and with the paths the caller gave; what is delivered records its zone, its signing time,
# the end of its validity and its digest; material signed under another CA, material that cannot be
# verified and a verifier that answers nothing each write nothing, and say which of the three it was;
# a running attester is restarted with new material; the render of the attester carries the digest of
# the material delivered, the same one every time.
#
#   scripts/install-zone/attestation-material_test.sh
# Needs go, helm, jq, openssl and python3 with PyYAML; builds metatool at the pinned CMC version.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
ok() { echo "ok    $1"; }
fail() { echo "FAIL  $1 ($2)"; [ -s "$work/log" ] && sed 's/^/        /' "$work/log"; failures=$((failures + 1)); }
# check keeps its own output apart, so a case can look into the log of the step before it.
check() { local name=$1; shift; if "$@" >"$work/check.log" 2>&1; then ok "$name"; else sed 's/^/        /' "$work/check.log"; fail "$name" "the check did not hold"; fi; }
# run NAME COMMAND...: a step whose output the next cases read ($work/log).
run() { local name=$1; shift; if "$@" >"$work/log" 2>&1; then ok "$name"; else fail "$name" "the step failed"; fi; }
refused() { # name reason command...
  local name=$1 reason=$2; shift 2
  if "$@" >"$work/log" 2>&1; then fail "$name" "accepted, want refused"
  elif grep -q -- "$reason" "$work/log"; then ok "$name"
  else fail "$name" "refused, but not with '$reason'"; fi
}
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

# A kubectl that records. `create secret --dry-run` prints one line per file with its digest, label
# and annotate append theirs, apply keeps the result in $FAKE/applied; nothing is applied otherwise.
export FAKE="$work/fake"
mkdir -p "$FAKE/bin"
cat > "$FAKE/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
args=("$@")
[ "${1:-}" = --context ] && shift 2
ns=""
[ "${1:-}" = -n ] && { ns=$2; shift 2; }
case "$1 ${2:-}" in
  "version "*) exit 0 ;;
  "get namespace") [ "$3" != absent ] ;;
  "create secret")
    echo "CREATE namespace=$ns type=$3 name=$4 $(printf '%s\n' "$@" | grep -E '^--(dry-run|output)=|^-o$' | tr '\n' ' ')"
    for a in "$@"; do case $a in
      --from-file=*) kv=${a#--from-file=}; echo "FILE ${kv%%=*} $(sha "${kv#*=}") ${kv#*=}" ;;
      --cert=*) cp "${a#--cert=}" "$FAKE/tls-cert"; echo "TLSCERT $(sha "${a#--cert=}")" ;;
    esac; done ;;
  "create configmap")
    echo "CREATE namespace=$ns type=configmap name=$3 $(printf '%s\n' "$@" | grep -E '^--(dry-run|output)=|^-o$' | tr '\n' ' ')"
    for a in "$@"; do case $a in --from-file=*) kv=${a#--from-file=}; echo "FILE ${kv%%=*} $(sha "${kv#*=}") ${kv#*=}" ;; esac; done ;;
  "get configmap") [ ! -f "$FAKE/no-configmap" ] || { echo 'Error from server (NotFound): configmaps "attestation-metadata" not found' >&2; exit 1; } ;;
  "label --local") cat; for a in "$@"; do case $a in *=*) echo "LABEL $a" ;; esac; done ;;
  "annotate --local") cat; for a in "$@"; do case $a in *=*) echo "ANNOTATE $a" ;; esac; done ;;
  "apply "*) { cat; echo "APPLY $*"; } >> "$FAKE/applied" ;;
  "get deployment")
    case "$(cat "$FAKE/attester" 2>/dev/null)" in
      forbidden) echo 'Error from server (Forbidden): deployments.apps is forbidden' >&2; exit 1 ;;
      "") [ ! -f "$FAKE/attester" ] || echo deployment.apps/ztd-cmcd ;;
    esac ;;
  "get secret")
    if [ "$3" = estserver-tls ]; then
      [ -f "$FAKE/tls-cert" ] || { echo 'Error from server (NotFound): secrets "estserver-tls" not found' >&2; exit 1; }
      base64 < "$FAKE/tls-cert"; exit 0
    fi
    case "$(cat "$FAKE/secret" 2>/dev/null)" in
      "") echo 'Error from server (NotFound): secrets "cmcd-material" not found' >&2; exit 1 ;;
      forbidden) echo 'Error from server (Forbidden): secrets "cmcd-material" is forbidden' >&2; exit 1 ;;
      *) cat "$FAKE/secret" ;;
    esac ;;
  "config view") printf 'apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n' ;;
  "rollout "*) echo "$2" >> "$FAKE/rollouts" ;;
  *) echo "unexpected kubectl ${args[*]}" >&2; exit 64 ;;
esac
STUB
chmod +x "$FAKE/bin/kubectl"
export PATH="$FAKE/bin:$PATH"

# The material: the repository's zone-a, signed by the signing step with a key made here.
"$root/scripts/attestation-provision/sign.sh" --build-tools "$work/bin" >/dev/null
"$root/scripts/supplychain/metadata-key-ceremony.sh" --out "$work/k" >/dev/null
"$root/scripts/supplychain/metadata-key-ceremony.sh" --out "$work/other" >/dev/null
mkdir -p "$work/caller"
cp "$work/k/interim-metadata-ca.crt" "$work/caller/ca.crt"
"$root/scripts/attestation-provision/sign.sh" --key "$work/k/metadata-signer.key" --cert "$work/k/interim-metadata-signer.crt" \
  --ca "$work/k/interim-metadata-ca.crt" --out "$work/caller/material" --bin "$work/bin" >/dev/null
python3 - "$root/deployment/helm/ztd/ci/values.yaml" "$work/zone.yaml" <<'PY'
import sys, yaml
z = yaml.safe_load(open(sys.argv[1]))
z["zone"]["name"] = "zone-a"
z["estserver"] = {"install": True, "namespace": "ztd-mgmt", "values": {
    "image": {"repository": "registry.example/estserver", "digest": "sha256:" + "1" * 64},
    "metadataConfigMap": "attestation-metadata", "tlsSecret": "estserver-tls"}}
z["cmcd"] = {"install": True, "namespace": "ztd-mgmt", "values": {
    "image": {"repository": "registry.example/cmcd", "digest": "sha256:" + "0" * 64}, "materialSecret": "cmcd-material"}}
yaml.safe_dump(z, open(sys.argv[2], "w"), sort_keys=False)
PY
# installer ARGS...: from the caller's directory, with the paths as a caller would type them.
installer() { (cd "$work/caller" && rm -f "$FAKE/applied" "$FAKE/rollouts" && env ZONE_VALUES="$work/zone.yaml" KUBE_CONTEXT=fake \
  ATTESTATION_MATERIAL=material ATTESTATION_CA=ca.crt ATTESTATION_PROVISION="$work/bin/attestation-provision" "$@" "$root/scripts/install-zone/install.sh" attestation-material); }
delivered() { awk -v key="$1" '$1 == "FILE" && $2 == key { print $3 }' "$FAKE/applied"; }

run "material signed under the metadata CA is delivered, from another directory, with relative paths" installer env
cp "$work/log" "$work/delivery.log"
for f in manifest.json image-description.json measurements.json; do
  check "$f reaches the zone byte for byte as the caller's directory holds it" test "$(delivered "$f")" = "$(sha "$work/caller/material/zone-a/$f")"
done
# Which object holds what: the two signed documents in the enrolment server's ConfigMap, the log and
# the two certificates in the attester's Secret.
in_object() { awk -v want="$1" '$1 == "CREATE" { cur = $3 } $1 == "FILE" && cur == want { print $2 }' "$FAKE/applied" | sort | tr '\n' ' '; }
check "the enrolment server's ConfigMap holds the two signed documents" test "$(in_object type=configmap)" = "image-description.json manifest.json "
check "the attester's Secret holds the log and the two certificates, not the documents" test "$(in_object type=generic)" = "estserver-ca.pem measurements.json metadata-ca.pem "
check "a zone without the server's TLS Secret gets a self-signed one" grep -qE '^CREATE namespace=ztd-mgmt type=tls name=estserver-tls ' "$FAKE/applied"
check "for the server's Service name" bash -c "openssl x509 -in '$FAKE/tls-cert' -noout -ext subjectAltName | grep -q 'DNS:estserver.ztd-mgmt.svc.cluster.local'"
check "that is no CA and issued by itself" bash -c "openssl x509 -in '$FAKE/tls-cert' -noout -ext basicConstraints | grep -q 'CA:FALSE' && [ \"\$(openssl x509 -in '$FAKE/tls-cert' -noout -subject | sed 's/^subject=//')\" = \"\$(openssl x509 -in '$FAKE/tls-cert' -noout -issuer | sed 's/^issuer=//')\" ]"
check "the attester is given that certificate for its fetch" test "$(delivered estserver-ca.pem)" = "$(sha "$FAKE/tls-cert")"
check "the metadata CA reaches the zone as the caller's file" test "$(delivered metadata-ca.pem)" = "$(sha "$work/caller/ca.crt")"
check "it is the Secret the zone file names, in the attester's namespace, built client-side" \
  grep -qE '^CREATE namespace=ztd-mgmt type=generic name=cmcd-material .*--dry-run=client' "$FAKE/applied"
check "applied server-side, so no copy lands in a last-applied annotation" \
  grep -qE '^APPLY apply --server-side --force-conflicts --field-manager=install-zone -f -$' "$FAKE/applied"
check "the Secret records its zone" grep -qx 'LABEL ztd.facis.io/attestation-zone=zone-a' "$FAKE/applied"
check "the Secret records when it was signed and when its validity ends" \
  bash -c "grep -qE '^ANNOTATE ztd.facis.io/metadata-signed-at=20[0-9-]+T[0-9:]+Z$' '$FAKE/applied' && grep -qE '^ANNOTATE ztd.facis.io/metadata-not-after=20[0-9-]+T[0-9:]+Z$' '$FAKE/applied'"
check "the Secret records the material's digest" grep -qE '^ANNOTATE ztd.facis.io/material-sha256=[0-9a-f]{64}$' "$FAKE/applied"
digests="$(sed -n 's/^ANNOTATE ztd.facis.io\/material-sha256=//p' "$FAKE/applied")"
check "the ConfigMap and the Secret both record the digest" test "$(printf '%s\n' "$digests" | wc -l | tr -d ' ')" = 2
check "and it is one and the same digest" test "$(printf '%s\n' "$digests" | sort -u | wc -l | tr -d ' ')" = 1
digest="$(printf '%s\n' "$digests" | sort -u)"
check "without an attester in the zone, the step says the material waits for it" grep -q 'no cmcd runs' "$work/delivery.log"
run "delivered again" installer env
check "an existing TLS Secret is kept, not replaced" bash -c "! grep -q 'type=tls' '$FAKE/applied'"
check "and restarts nothing" test ! -e "$FAKE/rollouts"
# A certificate in its last month, or one that does not name the server's Service, is replaced.
cert() { # out days dns
  openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -days "$2" -keyout /dev/null -out "$1" \
    -subj "/CN=$3" -addext "subjectAltName=DNS:$3" -addext basicConstraints=critical,CA:FALSE >/dev/null 2>&1
}
cert "$FAKE/tls-cert" 10 estserver.ztd-mgmt.svc.cluster.local
old_cert=$(sha "$FAKE/tls-cert")
run "delivered with a server certificate that expires in 10 days" installer env
check "the certificate is replaced, and said" bash -c "grep -q 'type=tls' '$FAKE/applied' && grep -q 'expires within 30 days or does not name' '$work/log'"
check "by one valid beyond the next 30 days" openssl x509 -in "$FAKE/tls-cert" -noout -checkend $((300 * 86400))
new_cert=$(sha "$FAKE/tls-cert")
check "a new certificate" test "$old_cert" != "$new_cert"
check "and the attester is given the new one" test "$(delivered estserver-ca.pem)" = "$new_cert"
cert "$FAKE/tls-cert" 365 estserver.elsewhere.svc.cluster.local
run "delivered with a server certificate for another name" installer env
check "the certificate is replaced" grep -q 'type=tls' "$FAKE/applied"
check "by one for the server's Service" bash -c "openssl x509 -in '$FAKE/tls-cert' -noout -ext subjectAltName | grep -q 'DNS:estserver.ztd-mgmt.svc.cluster.local'"

# What the verifier is asked: the caller's files, as absolute paths, so that it reads what is delivered.
cat > "$work/recording-verifier" <<STUB
#!/usr/bin/env bash
printf '%s\n' "\$@" > "$work/verifier-args"
exec "$work/bin/attestation-provision" "\$@"
STUB
chmod +x "$work/recording-verifier"
run "delivery through a verifier that records its arguments" installer env ATTESTATION_PROVISION="$work/recording-verifier"
check "the verifier is given the caller's material directory, absolute" grep -qx "$work/caller/material/zone-a" "$work/verifier-args"
check "the verifier is given the caller's CA file, absolute" grep -qx "$work/caller/ca.crt" "$work/verifier-args"

touch "$FAKE/attester"
run "with an attester running, delivery restarts it" installer env
check "the enrolment server, then the attester, are restarted and waited for" test "$(tr '\n' ' ' < "$FAKE/rollouts")" = "restart status restart status "
echo forbidden > "$FAKE/attester"
refused "a Deployment that cannot be looked up is not taken for none" "Deployment could not be looked up in ztd-mgmt, so it was not restarted" installer env
rm "$FAKE/attester"

# Refusals: nothing is written, and the message says which kind it was.
cp "$work/other/interim-metadata-ca.crt" "$work/caller/other-ca.crt"
refused "material signed under another CA is refused" "was refused; nothing was written" installer env ATTESTATION_CA=other-ca.crt
check "and nothing was applied" test ! -e "$FAKE/applied"
# Without a verifier named, the installer builds the repository's and still tells a refusal apart.
refused "the verifier the installer builds itself refuses it as a refusal too" "was refused; nothing was written" \
  installer env -u ATTESTATION_PROVISION ATTESTATION_CA=other-ca.crt
run "and it delivers what verifies" installer env -u ATTESTATION_PROVISION
check "with the files the caller named" test "$(delivered manifest.json)" = "$(sha "$work/caller/material/zone-a/manifest.json")"
refused "a verifier that cannot run is not a refusal of the material" "could not be verified" installer env ATTESTATION_PROVISION="$work/no-such-verifier"
check "and nothing was applied" test ! -e "$FAKE/applied"
refused "a verifier that answers nothing is not a verification" "did not answer for zone zone-a" installer env ATTESTATION_PROVISION=true
check "and nothing was applied" test ! -e "$FAKE/applied"
refused "a material directory without the zone is refused" "does not exist (the material of zone zone-a)" installer env ATTESTATION_MATERIAL=ca.crt
refused "a metadata CA that is not there is refused, and named" "does not exist (ATTESTATION_CA)" installer env ATTESTATION_CA=absent.crt
refused "no material directory named is refused" "ATTESTATION_MATERIAL is empty" installer env ATTESTATION_MATERIAL=
# A verifier that answers for the zone without times has not said what it verified.
printf '#!/usr/bin/env bash\necho "{\\"zone\\":\\"zone-a\\"}"\n' > "$work/timeless"; chmod +x "$work/timeless"
refused "a verifier answer without a signing time or end of validity is refused" "gave no signing time or end of validity" installer env ATTESTATION_PROVISION="$work/timeless"
check "and nothing was applied" test ! -e "$FAKE/applied"
python3 - "$work/zone.yaml" "$work/zone-absent-ns.yaml" <<'PY'
import sys, yaml
z = yaml.safe_load(open(sys.argv[1])); z["cmcd"]["namespace"] = "absent"; z["estserver"]["namespace"] = "absent"
yaml.safe_dump(z, open(sys.argv[2], "w"), sort_keys=False)
PY
refused "a namespace that does not exist yet stops the delivery" "namespace absent does not exist" installer env ZONE_VALUES="$work/zone-absent-ns.yaml"
python3 - "$work/zone.yaml" "$work/zone-demonstrator.yaml" <<'PY'
import sys, yaml
z = yaml.safe_load(open(sys.argv[1])); z["zone"]["role"] = "demonstrator"
yaml.safe_dump(z, open(sys.argv[2], "w"), sort_keys=False)
PY
refused "the demonstrator role delivers no attestation material" "runs with a participant zone file" installer env ZONE_VALUES="$work/zone-demonstrator.yaml"
# The configuration directory is the caller's too.
mkdir -p "$work/caller/zones"
cp "$root/deployment/attestation/zone-a.json" "$work/caller/zones/"
run "a relative configuration directory is the caller's" installer env ATTESTATION_CONFIG_DIR=zones ATTESTATION_PROVISION="$work/recording-verifier"
check "and the verifier is given the caller's zone file" grep -qx "$work/caller/zones/zone-a.json" "$work/verifier-args"

# The attester's render: the digest of the material this run names, the one the Secret records, and
# the same on a second render; without material named, none.
render() { (cd "$work/caller" && env ZONE_VALUES="$work/zone.yaml" KUBE_CONTEXT=fake RENDER_DIR="$1" "${@:2}" "$root/scripts/install-zone/install.sh" render ztd-cmcd) >"$work/log" 2>&1; }
annotation() { sed -n 's/^ *ztd.facis.io\/material-sha256: *//p' "$1/ztd-cmcd.yaml"; }
check "the attester renders with the material named" render "$work/r1" ATTESTATION_MATERIAL=material ATTESTATION_CA=ca.crt
check "its pods carry the digest the Secret records" test "$(annotation "$work/r1")" = "$digest"
render "$work/r2" ATTESTATION_MATERIAL=material ATTESTATION_CA=ca.crt
check "the same material renders the same digest" test "$(annotation "$work/r2")" = "$digest"
check "the attester renders without material named" render "$work/r3"
check "and then carries no digest" test -z "$(annotation "$work/r3")"
refused "a render naming material that is not there is refused, and names the file" "is missing (ATTESTATION_MATERIAL)" \
  render "$work/r4" ATTESTATION_MATERIAL=absent ATTESTATION_CA=ca.crt
refused "a render naming a CA that is not there is refused, and names the variable" "does not exist (ATTESTATION_CA)" \
  render "$work/r5" ATTESTATION_MATERIAL=material ATTESTATION_CA=absent.crt
cp "$work/other/interim-metadata-ca.crt" "$work/caller/other-ca.crt" 2>/dev/null || true
render "$work/r6" ATTESTATION_MATERIAL=material ATTESTATION_CA=other-ca.crt || true
check "the digest covers the metadata CA too: another CA, another digest" bash -c "[ -n \"\$(sed -n 's/^ *ztd.facis.io\/material-sha256: *//p' '$work/r6/ztd-cmcd.yaml')\" ] && [ \"\$(sed -n 's/^ *ztd.facis.io\/material-sha256: *//p' '$work/r6/ztd-cmcd.yaml')\" != '$digest' ]"

# The gateway's metadata CA: the installer's CA file unless the zone file gives one.
python3 - "$work/zone.yaml" "$work/zone-gw.yaml" "$work/zone-gw-own.yaml" <<'PY'
import sys, yaml
z = yaml.safe_load(open(sys.argv[1]))
z["atlsGateway"] = {"install": True, "namespace": "ztd-data", "values": {
    "image": {"repository": "registry.example/atls-gateway", "digest": "sha256:" + "0" * 64}, "tlsSecret": "atls-gateway-tls",
    "trustCaCert": "-----BEGIN CERTIFICATE-----\nzone\n-----END CERTIFICATE-----\n",
    "ingress": {"enabled": True, "peerIdentity": "spiffe://zone-b/gateway", "upstream": {"name": "echo", "port": 8080},
                "service": {"type": "ClusterIP", "port": 443}, "sourceRanges": ["192.0.2.10/32"]}}}
yaml.safe_dump(z, open(sys.argv[2], "w"), sort_keys=False)
z["atlsGateway"]["values"]["attestation"] = {"metadataCaCert": "-----BEGIN CERTIFICATE-----\nthe zone file's own\n-----END CERTIFICATE-----\n"}
yaml.safe_dump(z, open(sys.argv[3], "w"), sort_keys=False)
PY
gw() { (cd "$work/caller" && env ZONE_VALUES="$1" KUBE_CONTEXT=fake RENDER_DIR="$2" ATTESTATION_CA=ca.crt "$root/scripts/install-zone/install.sh" render ztd-atls-gateway) >"$work/log" 2>&1; }
gw "$work/zone-gw.yaml" "$work/g1" || true
check "the gateway is given the installer's metadata CA when the zone file gives none" \
  python3 -c "import sys,yaml; v=yaml.safe_load(open(sys.argv[1])); assert v['attestation']['metadataCaCert'] == open(sys.argv[2]).read()" "$work/g1/ztd-atls-gateway.values.yaml" "$work/caller/ca.crt"
gw "$work/zone-gw-own.yaml" "$work/g2" || true
check "and the zone file's own CA wins over it" \
  python3 -c "import sys,yaml; v=yaml.safe_load(open(sys.argv[1])); assert 'the zone file' in v['attestation']['metadataCaCert']" "$work/g2/ztd-atls-gateway.values.yaml"
check "the plan names the delivery step" bash -c "cd '$work/caller' && ZONE_VALUES='$work/zone.yaml' ATTESTATION_MATERIAL=material ATTESTATION_CA=ca.crt '$root/scripts/install-zone/install.sh' plan | grep -q 'before ztd-estserver attestation-material: $work/caller/material/zone-a'"
check "and puts the enrolment server before the attester" bash -c "ZONE_VALUES='$work/zone.yaml' '$root/scripts/install-zone/install.sh' plan | grep -E '  ztd-(estserver|cmcd) ' | awk '{print \$2}' | tr '\n' ' ' | grep -qx 'ztd-estserver ztd-cmcd '"
# The attester's render: where it fetches, and with which pinned image it waits.
render "$work/rc" ATTESTATION_MATERIAL=material ATTESTATION_CA=ca.crt
check "the attester fetches from its enrolment server's Service" grep -q 'https://estserver.ztd-mgmt.svc.cluster.local:9000/metadata-signed' "$work/rc/ztd-cmcd.yaml"
check "and waits for it with the pinned curl image" bash -c ". '$root/scripts/tools/pins.env'; grep -qF \"\${CURL_IMAGE#*@}\" '$work/rc/ztd-cmcd.yaml'"
(cd "$work/caller" && env ZONE_VALUES="$work/zone.yaml" KUBE_CONTEXT=fake RENDER_DIR="$work/re" ATTESTATION_MATERIAL=material ATTESTATION_CA=ca.crt \
  "$root/scripts/install-zone/install.sh" render ztd-estserver) >"$work/log" 2>&1 || true
check "the enrolment server's pods carry the same digest, so new metadata starts them too" \
  test "$(sed -n 's/^ *ztd.facis.io\/material-sha256: *//p' "$work/re/ztd-estserver.yaml")" = "$digest"
python3 - "$work/zone.yaml" "$work/zone-no-estserver.yaml" "$work/zone-other-ns.yaml" <<'PY'
import sys, yaml
z = yaml.safe_load(open(sys.argv[1])); z["estserver"]["install"] = False
yaml.safe_dump(z, open(sys.argv[2], "w"), sort_keys=False)
z = yaml.safe_load(open(sys.argv[1])); z["estserver"]["namespace"] = "ztd-data"
yaml.safe_dump(z, open(sys.argv[3], "w"), sort_keys=False)
PY
refused "a zone file with the attester and without its enrolment server is refused" "without its enrolment server" \
  env ZONE_VALUES="$work/zone-no-estserver.yaml" "$root/scripts/install-zone/install.sh" plan
refused "an enrolment server outside the attester's namespace is refused" "must be cmcd.namespace" \
  env ZONE_VALUES="$work/zone-other-ns.yaml" "$root/scripts/install-zone/install.sh" plan
# The server's port and the port the mesh opens for the attester's fetch are one.
python3 - "$work/zone.yaml" "$work/zone-port.yaml" "$work/zone-port-pair.yaml" "$work/zone-no-pair.yaml" <<'PY'
import sys, yaml
z = yaml.safe_load(open(sys.argv[1])); z["estserver"]["values"]["port"] = 9100
yaml.safe_dump(z, open(sys.argv[2], "w"), sort_keys=False)
z["intraPlanePairs"] = [{"name": "cmcd-to-estserver",
    "from": {"plane": "management", "podSelector": {"app.kubernetes.io/name": "cmcd"}, "serviceAccount": "cmcd"},
    "to": {"plane": "management", "podSelector": {"app.kubernetes.io/name": "estserver"}, "serviceAccount": "estserver",
           "ports": [{"port": 9100, "protocol": "TCP"}]}}]
yaml.safe_dump(z, open(sys.argv[3], "w"), sort_keys=False)
z["intraPlanePairs"] = []
yaml.safe_dump(z, open(sys.argv[4], "w"), sort_keys=False)
PY
refused "a server port the mesh does not open for the attester is refused" "but the pair cmcd-to-estserver opens 9000" \
  env ZONE_VALUES="$work/zone-port.yaml" "$root/scripts/install-zone/install.sh" plan
check "the same port on the server and in the pair is taken" env ZONE_VALUES="$work/zone-port-pair.yaml" "$root/scripts/install-zone/install.sh" plan
refused "an attester without the pair cmcd-to-estserver is refused" "has no pair cmcd-to-estserver" \
  env ZONE_VALUES="$work/zone-no-pair.yaml" "$root/scripts/install-zone/install.sh" plan
check "and says when it will not run" bash -c "ZONE_VALUES='$work/zone.yaml' '$root/scripts/install-zone/install.sh' plan | grep -q 'attestation-material: not run'"

# `install` without material named: what the zone already holds is taken as it is, and said; a Secret
# that is not there, cannot be read, belongs to another zone or has expired stops the run before the
# attester is installed.
gate() { (cd "$work/caller" && env ZONE_VALUES="$work/zone.yaml" KUBE_CONTEXT=fake "$root/scripts/install-zone/install.sh" install ztd-cmcd); }
secret_json() { # zone not-after
  jq -n --arg zone "$1" --arg end "$2" '{metadata: {labels: {"ztd.facis.io/attestation-zone": $zone},
    annotations: {"ztd.facis.io/metadata-signed-at": "2026-01-01T00:00:00Z", "ztd.facis.io/metadata-not-after": $end, "ztd.facis.io/material-sha256": "abc"}}}' > "$FAKE/secret"
}
rm -f "$FAKE/secret"
refused "an install without the material in the zone stops before the attester" "stopped before ztd-cmcd" gate
check "and prints the command that delivers it" grep -q 'install.sh attestation-material' "$work/log"
echo forbidden > "$FAKE/secret"
refused "a Secret that cannot be read is not reported as missing" "could not be read from fake" gate
secret_json zone-a 2020-01-01T00:00:00Z
refused "material whose validity has ended stops the install" "stopped being valid at 2020-01-01T00:00:00Z" gate
secret_json zone-b 2999-01-01T00:00:00Z
refused "material delivered for another zone stops the install" "was delivered for zone zone-b, not zone-a" gate
secret_json zone-a 2999-01-01T00:00:00Z
gate >"$work/log" 2>&1 || true   # the release itself needs a cluster; the gate's line comes before it
check "valid material in the zone is named with its validity, and said not to be verified again" \
  grep -q 'attestation material in the zone: ztd-mgmt/cmcd-material, zone zone-a, signed 2026-01-01T00:00:00Z, valid until 2999-01-01T00:00:00Z (not verified again)' "$work/log"
echo '{"metadata": {}}' > "$FAKE/secret"
gate >"$work/log" 2>&1 || true
check "a Secret nobody delivered through the installer is named as such" grep -q 'not delivered by attestation-material' "$work/log"
echo '{"metadata": {"labels": {"ztd.facis.io/attestation-zone": "zone-b"}}}' > "$FAKE/secret"
refused "a Secret labelled for another zone stops the install even without a validity" "was delivered for zone zone-b, not zone-a" gate
secret_json zone-a 2999-01-01T00:00:00Z
touch "$FAKE/no-configmap"
refused "without the enrolment server's metadata the install stops before it" "the zone's signed metadata is missing: ztd-mgmt/attestation-metadata" gate
rm "$FAKE/no-configmap"
# New material is installed on the server and the attester together, or not at all.
half() { (cd "$work/caller" && rm -f "$FAKE/applied" && env ZONE_VALUES="$work/zone.yaml" KUBE_CONTEXT=fake ATTESTATION_MATERIAL=material ATTESTATION_CA=ca.crt \
  ATTESTATION_PROVISION="$work/bin/attestation-provision" "$root/scripts/install-zone/install.sh" install "$@"); }
refused "new material for the attester without its enrolment server is refused" "install ztd-estserver and ztd-cmcd together" half ztd-cmcd
check "and nothing was applied" test ! -e "$FAKE/applied"
refused "new material for the enrolment server without the attester is refused" "install ztd-estserver and ztd-cmcd together" half ztd-estserver

[ "$failures" -eq 0 ] || { echo "$failures case(s) failed"; exit 1; }
echo "every case passed"
