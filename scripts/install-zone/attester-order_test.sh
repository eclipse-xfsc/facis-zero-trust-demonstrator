#!/usr/bin/env bash
# The attester in a run that installs the attested gateway with new material (install.sh, ATTESTER_INSIDE):
# the material changes at once what the gateway in service presents, so it goes in only from inside the
# gateway's own step, after TRAIN has proven the measurement a second time, and comes out again when that
# step fails later. The cases, over a zone whose gateway, attester and server are in service:
#   - TRAIN lost between the two questions: nothing on the cluster is written, no release, no pod;
#   - the gateway's release failing after the attester's turn: the three objects of the material and the
#     two releases are what they were, and the run says so;
#   - the gateway's step failing once the gateway is deployed (what it deployed could not be read): the
#     attester stays on the material of the version now in service, and the run says so;
#   - the run interrupted in the gateway's step, also when that ends the reader of its output (| tee): the
#     attester goes back all the same;
#   - the gateway and the material of a new metadata CA, the configuration the same, and the gateway going back:
#     the attester goes back with it;
#   - the same without an attester before: nothing to put back, and said;
#   - an attester whose last release failed, one of its two releases alone, or objects under other names than the
#     zone file's: what could not be put back stops the run before anything is written;
#   - every step going well: the order (TRAIN, dry-run, material, server, attester, gateway), each once;
#   - a record that publishes under another identity than the gateway's certificate, and a certificate that
#     cannot be read: refused before TRAIN is asked, nothing written;
#   - a cluster that does not answer for the attester's state: the run stops and writes nothing;
#   - the attester alone, with a gateway in service: material of that gateway's configuration goes in, of
#     another one it is refused and nothing is written, also where the zone file itself installs no gateway.
#
# No cluster: a stub kubectl keeps Secrets and ConfigMaps as files (what runs client-side goes to the real
# one), a stub helm keeps revisions and renders with the real one, and scripts/train-publish/fake_tspa.py
# is TRAIN. Needs kubectl, helm, jq, openssl, curl and python3 with PyYAML.
#
#   scripts/install-zone/attester-order_test.sh
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
for tool in kubectl helm jq openssl curl python3; do command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 2; }; done
real_kubectl=$(command -v kubectl) real_helm=$(command -v helm)
work=$(mktemp -d) tspa="" failures=0
trap '[ -z "$tspa" ] || kill "$tspa" 2>/dev/null; rm -rf "$work"' EXIT
pass() { echo "PASS  $1"; }
miss() { echo "FAIL  $1 ($2)"; tail -12 "$work/out" | sed 's/^/        /'; failures=$((failures + 1)); }
check() { local what=$1; shift; if "$@" >"$work/check" 2>&1; then pass "$what"; else miss "$what" "$(head -c 300 "$work/check")"; fi; }

mkdir "$work/bin"
cat >"$work/bin/kubectl" <<SH
#!/usr/bin/env bash
real=$real_kubectl
SH
cat >>"$work/bin/kubectl" <<'SH'
args=("$@") ns="" words=()
while [ $# -gt 0 ]; do
  case $1 in
    --context|--field-manager|--timeout|-l) shift 2 ;;
    -n|--namespace) ns=$2; shift 2 ;;
    -o|--output) format=$2; shift 2 ;;
    -f|--filename) file=$2; shift 2 ;;
    -*) shift ;;
    *) words+=("$1"); shift ;;
  esac
done
case "${words[0]:-} ${words[1]:-}" in
  "version "*) exit 0 ;;
  "config view") echo "apiVersion: v1"; exit 0 ;;
  "config current-context") echo stub; exit 0 ;;   # the one the installer reduced its kubeconfig to
  "get namespace") [ "${STUB_NO_NAMESPACE:-}" != "${words[2]}" ] || { echo "Error from server (NotFound): namespaces \"${words[2]}\" not found" >&2; exit 1; }
    [ "${format:-}" != name ] || echo "namespace/${words[2]}"; exit 0 ;;
  "create ") # the publication the deployment uses: made once
    object=$(cat); name=$(jq -r .metadata.name <<<"$object")
    [ ! -e "$STATE/configmap-$name" ] || { echo "Error from server (AlreadyExists): error when creating \"STDIN\": configmaps \"$name\" already exists" >&2; exit 1; }
    echo "$object" >"$STATE/configmap-$name"; echo "kubectl create configmap $(jq -r .metadata.namespace <<<"$object")/$name" >>"$STATE/writes" ;;
  "create "*|"label "*|"annotate "*)
    [[ " ${args[*]} " == *" --dry-run=client "* || " ${args[*]} " == *" --local "* ]] || { echo "kubectl ${words[*]}" >>"$STATE/writes"; exit 0; }
    [ "${args[0]}" != --context ] || args=("${args[@]:2}")
    exec "$real" "${args[@]}" ;;
  "get secret"|"get configmap")
    [ -z "${STUB_BROKEN:-}" ] || [[ "${words[2]}" != "$STUB_BROKEN" ]] || { echo "Unable to connect to the server: i/o timeout" >&2; exit 1; }
    [ -f "$STATE/${words[1]}-${words[2]}" ] || [[ " ${args[*]} " != *" --ignore-not-found "* ]] || exit 0
    [ -f "$STATE/${words[1]}-${words[2]}" ] || { echo "Error from server (NotFound): ${words[1]}s \"${words[2]}\" not found" >&2; exit 1; }
    case ${format:-} in
      json) cat "$STATE/${words[1]}-${words[2]}" ;;
      name) echo "${words[1]}/${words[2]}" ;;
      jsonpath=*tls*) jq -j '.data["tls.crt"]' "$STATE/${words[1]}-${words[2]}" ;;
    esac ;;
  "apply "*)
    if [ "$file" = - ]; then cat; else cat "$file"; fi | python3 -c '
import json, os, sys, yaml
for doc in yaml.safe_load_all(sys.stdin):
    for o in (doc["items"] if doc["kind"] == "List" else [doc]):
        name = o["kind"].lower() + "-" + o["metadata"]["name"]
        print("apply", name)
        json.dump(o, open(os.environ["STATE"] + "/" + name, "w"), sort_keys=True)' >>"$STATE/writes" ;;
  "rollout restart"|"rollout status") [ "${words[1]}" = status ] || echo "restart" >>"$STATE/writes" ;;
  "get "*) echo '{"apiVersion":"v1","kind":"List","items":[]}' ;;
  *) echo "unexpected kubectl ${args[*]}" >&2; exit 64 ;;
esac
SH
cat >"$work/bin/helm" <<SH
#!/usr/bin/env bash
real=$real_helm
SH
cat >>"$work/bin/helm" <<'SH'
args=("$@")
[ "${1:-}" != --kube-context ] || shift 2
revision() { cat "$STATE/release-$1" 2>/dev/null || echo 0; }
case ${1:-} in
  list) for f in "$STATE"/release-*; do [ -e "$f" ] && n=${f##*/release-} && jq -cn --arg n "$n" --arg r "$(cat "$f")" --arg s "$(cat "$STATE/status-$n" 2>/dev/null || echo deployed)" '{name: $n, revision: $r, status: $s}'; done \
    | jq -s --arg flags "${args[*]}" 'if ($flags | contains("--deployed")) then . else map(select(.status | startswith("pending"))) end' ;;
  show) # the second question to TRAIN is the second run of scripts/lifecycle.sh over the gateway's chart
    if [[ "$3" == *atls-gateway ]]; then
      echo "ask" >>"$STATE/asks"
      if [ -n "${STUB_LOSE_TRAIN:-}" ] && [ "$(wc -l <"$STATE/asks" | tr -d ' ')" = 2 ]; then
        kill "$STUB_LOSE_TRAIN"; while curl -s --max-time 1 -o /dev/null "$TSPA_URL/actuator/health"; do sleep 0.05; done
      fi
    fi
    exec "$real" "${args[@]}" ;;
  template|plugin) exec "$real" "${args[@]}" ;;
  version) echo v4.0.0-stub ;;
  upgrade)
    if [[ " $* " == *" --dry-run=server "* ]]; then echo "dry-run $2" >>"$STATE/order"; exit 0; fi
    echo "upgrade $2" >>"$STATE/writes"
    if [ "$2" = "${STUB_INTERRUPT:-}" ]; then
      # A run interrupted: the installer gets the signal while helm waits, and helm rolls back.
      [ ! -e "$STATE/reader" ] || { kill "$(cat "$STATE/reader")"; /bin/sleep 0.5; }
      kill -TERM "$(cat "$STATE/installer")"; echo $(($(revision "$2") + 2)) >"$STATE/release-$2"; echo "Error: interrupted"; exit 1
    fi
    if [ "$2" = "${STUB_FAIL:-}" ]; then echo $(($(revision "$2") + 2)) >"$STATE/release-$2"; echo "Error: context deadline exceeded"; exit 1; fi
    echo $(($(revision "$2") + 1)) >"$STATE/release-$2"
    if [ "$2" = ztd-atls-gateway ]; then
      "$KUBECTL" create configmap ztd-atls-gateway-attestation --from-file=zone.json="$NEW_ZONE" --from-file=metadata-ca.pem="$NEW_CA" --dry-run=client -o json >"$STATE/configmap-ztd-atls-gateway-attestation"
    fi ;;
  rollback) echo "rollback $2 $3" >>"$STATE/writes"; echo $(($(revision "$2") + 1)) >"$STATE/release-$2" ;;
  status) jq -n --argjson r "$(revision "$2")" '{version: $r}' ;;
  get) [ -z "${STUB_UNREAD:-}" ] || [ "$3" != "$STUB_UNREAD" ] || { echo "Error: i/o timeout" >&2; exit 1; }
    printf -- '---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: stub\n' ;;
  *) exit 1 ;;
esac
SH
# The installer's waits for a cluster that this is not.
printf '#!/bin/sh\nexec /bin/sleep 0.1\n' >"$work/bin/sleep"
chmod +x "$work/bin/kubectl" "$work/bin/helm" "$work/bin/sleep"
export KUBECTL=$real_kubectl NEW_CA=$work/est.crt NEW_ZONE=$root/deployment/attestation/zone-b.json

# Zone B's file with the gateway, of the image and the configuration its committed record measures.
# It is for a publication of its own, which train has the writer make.
publication=0b54a0c5-6bb4-4f0e-9d3f-4e2f9f1c7a10
record=$work/record.json
jq --arg p "$publication" '.publication = $p' "$root/deployment/train/measurements/trust.facis.cloud/zone-b/atls-gateway.json" >"$record"
python3 - "$root" "$record" "$work/zone.yaml" <<'PY'
import json, sys, yaml
root, record, out = sys.argv[1:]
zone = yaml.safe_load(open(root + "/deployment/helm/ztd/zones/zone-b.yaml"))
gateway = yaml.safe_load(open(root + "/deployment/helm/ztd/ci/composition/zone-b.yaml"))["atlsGateway"]
repository, digest = json.load(open(record))["image"].split("@")
gateway["values"]["image"] = {"repository": repository, "digest": digest}
gateway["values"]["tlsSecret"] = "gateway-tls"
gateway["values"]["attestation"]["zone"] = json.load(open(root + "/deployment/attestation/zone-b.json"))
zone["atlsGateway"] = {**gateway, "namespace": "ztd-m3-b", "install": True}
for part in ("estserver", "cmcd"):
    zone[part]["install"] = True
yaml.safe_dump(zone, open(out, "w"), sort_keys=False)
PY
identity=$(jq -r .serviceTypeIdentifier "$record")
fact() { python3 -c 'import sys,yaml,functools; print(functools.reduce(lambda d,k: d[k], sys.argv[2].split("."), yaml.safe_load(open(sys.argv[1]))))' "$work/zone.yaml" "$1"; }
metadata=$(fact estserver.values.metadataConfigMap) server_tls=$(fact estserver.values.tlsSecret) secret=$(fact cmcd.values.materialSecret) mgmt=$(fact cmcd.namespace)
openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 90 -keyout "$work/gw.key" -out "$work/gw.crt" -subj /CN=gateway -addext "subjectAltName=URI:$identity" 2>/dev/null
openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 90 -keyout "$work/est.key" -out "$work/est.crt" -subj /CN=est -addext "subjectAltName=DNS:estserver.$mgmt.svc.cluster.local" 2>/dev/null
mkdir -p "$work/material/zone-b"
for f in manifest image-description; do echo '{"new": true}' >"$work/material/zone-b/$f.json"; done
jq '{events: [{name: "atls-gateway", ctrData: {rootfsSha256: .measurement.rootfsSha256, configSha256: .measurement.configSha256}}]}' "$record" >"$work/material/zone-b/measurements.json"
printf '#!/bin/sh\necho "{\\"zone\\":\\"zone-b\\",\\"signed_at\\":\\"2026-01-01T00:00:00Z\\",\\"not_after\\":\\"2099-01-01T00:00:00Z\\"}"\n' >"$work/verifier"; chmod +x "$work/verifier"

# train: a TRAIN whose list holds the record's measurement, proven by its writer.
export TSPA_FRAMEWORK=test.local
train() {
  [ -z "$tspa" ] || { kill "$tspa" 2>/dev/null || true; wait "$tspa" 2>/dev/null || true; }
  local port
  port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
  FAKE_TSPA_SECRET=test-secret python3 "$root/scripts/train-publish/fake_tspa.py" --port "$port" >/dev/null 2>&1 &
  tspa=$!
  export TSPA_URL=http://127.0.0.1:$port/tspa-service
  for _ in $(seq 50); do curl -sf --max-time 1 -o /dev/null "$TSPA_URL/actuator/health" && break; sleep 0.1; done
  curl -sS -o /dev/null -X PUT -H 'Authorization: Bearer enrolltf-token' -H 'Content-Type: application/json' \
    --data-binary '{"TrustServiceStatusList":{"FrameworkInformation":{"FrameworkName":{"Name":"test.local"}}}}' "$TSPA_URL/tspa/v1/init/json/test.local/trust-list"
  OIDC_TOKEN_URL=http://127.0.0.1:$port/realms/test/protocol/openid-connect/token OIDC_CLIENT_ID=publisher OIDC_CLIENT_SECRET=test-secret \
    "$root/scripts/train-publish/publish.sh" publish --record "$record" --out "$work/writer" >/dev/null
}
# zone [without-attester]: the cluster before a run: the gateway, its certificate, and, unless without, the
# attester and its server with the material of the version in service.
object() { "$real_kubectl" create "$@" --dry-run=client -o json | jq -S '.metadata.resourceVersion = "7" | .metadata.uid = "u"'; }
zone() {
  export STATE=$work/state-$1
  mkdir "$STATE"; echo 4 >"$STATE/release-ztd-atls-gateway"
  object secret tls gateway-tls --cert="$work/gw.crt" --key="$work/gw.key" >"$STATE/secret-gateway-tls"
  object secret tls "$server_tls" --cert="$work/est.crt" --key="$work/est.key" >"$STATE/secret-$server_tls"
  if [ "${2:-}" != without-attester ]; then
    echo 2 >"$STATE/release-ztd-estserver"; echo 3 >"$STATE/release-ztd-cmcd"
    object configmap "$metadata" --from-literal=manifest.json=old --from-literal=image-description.json=old >"$STATE/configmap-$metadata"
    object secret generic "$secret" --from-literal=measurements.json=old --from-literal=metadata-ca.pem=old --from-literal=estserver-ca.pem=old >"$STATE/secret-$secret"
  fi
  data before
}
# data NAME: what the attester reads, as it stands, into $STATE/NAME.
data() { for f in "configmap-$metadata" "secret-$secret" "secret-$server_tls"; do jq -S '{kind, name: .metadata.name, data, annotations: (.metadata.annotations // {})}' "$STATE/$f" 2>/dev/null || echo "no $f"; done >"$STATE/$1"; }
run() {
  local releases=(ztd-estserver ztd-cmcd ztd-atls-gateway)
  [ $# = 0 ] || releases=("$@")
  rc=0
  PATH="$work/bin:$PATH" ZONE_VALUES="${ZONE:-$work/zone.yaml}" KUBE_CONTEXT=stub INSTALL_ZONE_CACHE="$work/cache" STEP_TIMEOUT=1m \
    ATTESTATION_MATERIAL="$work/material" ATTESTATION_CA="$work/est.crt" ATTESTATION_PROVISION="$work/verifier" LIFECYCLE_VERIFY_RECORD="${RECORD:-$record}" \
    bash -c 'echo $$ >"$STATE/installer"; [ -z "${PIPED:-}" ] || exec > >(echo "$BASHPID" >"$STATE/reader"; exec cat) 2>&1
      exec "$0" install "$@"' "$root/scripts/install-zone/install.sh" "${releases[@]}" >"$work/out" 2>&1 || rc=$?
  data after
}
untouched() { [ ! -e "$STATE/writes" ] || { cat "$STATE/writes"; return 1; }; cmp "$STATE/before" "$STATE/after"; }

train; zone lost
STUB_LOSE_TRAIN=$tspa run
check "TRAIN lost between the two questions: the run fails" test "$rc" != 0
check "it was proven the first time, and asked a second time" test "$(wc -l <"$STATE/asks" | tr -d ' '):$(grep -c '^TRAIN verify: .*"outcome":"verified"' "$work/out"):$(grep -c '^TRAIN verify: .*"outcome":"transport-failure"' "$work/out")" = 2:1:1
check "nothing on the cluster was written: no object, no release, no restart" untouched

train; zone well
run
check "every step going well: the run ends well" test "$rc" = 0
check "the order: the publication marked as used, the material and the attester after the gateway's dry-run, before the gateway, each once" \
  test "$(tr '\n' ' ' <"$STATE/writes")" = "kubectl create configmap ztd-publications/ztd-publication-$publication apply configmap-$metadata apply secret-$secret upgrade ztd-estserver upgrade ztd-cmcd upgrade ztd-atls-gateway "
check "TRAIN was asked twice" test "$(wc -l <"$STATE/asks" | tr -d ' ')" = 2
check "the attester is on the new material, and the run's output says it" bash -c "! cmp -s '$STATE/before' '$STATE/after' && grep -q '^attestation-material: zone-b -> ' '$work/out'"
check "and nothing was put back" bash -c "! grep -q 'putting the attester back' '$work/out'"

train; zone unmarked
STUB_NO_NAMESPACE=ztd-publications run
check "no namespace for the marks of used publications: refused before the first release, with the command that makes it, and not made here" \
  bash -c "[ $rc != 0 ] && grep -q 'kubectl --context stub create namespace ztd-publications).*the run stopped before its first release' '$work/out' && ! grep -q '^TRAIN ' '$work/out' && [ ! -e '$STATE/writes' ]"

train; zone later
STUB_FAIL=ztd-atls-gateway run
check "the gateway's release failing after the attester's turn: the run fails" test "$rc" != 0
check "the new material had gone in" grep -qx 'upgrade ztd-cmcd' "$STATE/writes"
check "what the attester reads is what it read before" cmp "$STATE/before" "$STATE/after"
check "both releases went back to their revision, and both start new pods, the server first" \
  test "$(sed -n '/^upgrade ztd-atls-gateway/,$p' "$STATE/writes" | grep -v '^apply\|^upgrade' | tr '\n' ' ')" = "rollback ztd-estserver 2 restart rollback ztd-cmcd 3 restart "
check "and the run says so" grep -q "the attester is back: $mgmt/$secret" "$work/out"
check "the failure says that another attempt needs another publication" grep -q "the publication $publication is used: another attempt needs a record with a new one" "$work/out"
cp "$STATE/writes" "$work/writes-before"
run
check "the same command again, TRAIN still holding the measurement: refused before its first release, nothing more written" \
  bash -c "[ $rc != 0 ] && grep -q 'already served a deployment.*stopped before its first release' '$work/out' && cmp '$work/writes-before' '$STATE/writes'"

jq '.validity_days += 1' "$root/deployment/attestation/zone-b.json" >"$work/older.json"
serving() { object configmap ztd-atls-gateway-attestation --from-file=zone.json="$1" --from-file=metadata-ca.pem="${2:-$work/est.crt}" >"$STATE/configmap-ztd-atls-gateway-attestation"; }
train; zone late; serving "$work/older.json"
STUB_UNREAD=ztd-atls-gateway run
check "the gateway deployed, and the step failing after it: the run fails" bash -c "[ $rc != 0 ] && grep -q 'FAILED: release ztd-atls-gateway' '$work/out'"
check "the attester stays on the material of the version now in service, and the run says so" \
  bash -c "! cmp -s '$STATE/before' '$STATE/after' && ! grep -q '^rollback\|^restart' '$STATE/writes' && grep -q 'the attester stays on it' '$work/out'"

train; zone interrupted; serving "$work/older.json"
STUB_INTERRUPT=ztd-atls-gateway run
check "interrupted in the gateway's step: the run fails and what the attester reads is what it read before" bash -c "[ $rc != 0 ] && grep -q 'interrupted in the gateway' '$work/out' && cmp '$STATE/before' '$STATE/after'"
check "and the run says the attester is back" grep -q "the attester is back: $mgmt/$secret" "$work/out"

train; zone unread; serving "$work/older.json"
PIPED=yes STUB_INTERRUPT=ztd-atls-gateway run
check "interrupted with the reader of its output gone: the attester goes back all the same" \
  bash -c "[ $rc != 0 ] && ! grep -q 'the attester is back' '$work/out' && grep -qx 'rollback ztd-cmcd 3' '$STATE/writes' && cmp '$STATE/before' '$STATE/after'"

# A zone file that gives the gateway's configuration itself, with another validity than the material's.
jq '.validity_days += 2' "$root/deployment/attestation/zone-b.json" >"$work/own.json"
python3 -c 'import json, sys, yaml; z = yaml.safe_load(open(sys.argv[1])); z["atlsGateway"]["values"]["attestation"]["zone"] = json.load(open(sys.argv[2])); yaml.safe_dump(z, open(sys.argv[3], "w"), sort_keys=False)' "$work/zone.yaml" "$work/own.json" "$work/own.yaml"
train; zone own; serving "$work/older.json"
ZONE=$work/own.yaml NEW_ZONE=$work/own.json STUB_UNREAD=ztd-atls-gateway run
check "a gateway deployed with a configuration of the zone file's own, and the step failing after it: the attester stays" \
  bash -c "[ $rc != 0 ] && ! cmp -s '$STATE/before' '$STATE/after' && ! grep -q '^rollback' '$STATE/writes' && grep -q 'the attester stays on it' '$work/out'"

train; zone unsettled; serving "$work/older.json"; echo failed >"$STATE/status-ztd-cmcd"
run
check "an attester whose last release failed: refused with its state, before TRAIN is asked, nothing written" \
  bash -c "[ $rc != 0 ] && grep -q 'release ztd-cmcd is failed, not deployed' '$work/out' && [ ! -e '$STATE/asks' ] && [ ! -e '$STATE/writes' ]"

train; zone rotated; serving "$root/deployment/attestation/zone-b.json" "$work/gw.crt"
STUB_FAIL=ztd-atls-gateway run
check "material of the same configuration under a new metadata CA, and the gateway going back: the attester goes back too" \
  bash -c "[ $rc != 0 ] && grep -q 'the attester is back: ' '$work/out' && cmp '$STATE/before' '$STATE/after'"

train; zone partial; serving "$work/older.json"; rm "$STATE/release-ztd-estserver"
run
check "one of the attester's two releases alone: refused, nothing written" \
  bash -c "[ $rc != 0 ] && grep -q 'ztd-estserver is missing' '$work/out' && [ ! -e '$STATE/asks' ] && [ ! -e '$STATE/writes' ]"

train; zone halfway without-attester; echo 1 >"$STATE/release-ztd-estserver"
run
check "one of them alone and no gateway in service, as a first install that failed halfway leaves it: the same command goes on" \
  test "$rc:$(grep -c '^upgrade' "$STATE/writes")" = 0:3

train; zone renamed; serving "$work/older.json"; mv "$STATE/configmap-$metadata" "$STATE/configmap-older-name"
run
check "an attester on an object of another name than the zone file's: refused, nothing written" \
  bash -c "[ $rc != 0 ] && grep -q 'the configmap $metadata this zone file names for it is not there' '$work/out' && [ ! -e '$STATE/asks' ] && [ ! -e '$STATE/writes' ]"

train; zone first without-attester
STUB_FAIL=ztd-atls-gateway run
check "without an attester before: the run fails and says there is nothing to put back" bash -c "[ $rc != 0 ] && grep -q 'had no attester for a gateway in service before this run' '$work/out'"
check "and puts nothing back" bash -c "! grep -q '^rollback' '$STATE/writes'"

train; zone identity
jq '.serviceTypeIdentifier = "spiffe://elsewhere.example/gateway"' "$record" >"$work/elsewhere.json"
RECORD=$work/elsewhere.json run
check "a record under another identity than the certificate's: refused, naming both" bash -c "[ $rc != 0 ] && grep -q 'publishes under \"spiffe://elsewhere.example/gateway\".*carries \"$identity\".*stopped before its first release' '$work/out'"
check "before TRAIN is asked, and nothing was written" bash -c "! grep -q '^TRAIN ' '$work/out' && [ ! -e '$STATE/writes' ]"
rm "$STATE/secret-gateway-tls"
run
check "a certificate that cannot be read: refused, nothing written" bash -c "[ $rc != 0 ] && grep -q \"the endpoint's certificate .* could not be read.*stopped before its first release\" '$work/out' && [ ! -e '$STATE/writes' ]"

train; zone broken
STUB_BROKEN=$metadata run
check "a cluster that does not answer for the attester's state: the run stops, nothing written" bash -c "[ $rc != 0 ] && grep -q 'could not be read from $mgmt: Unable to connect' '$work/out' && [ ! -e '$STATE/writes' ]"

zone alone; serving "$work/older.json"
run ztd-estserver ztd-cmcd
check "the attester alone, with material of another configuration than the gateway in service: refused, nothing written" \
  bash -c "[ $rc != 0 ] && grep -q 'of another configuration than the attested gateway in service.*nothing was written' '$work/out' && [ ! -e '$STATE/writes' ]"
python3 -c 'import sys, yaml; z = yaml.safe_load(open(sys.argv[1])); z["atlsGateway"]["install"] = False; yaml.safe_dump(z, open(sys.argv[2], "w"), sort_keys=False)' "$work/zone.yaml" "$work/no-gateway.yaml"
ZONE=$work/no-gateway.yaml run ztd-estserver ztd-cmcd
check "the same with a zone file that installs no gateway: refused too, nothing written" \
  bash -c "[ $rc != 0 ] && grep -q 'of another configuration than the attested gateway in service' '$work/out' && [ ! -e '$STATE/writes' ]"
serving "$root/deployment/attestation/zone-b.json" "$work/gw.crt"
run ztd-estserver ztd-cmcd
check "of the same configuration, under a CA that gateway does not verify with: refused, nothing written" \
  bash -c "[ $rc != 0 ] && grep -q 'a CA that gateway does not verify with' '$work/out' && [ ! -e '$STATE/writes' ]"
run
check "the same material with the gateway goes in" test "$rc:$(grep -c '^upgrade' "$STATE/writes")" = 0:3
zone renewed; serving "$root/deployment/attestation/zone-b.json"
run ztd-estserver ztd-cmcd
check "the attester alone, with material of the configuration in service: it goes in" test "$rc:$(grep -c '^upgrade' "$STATE/writes")" = 0:2
check "and uses no publication of the gateway's: the record is not its own, and the run says so" \
  bash -c "! grep -q 'ztd-publication-\|^TRAIN ' '$STATE/writes' '$work/out' && grep -q 'the measurement record is not used' '$work/out'"

[ "$failures" -eq 0 ] || { echo "$failures case(s) failed"; exit 1; }
echo "every case passed"
