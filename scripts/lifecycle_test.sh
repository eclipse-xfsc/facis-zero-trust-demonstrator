#!/usr/bin/env bash
# Cases for the TRAIN publication step of lifecycle.sh (LIFECYCLE_PUBLISH_RECORD): kubectl and helm
# are replaced by stubs that record their calls, the TSPA by scripts/train-publish/fake_tspa.py.
# What they hold the script to: without a record nothing changes; with one, publish runs and is
# proven before the server dry-run, prune after the release is ready, the result carries both
# evidence lines and the entry ends with the new value alone; a publication that is not proven
# (wrong secret) or refused (bad record) stops the deployment before helm runs; a record that does
# not exist is publishRefused too, never a field of the command; a publisher missing beside the script
# is a systemError; a Helm failure after a proven publication says what TRAIN keeps, and the next
# proven deploy prunes it; a prune that is not proven is pruneNotProven with the release's inventory
# in the result; a chart that is an attested endpoint is never deployed without its record (ZT-35): not
# without one, not with another image's, zone's or configuration's, not when the write is refused or
# ignored, not when the list read back is not the one written, and, with another writer's publication
# named instead (LIFECYCLE_VERIFY_RECORD), not before that publication is there, whatever an earlier one of the
# same measurement left, not on one made for another version of it, not on one that has already served a
# deployment, and not where the namespace of the used publications is missing; prove runs the same gate and the
# same publication and never helm's upgrade; no secret reaches stdout or stderr. Needs bash 5, curl, jq, python3
# and sha256sum; no cluster, no network beyond localhost.
#
#   scripts/lifecycle_test.sh
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
for tool in curl jq python3 sha256sum; do
  command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 2; }
done
work="$(mktemp -d)"
fake=""
cleanup() { [ -n "$fake" ] && kill "$fake" 2>/dev/null; wait "$fake" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

# ---- the stubs: every call recorded, answers enough for the script's happy path ---------------
mkdir -p "$work/bin"
cat > "$work/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
echo "kubectl $*" >> "$STUB_CALLS"
case "$*" in
  "config current-context") [ -n "${STUB_CONTEXT:-}" ] || { echo "error: current-context is not set" >&2; exit 1; }; echo "$STUB_CONTEXT" ;;
  "get namespace kube-system -o jsonpath="*) echo stub-cluster-uid ;;
  "get namespace ztd-publications -o name") [ -z "${STUB_MARKS_NAMESPACE:-}" ] || { echo "Error from server ($STUB_MARKS_NAMESPACE): namespaces \"ztd-publications\"" >&2; exit 1; }; echo "namespace/$3" ;;
  "get namespace "*" -o name") echo "namespace/$3" ;;
  "get secret endpoint-tls --namespace "*) [ -s "${STUB_CERT:-}" ] || { echo "Error from server (NotFound): secrets \"endpoint-tls\" not found" >&2; exit 1; }; base64 < "$STUB_CERT" ;;
  # The publications already used: a directory each under their namespace's, made once or not at all as the API server does.
  "get configmap ztd-publication-"*) [ -z "${STUB_MARKS_DOWN:-}" ] || { echo "Error from server (Forbidden): configmaps is forbidden" >&2; exit 1; }
    [ -n "${STUB_MARKS_LATE:-}" ] || [ ! -d "$STUB_MARKS/$5/$3" ] || cat "$STUB_MARKS/$5/$3/object" ;;
  "create --namespace "*" -f -") object=$(cat); at=$(jq -er 'select(.kind == "ConfigMap" and .metadata.labels["ztd.facis.io/used-publication"] == "true") | .metadata | "\(.namespace)/\(.name)"' <<<"$object") && [ "${at%%/*}" = "$3" ] || exit 1
    echo "kubectl create configmap ${at#*/} in $3" >> "$STUB_CALLS"; mkdir -p "$STUB_MARKS/$3"
    mkdir "$STUB_MARKS/$at" 2>/dev/null || { echo "Error from server (AlreadyExists): error when creating \"STDIN\": configmaps \"${at#*/}\" already exists" >&2; exit 1; }
    echo "$object" >"$STUB_MARKS/$at/object" ;;
  *"--output json"*) echo '{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"stub","uid":"uid-1"}}]}' ;;
esac
STUB
cat > "$work/bin/helm" <<'STUB'
#!/usr/bin/env bash
echo "helm $*" >> "$STUB_CALLS"
case "$*" in
  "version --short") echo v4.3.0-stub ;;
  *"--dry-run=server"*) echo "dry run ok" ;;
  "upgrade "*)
    [ -z "${STUB_FAIL_UPGRADE:-}" ] || { echo "Error: context deadline exceeded; rolled back"; exit 1; }
    if [ -n "${STUB_KILL_PID:-}" ]; then   # the TSPA dies while helm deploys; wait until it has
      kill "$STUB_KILL_PID" 2>/dev/null
      for _ in $(seq 100); do curl -s --max-time 1 -o /dev/null "$TSPA_URL/actuator/health" || break; sleep 0.05; done
    fi
    echo "Release deployed" ;;
  "get manifest "*) printf -- '---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: stub\n' ;;
  "status "*"--output json") echo '{"version": 3}' ;;
  "show chart "*) [ -z "${STUB_NO_CHART:-}" ] || { echo "Error: no such chart"; exit 1; }; cat "$3/Chart.yaml" ;;
  "template "*) cat "$STUB_RENDER"
    # the caller's files written again while the step runs
    for f in ${STUB_REWRITE:-}; do echo '{}' >"$f"; done ;;
esac
STUB
chmod +x "$work/bin/kubectl" "$work/bin/helm"
export STUB_MARKS=$work/marks; mkdir "$STUB_MARKS"
mkdir -p "$work/chart"; echo 'name: stub' > "$work/chart/Chart.yaml"; echo 'a: 1' > "$work/values.yaml"

# ---- the TSPA stand-in, with a list ------------------------------------------------------------
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
secret="test-secret-$RANDOM$RANDOM"
FAKE_TSPA_SECRET=$secret python3 "$here/train-publish/fake_tspa.py" --port "$port" --log "$work/requests.jsonl" 2>"$work/fake.err" &
fake=$!
base="http://127.0.0.1:$port"
for _ in $(seq 50); do curl -sf --max-time 1 -o /dev/null "$base/tspa-service/actuator/health" && break; sleep 0.1; done
curl -sf --max-time 1 -o /dev/null "$base/tspa-service/actuator/health" || { echo "fake TSPA did not start: $(cat "$work/fake.err")" >&2; exit 2; }
export TSPA_URL="$base/tspa-service" TSPA_FRAMEWORK=test.local
export OIDC_TOKEN_URL="$base/realms/test/protocol/openid-connect/token" OIDC_CLIENT_ID=publisher OIDC_CLIENT_SECRET=$secret
curl -sS -o /dev/null -X PUT -H 'Authorization: Bearer enrolltf-token' -H 'Content-Type: application/json' \
  --data-binary '{"TrustServiceStatusList":{"FrameworkInformation":{"FrameworkName":{"Name":"test.local"}}}}' \
  "$TSPA_URL/tspa/v1/init/json/$TSPA_FRAMEWORK/trust-list"
export LIFECYCLE_RELEASE=stub LIFECYCLE_NAMESPACE=stub-ns LIFECYCLE_CHART=$work/chart LIFECYCLE_VALUES_FILE=$work/values.yaml

fails=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; fails=$((fails + 1)); }
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
eq() { while [ $# -ge 2 ]; do [ "$1" = "$2" ] || return 1; shift 2; done; }   # eq a b [c d ...]: every pair equal
hex() { printf '%s' "$1" | sha256sum | cut -c1-64; }
record() {  # record <file> <seed> [image]
  jq -n --arg v "$(hex "teem-$2")" --arg cfg "$(hex "cfg-$2")" --arg rfs "$(hex rootfs)" \
    --arg img "${3:-registry/b/connector@sha256:$(hex image)}" '
    {component: "connector", zone: "b", serviceTypeIdentifier: "did:example:b-connector", image: $img,
     measurement: {type: "TEEM-sha256", value: $v, configSha256: $cfg, rootfsSha256: $rfs},
     source: {commit: "0123456789abcdef", tool: "cmc 6754d3c measure"}}' > "$1"
}
record "$work/r1.json" one; record "$work/r2.json" two; record "$work/bad.json" three registry/b/connector:latest
v1=$(jq -r .measurement.value "$work/r1.json"); v2=$(jq -r .measurement.value "$work/r2.json")
rc=0
run() {  # run <name> [VAR=value...]: lifecycle.sh deploy (or $ACTION) with the stubs on PATH; rc, stdout, stderr and calls kept
  local name=$1; shift
  : > "$work/$name.calls"
  set +e
  env STUB_CALLS="$work/$name.calls" PATH="$work/bin:$PATH" "$@" bash "$here/lifecycle.sh" "${ACTION:-deploy}" >"$work/$name.out" 2>"$work/$name.err"
  rc=$?
  set -e
}
result() { sed -n 's/^RESULT_JSON=//p' "$work/$1.out" | tail -1; }
field() { result "$1" | jq -r "$2"; }
events() { sed -n 's/^EVENT_JSON=//p' "$work/$1.out" | jq -r '"\(.step):\(.status)"' | paste -sd' ' -; }
upgrades() { grep -c '^helm upgrade' "$work/$1.calls" || true; }
teems() { curl -sS "$TSPA_URL/tspa/v1/$TSPA_FRAMEWORK/trust-list" | jq -c '[.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [] | .[] | .TSPInformation.TSPCertificationList.TSPCertification[] | select(.Type == "TEEM-sha256") | .Value] | unique'; }

echo "## without a record: the step is absent"
run plain
check "no record: exit 0, ok true" eq "$rc" 0 "$(field plain .ok)" true
check "no record: the events are the usual four" [ "$(events plain)" = "validate:running dry-run:running deploy:running deploy:succeeded" ]
check "no record: no publication in the result" [ "$(field plain '.publication // "absent"')" = absent ]
check "no record: helm upgraded twice (dry-run, then for real)" [ "$(upgrades plain)" = 2 ]

echo "## the first publication, around a deploy"
run first LIFECYCLE_PUBLISH_RECORD="$work/r1.json"
check "first: exit 0, ok true, revision from helm" eq "$rc" 0 "$(field first .ok)" true "$(field first .revision)" 3
check "first: publish is proven before the dry-run, prune after the release is ready" \
  [ "$(events first)" = "validate:running publish:running publish:succeeded dry-run:running deploy:running prune:running prune:succeeded deploy:succeeded" ]
check "first: the result carries the publisher's evidence for both steps" \
  eq "$(field first .publication.publish.outcome)" published "$(field first .publication.prune.outcome)" pruned
check "first: the first publication is a PUT, the prune a PATCH" \
  eq "$(field first .publication.publish.tspa.method)" PUT "$(field first .publication.prune.tspa.method)" PATCH
check "first: the entry holds the value alone" [ "$(teems)" = "[\"$v1\"]" ]

echo "## a new version: the union during the rollout, the new value after"
run second LIFECYCLE_PUBLISH_RECORD="$work/r2.json"
check "second: exit 0, ok true" eq "$rc" 0 "$(field second .ok)" true
check "second: publish wrote the union of old and new" [ "$(field second '.publication.publish.after | sort | join(",")')" = "$(printf '%s\n%s' "$v1" "$v2" | sort | paste -sd, -)" ]
check "second: prune left the new value alone" eq "$(field second '.publication.prune.after | join(",")')" "$v2" "$(teems)" "[\"$v2\"]"

echo "## a publication that is not proven stops the deployment before helm"
run badsecret LIFECYCLE_PUBLISH_RECORD="$work/r1.json" OIDC_CLIENT_SECRET=not-the-secret
check "wrong secret: exit 1, ok false, code publishNotProven" eq "$rc" 1 "$(field badsecret .ok)" false "$(field badsecret .error.code)" publishNotProven
check "wrong secret: the publisher's outcome is in the result" [ "$(field badsecret .publication.publish.outcome)" = token-failed ]
check "wrong secret: helm never ran an upgrade, not even the dry-run" [ "$(upgrades badsecret)" = 0 ]
check "wrong secret: the events say publish failed, then deploy failed" [ "$(events badsecret)" = "validate:running publish:running publish:failed deploy:failed" ]
check "wrong secret: the entry is untouched" [ "$(teems)" = "[\"$v2\"]" ]

echo "## a record the publisher refuses, and one that does not exist"
run badrecord LIFECYCLE_PUBLISH_RECORD="$work/bad.json"
check "refused record: exit 1, code publishRefused, no field (the record is not a field of the command)" eq "$rc" 1 "$(field badrecord .error.code)" publishRefused "$(field badrecord '.error.field // "none"')" none
check "refused record: the publication evidence says outcome none (refused before any call)" [ "$(field badrecord .publication.publish.outcome)" = none ]
check "refused record: helm never ran" [ "$(upgrades badrecord)" = 0 ]
run norecord LIFECYCLE_PUBLISH_RECORD="$work/does-not-exist.json"
check "missing record: exit 1, publishRefused naming the path, no field" eq "$rc" 1 "$(field norecord .error.code)" publishRefused "$(field norecord '.error.field // "none"')" none
check "missing record: the message names the path" grep -q 'does-not-exist.json' "$work/norecord.out"
check "missing record: helm never ran" [ "$(upgrades norecord)" = 0 ]

echo "## helm fails after a proven publication: the union stays in TRAIN, and the message says so"
run helmfail LIFECYCLE_PUBLISH_RECORD="$work/r1.json" STUB_FAIL_UPGRADE=1
check "helm failure: exit 1, deployFailed" eq "$rc" 1 "$(field helmfail .error.code)" deployFailed
check "helm failure: the publication was proven before it" [ "$(field helmfail .publication.publish.outcome)" = published ]
check "helm failure: the message says what TRAIN keeps" grep -q 'TRAIN entry keeps the previous and the new measurement' "$work/helmfail.out"
check "helm failure: the entry carries both values" [ "$(teems)" = "$(printf '["%s","%s"]' "$(printf '%s\n%s' "$v1" "$v2" | sort | head -1)" "$(printf '%s\n%s' "$v1" "$v2" | sort | tail -1)")" ]
run again LIFECYCLE_PUBLISH_RECORD="$work/r2.json"
check "the next proven deploy prunes the leftover" eq "$rc" 0 "$(teems)" "[\"$v2\"]"

echo "## an attested endpoint: no deployment without its measurement proven in TRAIN"
mkdir -p "$work/attested"
chart_of() { mkdir -p "$1"; printf 'annotations:\n  ztd.facis.io/attested-endpoint: %s\napiVersion: v2\nname: stub\n' "$2" > "$1/Chart.yaml"; }
chart_of "$work/attested" connector
config='{"process":{"args":["/connector"],"env":["A=1"]},"ociVersion":"1.2.0"}' rootfs=$(hex rootfs) image="registry/b/connector@sha256:$(hex image)"
rendered() {  # rendered <file> [zone] [config] [image]: what the chart renders, as helm template prints it
  { printf -- '---\napiVersion: v1\nkind: ConfigMap\ndata:\n  zone.json: |\n'
    jq -n --arg z "${2:-b}" --argjson c "${3:-$config}" --arg r "$rootfs" '{zone: $z, components: [{name: "connector", rootfs_sha256: $r, oci_config: $c}]}' | sed 's/^/    /'
    printf '  ca.pem: |\n    x\n---\nkind: Deployment\nmetadata:\n  annotations:\n    ztd.facis.io/identity-secret: "endpoint-tls"\nspec:\n  containers:\n    - name: c\n      image: "%s"\n' "${4:-$image}"; } > "$1"
}
measured() {  # measured <file> <config>: the record of that configuration, as attestation-provision writes it
  python3 - "$work/r1.json" "$2" "$rootfs" > "$1" <<'PY'
import hashlib, json, sys
r = json.load(open(sys.argv[1]))
config = hashlib.sha256(json.dumps(json.loads(sys.argv[2]), sort_keys=True, separators=(",", ":")).encode()).hexdigest()
r["measurement"].update(configSha256=config, rootfsSha256=sys.argv[3], value=hashlib.sha256(bytes.fromhex(config + sys.argv[3])).hexdigest())
print(json.dumps(r))
PY
}
rendered "$work/render.yaml"
measured "$work/a1.json" "$config"; measured "$work/a0.json" '{"process":{"args":["/connector"]},"ociVersion":"1.2.0"}'
va=$(jq -r .measurement.value "$work/a1.json")
# for_id RECORD N: the same record, made for publication N; id_of N: that id.
id_of() { printf '%08d-0000-4000-8000-%012d\n' "$1" "$1"; }
for_id() { jq --arg p "$(id_of "$2")" '.publication = $p' "$1"; }
for_id "$work/a1.json" 1 > "$work/a1-1.json"
marked() { find "$STUB_MARKS" -mindepth 2 -type d | wc -l | tr -d ' '; }   # the publications used so far
certificate() { openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 2 -keyout "$work/endpoint.key" -out "$1" -subj /CN=endpoint -addext "subjectAltName=$2" 2>/dev/null; }
certificate "$work/endpoint.crt" "URI:$(jq -r .serviceTypeIdentifier "$work/a1.json")"
certificate "$work/elsewhere.crt" URI:did:example:another; certificate "$work/nouri.crt" DNS:endpoint.example
attested() { local name=$1; shift; run "$name" LIFECYCLE_CHART="$work/attested" STUB_RENDER="$work/render.yaml" STUB_CERT="$work/endpoint.crt" "$@"; }
stopped() {  # stopped <what> <run> <code>: refused with that code, helm never upgraded, the entry as it was
  check "$1: exit 1, $3" eq "$rc" 1 "$(field "$2" .ok)" false "$(field "$2" .error.code)" "$3"
  check "$1: helm never ran an upgrade, not even the dry-run" [ "$(upgrades "$2")" = 0 ]
  check "$1: the entry is untouched" [ "$(teems)" = "[\"$v2\"]" ]
}
attested noneatall
stopped "no record" noneatall publicationRequired
attested bothrecords LIFECYCLE_PUBLISH_RECORD="$work/a1.json" LIFECYCLE_VERIFY_RECORD="$work/a1.json"
stopped "both records" bothrecords publishRefused
attested absentrecord LIFECYCLE_PUBLISH_RECORD="$work/does-not-exist.json"
stopped "a record that does not exist" absentrecord publishRefused
attested oldconfig LIFECYCLE_PUBLISH_RECORD="$work/a0.json"
stopped "the record of an earlier configuration of the same image" oldconfig publishRefused
jq '.zone = "a"' "$work/a1.json" > "$work/otherzone.json"
attested otherzone LIFECYCLE_PUBLISH_RECORD="$work/otherzone.json"
stopped "another zone's record" otherzone publishRefused
jq --arg i "registry/b/connector@sha256:$(hex other)" '.image = $i' "$work/a1.json" > "$work/otherimage.json"
attested otherimage LIFECYCLE_PUBLISH_RECORD="$work/otherimage.json"
stopped "another image's record" otherimage publishRefused
# The identity the record publishes under is the one of the certificate the pods present, or no peer finds it.
for form in PUBLISH VERIFY; do
  attested "elsewhere-$form" "LIFECYCLE_${form}_RECORD=$work/a1.json" STUB_CERT="$work/elsewhere.crt"
  stopped "a record under another identity than the certificate's ($form)" "elsewhere-$form" publishRefused
  check "another identity ($form): both named, and TRAIN was not asked" eq \
    "$(field "elsewhere-$form" .error.message | grep -c 'publishes under "did:example:b-connector".*carries "did:example:another"')" 1 "$(field "elsewhere-$form" '.publication // {} | length')" 0
done
attested nocert LIFECYCLE_PUBLISH_RECORD="$work/a1.json" STUB_CERT="$work/does-not-exist.crt"
stopped "a certificate that cannot be read" nocert publishRefused
attested nouri LIFECYCLE_PUBLISH_RECORD="$work/a1.json" STUB_CERT="$work/nouri.crt"
stopped "a certificate without a URI identity" nouri publishRefused
grep -v identity-secret "$work/render.yaml" > "$work/nosecret.yaml"
attested nosecret LIFECYCLE_PUBLISH_RECORD="$work/a1.json" STUB_RENDER="$work/nosecret.yaml"
stopped "a rendering that names no certificate" nosecret publishRefused
{ cat "$work/render.yaml"; printf '    ztd.facis.io/identity-secret: other-tls\n'; } > "$work/twosecrets.yaml"
attested twosecrets LIFECYCLE_PUBLISH_RECORD="$work/a1.json" STUB_RENDER="$work/twosecrets.yaml"
stopped "a rendering that names two certificates" twosecrets publishRefused
# The chart runs the new image and carries the old one in an annotation: neither record is of one image.
{ cat "$work/render.yaml"; printf '  annotations:\n    image: registry/b/connector@sha256:%s\n' "$(hex other)"; } > "$work/twoimages.yaml"
attested oldimagebeside LIFECYCLE_PUBLISH_RECORD="$work/otherimage.json" STUB_RENDER="$work/twoimages.yaml"
stopped "the older image's record, that image named beside the one that runs" oldimagebeside publishRefused
# The container's line is one a plain reading skips (a comment after the value), the record's image beside it.
{ sed "s|image: .*|image: \"registry/b/other@sha256:$(hex other)\" #\"|" "$work/render.yaml"; printf '  annotations:\n    image: %s\n' "$image"; } > "$work/hiddenimage.yaml"
check "the rendering of the next case holds both images" eq "$(grep -c 'image:' "$work/hiddenimage.yaml")" 2
attested hiddenimage LIFECYCLE_PUBLISH_RECORD="$work/a1.json" STUB_RENDER="$work/hiddenimage.yaml"
stopped "another image behind a comment, the record's in an annotation" hiddenimage publishRefused
grep -v 'image:' "$work/render.yaml" > "$work/noimage.yaml"; jq 'del(.image)' "$work/a1.json" > "$work/imageless.json"
attested noimage LIFECYCLE_PUBLISH_RECORD="$work/imageless.json" STUB_RENDER="$work/noimage.yaml"
stopped "a record without an image, for a rendering without one" noimage publishRefused
check "a record without an image: refused for the image" grep -q 'not of the image this release runs' "$work/noimage.out"
chart_of "$work/another" gateway; chart_of "$work/unreadable" '[connector]'
for c in another unreadable; do
  attested "$c" LIFECYCLE_PUBLISH_RECORD="$work/a1.json" LIFECYCLE_CHART="$work/$c"
  stopped "a chart whose annotation names no such component ($c)" "$c" publishRefused
done
printf 'kind: Deployment\nspec:\n  containers:\n    - image: "%s"\n' "$image" > "$work/noconfig.yaml"
attested noconfig LIFECYCLE_PUBLISH_RECORD="$work/a1.json" STUB_RENDER="$work/noconfig.yaml"
stopped "a rendering without its attestation configuration" noconfig publishRefused
attested nochart LIFECYCLE_PUBLISH_RECORD="$work/a1.json" STUB_NO_CHART=1
stopped "a chart whose metadata cannot be read" nochart invalidParameter
attested noright LIFECYCLE_PUBLISH_RECORD="$work/a1.json" OIDC_CLIENT_ID=weak
stopped "the write refused (403)" noright publishNotProven
attested ignored LIFECYCLE_PUBLISH_RECORD="$work/a1.json" OIDC_CLIENT_ID=ghost
stopped "the write ignored (200, empty)" ignored publishNotProven
check "the write ignored: the outcome says so" [ "$(field ignored .publication.publish.outcome)" = write-unconfirmed ]
attested notyet LIFECYCLE_VERIFY_RECORD="$work/a1-1.json"
stopped "another writer's publication, not there yet" notyet publishNotProven
stale_reads() { curl -sS -o /dev/null -X POST --data-binary "{\"on\": $1}" "$base/__fake/stale-reads"; }
stale_reads true
attested diverges LIFECYCLE_PUBLISH_RECORD="$work/a1.json"
stopped "the list read back is not the one written" diverges publishNotProven
check "the list read back is not the one written: the message says the entry may hold the value" grep -q 'accepted the write, so the entry may hold the new measurement; nothing was created' "$work/diverges.out"
check "another writer's publication, not there yet: no such note" eq "$(grep -c 'may hold' "$work/notyet.out")" 0
check "the list read back is not the one written: the write was accepted, the read did not prove it" eq "$(field diverges .publication.publish.tspa.status)" 200 "$(field diverges .publication.publish.outcome)" not-published
stale_reads false
check "the list read back is not the one written: the value was stored all the while, so it is the reading that refused it" eq "$(jq -c --arg v "$va" 'index($v) != null' <<<"$(teems)")" true
check "the entry back to the second record's value, by the writer" "$here/train-publish/publish.sh" prune --record "$work/r2.json" --out "$work/writer"
# prove: the same gate and the same publication, and nothing of helm's after it.
ACTION=prove attested provenone
stopped "prove without a record" provenone publicationRequired
ACTION=prove attested provenother LIFECYCLE_PUBLISH_RECORD="$work/a0.json"
stopped "prove with an earlier configuration's record" provenother publishRefused
ACTION=prove attested provennot LIFECYCLE_VERIFY_RECORD="$work/a1-1.json"
stopped "prove before the other writer's publication" provennot publishNotProven
ACTION=prove run provenothing
stopped "prove with a chart that is no attested endpoint and no record" provenothing publicationRequired
ACTION=prove attested proven1 LIFECYCLE_PUBLISH_RECORD="$work/a1.json"
check "prove: published, the two values in force, helm never upgraded, no namespace needed" \
  eq "$rc" 0 "$(field proven1 .action)" prove "$(field proven1 .publication.publish.outcome)" published "$(upgrades proven1)" 0 \
  "$(teems)" "$(jq -cn --arg a "$va" --arg b "$v2" '[$a, $b] | sort')" "$(grep -c 'get namespace stub-ns' "$work/proven1.calls")" 0
check "prove: the events" [ "$(events proven1)" = "validate:running publish:running publish:succeeded" ]
# What goes in before the release: only once the publication is proven and the dry-run accepted.
printf '#!/bin/sh\necho before-deploy >> "$STUB_CALLS"; echo its-output; exit "${STUB_BEFORE:-0}"\n' > "$work/before"; chmod +x "$work/before"
attested beforenot LIFECYCLE_VERIFY_RECORD="$work/a0.json" LIFECYCLE_BEFORE_DEPLOY="$work/before"
check "what goes in before the release is not run without the proof, nor is helm" eq "$rc" 1 "$(field beforenot .error.code)" publishRefused \
  "$(upgrades beforenot)" 0 "$(grep -c before-deploy "$work/beforenot.calls")" 0
attested beforefails LIFECYCLE_PUBLISH_RECORD="$work/a1.json" LIFECYCLE_BEFORE_DEPLOY="$work/before" STUB_BEFORE=1
check "what goes in before the release fails: deployFailed, after the dry-run and without helm's upgrade" \
  eq "$rc" 1 "$(field beforefails .error.code)" deployFailed "$(upgrades beforefails)" 1 "$(grep -E 'dry-run=server|before-deploy' "$work/beforefails.calls" | sed 's/.*dry-run=server.*/dry-run/' | tr '\n' ' ')" "dry-run before-deploy "
check "its output is not on stdout, where the protocol is" eq "$(grep -c its-output "$work/beforefails.out")" 0
check "the entry back to the second record's value, by the writer, again" "$here/train-publish/publish.sh" prune --record "$work/r2.json" --out "$work/writer"
cp "$work/a1.json" "$work/rewritten.json"; cp "$work/values.yaml" "$work/rewritten.yaml"
attested accepted LIFECYCLE_PUBLISH_RECORD="$work/rewritten.json" LIFECYCLE_VALUES_FILE="$work/rewritten.yaml" STUB_REWRITE="$work/rewritten.json $work/rewritten.yaml"
check "the files written again after the check: what was checked is what was published and deployed" \
  eq "$(cat "$work/rewritten.json")" '{}' "$(field accepted .valuesHash)" "sha256:$(sha256sum < "$work/values.yaml" | cut -c1-64)"
check "its own record: deployed, published before and pruned after, the entry with the one value" eq "$rc" 0 "$(upgrades accepted)" 2 "$(teems)" "[\"$va\"]"
check "its own record: published, then the dry-run, the deployment and the prune" \
  [ "$(events accepted)" = "validate:running publish:running publish:succeeded dry-run:running deploy:running prune:running prune:succeeded deploy:succeeded" ]
attested upgrade
check "an upgrade without a record: refused as the first install is" eq "$rc" 1 "$(field upgrade .error.code)" publicationRequired "$(upgrades upgrade)" 0
writes() { grep -cE '"method": "(PUT|PATCH|DELETE)"' "$work/requests.jsonl"; }
# The measurement is in the entry, from the deployment before: each deployment needs a publication of its own.
entry_now() { curl -sS "$TSPA_URL/tspa/v1/$TSPA_FRAMEWORK/trust-list" | jq -cS .; }
kept() {  # kept <what> <run> <code>: refused with that code, helm never upgraded, the list and the marks as they were
  check "$1: exit 1, $3" eq "$rc" 1 "$(field "$2" .error.code)" "$3"
  check "$1: nothing written, on the cluster or in TRAIN" eq "${4:-0}" "$(upgrades "$2")" "$(entry_now)" "$list_before" "$(marked)" "$marks_before"
}
list_before=$(entry_now) marks_before=$(marked)
attested unnamed LIFECYCLE_VERIFY_RECORD="$work/a1.json"
kept "a record that names no publication" unnamed publishRefused
attested unmade LIFECYCLE_VERIFY_RECORD="$work/a1-1.json"
kept "a publication the writer never made, its measurement in TRAIN since an earlier one" unmade publishNotProven
check "a publication never made: the outcome says so" eq "$(field unmade .publication.verify.outcome)" not-published-for-this-deployment "$(field unmade '.publication.verify.after | join(" ")')" "$va"
ACTION=prove attested unmadeproof LIFECYCLE_VERIFY_RECORD="$work/a1-1.json"
kept "the same, by prove" unmadeproof publishNotProven
drop_writes() { curl -sS -o /dev/null -X POST --data-binary "{\"on\": $1}" "$base/__fake/drop-writes"; }
drop_writes true
attested dropped LIFECYCLE_PUBLISH_RECORD="$work/a1.json"
drop_writes false
kept "the deployment's own write answered 200 and never stored, its measurement in TRAIN since an earlier one" dropped publishNotProven
check "the write never stored: the outcome and the status say so" eq "$(field dropped .publication.publish.outcome)" not-published-for-this-deployment "$(field dropped .publication.publish.tspa.status)" 200
"$here/train-publish/publish.sh" publish --record "$work/a1-1.json" --out "$work/writer" >/dev/null
list_before=$(entry_now)
attested unread LIFECYCLE_VERIFY_RECORD="$work/a1-1.json" STUB_MARKS_DOWN=1
kept "whether the publication was used cannot be read" unread publishRefused
# The namespace of the marks is the operator's: missing, it is asked for, never made here, in either form.
for form in VERIFY PUBLISH; do
  attested "nomarks-$form" "LIFECYCLE_${form}_RECORD=$work/a1-1.json" STUB_MARKS_NAMESPACE=NotFound
  kept "no namespace for the marks ($form)" "nomarks-$form" publishRefused
  check "no namespace for the marks ($form): said with the command that makes it and what its loss means, TRAIN not asked, nothing created" eq \
    "$(field "nomarks-$form" .error.message | grep -c 'create namespace ztd-publications); if it was there before, the marks are gone with it')" 1 \
    "$(field "nomarks-$form" '.publication // {} | length')" 0 "$(grep -c '^kubectl create' "$work/nomarks-$form.calls")" 0
done
attested nomarksthere LIFECYCLE_VERIFY_RECORD="$work/a1-1.json" STUB_MARKS_NAMESPACE=NotFound STUB_CONTEXT='zone b'
check "the command that makes it names the cluster the step is on, when it has a context" eq \
  "$(field nomarksthere .error.message | grep -cF '(kubectl --context zone\ b create namespace ztd-publications)')" 1 \
  "$(field nomarks-VERIFY .error.message | grep -cF '(kubectl create namespace ztd-publications)')" 1
attested marksunread LIFECYCLE_VERIFY_RECORD="$work/a1-1.json" STUB_MARKS_NAMESPACE=Forbidden
kept "a namespace of the marks that cannot be read" marksunread publishRefused
run plainchart STUB_MARKS_NAMESPACE=NotFound
check "a chart without a record needs no such namespace" eq "$rc" 0 "$(upgrades plainchart)" 2
before=$(writes)
attested proven LIFECYCLE_VERIFY_RECORD="$work/a1-1.json" LIFECYCLE_BEFORE_DEPLOY="$work/before" OIDC_TOKEN_URL='' OIDC_CLIENT_ID='' OIDC_CLIENT_SECRET=''
check "another writer's publication, there: deployed, with no token" eq "$rc" 0 "$(upgrades proven)" 2 "$(field proven .publication.verify.outcome)" verified
check "another writer's publication, there: nothing written" [ "$(writes)" = "$before" ]
check "another writer's publication, there: the events" [ "$(events proven)" = "validate:running verify:running verify:succeeded dry-run:running before-deploy:running before-deploy:succeeded deploy:running deploy:succeeded" ]
check "its publication is marked as used after the dry-run and before anything else is written" \
  eq "$(grep -oE 'dry-run=server|create configmap ztd-publication-[0-9a-f-]+|before-deploy|--wait=watcher' "$work/proven.calls" | tr '\n' ' ')" "dry-run=server create configmap ztd-publication-$(id_of 1) before-deploy --wait=watcher "
marks_before=$(marked)
attested reused LIFECYCLE_VERIFY_RECORD="$work/a1-1.json"
kept "the same publication for another deployment" reused publishRefused
check "the same publication again: said, with the deployment that used it, and TRAIN was not asked" eq "$(field reused .error.message | grep -c "$(id_of 1).*already served a deployment (release $LIFECYCLE_RELEASE, namespace $LIFECYCLE_NAMESPACE).*new publication")" 1 "$(field reused '.publication // {} | length')" 0
ACTION=prove attested reusedproof LIFECYCLE_VERIFY_RECORD="$work/a1-1.json"
kept "the same, by prove" reusedproof publishRefused
check "the mark names the release, its namespace, the image and the measurement, in the namespace of the marks" \
  eq "$(jq -r '[.data.release, .data.namespace, .data.image, .data.measurement] | join(" ")' "$STUB_MARKS/ztd-publications/ztd-publication-$(id_of 1)/object")" "$LIFECYCLE_RELEASE $LIFECYCLE_NAMESPACE $image $va"
attested elsewhere LIFECYCLE_VERIFY_RECORD="$work/a1-1.json" LIFECYCLE_NAMESPACE=another
kept "the same publication for a release in another namespace" elsewhere publishRefused
ACTION=uninstall run gone
check "the release uninstalled" eq "$rc" 0 "$(grep -c '^helm uninstall' "$work/gone.calls")" 1
rm -rf "${STUB_MARKS:?}/$LIFECYCLE_NAMESPACE"   # and the release's namespace deleted, with every object in it
attested afterwards LIFECYCLE_VERIFY_RECORD="$work/a1-1.json"
kept "the same publication once the release is uninstalled and its namespace deleted" afterwards publishRefused
attested together LIFECYCLE_VERIFY_RECORD="$work/a1-1.json" STUB_MARKS_LATE=1
kept "another deployment takes the publication while this one is being checked: the dry-run alone ran" together publishRefused 1
for_id "$work/a1.json" 2 > "$work/a1-2.json"; "$here/train-publish/publish.sh" publish --record "$work/a1-2.json" --out "$work/writer" >/dev/null
attested spent LIFECYCLE_VERIFY_RECORD="$work/a1-2.json" STUB_FAIL_UPGRADE=1
check "a deployment that fails after its publication is used: the message asks for a new one" eq "$rc" 1 "$(field spent .error.code)" deployFailed "$(field spent .error.message | grep -c "$(id_of 2) is used: another attempt needs a record with a new one")" 1
list_before=$(entry_now) marks_before=$(marked)
attested retried LIFECYCLE_VERIFY_RECORD="$work/a1-2.json"
kept "its retry with the same record" retried publishRefused
attested ownid LIFECYCLE_PUBLISH_RECORD="$work/a1-2.json"
check "a deployment that publishes does it under an id of its own, not the record's, and uses it" eq "$rc" 0 "$(field ownid .publication.publish.publication.record | grep -vc "$(id_of 2)")" 1 \
  "$(field ownid '.publication.publish.publication | .listed == [.record]')" true "$(marked)" "$((marks_before + 1))" "$(find "$STUB_MARKS/ztd-publications" -name "ztd-publication-$(field ownid '.publication.publish.publication.record | split(";")[0]')" | wc -l | tr -d ' ')" 1
# An upgrade, the new version published by the writer and not deployed yet: TRAIN holds both versions, and the
# publication is the new one's. The version in service does not deploy again on it, nor the new one on an older.
image2="registry/b/connector@sha256:$(hex image2)" config2='{"process":{"args":["/connector"],"env":["A=2"]},"ociVersion":"1.2.0"}'
rendered "$work/render2.yaml" b "$config2" "$image2"; rendered "$work/render3.yaml" b "$config" "$image2"
measured "$work/b.json" "$config2"; jq --arg i "$image2" '.image = $i' "$work/b.json" > "$work/b1.json"
jq --arg i "$image2" '.image = $i' "$work/a1.json" > "$work/c1.json"   # the first version's configuration in the new image
for_id "$work/b1.json" 4 > "$work/b1-4.json"; for_id "$work/a1.json" 4 > "$work/a1-4.json"; for_id "$work/a1.json" 5 > "$work/a1-5.json"
for_id "$work/b1.json" 5 > "$work/b1-5.json"; for_id "$work/c1.json" 5 > "$work/c1-5.json"
version_of() { jq -r '"image-digest=\(.image | sub("^[^@]*@"; ""));TEEM-sha256=\(.measurement.value)"' "$1"; }
writer() { "$here/train-publish/publish.sh" "$@" --out "$work/writer" >/dev/null 2>&1; }
other_version() {  # other_version <what> <run> <the record the id was published for> <the record given>
  kept "$1" "$2" publishNotProven
  check "$1: the outcome and the message say which version that publication is for" \
    eq "$(field "$2" .publication.verify.outcome)" publication-of-another-version \
    "$(field "$2" .error.message | grep -cF "was made for $(version_of "$3"), and this deployment is of $(version_of "$4")")" 1
}
writer prune --record "$work/a1.json"; writer publish --record "$work/b1-4.json"
check "the upgrade's entry: two measurements, the new version's publication" eq "$(teems | jq length)" 2 "$(entry_now | grep -c "$(id_of 4)")" 1
list_before=$(entry_now) marks_before=$(marked)
attested older LIFECYCLE_VERIFY_RECORD="$work/a1-4.json"
other_version "the version in service with the publication made for the new one" older "$work/b1.json" "$work/a1.json"
ACTION=prove attested olderproof LIFECYCLE_VERIFY_RECORD="$work/a1-4.json"
other_version "the same, by prove" olderproof "$work/b1.json" "$work/a1.json"
attested newer LIFECYCLE_VERIFY_RECORD="$work/b1-4.json" STUB_RENDER="$work/render2.yaml"
check "the new version then deploys on that publication, which nothing had used" eq "$rc" 0 "$(upgrades newer)" 2 "$(marked)" "$((marks_before + 1))"
writer publish --record "$work/a1-5.json"
list_before=$(entry_now) marks_before=$(marked)
attested newerback LIFECYCLE_VERIFY_RECORD="$work/b1-5.json" STUB_RENDER="$work/render2.yaml"
other_version "the new version with the publication made for the older one" newerback "$work/a1.json" "$work/b1.json"
# The right version in a value that is not how a publication is written: refused, and never as "made for X, and this
# deployment is of X". Beside another version's, that one is named.
cp "$work/writer/last/request.json" "$work/request.json"
names() {  # names VALUE...: the entry's publication pairs are these, written by somebody else
  jq '.TrustServiceProvider.TSPInformation.TSPCertificationList.TSPCertification |= map(select(.Type != "publication")) + [$ARGS.positional[] | {Type: "publication", Value: .}]' \
    "$work/request.json" --args "$@" > "$work/names.json"
  curl -sS -o /dev/null -X PATCH -H 'Authorization: Bearer enrolltf-token' -H 'Content-Type: application/json' --data-binary @"$work/names.json" \
    "$TSPA_URL/tspa/v1/$TSPA_FRAMEWORK/trust-list/tsp/$(field newerback .publication.verify.uuid)"
}
a5="$(id_of 5);$(version_of "$work/a1.json")"
names "$a5 "; list_before=$(entry_now)
attested mangled LIFECYCLE_VERIFY_RECORD="$work/a1-5.json"
kept "its own publication with a space after it" mangled publishNotProven
check "its own publication with a space after it: the message speaks of no other version" eq "$(field mangled .publication.verify.outcome)" not-published-for-this-deployment \
  "$(field mangled .error.message | grep -c 'was made for')" 0
names "$a5" "$(id_of 5);$(version_of "$work/b1.json")"; list_before=$(entry_now)
attested both LIFECYCLE_VERIFY_RECORD="$work/a1-5.json"
other_version "its own publication beside one of another version" both "$work/b1.json" "$work/a1.json"
# A field that ends in a newline is not of its form, also where the record is published and deployed as it is.
n=6
for at in image publication; do
  for_id "$work/a1.json" $n | jq ".$at += \"\\n\"" > "$work/newline.json"; names "$a5"; writer publish --record "$work/newline.json" || true
  list_before=$(entry_now) marks_before=$(marked)
  attested "newline-$at" LIFECYCLE_VERIFY_RECORD="$work/newline.json"; kept "a record whose $at ends in a newline" "newline-$at" publishRefused; n=7
done
names "$a5"; list_before=$(entry_now) marks_before=$(marked)
jq '.image += "\n"' "$work/a1.json" > "$work/newline.json"; attested newline-own LIFECYCLE_PUBLISH_RECORD="$work/newline.json"
kept "a record whose image ends in a newline, published by the deployment itself" newline-own publishRefused
names "$a5"; list_before=$(entry_now) marks_before=$(marked)
attested sameteem LIFECYCLE_VERIFY_RECORD="$work/c1-5.json" STUB_RENDER="$work/render3.yaml"
other_version "another image of the same measurement" sameteem "$work/a1.json" "$work/c1.json"
attested rollback LIFECYCLE_VERIFY_RECORD="$work/a1-5.json"
check "back to the older version, with a publication of its own: deployed" eq "$rc" 0 "$(upgrades rollback)" 2 "$(marked)" "$((marks_before + 1))"
run restore LIFECYCLE_PUBLISH_RECORD="$work/r2.json"; check "the entry back to the second record's value" eq "$rc" 0 "$(teems)" "[\"$v2\"]"

echo "## the publisher missing beside the script (an installation without scripts/train-publish/)"
mkdir -p "$work/alone"; cp "$here/lifecycle.sh" "$work/alone/lifecycle.sh"
: > "$work/alone.calls"
set +e
env STUB_CALLS="$work/alone.calls" PATH="$work/bin:$PATH" LIFECYCLE_PUBLISH_RECORD="$work/r2.json" bash "$work/alone/lifecycle.sh" deploy >"$work/alone.out" 2>"$work/alone.err"
rc=$?
set -e
check "publisher missing: exit 1, systemError, not publishNotProven" eq "$rc" 1 "$(field alone .error.code)" systemError
check "publisher missing: the message names the publisher's path" grep -q 'train-publish/publish.sh' "$work/alone.out"
check "publisher missing: helm never ran" [ "$(upgrades alone)" = 0 ]
check "publisher missing: the entry is untouched" [ "$(teems)" = "[\"$v2\"]" ]

echo "## a prune that is not proven: the release stays, the step fails"
run badprune LIFECYCLE_PUBLISH_RECORD="$work/r2.json" STUB_KILL_PID="$fake"   # the TSPA dies while helm deploys
check "lost TSPA after the deploy: exit 1, code pruneNotProven" eq "$rc" 1 "$(field badprune .error.code)" pruneNotProven
check "lost TSPA after the deploy: the deploy did happen (two helm upgrades)" [ "$(upgrades badprune)" = 2 ]
# The stand-in is the token endpoint as well as the TSPA, so the first call prune cannot make is the token's.
check "lost TSPA after the deploy: publish proven, prune failed at its first call, both in the result" \
  eq "$(field badprune .publication.publish.outcome)" published "$(field badprune .publication.prune.outcome)" token-failed
check "lost TSPA after the deploy: the events end with prune failed" [ "$(events badprune)" = "validate:running publish:running publish:succeeded dry-run:running deploy:running prune:running prune:failed" ]
check "lost TSPA after the deploy: the result keeps the release's inventory" eq "$(field badprune .revision)" 3 "$(field badprune '.expected | length')" 1 "$(field badprune .chartDigest | cut -c1-7)" sha256:
check "lost TSPA after the deploy: the message names the revision and asks for prune again" grep -q 'revision 3.*run prune again' "$work/badprune.out"
wait "$fake" 2>/dev/null || true; fake=""

echo "## nothing secret in any output"
leaks=$(grep -lF -e "$secret" -e enrolltf-token "$work"/*.out "$work"/*.err 2>/dev/null | grep -v '/fake\.err$' || true)
check "no secret or token in stdout or stderr of any case" [ -z "$leaks" ]
[ -n "$leaks" ] && echo "leaked in: $leaks"

echo
if [ "$fails" = 0 ]; then echo "lifecycle_test: all checks passed"; else echo "lifecycle_test: $fails check(s) failed"; exit 1; fi
