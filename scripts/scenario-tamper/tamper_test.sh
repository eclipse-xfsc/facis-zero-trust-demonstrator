#!/usr/bin/env bash
# Cases for tamper.sh against scripts/train-publish/fake_tspa.py, the stand-in that copies the
# trust-list API's write semantics, with the real measurement publisher in between. The verifier is
# played by a probe that reads the same list and compares it with the value the "running gateway"
# reports; the Lease by a kubectl stand-in that keeps one Lease in a file and refuses a replace whose
# resourceVersion is not the current one, as the API server does.
#
# What must hold: every refusal (bad input, missing configuration, no value, two values, a value that
# is not the record's, a gateway the verifier does not accept, a measurement already in the set, a
# second tamper) happens before any write and leaves no lock; an accepted tamper replaces the whole
# set, is read back, and records operator, input, baseline and read-back; the restore puts the
# baseline back, refuses an entry someone else changed, blocks while the verifier does not accept the
# gateway, writes nothing when the baseline is already there, and does not run beside a tamper that is
# still at work; the Lease is taken by
# compare-and-swap before the first write, with the quiet period only after a live holder, is still
# checked before the restore's write, and is released at the end; a client given by a command
# (TAMPER_CLIENT_CMD) is read only while the Lease names the scenario and reaches the publisher alone;
# no secret reaches any output.
# Needs bash 5, curl, jq, python3 and sha256sum; no network beyond localhost.
#
#   scripts/scenario-tamper/tamper_test.sh
# The jq programs are single-quoted and name jq's own variables.
# shellcheck disable=SC2016
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
publish_dir="$here/../train-publish"
for tool in curl jq python3 sha256sum; do
  command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 2; }
done
work="$(mktemp -d)"
fake=""
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() { [ -n "$fake" ] && kill "$fake" 2>/dev/null; wait "$fake" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
secret="test-secret-$RANDOM$RANDOM"
FAKE_TSPA_SECRET=$secret python3 "$publish_dir/fake_tspa.py" --port "$port" --log "$work/requests.jsonl" 2>"$work/fake.err" &
fake=$!
base="http://127.0.0.1:$port"
for _ in $(seq 50); do curl -sf --max-time 1 -o /dev/null "$base/tspa-service/actuator/health" && break; sleep 0.1; done
curl -sf --max-time 1 -o /dev/null "$base/tspa-service/actuator/health" || { echo "fake TSPA did not start: $(cat "$work/fake.err")" >&2; exit 2; }

fw=tamper-test.local
export TSPA_URL="$base/tspa-service" TSPA_FRAMEWORK=$fw
export OIDC_TOKEN_URL="$base/realms/test/protocol/openid-connect/token" OIDC_CLIENT_ID=publisher OIDC_CLIENT_SECRET=$secret
curl -sS -o /dev/null -X PUT -H 'Authorization: Bearer enrolltf-token' -H 'Content-Type: application/json' \
  --data-binary '{"TrustServiceStatusList":{"FrameworkInformation":{"FrameworkName":{"Name":"'"$fw"'"}}}}' "$TSPA_URL/tspa/v1/init/json/$fw/trust-list"

fails=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; fails=$((fails + 1)); }
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
hex() { printf '%s' "$1" | sha256sum | cut -c1-64; }
record() {  # record <file> <seed>: zone B's gateway with the measurement of that seed
  jq -n --arg v "$(hex "teem-$2")" --arg cfg "$(hex "cfg-$2")" --arg rfs "$(hex rootfs)" \
    --arg img "registry/zone-b/atls-gateway@sha256:$(hex image-gateway)" '
    {component: "atls-gateway", zone: "zone-b", serviceTypeIdentifier: "spiffe://zone-b/gateway", image: $img,
     measurement: {type: "TEEM-sha256", value: $v, configSha256: $cfg, rootfsSha256: $rfs},
     source: {commit: "0123456789abcdef", tool: "cmc 6754d3c measure"}}' > "$1"
}
record "$work/baseline.json" one
record "$work/other.json" two
v_base=$(jq -r .measurement.value "$work/baseline.json"); v_other=$(jq -r .measurement.value "$work/other.json")
v_tamper=$(hex "tampered"); sti=spiffe://zone-b/gateway
jq -n --arg r "$work/baseline.json" '{"gateway-b": {record: $r}}' > "$work/gateways.json"
printf '%s' "$v_base" > "$work/running"   # the measurement the running gateway reports

# The verifier: established when the running gateway's value is in the entry's set, refused otherwise.
cat > "$work/probe.sh" <<'EOF'
set -euo pipefail
values=$(curl -sS "$TSPA_URL/tspa/v1/$TSPA_FRAMEWORK/trust-list" | jq -c --arg u "$TAMPER_PROBE_ENTRY" '
  [.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [] | .[] | select(.UUID == $u)
   | .TSPInformation.TSPCertificationList.TSPCertification[] | select(.Type == "TEEM-sha256") | .Value]')
[ -f "$PROBE_DIR/silent" ] && exit 0
if [ -f "$PROBE_DIR/broken" ]; then echo "probe: the caller cannot be read: connection refused" >&2; exit 2; fi
jq -cn --argjson v "$values" --arg r "$(cat "$PROBE_DIR/running")" --arg p "$TAMPER_PROBE_PEER" --arg u "$TAMPER_PROBE_ENTRY" '
  if ($v | index($r)) != null
  then {role: "egress", decision: "established", reason: "mutual_attestation", peer: $p, train: {entryUUID: $u, expectedCount: ($v | length), fromCache: false}}
  else {role: "egress", decision: "refused", reason: "atls: peer rejected by verifier", peer: $p, code: "CHAN-MEASUREMENT-MISMATCH"} end'
EOF
export PROBE_DIR=$work TAMPER_PROBE_CMD="bash $work/probe.sh"
export TAMPER_GATEWAYS=$work/gateways.json TAMPER_STATE_DIR=$work/state TAMPER_TTL_SECONDS=0

rc=0
run() {  # run <name> <args...>: tamper.sh; rc, stdout and stderr kept
  local name=$1; shift
  set +e
  "$here/tamper.sh" "$@" >"$work/$name.out" 2>"$work/$name.err"
  rc=$?
  set -e
}
result() { sed -n 's/^RESULT_JSON=//p' "$work/$1.out" | tail -1; }
field() { result "$1" | jq -r "$2"; }
steps() { sed -n 's/^EVENT_JSON=//p' "$work/$1.out" | jq -r '.step + ":" + .status' | tr '\n' ' '; }
writes() { jq -r 'select((.method == "PUT" or .method == "PATCH" or .method == "DELETE") and (.path | test("/trust-list/tsp"))) | .method' "$work/requests.jsonl" 2>/dev/null | wc -l | tr -d ' '; }
ids() {   # the publication the gateway's entry names
  curl -sS "$TSPA_URL/tspa/v1/$fw/trust-list" | jq -c '[.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [] | .[]
    | select(any(.TSPServices.TSPService[]?; .ServiceTypeIdentifier == "spiffe://zone-b/gateway"))
    | .TSPInformation.TSPCertificationList.TSPCertification[] | select(.Type == "publication") | .Value]'
}
teems() {
  curl -sS "$TSPA_URL/tspa/v1/$fw/trust-list" | jq -c '[.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [] | .[]
    | select(any(.TSPServices.TSPService[]?; .ServiceTypeIdentifier == "spiffe://zone-b/gateway"))
    | .TSPInformation.TSPCertificationList.TSPCertification[] | select(.Type == "TEEM-sha256") | .Value] | sort'
}
publish() { "$publish_dir/publish.sh" "$1" --record "$2" --out "$work/setup" >/dev/null 2>&1; }
unlocked() { [ ! -e "$work/state/state.json" ]; }
last_call() { tail -1 "$work/state/calls.jsonl"; }
tamper() { local name=$1 m=$2; shift 2; run "$name" tamper --gateway gateway-b --measurement "$m" --request-id "$name" --operator demo-operator --subject u-1 "$@"; }
refused() {  # refused <name> <status> <code> <description>: that answer, no write since $w0, no lock
  if [ "$rc" = 1 ] && [ "$(field "$1" .status)" = "$2" ] && [ "$(field "$1" .code)" = "$3" ] && [ "$(writes)" = "$w0" ] && unlocked; then
    pass "$4"; else fail "$4 (rc $rc, $(result "$1" | cut -c1-200), writes $(writes)/$w0)"; fi
}

echo "## bad input: refused before anything is read"
w0=$(writes)
tamper bad-hex "${v_tamper^^}";                                     refused bad-hex 400 HOOK-REQUEST-INVALID "an uppercase measurement: 400"
tamper bad-short "${v_tamper:1}";                                   refused bad-short 400 HOOK-REQUEST-INVALID "a 63-character measurement: 400"
run bad-gateway tamper --gateway gateway-a --measurement "$v_tamper" --request-id bad-gateway --operator demo-operator
refused bad-gateway 400 HOOK-REQUEST-INVALID "gateway-a is not in the allowed list: 400"
run bad-operator tamper --gateway gateway-b --measurement "$v_tamper" --request-id bad-operator
refused bad-operator 400 HOOK-REQUEST-INVALID "no operator name: 400"
run bad-id tamper --gateway gateway-b --measurement "$v_tamper" --request-id 'a b' --operator demo-operator
refused bad-id 400 HOOK-REQUEST-INVALID "a requestId with a space: 400"
run bad-action explode
check "an unknown action: 400" [ "$(field bad-action .status)" = 400 ]
run bad-arg tamper --gateway gateway-b --measurement "$v_tamper" --request-id bad-arg --operator demo-operator --force
refused bad-arg 400 HOOK-REQUEST-INVALID "an unknown argument: 400"

echo "## missing configuration: 503, nothing read"
(unset TAMPER_PROBE_CMD; tamper no-probe "$v_tamper") || true
rc=1; refused no-probe 503 HOOK-STEP-UNAVAILABLE "without a probe the hook does not act: 503"
(unset TSPA_URL; tamper no-tspa "$v_tamper") || true
rc=1; refused no-tspa 503 HOOK-STEP-UNAVAILABLE "without the TSPA address: 503"
(export TAMPER_GATEWAYS=$work/none.json; tamper no-record "$v_tamper") || true
rc=1; refused no-record 503 HOOK-STEP-UNAVAILABLE "without the gateway's measurement record: 503"
(export TAMPER_TTL_SECONDS=soon; tamper bad-ttl "$v_tamper") || true
rc=1; refused bad-ttl 503 HOOK-STEP-UNAVAILABLE "a cache window that is not a number: 503"

echo "## the baseline: 409 before anything changes"
tamper none "$v_tamper";      refused none 409 TAMPER-BASELINE-NOT-SINGLE "no published value: 409"
check "the refusal is recorded with the operator, the input and the baseline it found" \
  [ "$(last_call | jq -c '[.action, .operator.preferredUsername, .operator.subject, .input.measurement, .baseline.values, .outcome.status, .outcome.code]')" = "[\"tamper\",\"demo-operator\",\"u-1\",\"$v_tamper\",[],409,\"TAMPER-BASELINE-NOT-SINGLE\"]" ]
publish publish "$work/baseline.json"; publish publish "$work/other.json"
w0=$(writes)
tamper two "$v_tamper";       refused two 409 TAMPER-BASELINE-NOT-SINGLE "two published values (a rollout): 409"
check "the refusal names the rollout" grep -q "rollout" <<<"$(field two .detail)"
publish prune "$work/other.json"
w0=$(writes)
tamper differs "$v_tamper";   refused differs 409 TAMPER-BASELINE-MISMATCH "one value, but not the gateway's record: 409"
publish prune "$work/baseline.json"
w0=$(writes)
printf '%s' "$v_other" > "$work/running"
tamper unreported "$v_tamper"; refused unreported 409 TAMPER-BASELINE-NOT-REPORTED "the verifier refuses the running gateway under the published value: 409"
check "the refusal carries the verifier's record" [ "$(field unreported .data.probe.code)" = CHAN-MEASUREMENT-MISMATCH ]
printf '%s' "$v_base" > "$work/running"
touch "$work/silent"
tamper silent "$v_tamper";    refused silent 409 TAMPER-BASELINE-NOT-REPORTED "the verifier recorded nothing for the gateway: 409"
rm "$work/silent"
touch "$work/broken"
tamper no-look "$v_tamper";   refused no-look 503 HOOK-STEP-UNAVAILABLE "a probe that could not run is the hook's fault, not a refusing verifier: 503"
check "the refusal says what the probe said" grep -q "could not run (exit 2): probe: the caller cannot be read" <<<"$(field no-look .detail)"
rm "$work/broken"
tamper in-set "$v_base";      refused in-set 400 HOOK-REQUEST-INVALID "a measurement already in the published set: 400"
check "the set is still the baseline alone" [ "$(teems)" = "[\"$v_base\"]" ]

echo "## an accepted tamper"
run status-free status
check "status before: no lock" [ "$(field status-free .data.locked)" = false ]
tamper t1 "$v_tamper"
check "accepted: exit 0, status 200" [ "$rc" = 0 -a "$(field t1 .status)" = 200 ]
check "the steps in the contract's order" [ "$(steps t1)" = "baseline:running baseline:succeeded accepted:succeeded lease:running publish:running publish:succeeded cache-expiry:running cache-expiry:succeeded " ]
check "the whole set is the given measurement, read back from the public list" [ "$(teems)" = "[\"$v_tamper\"]" -a "$(field t1 '.data.readBack.values | join(",")')" = "$v_tamper" ]
check "the result carries the baseline it replaced" [ "$(field t1 '.data.baseline.values | join(",")')" = "$v_base" ]
check "without TAMPER_LEASE the result says no other writer is excluded" [ "$(field t1 .data.lease.held)" = false ]
check "the call is recorded: operator, input, baseline, outcome, read-back" \
  [ "$(last_call | jq -c '[.requestId, .operator.preferredUsername, .input.gateway, .input.measurement, .baseline.values[0], .outcome.ok, .readBack.values[0]]')" = "[\"t1\",\"demo-operator\",\"gateway-b\",\"$v_tamper\",\"$v_base\",true,\"$v_tamper\"]" ]
run status-held status
check "status: locked, by whom, ready" [ "$(field status-held '.data | [.locked, .tamper.requestId, .tamper.holder.preferredUsername, .tamper.status] | join(" ")')" = "true t1 demo-operator ready" ]
check "the verifier now refuses the gateway" [ "$(TAMPER_PROBE_PEER=$sti TAMPER_PROBE_ENTRY=$(jq -r .uuid "$work/state/state.json") bash "$work/probe.sh" | jq -r .code)" = CHAN-MEASUREMENT-MISMATCH ]

echo "## a second tamper before the restore"
w0=$(writes)
tamper t2 "$(hex another)"
check "refused 409 with the holder, nothing written, the first tamper's lock kept" \
  [ "$rc" = 1 -a "$(field t2 .code)" = TAMPER-SCENARIO-LOCKED -a "$(field t2 .data.lock.requestId)" = t1 -a "$(writes)" = "$w0" -a "$(jq -r .requestId "$work/state/state.json")" = t1 ]

echo "## the restore"
run r1 restore --request-id r1 --operator demo-operator
check "restored: exit 0, the baseline alone in the public list" [ "$rc" = 0 -a "$(field r1 .data.restored)" = true -a "$(teems)" = "[\"$v_base\"]" ]
check "the steps: publish, cache window, then the verifier's positive check" [ "$(steps r1)" = "accepted:succeeded lease:running restore:running restore:succeeded cache-expiry:running cache-expiry:succeeded probe:running probe:succeeded " ]
check "the verifier accepted the gateway under the baseline" [ "$(field r1 '.data.probe | [.decision, (.train.expectedCount | tostring)] | join(" ")')" = "established 1" ]
check "the lock is gone and the run is archived" [ ! -e "$work/state/state.json" -a "$(jq -r '.restore.restoredBy' "$work/state/runs/t1.json")" = demo-operator ]
w0=$(writes)
run r2 restore --request-id r2 --operator demo-operator
check "a restore with nothing recorded: ok, nothing written" [ "$rc" = 0 -a "$(field r2 .data.restored)" = false -a "$(writes)" = "$w0" ]

echo "## a restore over an entry someone else changed"
tamper t3 "$v_tamper"
publish prune "$work/other.json"   # another writer puts a third value there
w0=$(writes)
run r3 restore --request-id r3 --operator demo-operator
check "refused 409, the entry left as it is, the lock kept as restore-failed" \
  [ "$rc" = 1 -a "$(field r3 .code)" = TAMPER-ENTRY-CHANGED -a "$(writes)" = "$w0" -a "$(teems)" = "[\"$v_other\"]" -a "$(jq -r .status "$work/state/state.json")" = restore-failed ]
publish prune "$work/baseline.json"   # the other writer puts the baseline back itself

echo "## a restore the verifier does not confirm blocks"
printf '%s' "$v_other" > "$work/running"
w0=$(writes)
run r4 restore --request-id r4 --operator demo-operator
check "the baseline is there but the gateway is not accepted: 502, the lock kept" \
  [ "$rc" = 1 -a "$(field r4 .code)" = TAMPER-RESTORE-NOT-PROVEN -a "$(field r4 .status)" = 502 -a -e "$work/state/state.json" ]
printf '%s' "$v_base" > "$work/running"
touch "$work/broken"
run r4b restore --request-id r4b --operator demo-operator
check "a probe that could not run does not confirm the restore either: 502, the lock kept, no write" \
  [ "$rc" = 1 -a "$(field r4b .code)" = TAMPER-RESTORE-NOT-PROVEN -a "$(field r4b .data.probe)" = null -a "$(writes)" = "$w0" -a -e "$work/state/state.json" ]
check "it says the probe could not run" grep -q "the probe could not run (exit 2)" <<<"$(field r4b .detail)"
rm "$work/broken"
run r5 restore --request-id r5 --operator demo-operator
check "the next restore finds the baseline, writes nothing and succeeds" [ "$rc" = 0 -a "$(field r5 .data.restored)" = true -a "$(writes)" = "$w0" -a "$(field r5 .data.publication)" = null ]
check "the lock is gone" unlocked

echo "## a restore beside a tamper that is still at work"
(export TAMPER_TTL_SECONDS=4; tamper t4 "$v_tamper") &
slow=$!
for _ in $(seq 50); do [ "$(jq -r '.status // empty' "$work/state/state.json" 2>/dev/null)" = tampered ] && break; sleep 0.1; done
run r6 restore --request-id r6 --operator demo-operator
check "refused 409 while the tamper waits out its cache window; the tampered value stays" \
  [ "$rc" = 1 -a "$(field r6 .code)" = TAMPER-SCENARIO-LOCKED -a "$(teems)" = "[\"$v_tamper\"]" ]
wait "$slow" || true
run r7 restore --request-id r7 --operator demo-operator
check "once the tamper has ended the restore goes through" [ "$rc" = 0 -a "$(teems)" = "[\"$v_base\"]" ]
mkdir -p "$work/state"; tamper t5 "$v_tamper"
mkdir "$work/state/restoring"; echo 999999 > "$work/state/restoring/pid"   # a restore that died and left its mark
run r8 restore --request-id r8 --operator demo-operator
check "a restore whose process is gone does not block the next one" [ "$rc" = 0 -a "$(teems)" = "[\"$v_base\"]" -a ! -e "$work/state/restoring" ]

echo "## the trust-list writer's Lease"
# kubectl, reduced to what the hook calls: get lease (json or jsonpath) and replace -f -, on one file,
# with the API server's rule that a replace carries the current resourceVersion.
mkdir -p "$work/bin"
cat > "$work/bin/kubectl" <<'EOF'
#!/usr/bin/env python3
import json, os, sys
store = os.environ["LEASE_FILE"]
args = [a for a in sys.argv[1:] if not a.startswith("--request-timeout")]
lease = json.load(open(store))
open(store + ".log", "a").write(" ".join(args) + "\n")
if "get" in args:
    if os.path.exists(store + ".race"):        # another writer renews right after this read
        os.remove(store + ".race")
        bumped = json.loads(json.dumps(lease))
        bumped["metadata"]["resourceVersion"] = str(int(lease["metadata"]["resourceVersion"]) + 1)
        json.dump(bumped, open(store, "w"))
    out = args[args.index("-o") + 1]
    print(json.dumps(lease) if out == "json" else lease.get("spec", {}).get("holderIdentity", ""), end="")
elif "replace" in args:
    new = json.load(sys.stdin)
    if new["metadata"]["resourceVersion"] != lease["metadata"]["resourceVersion"]:
        sys.exit('Error from server (Conflict): the object has been modified; please apply your changes to the latest version and try again')
    new["metadata"]["resourceVersion"] = str(int(lease["metadata"]["resourceVersion"]) + 1)
    json.dump(new, open(store, "w"))
else:
    sys.exit("kubectl stand-in: unsupported " + " ".join(args))
EOF
chmod +x "$work/bin/kubectl"
export LEASE_FILE=$work/lease.json
lease_set() {  # lease_set <holder or ""> <renewed seconds ago>
  jq -n --arg h "$1" --arg t "$(date -u -d "@$(( $(date +%s) - $2 ))" +%Y-%m-%dT%H:%M:%S.000000Z 2>/dev/null || date -u -r "$(( $(date +%s) - $2 ))" +%Y-%m-%dT%H:%M:%S.000000Z)" '
    {apiVersion: "coordination.k8s.io/v1", kind: "Lease", metadata: {name: "train-writer-x", namespace: "ztd-train-writer", resourceVersion: "10"},
     spec: (if $h == "" then {} else {holderIdentity: $h, renewTime: $t, leaseDurationSeconds: 120} end)}' > "$LEASE_FILE"
}
holder() { jq -r '.spec.holderIdentity // ""' "$LEASE_FILE"; }
with_lease() { PATH="$work/bin:$PATH" TAMPER_LEASE=ztd-train-writer/train-writer-x TAMPER_LEASE_QUIET_SECONDS=2 "$@"; }

lease_set "" 0
with_lease tamper l1 "$v_tamper"
check "a Lease without a holder is taken at once, for the scenario's length" \
  [ "$rc" = 0 -a "$(holder)" = scenario-tamper:l1 -a "$(jq -r .spec.leaseDurationSeconds "$LEASE_FILE")" = 3600 -a "$(field l1 '.data.lease | [.held, .replacedWasLive, .quietSeconds] | join(" ")')" = "true false 0" ]
lease_set train-writer-pod 5   # the writer took the Lease back meanwhile (its own lease ran out)
jq '.metadata.resourceVersion = "20"' "$LEASE_FILE" > "$work/lease.tmp" && mv "$work/lease.tmp" "$LEASE_FILE"
t0=$(date +%s)
with_lease run l1r restore --request-id l1r --operator demo-operator
check "the restore takes the Lease again from a live writer, waits the quiet period, then writes" \
  [ "$rc" = 0 -a "$(( $(date +%s) - t0 ))" -ge 2 -a "$(teems)" = "[\"$v_base\"]" ]
check "the Lease is released after the restore: no holder" [ "$(holder)" = "" ]

lease_set train-writer-pod 5
touch "$LEASE_FILE.race"
t0=$(date +%s)
with_lease tamper l2 "$v_tamper"
check "a swap that loses to a renewal is tried again on the new version, never forced" \
  [ "$rc" = 0 -a "$(holder)" = scenario-tamper:l2 -a "$(grep -c replace "$LEASE_FILE.log")" -ge 4 -a "$(( $(date +%s) - t0 ))" -ge 2 ]
with_lease run l2r restore --request-id l2r --operator demo-operator
check "restored and released" [ "$rc" = 0 -a "$(holder)" = "" -a "$(teems)" = "[\"$v_base\"]" ]

lease_set train-writer-pod 500   # a holder whose lease ran out long ago is not live
with_lease tamper l3 "$v_tamper"
# By what the worker records, not by the clock: on a slow machine the call alone takes longer than the quiet period.
check "an expired holder is replaced without the quiet period" [ "$rc" = 0 -a "$(field l3 '.data.lease | [.replacedWasLive, .quietSeconds] | join(" ")')" = "false 0" ]
with_lease run l3r restore --request-id l3r --operator demo-operator

lease_set "" 0
w0=$(writes)
(export PATH="$work/bin:$PATH" TAMPER_LEASE=ztd-train-writer/train-writer-x LEASE_FILE=$work/missing.json; tamper l4 "$v_tamper") || true
rc=1; refused l4 502 TAMPER-LEASE-FAILED "a Lease that cannot be read: 502, nothing written, no lock"
(export TAMPER_LEASE=no-slash; tamper l5 "$v_tamper") || true
rc=1; refused l5 503 HOOK-STEP-UNAVAILABLE "a Lease name without its namespace: 503"

echo "## the publisher's client read by a command, under the Lease alone"
# The command stands for a read of a secret store: it prints the client and notes, for each read, who
# held the Lease at that moment. The publisher is wrapped to note the same for each of its calls and
# whether the client reached it. Neither note holds the secret.
cat > "$work/client.sh" <<'EOF'
set -euo pipefail
jq -cn --arg h "$(jq -r '.spec.holderIdentity // ""' "$LEASE_FILE")" '{read: "client", holder: $h}' >> "$CLIENT_LOG"
[ ! -f "$PROBE_DIR/client-denied" ] || { echo "permission denied reading $CLIENT_SECRET" >&2; exit 3; }
if [ -f "$PROBE_DIR/client-empty" ]; then echo '{"client_id": "publisher"}'; exit 0; fi
jq -cn --arg s "$CLIENT_SECRET" '{client_id: "publisher", client_secret: $s, other: "ignored"}'
EOF
cat > "$work/publisher.sh" <<'EOF'
set -euo pipefail
given=false
if [ "${OIDC_CLIENT_ID:-}" = publisher ] && [ "${OIDC_CLIENT_SECRET:-}" = "$CLIENT_SECRET" ]; then given=true; fi
jq -cn --arg a "$1" --arg h "$(jq -r '.spec.holderIdentity // ""' "$LEASE_FILE")" --argjson given "$given" \
  '{call: $a, holder: $h, clientGiven: $given}' >> "$CLIENT_LOG"
exec bash "$REAL_PUBLISHER" "$@"
EOF
cat > "$work/bin/kubectl-steal" <<'EOF'
#!/usr/bin/env bash
# kubectl for one case: right after the hook's own take, another holder has the Lease.
rc=0
"$REAL_KUBECTL" "$@" || rc=$?
case " $* " in
  *" replace "*) jq '.spec.holderIdentity = "train-writer-pod" | .metadata.resourceVersion = "999"' "$LEASE_FILE" > "$LEASE_FILE.tmp" && mv "$LEASE_FILE.tmp" "$LEASE_FILE" ;;
esac
exit "$rc"
EOF
chmod +x "$work/bin/kubectl-steal"
mkdir -p "$work/steal" && ln -sf "$work/bin/kubectl-steal" "$work/steal/kubectl"
export CLIENT_LOG=$work/client.jsonl CLIENT_SECRET=$secret REAL_PUBLISHER=$publish_dir/publish.sh REAL_KUBECTL=$work/bin/kubectl
with_client() {  # the client is in the command's hands alone: the hook's environment does not hold it
  local id=$OIDC_CLIENT_ID kept=$OIDC_CLIENT_SECRET
  unset OIDC_CLIENT_ID OIDC_CLIENT_SECRET
  TAMPER_PUBLISHER="$work/publisher.sh" TAMPER_CLIENT_CMD="bash $work/client.sh" "$@"
  export OIDC_CLIENT_ID=$id OIDC_CLIENT_SECRET=$kept
}
with_steal() { PATH="$work/steal:$PATH" TAMPER_LEASE=ztd-train-writer/train-writer-x TAMPER_LEASE_QUIET_SECONDS=0 "$@"; }
# shellcheck disable=SC2329 # invoked through check
under() {  # under <holder>: every read of the client and every publisher call noted happened under that holder, the client given
  [ -s "$CLIENT_LOG" ] && jq -es --arg h "$1" 'all(.[]; .holder == $h and (if has("clientGiven") then .clientGiven else true end))' "$CLIENT_LOG" >/dev/null
}
reads() { jq -s '[.[] | select(.read == "client")] | length' "$CLIENT_LOG"; }
calls() { jq -s '[.[] | select(has("call"))] | length' "$CLIENT_LOG"; }

lease_set train-writer-pod 5
: > "$CLIENT_LOG"
with_client with_lease tamper c1 "$v_tamper"
check "a tamper with the client behind a command: done, the tampered value alone" [ "$rc" = 0 -a "$(teems)" = "[\"$v_tamper\"]" -a "$(holder)" = scenario-tamper:c1 ]
check "the Lease is taken before the baseline is checked" \
  [ "$(steps c1)" = "lease:running lease:succeeded baseline:running baseline:succeeded accepted:succeeded publish:running publish:succeeded cache-expiry:running cache-expiry:succeeded " ]
check "the client is read twice: for the baseline's check and for the write" [ "$(reads)" = 2 -a "$(calls)" = 2 ]
check "each read and each publisher call under the scenario's Lease, the client reaching the publisher" under scenario-tamper:c1
check "the result keeps the writer the Lease was taken from" [ "$(field c1 '.data.lease | [.replaced, .replacedWasLive] | join(" ")')" = "train-writer-pod true" ]
: > "$CLIENT_LOG"
with_client with_lease run c1r restore --request-id c1r --operator demo-operator
check "the restore reads the client once and releases the Lease" [ "$rc" = 0 -a "$(teems)" = "[\"$v_base\"]" -a "$(holder)" = "" -a "$(reads)" = 1 ]
check "that read and its publisher call under the scenario's Lease" under scenario-tamper:c1

lease_set train-writer-pod 500
: > "$CLIENT_LOG"; w0=$(writes)
touch "$work/client-denied"
with_client with_lease tamper c2 "$v_tamper"
refused c2 503 HOOK-STEP-UNAVAILABLE "a command that fails: 503, nothing written, no lock"
check "the Lease taken for that tamper is released, and the publisher was not called" [ "$(holder)" = "" -a "$(calls)" = 0 ]
check "what the command wrote to standard error is in no output" bash -c '! grep -rqF "permission denied reading" "$0"/c2.out "$0"/c2.err "$0"/state' "$work"
rm -f "$work/client-denied"; touch "$work/client-empty"
with_client with_lease tamper c3 "$v_tamper"
refused c3 503 HOOK-STEP-UNAVAILABLE "a command that prints no secret: 503, nothing written, no lock"
rm -f "$work/client-empty"

printf '%s' "$v_other" > "$work/running"   # the running gateway reports another value: the baseline is not accepted
: > "$CLIENT_LOG"
with_client with_lease tamper c4 "$v_tamper"
refused c4 409 TAMPER-BASELINE-NOT-REPORTED "a baseline the verifier does not accept: 409 after the Lease was taken, nothing written, no lock"
check "the Lease taken for it is released again" [ "$(holder)" = "" ]
check "the one read of the client for it was under the scenario's Lease" under scenario-tamper:c4
printf '%s' "$v_base" > "$work/running"

with_client tamper c5 "$v_tamper"
refused c5 503 HOOK-STEP-UNAVAILABLE "the command without a Lease to read the client under: 503"
TAMPER_PUBLISHER="$work/publisher.sh" TAMPER_CLIENT_CMD="bash $work/client.sh" with_lease tamper c6 "$v_tamper"
refused c6 503 HOOK-STEP-UNAVAILABLE "the command beside a secret in the environment: 503"

lease_set "" 0
: > "$CLIENT_LOG"
with_steal with_client tamper c9 "$v_tamper"
refused c9 503 HOOK-STEP-UNAVAILABLE "a Lease another holder took right after the hook's take: 503, nothing written, no lock"
check "the client was not read, and the Lease is left with that holder" [ "$(reads)" = 0 -a "$(calls)" = 0 -a "$(holder)" = train-writer-pod ]

lease_set train-writer-pod 5
: > "$CLIENT_LOG"
with_client with_lease run c7 restore --request-id c7 --operator demo-operator
check "a restore with no record does not read the client: the Lease is the writer's" \
  [ "$rc" = 0 -a "$(reads)" = 0 -a "$(field c7 '[.data.restored, .data.leaseHolder, (.data.gateways | length)] | join(" ")')" = "false train-writer-pod 0" -a "$(holder)" = train-writer-pod ]
lease_set scenario-tamper:gone 5
with_client with_lease run c8 restore --request-id c8 --operator demo-operator
check "and it still refuses when the Lease names a scenario nobody recorded" [ "$rc" = 1 -a "$(field c8 .code)" = TAMPER-STATE-LOST -a "$(reads)" = 0 ]
lease_set "" 0

echo "## the call record holds calls of the hook, not reads of the lock"
n0=$(wc -l <"$work/state/calls.jsonl" | tr -d ' ')
run status-poll status
check "a status read answers and is not recorded" \
  [ "$rc" = 0 -a "$(wc -l <"$work/state/calls.jsonl" | tr -d ' ')" = "$n0" -a "$(jq -r 'select(.action == "status") | .action' "$work/state/calls.jsonl" | wc -l | tr -d ' ')" = 0 ]

echo "## who restored: the holder, or another operator taking the lock over"
tamper o1 "$v_tamper"
run o1r restore --request-id o1r --operator demo-operator --subject u-1
check "the holder's own restore is not a takeover" [ "$rc" = 0 -a "$(field o1r .data.takenOver)" = false ]
tamper o2 "$v_tamper"
run o2r restore --request-id o2r --operator other-operator --subject u-2
check "another operator's restore is recorded as a takeover, with both names" \
  [ "$rc" = 0 -a "$(jq -c '[.holder.preferredUsername, .restore.restoredBy, .restore.takenOver]' "$work/state/runs/o2.json")" = '["demo-operator","other-operator",true]' ]

echo "## a list that cannot be read after the write is reported as not read, not as an old entry"
# The public list through a relay that can be switched off: the worker reads it there, the publisher writes directly.
relay_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
python3 - "$relay_port" "$TSPA_URL/tspa/v1/$fw/trust-list" "$work/list-down" 2>/dev/null <<'EOF' &
import http.server, os, sys, urllib.request
port, upstream, down = int(sys.argv[1]), sys.argv[2], sys.argv[3]
class Relay(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if os.path.exists(down):
            self.send_response(503); self.end_headers(); return
        body = urllib.request.urlopen(upstream).read()
        self.send_response(200); self.send_header("content-type", "application/json"); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", port), Relay).serve_forever()
EOF
relay=$!
for _ in $(seq 50); do curl -sf --max-time 1 -o /dev/null "http://127.0.0.1:$relay_port/" && break; sleep 0.1; done
(export TAMPER_TTL_SECONDS=3 TAMPER_LIST_URL="http://127.0.0.1:$relay_port/"; tamper u1 "$v_tamper") &
slow=$!
for _ in $(seq 50); do [ "$(jq -r '.status // empty' "$work/state/state.json" 2>/dev/null)" = tampered ] && break; sleep 0.1; done
touch "$work/list-down"   # the list stops answering during the cache window
wait "$slow" || true
check "the tamper is not proven, the read-back is null and the answer says the list could not be read" \
  [ "$(field u1 .code)" = TAMPER-NOT-PROVEN -a "$(field u1 .data.readBack)" = null -a "$(jq -r .readBack "$work/state/state.json")" = null ]
check "it does not say the list holds something else" grep -q "the public trust list could not be read back" <<<"$(field u1 .detail)"
rm "$work/list-down"; kill "$relay" 2>/dev/null; wait "$relay" 2>/dev/null || true
run u1r restore --request-id u1r --operator demo-operator
check "the restore puts the baseline back" [ "$rc" = 0 -a "$(teems)" = "[\"$v_base\"]" ]

echo "## a record that was lost: the state directory did not outlive a restart"
tamper lost1 "$v_tamper"
rm -f "$work/state/state.json" "$work/state/baseline-record.json" "$work/state/tampered-record.json"
w0=$(writes)
run lost1r restore --request-id lost1r --operator demo-operator
check "a restore with no record, over an entry a tamper left: 409 TAMPER-STATE-LOST, nothing written" \
  [ "$rc" = 1 -a "$(field lost1r .status)" = 409 -a "$(field lost1r .code)" = TAMPER-STATE-LOST -a "$(writes)" = "$w0" -a "$(teems)" = "[\"$v_tamper\"]" ]
check "the answer shows the record's value beside the published one" \
  [ "$(field lost1r '.data.gateways["gateway-b"] | [.record, .published[0], .tamperedShape] | join(" ")')" = "$v_base $v_tamper true" ]
tamper lost1t "$(hex another)"
check "and a tamper is refused there too: the published value is not the record's" [ "$rc" = 1 -a "$(field lost1t .code)" = TAMPER-BASELINE-MISMATCH ]
publish prune "$work/baseline.json"   # the recovery the answer names: the record, through the publisher
run lost1ok restore --request-id lost1ok --operator demo-operator
check "once the record is published again, a restore with no record is ok and says what it read" \
  [ "$rc" = 0 -a "$(field lost1ok '[.data.restored, .data.reason, .data.gateways["gateway-b"].published[0]] | join("|")')" = "false|no tamper is recorded|$v_base" ]
lease_set scenario-tamper:gone 5
w0=$(writes)
with_lease run lost2 restore --request-id lost2 --operator demo-operator
check "a Lease that still names a scenario nobody recorded: 409 TAMPER-STATE-LOST, the Lease left as it is" \
  [ "$rc" = 1 -a "$(field lost2 .code)" = TAMPER-STATE-LOST -a "$(field lost2 .data.leaseHolder)" = scenario-tamper:gone -a "$(holder)" = scenario-tamper:gone -a "$(writes)" = "$w0" ]
lease_set train-writer-pod 5
with_lease run lost3 restore --request-id lost3 --operator demo-operator
check "the writer's own Lease and the record published: nothing to restore" [ "$rc" = 0 -a "$(field lost3 .data.leaseHolder)" = train-writer-pod -a "$(holder)" = train-writer-pod ]
two=$work/two.json; record "$two" two
publish publish "$two"   # a rollout: two values, the record's among them
run lost4 restore --request-id lost4 --operator demo-operator
check "a rollout in progress is not what a tamper leaves: ok" [ "$rc" = 0 -a "$(field lost4 '.data.gateways["gateway-b"].tamperedShape')" = false ]
publish prune "$work/baseline.json"

echo "## a recorded process number that now belongs to another process"
if [ -r "/proc/$$/cmdline" ] || ps -o command= -p "$$" >/dev/null 2>&1; then
  tamper p1 "$v_tamper"
  # This test's own shell is alive and is not a worker of the hook: after a restart any process may hold the number.
  jq --argjson pid "$$" '.status = "tampered" | .pid = $pid' "$work/state/state.json" > "$work/state.tmp" && mv "$work/state.tmp" "$work/state/state.json"
  run p1r restore --request-id p1r --operator demo-operator
  check "a live process that is not the hook's worker does not block the restore" [ "$rc" = 0 -a "$(teems)" = "[\"$v_base\"]" ]
else
  echo "SKIP  needs /proc or a ps that names one process: the recorded process number is compared with the process's command line"
fi

echo "## the entry since republished for a later deployment, and the hook's record naming an earlier publication"
p_hook=11111111-1111-4111-8111-111111111111 p_later=22222222-2222-4222-8222-222222222222
cp "$work/baseline.json" "$work/unnamed.json"
jq --arg p "$p_hook" '.publication = $p' "$work/unnamed.json" > "$work/baseline.json"
jq --arg p "$p_later" '.publication = $p' "$work/unnamed.json" > "$work/later.json"
publish publish "$work/later.json"
later_as=$(jq -r '"\(.publication);image-digest=\(.image | sub("^[^@]*@"; ""));TEEM-sha256=\(.measurement.value)"' "$work/later.json")
check "the case: the list names the later publication, of the gateway's version" [ "$(ids) $(teems)" = "[\"$later_as\"] [\"$v_base\"]" ]
run ids0 restore --request-id ids0 --operator demo-operator
check "a restore with no record finds the gateway's measurement and no tamper" [ "$rc" = 0 -a "$(field ids0 .data.reason)" = "no tamper is recorded" ]
tamper ids1 "$v_tamper"
check "the tamper is accepted: the hook is no deployment, and the publication is not its to ask for" [ "$rc" = 0 -a "$(teems)" = "[\"$v_tamper\"]" ]
check "and leaves the entry's publication as it is" [ "$(ids)" = "[\"$later_as\"]" ]
run ids1r restore --request-id ids1r --operator demo-operator
check "the restore puts the measurement back, under the same publication" [ "$rc" = 0 -a "$(teems) $(ids)" = "[\"$v_base\"] [\"$later_as\"]" ]
mv "$work/unnamed.json" "$work/baseline.json"

echo "## nothing secret in any output"
if grep -rqF -e "$secret" -e enrolltf-token "$work"/*.out "$work"/*.err "$work/state" 2>/dev/null; then fail "a secret or token reached an output"; else pass "no secret and no token in stdout, stderr or the state directory"; fi

echo
if [ "$fails" = 0 ]; then echo "all checks passed"; else echo "$fails check(s) failed"; fi
exit "$fails"
