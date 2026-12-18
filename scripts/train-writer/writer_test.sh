#!/usr/bin/env bash
# The writer loop (writer.py) against our patched TSPA on kind, with its checkpoint as a real
# ConfigMap of that cluster (reached through kubectl proxy) and GitHub played by fake_github.py over
# two local repositories: the mirror, where each IF-06 change is the edit edit.py makes, merged; and
# upstream, where each is promoted with the change metadata in its pull request. The writer runs on
# the host, one pass per `writer.py once`.
#
#   scripts/train-writer/writer_test.sh            TSPA_IMAGE=ztd-tspa:patched by default (kind/tspa-up.sh)
#
# Checks: bootstrap refused without the list and on drift, accepted once the list follows the file;
# add, update, suspend and remove, and the revert of each, each read back from the TSPA with its
# receipt as a check run on the mirror commit carrying every receipt field; an add then a remove in one
# pass give two receipts; a delivery that fails stays in the checkpoint's outbox and is delivered by
# the next start; a commit without the change metadata gets an unmapped receipt and no check run; a
# refused commit blocks the framework with a failure receipt naming the step, a commit not touching the
# file leaves it blocked, the next commit of the file unblocks it; an entry without the marker is never
# touched; re-signing (D4) not before it is due, then the VC's expiry moving later with every entry as
# before, an empty list included; measurement records (D17, D18 revised): a current record published,
# a rollout (previous + current) giving exactly both values, the previous deleted pruning to the
# current, both deleted removing the entry, a previous without a current refused and blocking, a record
# whose zone is not its path's refused, another framework's record ignored; a bootstrap refused while an
# entry does not follow its records (D19);
# transport failures of the TSPA (503 from a proxy in front of it) and of
# GitHub retried inside the pass (D13), and, outlasting the retries, the commit left pending, not
# blocked, and applied by the next pass; a checkpoint more than 200 first-parent commits back fails
# loudly, exit 3 (D15); no secret in any output. Needs kind, kubectl, docker, curl, jq, git, python3, OpenSSL 3.
# pass and fail always succeed, so `check && pass || fail` is an if-then-else here.
# shellcheck disable=SC2015
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
# shellcheck source=scripts/train-writer/kind/cluster.sh
. "$here/kind/cluster.sh"
# shellcheck source=scripts/train-writer/kind/tspa-up.sh
. "$here/kind/tspa-up.sh"
fw=facis-ztd.local
path=deployment/train/trust-lists/$fw.json

umask 077
work="$(mktemp -d)"
pids=()
cleanup() {
  [ -n "${verdict:-}" ] || { echo "stopped before the verdict; the writer's last errors:" >&2; tail -20 "$work/writer.err" >&2 2>/dev/null || true; }
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$work"; cluster_down
}
trap cleanup EXIT
failures=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; failures=$((failures + 1)); }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }

cluster_up
tspa_up
tspa_port=$(free_port) kc_port=$(free_port) k8s_port=$(free_port) gh_port=$(free_port)
kubectl -n tspa port-forward svc/tspa "$tspa_port:16003" >/dev/null 2>&1 & pids+=($!)
kubectl -n tspa port-forward svc/keycloak "$kc_port:8080" >/dev/null 2>&1 & pids+=($!)
kubectl proxy --port "$k8s_port" >/dev/null 2>&1 & pids+=($!)
export TSPA_URL="http://127.0.0.1:$tspa_port/tspa-service"
export OIDC_TOKEN_URL="http://127.0.0.1:$kc_port/realms/gxfs-dev-test/protocol/openid-connect/token"
export OIDC_CLIENT_ID=xfsctest
OIDC_CLIENT_SECRET=$(tspa_client_secret); export OIDC_CLIENT_SECRET
api="$TSPA_URL/tspa/v1"
for _ in $(seq 1 60); do curl -fs -o /dev/null "$TSPA_URL/api/docs" && curl -fs -o /dev/null "http://127.0.0.1:$kc_port/realms/gxfs-dev-test" && break; sleep 1; done

# The checkpoint and the Lease, as the chart creates them: the ConfigMap without data, the Lease
# without a holder.
kubectl create namespace ztd-train-writer --dry-run=client -o yaml | kubectl apply -f - >/dev/null
checkpoint_for() {
  kubectl -n ztd-train-writer delete configmap "train-writer-$1" --ignore-not-found >/dev/null
  kubectl -n ztd-train-writer create configmap "train-writer-$1" >/dev/null
  kubectl -n ztd-train-writer delete lease "train-writer-$1" --ignore-not-found >/dev/null
  printf 'apiVersion: coordination.k8s.io/v1\nkind: Lease\nmetadata: {name: train-writer-%s}\nspec: {}\n' "$1" | kubectl -n ztd-train-writer apply -f - >/dev/null
}
checkpoint_for "$fw"
state() { kubectl -n ztd-train-writer get configmap "train-writer-$fw" -o jsonpath='{.data.state\.json}'; }

# The two repositories, both starting from this repository's file.
for r in upstream mirror; do
  git init -q -b main "$work/$r"
  git -C "$work/$r" config user.email writer-test@example.invalid
  git -C "$work/$r" config user.name writer-test
  mkdir -p "$work/$r/deployment/train/trust-lists"
  cp "$root/$path" "$work/$r/$path"
  git -C "$work/$r" add -A && git -C "$work/$r" commit -q -m initial
done
echo '{}' > "$work/pulls.json"
mkdir -p "$work/gh"
mv "$work/pulls.json" "$work/gh/pulls.json"
openssl genrsa -out "$work/app.pem" 2048 2>/dev/null
python3 "$here/fake_github.py" --port "$gh_port" --state "$work/gh" --app-key "$work/app.pem" \
  up/demonstrator="$work/upstream" atlas/mirror="$work/mirror" 2>"$work/gh.err" & pids+=($!)
for _ in $(seq 1 30); do curl -fs -o /dev/null "http://127.0.0.1:$gh_port/repos/up/demonstrator/commits/main" && break; sleep 0.3; done
# The writer reaches the TSPA through a proxy that answers 503 while $work/tspa-fail holds a count > 0,
# answers a DELETE 200 with an empty body (without forwarding it) while $work/empty-deletes does, and
# delays every GET by the seconds $work/tspa-delay holds, and answers a PUT or PATCH 403 while
# $work/forbid-writes holds a count > 0.
proxy_port=$(free_port)
echo 0 > "$work/tspa-fail"; echo 0 > "$work/empty-deletes"; echo 0 > "$work/tspa-delay"; echo 0 > "$work/forbid-writes"
cat > "$work/proxy.py" <<'PY'
import os, sys, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, upstream, counter = int(sys.argv[1]), sys.argv[2], sys.argv[3]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def any(self):
        n = int(open(counter).read())
        if n > 0:
            open(counter, "w").write(str(n - 1))
            self.send_response(503); self.send_header("Content-Length", "0"); self.end_headers(); return
        knob = lambda name: os.path.join(os.path.dirname(counter), name)
        e = int(open(knob("empty-deletes")).read())
        if self.command == "DELETE" and e > 0:
            open(knob("empty-deletes"), "w").write(str(e - 1))
            self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers(); return
        if self.command == "GET":
            time.sleep(float(open(knob("tspa-delay")).read()))
        f = int(open(knob("forbid-writes")).read())
        if self.command in ("PUT", "PATCH") and f > 0:
            open(knob("forbid-writes"), "w").write(str(f - 1))
            body = b'{"message": "Forbidden"}'
            self.send_response(403); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body); return
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)) or None
        hdrs = {k: v for k, v in self.headers.items() if k.lower() in ("authorization", "content-type", "accept")}
        try:
            with urllib.request.urlopen(urllib.request.Request(upstream + self.path, body, hdrs, method=self.command), timeout=60) as r:
                code, data = r.status, r.read()
        except urllib.error.HTTPError as e:
            code, data = e.code, e.read()
        self.send_response(code); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    do_GET = do_PUT = do_PATCH = do_DELETE = do_POST = any
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
PY
python3 "$work/proxy.py" "$proxy_port" "http://127.0.0.1:$tspa_port" "$work/tspa-fail" & pids+=($!)

writer() {  # one pass; its output appended to $work/writer.log, its status returned
  local rc=0
  TSPA_URL="http://127.0.0.1:$proxy_port/tspa-service" TRAIN_WRITER_RETRY_BASE=0.2 \
  TRAIN_FRAMEWORK=${wfw:-$fw} UPSTREAM_REPO=up/demonstrator MIRROR_REPO=atlas/mirror GITHUB_API="http://127.0.0.1:$gh_port" \
    KUBERNETES_API="http://127.0.0.1:$k8s_port" TRAIN_WRITER_NAMESPACE=ztd-train-writer TRAIN_WRITER_STATE_DIR="$work/state" \
    RECEIPT_APP_ID=placeholder-app-id RECEIPT_APP_KEY_FILE="$work/app.pem" \
    python3 "$here/writer.py" once > "$work/pass.out" 2>>"$work/writer.err" || rc=$?
  cat "$work/pass.out" >> "$work/writer.log"
  return $rc
}
token() {
  curl -s -d grant_type=client_credentials -d client_id=xfsctest --data-urlencode "client_secret@-" "$OIDC_TOKEN_URL" \
    < <(printf %s "$OIDC_CLIENT_SECRET") | jq -r .access_token
}
list() { curl -fs "$api/$fw/trust-list" > "$work/list.json"; }
entry() {  # entry UUID: the entry as the TSPA serves it, or nothing
  list; jq -c --arg u "$1" '[.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [] | .[] | select(.UUID == $u)][0] // empty' "$work/list.json"
}
uuid_of() { python3 -c "import sys; sys.path.insert(0, '$root/scripts/train-trust-list'); from desired_state import entry_uuid; print(entry_uuid('$fw', sys.argv[1]))" "$1"; }
pr_n=0
add_pull() {  # add_pull REPO SHA BODY
  pr_n=$((pr_n + 1))
  python3 - "$work/gh/pulls.json" "$1" "$pr_n" "$2" "$3" <<'PY'
import json, sys
f, repo, n, sha, body = sys.argv[1:]
d = json.load(open(f)); d.setdefault(repo, []).append({"number": int(n), "merged": True, "merge_commit_sha": sha, "body": body})
json.dump(d, open(f, "w"))
PY
}
# change OP ISSUER-JSON CHANGE-ID: the mirror's merged PR (edit.py), then its promotion upstream.
# revert CHANGE-ID: the mirror's last change reverted, then promoted. Both set mirror_sha and up_sha.
promote() {  # promote CHANGE-ID OPERATION ISSUER-ID
  cp "$work/mirror/$path" "$work/upstream/$path"
  git -C "$work/upstream" commit -q -am "Promote $1"
  up_sha=$(git -C "$work/upstream" rev-parse HEAD)
  add_pull up/demonstrator "$up_sha" "$(printf 'Promotes a change.\n\nchange_id: %s\noperation: %s\nissuer_id: %s\nmirror_pr: %s\nmirror_commit: %s\n' "$1" "$2" "$3" "$mirror_pr" "$mirror_sha")"
}
change() {
  jq -n --arg fw "$fw" --arg op "$1" --argjson issuer "$2" --arg id "$3" \
    '{change_id: $id, kind: "issuer", target: $fw, payload: {operation: $op, issuer: $issuer}}' > "$work/change.json"
  python3 "$root/scripts/train-trust-list/edit.py" apply --change "$work/change.json" --dir "$work/mirror/deployment/train/trust-lists" >/dev/null
  git -C "$work/mirror" commit -q -am "IF-06 $3"
  mirror_sha=$(git -C "$work/mirror" rev-parse HEAD)
  add_pull atlas/mirror "$mirror_sha" "$(printf 'change_id: %s\nrequested_by: test-operator\n' "$3")"; mirror_pr=$pr_n
  promote "$3" "$1" "$(jq -r .id <<<"$2")"
}
revert() {  # revert CHANGE-ID ISSUER-ID
  git -C "$work/mirror" revert --no-edit HEAD >/dev/null
  mirror_sha=$(git -C "$work/mirror" rev-parse HEAD)
  add_pull atlas/mirror "$mirror_sha" "$(printf 'change_id: %s\nrequested_by: test-operator\n' "$1")"; mirror_pr=$pr_n
  promote "$1" revert "$2"
}
runs() { [ -f "$work/gh/check-runs.jsonl" ] && wc -l < "$work/gh/check-runs.jsonl" | tr -d ' ' || echo 0; }
# receipt_ok CHANGE-ID CONCLUSION STEP-REGEX: the last check run is that change's, on the mirror commit,
# with every receipt field present (vc_hash and list_sha256 non-null on success).
receipt_ok() {
  tail -1 "$work/gh/check-runs.jsonl" | jq -e --arg c "$1" --arg m "$mirror_sha" --arg u "$up_sha" --arg k "$2" --arg s "$3" '
    (.output.text | ltrimstr("```json\n") | rtrimstr("\n```") | fromjson) as $r
    | .repo == "atlas/mirror" and .head_sha == $m and .conclusion == $k and .external_id == $u
    and ($r | has("change_id", "operation", "framework", "issuer_id", "uuid", "outcome", "step", "commit",
                  "mirror_commit", "list_sha256", "vc_hash", "observed_at"))
    and $r.change_id == $c and $r.commit == $u and $r.mirror_commit == $m and ($r.step | test($s))
    and ($k == "failure" or ($r.list_sha256 != null and $r.vc_hash != null and $r.uuid != null))' >/dev/null
}

last_receipt() { grep '^RECEIPT_JSON=' "$work/pass.out" | tail -1 | sed 's/^RECEIPT_JSON=//'; }

echo "== bootstrap"
tok=$(token)
curl -s -o /dev/null -X DELETE -H "Authorization: Bearer $tok" "$api/$fw/trust-list" || true
writer && fail "bootstrap accepted without a trust list" || { [ -z "$(state)" ] && pass "bootstrap refused without the trust list; no checkpoint written" || fail "a checkpoint was written"; }
code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' \
  --data-binary @"$root/scripts/verify-tspa-api/payloads/trustlist-init.json" "$api/init/json/$fw/trust-list")
[ "$code" = 201 ] && pass "trust list created by the operator (201)" || fail "trust list creation answered $code"
writer && fail "bootstrap accepted on drift" || { [ -z "$(state)" ] && pass "bootstrap refused while the list does not follow the file" || fail "a checkpoint was written on drift"; }
# The operator's first apply, then an entry the file does not own (the publisher's), as on a zone.
"$root/scripts/train-trust-list/reconcile.sh" apply --file "$work/upstream/$path" --out "$work/operator" >/dev/null 2>&1 \
  && pass "operator's first apply" || fail "operator's first apply"
code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $(token)" -H 'Content-Type: application/json' \
  --data-binary @"$root/scripts/verify-tspa-api/payloads/tsp-v1.json" "$api/$fw/trust-list/tsp")
[ "$code" = 201 ] && pass "an entry without the marker added (201)" || fail "unmarked entry answered $code"
foreign_uuid=$(jq -r .TrustServiceProvider.UUID "$root/scripts/verify-tspa-api/payloads/tsp-v1.json")
foreign=$(entry "$foreign_uuid")
writer && [ "$(state | jq -r .commit)" = "$(git -C "$work/upstream" rev-parse HEAD)" ] \
  && pass "bootstrapped at the upstream head" || fail "bootstrap: $(state)"

c_id=issuer-c; c_uuid=$(uuid_of $c_id); a_uuid=$(uuid_of issuer-a); b_uuid=$(uuid_of issuer-b)
issuer_c='{"id": "issuer-c", "name": "Participant credential issuer C", "serviceTypeIdentifier": "did:web:issuer-c.facis-ztd.local", "credentialTypes": ["ParticipantCredential"], "zone": "a"}'

echo "== the four operations and their reverts"
change add "$issuer_c" chg-add; writer
[ -n "$(entry "$c_uuid")" ] && receipt_ok chg-add success applied && pass "add: entry $c_uuid read back; receipt on the mirror commit" || fail "add"
revert chg-add-revert $c_id; writer
[ -z "$(entry "$c_uuid")" ] && receipt_ok chg-add-revert success applied && pass "revert of add: entry gone; receipt" || fail "revert of add"

a_before=$(entry "$a_uuid" | jq -r .TSPName)
change update "$(jq -c '.issuers[0] | .name = "Renamed issuer of zone a"' "$work/mirror/$path")" chg-update; writer
[ "$(entry "$a_uuid" | jq -r .TSPName)" = "Renamed issuer of zone a" ] && receipt_ok chg-update success applied \
  && pass "update: issuer-a renamed in the list; receipt" || fail "update"
revert chg-update-revert issuer-a; writer
[ "$(entry "$a_uuid" | jq -r .TSPName)" = "$a_before" ] && receipt_ok chg-update-revert success applied && pass "revert of update: name back" || fail "revert of update"

change suspend '{"id": "issuer-b"}' chg-suspend; writer
[ "$(entry "$b_uuid" | jq -r '.TSPServices.TSPService[0].ServiceCurrentStatus')" = suspended ] && receipt_ok chg-suspend success applied \
  && pass "suspend: issuer-b's entry kept, marked suspended; receipt" || fail "suspend"
revert chg-suspend-revert issuer-b; writer
[ "$(entry "$b_uuid" | jq -r '.TSPServices.TSPService[0].ServiceCurrentStatus')" = active ] && receipt_ok chg-suspend-revert success applied \
  && pass "revert of suspend: active again" || fail "revert of suspend"

change remove '{"id": "issuer-a"}' chg-remove; writer
[ -z "$(entry "$a_uuid")" ] && receipt_ok chg-remove success applied && pass "remove: issuer-a gone; receipt" || fail "remove"
revert chg-remove-revert issuer-a; writer
[ -n "$(entry "$a_uuid")" ] && receipt_ok chg-remove-revert success applied && pass "revert of remove: issuer-a back" || fail "revert of remove"

echo "== add then remove, one pass"
before=$(runs)
change add "$issuer_c" chg-add2; change remove '{"id": "issuer-c"}' chg-remove2; writer
[ "$(grep -c '^RECEIPT_JSON=' "$work/pass.out")" = 2 ] && [ "$(runs)" = $((before + 2)) ] && [ -z "$(entry "$c_uuid")" ] \
  && [ "$(tail -2 "$work/gh/check-runs.jsonl" | head -1 | jq -r '.output.text | ltrimstr("```json\n") | rtrimstr("\n```") | fromjson | .change_id')" = chg-add2 ] \
  && receipt_ok chg-remove2 success applied && pass "two receipts, in order; the entry absent at the end" || fail "add then remove: $(grep -c '^RECEIPT_JSON=' "$work/pass.out") receipts"

echo "== a delivery that fails, then a restart"
before=$(runs)
echo 1 > "$work/gh/fail-check-runs"   # a POST is never asked again inside a pass
change add "$issuer_c" chg-crash; writer
[ "$(runs)" = "$before" ] && [ "$(state | jq '.outbox | length')" = 1 ] && [ -n "$(entry "$c_uuid")" ] \
  && pass "applied, delivery refused: the receipt waits in the checkpoint's outbox" || fail "outbox after a failed delivery: $(state | jq -c .outbox)"
writer
[ "$(runs)" = $((before + 1)) ] && [ "$(state | jq '.outbox | length')" = 0 ] && receipt_ok chg-crash success 'applied|converged' \
  && pass "the next start delivers it and empties the outbox" || fail "redelivery"

echo "== a check run created but its answer lost (P2-2)"
echo 1 > "$work/gh/lose-check-runs"
change remove '{"id": "issuer-c"}' chg-lost; writer
n_lost() { jq -s --arg c "$up_sha" '[.[] | select(.external_id == $c)] | length' "$work/gh/check-runs.jsonl"; }
first=$(n_lost); writer
[ "$first" = 1 ] && [ "$(n_lost)" = 1 ] && [ "$(state | jq '.outbox | length')" = 0 ] \
  && pass "the lost answer is not retried: one check run, found by its external_id on the next pass, outbox empty" || fail "check runs for $up_sha: $first then $(n_lost); outbox $(state | jq -c .outbox)"
change add "$issuer_c" chg-lost-back; writer
# The same, with a hundred other check runs of that name already on the mirror commit: the lost one
# is on the second page (round 3, item 3).
echo 1 > "$work/gh/lose-check-runs"
change remove '{"id": "issuer-c"}' chg-paged
for i in $(seq 1 100); do
  jq -cn --arg s "$mirror_sha" --arg n "train-writer / $fw" --argjson i "$i" '{repo: "atlas/mirror", id: $i, name: $n, head_sha: $s, external_id: "other-\($i)"}'
done >> "$work/gh/check-runs.jsonl"
writer; writer
[ "$(n_lost)" = 1 ] && [ "$(state | jq '.outbox | length')" = 0 ] \
  && pass "found on the second page of a hundred others: still one check run" || fail "paged lookup: $(n_lost) check runs for $up_sha"
change add "$issuer_c" chg-paged-back; writer

echo "== the outbox full: new work waits until it drains (round 3, item 5)"
echo 1 > "$work/gh/fail-check-runs"
change remove '{"id": "issuer-c"}' chg-full-1; first_up=$up_sha
change add "$issuer_c" chg-full-2
TRAIN_WRITER_OUTBOX_LIMIT=1 writer
[ -z "$(entry "$c_uuid")" ] && [ "$(state | jq -r .commit)" = "$first_up" ] && [ "$(state | jq '.outbox | length')" = 1 ] \
  && grep -q '"event":"checkpoint-full"' "$work/pass.out" \
  && pass "one receipt undelivered at a limit of one: the second change waits, refused loudly" || fail "outbox full: commit $(state | jq -r .commit), outbox $(state | jq '.outbox | length')"
TRAIN_WRITER_OUTBOX_LIMIT=1 writer
[ -n "$(entry "$c_uuid")" ] && receipt_ok chg-full-2 success applied && [ "$(state | jq '.outbox | length')" = 0 ] \
  && pass "delivered first, then the waiting change applied and delivered" || fail "after the drain: $(state | jq -c '{commit, outbox: (.outbox | length)}')"

echo "== another writer holds the lease (P1-5)"
lease_set() {  # lease_set HOLDER SECONDS-AGO: the Lease held by HOLDER, renewed that long ago, for 120 s
  kubectl -n ztd-train-writer patch lease "train-writer-$fw" --type merge -p "$(jq -cn --arg h "$1" \
    --arg t "$(python3 -c 'import sys, datetime; print((datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=int(sys.argv[1]))).strftime("%Y-%m-%dT%H:%M:%S.%fZ"))' "$2")" \
    '{spec: {holderIdentity: $h, renewTime: $t, leaseDurationSeconds: 120}}')" >/dev/null
}
cp_before=$(state | jq -r .commit)
lease_set another-writer 0
change remove '{"id": "issuer-c"}' chg-fenced; writer
[ -n "$(entry "$c_uuid")" ] && [ "$(state | jq -r .commit)" = "$cp_before" ] && grep -q '"event":"not-leader"' "$work/pass.out" && ! grep -q '^RECEIPT_JSON=' "$work/pass.out" \
  && pass "a live lease of another writer: nothing written, neither the list nor the checkpoint" || fail "fenced: $(cat "$work/pass.out" | tail -3)"
lease_set another-writer 119; writer   # one second before its expiry on this clock
[ -n "$(entry "$c_uuid")" ] && grep -q '"event":"not-leader"' "$work/pass.out" \
  && pass "renewed 119 s ago, a 120 s lease: still another writer's" || fail "taken one second early: $(tail -3 "$work/pass.out")"
lease_set another-writer 121; writer
[ -z "$(entry "$c_uuid")" ] && receipt_ok chg-fenced success applied \
  && [ "$(kubectl -n ztd-train-writer get lease "train-writer-$fw" -o jsonpath='{.spec.holderIdentity}')" != another-writer ] \
  && pass "renewed 121 s ago: expired, taken over, the change applied" || fail "take-over: $(tail -3 "$work/pass.out")"
grep '"event":"lease"' "$work/pass.out" | head -1 | python3 -c 'import json, sys, datetime
e = json.loads(sys.stdin.read())
p = lambda s: datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ")
sys.exit(0 if (p(e["writeDeadline"]) - p(e["renewTime"])).total_seconds() == 120 - 30 - 15 - 5 else 1)' \
  && pass "the write deadline is renewal + lease (120) - skew margin (30) - request timeout (15) - pause margin (5) = 70 s" || fail "write deadline: $(grep '"event":"lease"' "$work/pass.out")"
change add "$issuer_c" chg-fenced-back; writer

echo "== a TSPA write past the write deadline (round 3, item 2a)"
# A 52 s lease with the 30 s skew margin, 15 s timeout and 5 s pause margin leaves a 2 s window; the
# list's read takes 3 s.
cp_before=$(state | jq -r .commit)
echo 3 > "$work/tspa-delay"
change remove '{"id": "issuer-c"}' chg-late
TRAIN_WRITER_LEASE_SECONDS=52 writer
echo 0 > "$work/tspa-delay"
[ -n "$(entry "$c_uuid")" ] && [ "$(state | jq -r .commit)" = "$cp_before" ] && grep -q '"reason":"the write deadline passed inside reconcile.sh"' "$work/pass.out" \
  && pass "reconcile.sh refused to start the write past the deadline: nothing written, the pass aborted" || fail "late write: $(grep -E 'not-leader|RECEIPT' "$work/pass.out" | head -3)"
TRAIN_WRITER_LEASE_SECONDS=120 writer
[ -z "$(entry "$c_uuid")" ] && receipt_ok chg-late success applied || fail "the late change not applied afterwards"
change add "$issuer_c" chg-late-back; writer

echo "== a pass that lost the lease never takes it back with the state it loaded (round 3, item 2b)"
# Writer A applies C1, then pauses (its pull-request lookups take 6 s); meanwhile writer B, which took
# the lease, applies up to C3 and saves its checkpoint, and its lease expires. A must not go on to C2.
change remove '{"id": "issuer-c"}' chg-s1; s1=$up_sha
change add "$issuer_c" chg-s2
change remove '{"id": "issuer-c"}' chg-s3; s3=$up_sha
cp "$work/upstream/$path" "$work/c3.json"
echo 6 > "$work/gh/delay-pulls"
lease_set this-host-before 600   # the lease this test's earlier passes held, expired, so A can take it
TRAIN_WRITER_HOLDER=writer-a writer & a_pid=$!
for _ in $(seq 1 200); do [ "$(state | jq -r .commit)" = "$s1" ] && break; sleep 0.2; done
lease_set writer-b 600
"$root/scripts/train-trust-list/reconcile.sh" apply --file "$work/c3.json" --out "$work/writer-b" >/dev/null 2>&1 || fail "writer B's apply"
state | jq -c --arg c "$s3" '.commit = $c' > "$work/b-state.json"
kubectl -n ztd-train-writer patch configmap "train-writer-$fw" --type merge -p "$(jq -cn --rawfile s "$work/b-state.json" '{data: {"state.json": ($s | rtrimstr("\n"))}}')" >/dev/null
wait "$a_pid" || true
echo 0 > "$work/gh/delay-pulls"
[ -z "$(entry "$c_uuid")" ] && [ "$(state | jq -r .commit)" = "$s3" ] && grep -q 'the lease changed since this pass renewed it' "$work/pass.out" \
  && pass "A aborted: C2 not re-applied over B's C3, B's checkpoint kept" || fail "stale state: entry $(entry "$c_uuid" | head -c 60), commit $(state | jq -r .commit), $(grep -E 'not-leader|RECEIPT' "$work/pass.out" | cut -c1-120)"
lease_set after-the-stale-pass 600   # whatever A did, the lease is free again for the next passes
change add "$issuer_c" chg-stale-back; writer

echo "== change metadata longer than allowed (final round 2, item 2)"
before=$(runs)
jq '.issuers[0].name = "Promoted with an oversized change id"' "$work/upstream/$path" > "$work/edit.json" && cp "$work/edit.json" "$work/upstream/$path"
git -C "$work/upstream" commit -q -am "Promotion with an oversized change id"; up_sha=$(git -C "$work/upstream" rev-parse HEAD)
add_pull up/demonstrator "$up_sha" "$(printf 'change_id: %s\noperation: update\nissuer_id: issuer-a\nmirror_pr: %s\nmirror_commit: %s\n' "$(printf 'c%.0s' $(seq 1 300))" "$mirror_pr" "$mirror_sha")"
writer
last_receipt | jq -e '.mapped == false and (.unmapped_reason | test("change_id not as the change metadata allows"))' >/dev/null && [ "$(runs)" = "$before" ] && [ "$(state | jq '.outbox | length')" = 0 ] \
  && pass "a 300-byte change_id refused at its source: unmapped, nothing queued" || fail "oversized change_id: $(last_receipt | jq -c '{mapped, unmapped_reason}')"
git -C "$work/upstream" revert --no-edit HEAD >/dev/null; writer

echo "== a commit without change metadata"
before=$(runs)
jq '.issuers[0].name = "Edited without a promotion"' "$work/upstream/$path" > "$work/edit.json" && cp "$work/edit.json" "$work/upstream/$path"
git -C "$work/upstream" commit -q -am "Direct edit"; writer
grep '^RECEIPT_JSON=' "$work/pass.out" | sed 's/^RECEIPT_JSON=//' | jq -e '.mapped == false and .outcome == "success" and (.unmapped_reason | test("no pull request"))' >/dev/null \
  && [ "$(runs)" = "$before" ] && pass "unmapped receipt recorded, no check run" || fail "unmapped: $(cat "$work/pass.out")"
git -C "$work/upstream" revert --no-edit HEAD >/dev/null; writer

echo "== transport failures (D13)"
echo 2 > "$work/tspa-fail"
change remove '{"id": "issuer-c"}' chg-retry; writer
[ -z "$(entry "$c_uuid")" ] && receipt_ok chg-retry success applied && [ "$(grep -c '"event":"retry"' "$work/pass.out")" = 2 ] \
  && pass "two 503s from the TSPA asked again inside the pass, then applied; receipt" || fail "TSPA retry: $(grep -E 'retry|pending' "$work/pass.out")"
cp_before=$(state | jq -r .commit); before=$(runs)
echo 100 > "$work/tspa-fail"
change add "$issuer_c" chg-pending; writer
! grep -q '^RECEIPT_JSON=' "$work/pass.out" && grep -q '"event":"pending"' "$work/pass.out" && [ "$(grep -c '"event":"retry"' "$work/pass.out")" = 4 ] \
  && [ "$(state | jq -r .commit)" = "$cp_before" ] && [ "$(state | jq -r .blocked)" = null ] && [ "$(runs)" = "$before" ] && [ -z "$(entry "$c_uuid")" ] \
  && pass "outlasting five attempts: no receipt, the commit pending (checkpoint unmoved, not blocked)" || fail "pending: $(state | jq -c '{commit, blocked}')"
echo 0 > "$work/tspa-fail"; writer
[ -n "$(entry "$c_uuid")" ] && receipt_ok chg-pending success applied && [ "$(state | jq -r .commit)" = "$(git -C "$work/upstream" rev-parse HEAD)" ] \
  && pass "the next pass applies the pending commit; receipt" || fail "pending commit not applied"
echo 3 > "$work/gh/fail-requests"
change remove '{"id": "issuer-c"}' chg-gh-retry; writer
[ -z "$(entry "$c_uuid")" ] && receipt_ok chg-gh-retry success applied && [ "$(grep -c '"event":"retry"' "$work/pass.out")" = 3 ] \
  && pass "three 503s from GitHub asked again inside the pass; applied; receipt" || fail "GitHub retry: $(grep -E 'retry|pending' "$work/pass.out")"

echo "== a refused commit blocks the framework"
list; sha_before=$(shasum -a 256 < "$work/list.json")
jq '.issuers += [.issuers[0]]' "$work/mirror/$path" > "$work/bad.json" && cp "$work/bad.json" "$work/mirror/$path"
git -C "$work/mirror" commit -q -am "Duplicate an issuer"; mirror_sha=$(git -C "$work/mirror" rev-parse HEAD)
add_pull atlas/mirror "$mirror_sha" "change_id: chg-bad"; mirror_pr=$pr_n
promote chg-bad add issuer-a
writer
list
receipt_ok chg-bad failure file-refused && [ "$(state | jq -r .blocked.commit)" = "$up_sha" ] && [ "$(shasum -a 256 < "$work/list.json")" = "$sha_before" ] \
  && pass "refused: failure receipt naming file-refused, framework blocked, nothing written" || fail "refused commit: $(state | jq -c .blocked)"
echo docs > "$work/upstream/README.md"; git -C "$work/upstream" add README.md; git -C "$work/upstream" commit -q -m "Unrelated"; writer
[ "$(state | jq -r .blocked.commit)" = "$up_sha" ] && pass "a commit not touching the file leaves it blocked" || fail "unblocked by an unrelated commit"
revert chg-bad-revert issuer-a; writer
[ "$(state | jq -r .blocked)" = null ] && [ "$(state | jq -r .commit)" = "$(git -C "$work/upstream" rev-parse HEAD)" ] \
  && pass "the next commit of the file unblocks it" || fail "still blocked: $(state | jq -c .blocked)"

echo "== a framework file naming another framework (P1-3)"
dfw=decoy.local
sed "s/facis-ztd.local/$dfw/g" "$root/scripts/verify-tspa-api/payloads/trustlist-init.json" > "$work/decoy-init.json"
curl -s -o /dev/null -X DELETE -H "Authorization: Bearer $(token)" "$api/$dfw/trust-list" || true
curl -s -o /dev/null -X PUT -H "Authorization: Bearer $(token)" -H 'Content-Type: application/json' --data-binary @"$work/decoy-init.json" "$api/init/json/$dfw/trust-list"
decoy_entries() { curl -fs "$api/$dfw/trust-list" | jq '.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [] | length'; }
jq --arg f "$dfw" '.framework = $f' "$work/upstream/$path" > "$work/redirect.json" && cp "$work/redirect.json" "$work/upstream/$path"
git -C "$work/upstream" commit -q -am "The framework file names another framework"; writer
[ "$(decoy_entries)" = 0 ] && [ "$(state | jq -r .blocked.commit)" = "$(git -C "$work/upstream" rev-parse HEAD)" ] \
  && last_receipt | jq -e '.outcome == "failure" and .step == "file-refused"' >/dev/null \
  && pass "refused: nothing written to $dfw's list, the framework blocked" || fail "redirect: $(decoy_entries) entries in $dfw; $(last_receipt)"
git -C "$work/upstream" revert --no-edit HEAD >/dev/null; writer
[ "$(state | jq -r .blocked)" = null ] || fail "still blocked after the revert"

echo "== a framework file whose issuers are not a list (round 3, item 7)"
jq '.issuers = 5' "$work/upstream/$path" > "$work/malformed.json" && cp "$work/malformed.json" "$work/upstream/$path"
git -C "$work/upstream" commit -q -am "Issuers that are not a list"
rc=0; writer || rc=$?
[ "$rc" = 0 ] && last_receipt | jq -e '.outcome == "failure" and .step == "file-refused"' >/dev/null && [ "$(state | jq -r .outstanding.trust_list)" = true ] \
  && pass "refused with a failure receipt and left outstanding, the pass completed" || fail "malformed issuers: rc $rc, $(last_receipt)"
git -C "$work/upstream" revert --no-edit HEAD >/dev/null; writer || fail "the pass after the revert failed"
[ "$(state | jq -r .blocked)" = null ] || fail "still blocked after the revert"

echo "== re-signing (D4)"
vc() { curl -fs "$api/${1:-$fw}/vc/trust-list" | jq -r .expirationDate; }
list; entries_before=$(jq -cS '.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider | sort_by(.UUID)' "$work/list.json")
exp0=$(vc)
TRAIN_WRITER_RESIGN=1 writer
[ "$(vc)" = "$exp0" ] && ! grep -q '"event":"resign' "$work/pass.out" && pass "not due (VC younger than six days): nothing written" || fail "re-signed before it was due"
sleep 2
TRAIN_WRITER_RESIGN=1 TRAIN_WRITER_RESIGN_AFTER=0 writer
list
grep -q '"event":"resigned"' "$work/pass.out" && [ "$(vc)" \> "$exp0" ] \
  && [ "$(jq -cS '.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider | sort_by(.UUID)' "$work/list.json")" = "$entries_before" ] \
  && pass "due: VC expiry $exp0 -> $(vc), every entry as before" || fail "re-signing: $(grep resign "$work/pass.out")"
# The placeholder's identity (P1-4, P2-1): its id reserved, an entry at its UUID deleted only when it is
# the writer's own, and a leftover of the writer's own removed before the age is looked at.
p_uuid=$(uuid_of train-writer-resign)
plant() {  # plant LOOKUP-KEY: an entry with the reconciler's marker at the placeholder's UUID
  python3 - "$1" > "$work/plant.json" <<PY
import json, sys
sys.path.insert(0, "$root/scripts/train-trust-list")
from desired_state import TEMPLATE_PATH, render_entry
print(json.dumps(render_entry({"framework": "$fw"}, {"id": "train-writer-resign", "name": "train-writer re-signing placeholder",
                               "serviceTypeIdentifier": sys.argv[1]}, json.load(open(TEMPLATE_PATH)))))
PY
  curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $(token)" -H 'Content-Type: application/json' --data-binary @"$work/plant.json" "$api/$fw/trust-list/tsp"
}
jq '.issuers += [{"id": "train-writer-resign", "name": "An issuer taking the reserved id", "serviceTypeIdentifier": "did:web:reserved.example"}]' "$work/upstream/$path" > "$work/reserved.json" \
  && cp "$work/reserved.json" "$work/upstream/$path" && git -C "$work/upstream" commit -q -am "An issuer with the reserved id"; writer
[ -z "$(entry "$p_uuid")" ] && last_receipt | jq -e '.step == "file-refused"' >/dev/null \
  && pass "an issuer with the placeholder's id: refused, nothing written" || fail "reserved id: $(last_receipt)"
git -C "$work/upstream" revert --no-edit HEAD >/dev/null; writer
[ "$(plant did:web:someone-else.example)" = 201 ] || fail "planting another's entry"
TRAIN_WRITER_RESIGN=1 TRAIN_WRITER_RESIGN_AFTER=0 writer
[ "$(entry "$p_uuid" | jq -r '.TSPServices.TSPService[0].ServiceTypeIdentifier')" = did:web:someone-else.example ] && grep -q '"event":"resign-refused"' "$work/pass.out" \
  && pass "an entry at the placeholder's UUID that is not the writer's: kept, re-signing refused" || fail "foreign placeholder: $(grep resign "$work/pass.out")"
curl -s -o /dev/null -X DELETE -H "Authorization: Bearer $(token)" "$api/$fw/trust-list/tsp/$p_uuid"
[ "$(plant "urn:train-writer:resign:$fw")" = 201 ] || fail "planting a leftover placeholder"
echo 1 > "$work/empty-deletes"; TRAIN_WRITER_RESIGN=1 writer
[ -n "$(entry "$p_uuid")" ] && ! grep -q '"event":"resign-placeholder-removed"' "$work/pass.out" && grep -q '"step":"placeholder cleanup"' "$work/pass.out" \
  && pass "its DELETE answered 200 with an empty body: not taken as removed, the read-back still finds it" || fail "empty DELETE: $(grep resign "$work/pass.out")"
TRAIN_WRITER_RESIGN=1 writer
[ -z "$(entry "$p_uuid")" ] && grep -q '"event":"resign-placeholder-removed"' "$work/pass.out" \
  && pass "a placeholder left by a crash removed on the next pass, re-signing not due" || fail "leftover placeholder: $(entry "$p_uuid" | head -c 200)"
curl -s -o /dev/null -X DELETE -H "Authorization: Bearer $(token)" "$api/$fw/trust-list/tsp/$p_uuid"   # whatever the outcome, none left
# An empty list: a second framework with no issuer and no entry.
efw=resign-empty.local
sed "s/facis-ztd.local/$efw/g" "$root/scripts/verify-tspa-api/payloads/trustlist-init.json" > "$work/empty-init.json"
curl -s -o /dev/null -X DELETE -H "Authorization: Bearer $(token)" "$api/$efw/trust-list" || true
curl -s -o /dev/null -X PUT -H "Authorization: Bearer $(token)" -H 'Content-Type: application/json' --data-binary @"$work/empty-init.json" "$api/init/json/$efw/trust-list"
jq -n --arg f "$efw" '{schemaVersion: 1, framework: $f, issuers: []}' > "$work/upstream/deployment/train/trust-lists/$efw.json"
git -C "$work/upstream" add -A && git -C "$work/upstream" commit -q -m "An empty framework"
checkpoint_for "$efw"
exp0=$(vc "$efw"); sleep 2
wfw=$efw TRAIN_WRITER_RESIGN=1 TRAIN_WRITER_RESIGN_AFTER=0 writer
grep -q '"event":"resigned"' "$work/pass.out" && [ "$(vc "$efw")" \> "$exp0" ] \
  && [ "$(curl -fs "$api/$efw/trust-list" | jq '.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [] | length')" = 0 ] \
  && pass "empty list re-published: VC expiry $exp0 -> $(vc "$efw"), still no entry" || fail "empty list: $(grep -E 'resign|bootstrap' "$work/pass.out")"

echo "== measurement records (D17, D18)"
mdir=deployment/train/measurements/$fw
hex() { printf %s "$1" | shasum -a 256 | cut -c1-64; }
rec() {  # rec SEED [ZONE]: a measurement-record.v1 of the gateway, as attestation-provision record prints one
  jq -n --arg v "$(hex "value-$1")" --arg d "$(hex "image-$1")" --arg h "$(hex "half-$1")" --arg z "${2:-zone-b}" '{
    component: "gateway", zone: $z, serviceTypeIdentifier: "spiffe://zone-b.trust.facis.cloud/gateway",
    image: ("registry.example.invalid/gateway@sha256:" + $d),
    measurement: {type: "TEEM-sha256", value: $v, configSha256: $h, rootfsSha256: $h},
    source: {commit: "0123456789abcdef0123456789abcdef01234567", tool: "attestation-provision record (writer test)"}}'
}
m_uuid=$(python3 -c 'import uuid; ns = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/train-publish"); print(uuid.uuid5(ns, "zone-b/gateway"))')
certs() { entry "$m_uuid" | jq -c --arg t "$1" '[.TSPInformation.TSPCertificationList.TSPCertification[] | select(.Type == $t) | .Value] | sort'; }
certs_of() { python3 -c 'import uuid,sys; ns = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/train-publish"); print(uuid.uuid5(ns, sys.argv[1]))' "$1"; }
pair() { jq -cn --arg a "$1" --arg b "$2" '[$a, $b] | sort'; }
one() { jq -cn --arg a "$1" '[$a]'; }
ucommit() { git -C "$work/upstream" add -A && git -C "$work/upstream" commit -q -m "$1"; writer; }
g=$work/upstream/$mdir/zone-b
mkdir -p "$g" "$work/upstream/deployment/train/measurements/other.example/zone-b"
rec 1 > "$g/gateway.json"
rec 9 > "$work/upstream/deployment/train/measurements/other.example/zone-b/gateway.json"
ucommit "Measure the gateway"
[ "$(certs TEEM-sha256)" = "$(one "$(hex value-1)")" ] && [ "$(entry "$m_uuid" | jq -r '.TSPServices.TSPService[0].ServiceTypeIdentifier')" = spiffe://zone-b.trust.facis.cloud/gateway ] \
  && last_receipt | jq -e '.outcome == "success" and (.measurements | length) == 1 and .measurements[0].outcome == "published"' >/dev/null \
  && pass "current record added: entry $m_uuid published under its SPIFFE ID and read back; another framework's record ignored" || fail "record added: $(last_receipt)"
pub() { printf '%08d-0000-4000-8000-000000000000' "$1"; }
pub_of() { printf '%s;image-digest=sha256:%s;TEEM-sha256=%s' "$(pub "$1")" "$(hex "image-$2")" "$(hex "value-$2")"; }   # pub_of N SEED: as the entry holds it
for n in 1 2; do
  rec 1 | jq --arg p "$(pub $n)" '.publication = $p' > "$g/gateway.json"
  ucommit "The same measurement, publication $n"
  [ "$(certs publication)" = "$(one "$(pub_of $n 1)")" ] && [ "$(certs TEEM-sha256)" = "$(one "$(hex value-1)")" ] \
    && last_receipt | jq -e '.outcome == "success" and .measurements[0].actions == ["publish"]' >/dev/null \
    && pass "the same measurement for another publication ($n): published again, the entry holds that one alone" || fail "publication $n: $(certs publication) $(last_receipt | jq -c .measurements)"
done
git -C "$work/upstream" mv "$mdir/zone-b/gateway.json" "$mdir/zone-b/gateway.previous.json"; rec 2 | jq --arg p "$(pub 3)" '.publication = $p' > "$g/gateway.json"
ucommit "Roll the gateway out: the old record kept as previous"
[ "$(certs publication)" = "$(one "$(pub_of 3 2)")" ] && pass "rollout: the current record's publication in force, not the previous one's" || fail "rollout publication: $(certs publication)"
[ "$(certs TEEM-sha256)" = "$(pair "$(hex value-1)" "$(hex value-2)")" ] \
  && [ "$(certs image-digest)" = "$(pair "sha256:$(hex image-1)" "sha256:$(hex image-2)")" ] \
  && last_receipt | jq -e '.measurements[0].actions == ["publish"]' >/dev/null \
  && pass "rollout (previous + current): exactly both values and both digests, nothing withdrawn" || fail "rollout: $(certs TEEM-sha256) $(last_receipt | jq -c .measurements)"
rolling=$(entry "$m_uuid")
rec 1 | jq --arg p "$(pub 3)" '.publication = $p' > "$g/gateway.json"
ucommit "Back to the old version, with the new one's publication"
[ "$(entry "$m_uuid")" = "$rolling" ] && last_receipt | jq -e '.outcome == "failure" and .step == "publication-of-another-version"' >/dev/null \
  && pass "the old version's record with the new one's publication: refused, the entry as it was" || fail "another version's publication: $(last_receipt)"
rec 2 | jq --arg p "$(pub 3)" '.publication = $p' > "$g/gateway.json"; ucommit "The new version again"
last_receipt | jq -e '.outcome == "success"' >/dev/null && [ "$(entry "$m_uuid")" = "$rolling" ] && pass "its own record again: success, the entry as it was" || fail "the new version again: $(last_receipt)"
# The right pair twice in the entry, as another hand may leave it: no deployment goes ahead on it, so it is not what
# the record wants either, and the record's next commit writes it once.
entry "$m_uuid" | jq '{TrustServiceProvider: (.TSPInformation.TSPCertificationList.TSPCertification |= . + map(select(.Type == "publication")))}' > "$work/twice.json"
curl -s -o /dev/null -X PATCH -H "Authorization: Bearer $(token)" -H 'Content-Type: application/json' --data-binary @"$work/twice.json" "$api/$fw/trust-list/tsp/$m_uuid"
twice=$(certs publication)
rec 2 | jq --arg p "$(pub 3)" '.publication = $p | .source.tool += ", again"' > "$g/gateway.json"; ucommit "The same record, its source told otherwise"
[ "$(jq length <<<"$twice")" = 2 ] && [ "$(certs publication)" = "$(one "$(pub_of 3 2)")" ] && [ "$(certs TEEM-sha256)" = "$(pair "$(hex value-1)" "$(hex value-2)")" ] \
  && last_receipt | jq -e '.outcome == "success" and .measurements[0].actions == ["publish"]' >/dev/null \
  && pass "the publication twice in the entry: not converged, written once again" || fail "a publication twice: $twice, then $(certs publication), $(last_receipt | jq -c .measurements)"
git -C "$work/upstream" rm -q "$mdir/zone-b/gateway.previous.json"; ucommit "The gateway's rollout converged"
[ "$(certs TEEM-sha256)" = "$(one "$(hex value-2)")" ] && [ "$(certs image-digest)" = "$(one "sha256:$(hex image-2)")" ] \
  && last_receipt | jq -e '.outcome == "success" and .measurements[0].actions == ["prune"]' >/dev/null \
  && pass "previous deleted: the entry pruned to the current value and digest alone" || fail "converged: $(certs TEEM-sha256)"
mkdir -p "$work/upstream/$mdir/zone-c"; rec 4 zone-c | jq '.component = "gateway"' > "$work/upstream/$mdir/zone-c/gateway.previous.json"
ucommit "A previous record without a current one"
[ "$(state | jq -r .blocked.commit)" = "$(git -C "$work/upstream" rev-parse HEAD)" ] && [ -z "$(entry "$(certs_of zone-c/gateway)")" ] \
  && last_receipt | jq -e '.outcome == "failure" and .step == "record-refused" and (.measurements[0].detail | test("without"))' >/dev/null \
  && pass "a .previous.json without a current file: refused, the framework blocked, nothing written" || fail "previous alone: $(last_receipt)"
git -C "$work/upstream" rm -q "$mdir/zone-c/gateway.previous.json"; ucommit "Remove the lone previous record"
[ "$(state | jq -r .blocked)" = null ] && last_receipt | jq -e '.outcome == "success" and .measurements[0].outcome == "removed"' >/dev/null \
  && pass "its deletion: nothing left for the component, removal proven (no entry), unblocked" || fail "lone previous removed: $(last_receipt)"
mkdir -p "$work/upstream/$mdir/zone-a"; rec 3 zone-b > "$work/upstream/$mdir/zone-a/gateway.json"
ucommit "A record under the wrong zone"
[ "$(state | jq -r .blocked.commit)" = "$(git -C "$work/upstream" rev-parse HEAD)" ] && last_receipt | jq -e '.step == "record-refused"' >/dev/null \
  && pass "a record whose zone is not its path's: refused, blocked" || fail "misplaced record: $(last_receipt)"
git -C "$work/upstream" rm -q "$mdir/zone-a/gateway.json"; ucommit "Remove the misplaced record"
[ "$(state | jq -r .blocked)" = null ] && last_receipt | jq -e '.measurements[0].outcome == "skipped"' >/dev/null \
  && [ "$(certs TEEM-sha256)" = "$(one "$(hex value-2)")" ] && pass "its deletion skipped (never a valid record); unblocked" || fail "misplaced record removed: $(last_receipt)"
git -C "$work/upstream" rm -q "$mdir/zone-b/gateway.json"; ucommit "The gateway leaves zone b"
[ -z "$(entry "$m_uuid")" ] && last_receipt | jq -e '.measurements[0].actions == ["remove"] and .measurements[0].outcome == "removed"' >/dev/null \
  && pass "both files deleted: the entry removed entirely" || fail "entry removal: $(last_receipt)"

echo "== a commit of more than 300 files (P1-2)"
mkdir -p "$work/upstream/a-filler" "$work/upstream/$mdir/zone-d"
for i in $(seq -w 1 300); do echo "$i" > "$work/upstream/a-filler/f$i.txt"; done
rec 11 zone-d > "$work/upstream/$mdir/zone-d/gateway.json"   # the 301st path in order: past GitHub's list
ucommit "Three hundred files, then a record"
[ "$(entry "$(certs_of zone-d/gateway)" | jq -r '[.TSPInformation.TSPCertificationList.TSPCertification[] | select(.Type == "TEEM-sha256") | .Value][0]')" = "$(hex value-11)" ] \
  && grep -q '"event":"compare-truncated"' "$work/pass.out" \
  && pass "the record beyond GitHub's 300 listed files found from the archives and published" || fail "truncated compare: $(last_receipt)"
git -C "$work/upstream" rm -r -q a-filler "$mdir/zone-d"; ucommit "Remove the filler and the zone-d record"
[ -z "$(entry "$(certs_of zone-d/gateway)")" ] || fail "zone-d entry not removed"

echo "== bootstrap checks the measurement records (D19)"
mkdir -p "$g"; rec 5 > "$g/gateway.json"; ucommit "Measure the gateway again"
rec 6 > "$g/gateway.json"; git -C "$work/upstream" commit -q -am "A record the list does not carry"
kubectl -n ztd-train-writer patch configmap "train-writer-$fw" --type json -p '[{"op": "remove", "path": "/data"}]' >/dev/null
writer && fail "bootstrap accepted on measurement drift" || { [ -z "$(state)" ] && grep -q '"reason":"measurement-drift"' "$work/pass.out" \
  && pass "bootstrap refused: the gateway's entry does not carry its record's value; no checkpoint" || fail "measurement drift: $(cat "$work/pass.out")"; }
git -C "$work/upstream" revert --no-edit HEAD >/dev/null
writer && [ "$(state | jq -r .commit)" = "$(git -C "$work/upstream" rev-parse HEAD)" ] \
  && pass "bootstrap accepted once the records and the entries agree" || fail "bootstrap after the revert: $(cat "$work/pass.out")"

echo "== a value no record names, during a rollout (D18: nothing a record names is withdrawn)"
# A stray value in the gateway's entry (put there by hand, as a leftover would be), then a rollout:
# the old record moves to gateway.previous.json, a new one is written. Target: previous ∪ current.
rec 7 > "$work/stray.json"
TSPA_FRAMEWORK=$fw "$root/scripts/train-publish/publish.sh" publish --record "$work/stray.json" --out "$work/operator-publish" >/dev/null 2>&1
[ "$(certs TEEM-sha256)" = "$(pair "$(hex value-5)" "$(hex value-7)")" ] || fail "stray setup: $(certs TEEM-sha256)"
git -C "$work/upstream" mv "$mdir/zone-b/gateway.json" "$mdir/zone-b/gateway.previous.json"; rec 8 > "$g/gateway.json"
git -C "$work/upstream" add -A && git -C "$work/upstream" commit -q -m "Roll the gateway out over a stray value"
# Every state the test can see while the pass runs: the list read back-to-back by a poller, and every
# write the publisher made (its evidence lines: the values each write left, read back).
pubs_before=$(cat "$work/state/publish/publications.jsonl" 2>/dev/null | wc -l | tr -d ' ')
rm -f "$work/stop-poll" "$work/poll.txt"
( while [ ! -f "$work/stop-poll" ]; do certs TEEM-sha256 >> "$work/poll.txt" 2>/dev/null || true; done ) & poller=$!
writer; touch "$work/stop-poll"; wait "$poller" 2>/dev/null || true
prev_v=$(hex value-5)
polled=$(grep -c . "$work/poll.txt" || true)
absent=$(grep -c . <(grep -v "\"$prev_v\"" "$work/poll.txt") || true)
writes_seen=$(tail -n +"$((pubs_before + 1))" "$work/state/publish/publications.jsonl" | jq -c '.after' | sort -u | paste -sd' ' -)
lost=$(tail -n +"$((pubs_before + 1))" "$work/state/publish/publications.jsonl" | jq -r --arg p "$prev_v" 'select(.after | index($p) | not) | .action' | grep -c . || true)
[ "$polled" -gt 0 ] && [ "$absent" = 0 ] && [ "$lost" = 0 ] \
  && pass "the previous value present in all $polled polled states and after every write ($writes_seen)" || fail "previous withdrawn: polled $polled, without it $absent, writes without it $lost ($writes_seen)"
[ "$(certs TEEM-sha256)" = "$(pair "$(hex value-5)" "$(hex value-8)")" ] && [ "$(certs image-digest)" = "$(pair "sha256:$(hex image-5)" "sha256:$(hex image-8)")" ] \
  && last_receipt | jq -e '.outcome == "success" and .measurements[0].actions == ["publish", "prune"]' >/dev/null \
  && pass "final: exactly previous ∪ current, the stray value and digest gone (publish the new, then prune keeping the previous)" || fail "final: $(certs TEEM-sha256) $(last_receipt | jq -c .measurements)"

echo "== a record the contract refuses, its values already published (P2-3)"
jq '. + {extra: "not in the contract"}' "$g/gateway.json" > "$work/extra.json" && cp "$work/extra.json" "$g/gateway.json"
ucommit "A record with a key the contract does not have"
last_receipt | jq -e '.outcome == "failure" and .step == "record-refused" and (.measurements[0].detail | test("measurement-record.v1"))' >/dev/null \
  && [ "$(state | jq -r .blocked.commit)" = "$(git -C "$work/upstream" rev-parse HEAD)" ] \
  && pass "refused although nothing was to be written: the framework blocked" || fail "unvalidated record: $(last_receipt | jq -c .measurements)"
git -C "$work/upstream" revert --no-edit HEAD >/dev/null; writer
[ "$(state | jq -r .blocked)" = null ] || fail "still blocked after the revert: $(last_receipt | jq -c .measurements)"

echo "== only the lookup key changes (P2-4)"
for f in gateway.json gateway.previous.json; do
  jq '.serviceTypeIdentifier = "spiffe://zone-b.trust.facis.cloud/gateway-v2"' "$g/$f" > "$work/sti.json" && cp "$work/sti.json" "$g/$f"
done
ucommit "The gateway's lookup key changes, its values do not"
[ "$(entry "$m_uuid" | jq -r '.TSPServices.TSPService[0].ServiceTypeIdentifier')" = spiffe://zone-b.trust.facis.cloud/gateway-v2 ] \
  && [ "$(certs TEEM-sha256)" = "$(pair "$(hex value-5)" "$(hex value-8)")" ] && last_receipt | jq -e '.outcome == "success"' >/dev/null \
  && pass "the entry's lookup key follows the records, its values unchanged" || fail "lookup key: $(last_receipt | jq -c .measurements)"

echo "== failed work stays outstanding until it is done (P1-1)"
good=$work/good-trust-list.json; cp "$work/upstream/$path" "$good"
e_uuid=$(certs_of zone-e/gateway)
e_values() { entry "$e_uuid" | jq -c '[.TSPInformation.TSPCertificationList.TSPCertification[] | select(.Type == "TEEM-sha256") | .Value] | sort'; }
blocked() { state | jq -r '.blocked.commit // "none"'; }
# A refused framework file and a new record in one commit, then a commit fixing the file only.
jq '.issuers += [.issuers[0]]' "$good" > "$work/upstream/$path"; mkdir -p "$work/upstream/$mdir/zone-e"; rec 13 zone-e > "$work/upstream/$mdir/zone-e/gateway.json"
ucommit "A refused framework file and a new record"
cp "$good" "$work/upstream/$path"; ucommit "Fix the framework file only"
[ "$(e_values)" = "$(one "$(hex value-13)")" ] && [ "$(blocked)" = none ] \
  && pass "the record of the refused commit applied; the fix of the file alone unblocks" || fail "record of a refused commit: $(e_values), blocked $(blocked)"
# A refused framework file, then a commit changing a record only: still blocked.
jq '.issuers += [.issuers[0]]' "$good" > "$work/upstream/$path"; ucommit "The framework file refused again"
rec 14 zone-e > "$work/upstream/$mdir/zone-e/gateway.json"; ucommit "A record change only"
[ "$(blocked)" != none ] && [ "$(e_values)" = "$(one "$(hex value-14)")" ] && last_receipt | jq -e '.outcome == "failure" and .step == "file-refused"' >/dev/null \
  && pass "an unrelated record change applies but does not clear the refused file" || fail "record commit cleared the block: blocked $(blocked), $(last_receipt | jq -c '{outcome, step}')"
cp "$good" "$work/upstream/$path"; ucommit "Fix the framework file again"
[ "$(blocked)" = none ] || fail "not unblocked by the fix: $(last_receipt | jq -c '{outcome, step}')"
# A refused record, then a commit changing the framework file only: still blocked.
jq '. + {extra: 1}' "$work/upstream/$mdir/zone-e/gateway.json" > "$work/e.json" && cp "$work/e.json" "$work/upstream/$mdir/zone-e/gateway.json"
ucommit "A refused record"
jq '.issuers[1].name = "Renamed while a record is refused"' "$good" > "$work/upstream/$path"; ucommit "A framework file change only"
[ "$(blocked)" != none ] && last_receipt | jq -e '.outcome == "failure" and .step == "record-refused"' >/dev/null \
  && pass "a framework file change does not clear the refused record" || fail "file commit cleared the block: blocked $(blocked), $(last_receipt | jq -c '{outcome, step}')"
rec 14 zone-e > "$work/upstream/$mdir/zone-e/gateway.json"; ucommit "Fix the record"
[ "$(blocked)" = none ] || fail "not unblocked by the record fix: $(last_receipt | jq -c '{outcome, step, measurements}')"
git -C "$work/upstream" rm -r -q "$mdir/zone-e"; ucommit "The zone-e gateway leaves"
[ -z "$(entry "$e_uuid")" ] || fail "zone-e entry not removed"

echo "== a deletion whose processing was refused is not forgotten (round 3, item 4)"
f_uuid=$(certs_of zone-f/gateway)
mkdir -p "$work/upstream/$mdir/zone-f"; rec 15 zone-f > "$work/upstream/$mdir/zone-f/gateway.json"; ucommit "Measure the zone-f gateway"
[ -n "$(entry "$f_uuid")" ] || fail "zone-f entry not published"
echo 1 > "$work/gh/forbid-pulls"
git -C "$work/upstream" rm -r -q "$mdir/zone-f"; ucommit "The zone-f gateway leaves, its pass refused (403)"
last_receipt | jq -e '.step == "http-403"' >/dev/null && [ "$(state | jq -r '.outstanding.components["zone-f/gateway"].zone')" = zone-f ] \
  && pass "refused: the deleted record kept with the outstanding item" || fail "deletion refused: $(last_receipt | jq -c '{outcome, step}'), $(state | jq -c .outstanding)"
jq '.issuers[1].name = "Renamed after a refused deletion"' "$work/upstream/$path" > "$work/n.json" && cp "$work/n.json" "$work/upstream/$path"
ucommit "An unrelated framework file change"
[ -z "$(entry "$f_uuid")" ] && [ "$(state | jq -r .blocked)" = null ] \
  && pass "the next attempt removes the entry with the kept record; unblocked" || fail "deferred removal: entry $(entry "$f_uuid" | head -c 80), $(last_receipt | jq -c '{outcome, step, measurements}')"

echo "== a definitive HTTP refusal to the writer's own read (P2-5)"
# The empty framework's list is gone (404) when a record of that framework is committed.
curl -s -o /dev/null -X DELETE -H "Authorization: Bearer $(token)" "$api/$efw/trust-list"
mkdir -p "$work/upstream/deployment/train/measurements/$efw/zone-b"
rec 12 > "$work/upstream/deployment/train/measurements/$efw/zone-b/gateway.json"
git -C "$work/upstream" add -A && git -C "$work/upstream" commit -q -m "A record for a framework whose list is gone"
estate() { kubectl -n ztd-train-writer get configmap "train-writer-$efw" -o jsonpath='{.data.state\.json}'; }
rc=0; wfw=$efw writer || rc=$?
[ "$rc" = 0 ] && last_receipt | jq -e '.outcome == "failure" and .step == "http-404"' >/dev/null \
  && [ "$(estate | jq -r .blocked.commit)" = "$(git -C "$work/upstream" rev-parse HEAD)" ] \
  && pass "a 404 from the TSPA: a failure receipt naming it, the framework blocked, the pass completed" || fail "404: rc $rc, $(last_receipt), $(tail -3 "$work/writer.err")"
# The list is recreated, and no commit follows (round 3, item 1): the next pass retries what is outstanding.
curl -s -o /dev/null -X PUT -H "Authorization: Bearer $(token)" -H 'Content-Type: application/json' --data-binary @"$work/empty-init.json" "$api/init/json/$efw/trust-list"
wfw=$efw writer
[ "$(estate | jq -r .blocked)" = null ] && grep -q '"event":"outstanding-resolved"' "$work/pass.out" \
  && [ "$(curl -fs "$api/$efw/trust-list" | jq '[.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [] | .[] | select(.UUID == "'"$m_uuid"'")] | length')" = 1 ] \
  && pass "without a new commit, the outstanding record is published on the next pass; unblocked" || fail "outstanding pass: $(estate | jq -c '{blocked, outstanding}')"

echo "== the sizes a commit may bring (final round, B1)"
long() { python3 -c 'import sys; print("t" * int(sys.argv[1]))' "$1"; }
mkdir -p "$work/upstream/$mdir/zone-g"
rec 16 zone-g | jq --arg t "$(long 17000)" '.source.tool = $t' > "$work/upstream/$mdir/zone-g/gateway.json"
ucommit "A record over 16 KiB"
[ -z "$(entry "$(certs_of zone-g/gateway)")" ] && last_receipt | jq -e '.step == "record-refused" and (.measurements[0].detail | test("16384-byte limit"))' >/dev/null \
  && pass "a measurement record over 16 KiB refused, nothing published" || fail "large record: $(last_receipt | jq -c .measurements)"
git -C "$work/upstream" rm -r -q "$mdir/zone-g"; ucommit "Remove the large record"
[ "$(state | jq -r .blocked)" = null ] || fail "still blocked after removing the large record"
cp "$work/upstream/$path" "$work/fw-before-padding.json"
{ cat "$work/fw-before-padding.json"; long 270000 | tr t ' '; } > "$work/upstream/$path"
ucommit "A framework file over 256 KiB (white space)"
last_receipt | jq -e '.step == "file-refused"' >/dev/null && grep -q '262144-byte limit' "$work/pass.out" \
  && pass "a framework file over 256 KiB refused" || fail "large framework file: $(last_receipt | jq -c '{outcome, step}')"
cp "$work/fw-before-padding.json" "$work/upstream/$path"; ucommit "The framework file back to its size"
[ "$(state | jq -r .blocked)" = null ] || fail "still blocked after the framework file shrank"

echo "== the checkpoint bounded by counts (final round, item 3)"
# Four batches of components whose ~15 KiB records the TSPA refuses to write (403), twenty then three
# times fifteen, then a commit withdrawing the first batch. With at most 24 outstanding components, the
# first batch is taken (20 outstanding, ~300 KiB) and the second refused (35 > 24): checkpoint-full,
# every pass, the outstanding
# retries still running; the later commits, the corrective one included, wait behind it (strict
# order: a documented limitation). The checkpoint never passes its bound and every save succeeds.
batch() {  # batch PREFIX FIRST-SEED [COUNT]: fifteen (or COUNT) large records
  for i in $(seq 1 "${3:-15}"); do
    mkdir -p "$work/upstream/$mdir/$1$i"
    rec "$(( $2 + i ))" "$1$i" | jq --arg t "$(long 15000)" '.source.tool = $t' > "$work/upstream/$mdir/$1$i/gateway.json"
  done
  git -C "$work/upstream" add -A && git -C "$work/upstream" commit -q -m "Fifteen large records ($1)"
}
outstanding_count() { state | jq '.outstanding.components | length'; }
max_bytes=0; note_size() { local n; n=$(state | wc -c | tr -d ' '); [ "$n" -gt "$max_bytes" ] && max_bytes=$n; true; }
echo 100000 > "$work/forbid-writes"
batch zone-k 100 20; batch zone-l 200; batch zone-m 300; batch zone-n 400
git -C "$work/upstream" rm -r -q $(for i in $(seq 1 20); do echo "$mdir/zone-k$i"; done)
git -C "$work/upstream" commit -q -m "Withdraw the first batch"
writer; note_size
[ "$(outstanding_count)" = 20 ] && last_receipt | jq -e '.outcome == "failure" and .step == "checkpoint-full"' >/dev/null \
  && grep -q '"event":"checkpoint-full"' "$work/pass.out" \
  && pass "the first batch outstanding (20, $(state | wc -c | tr -d ' ') bytes); the second refused: 35 would pass 24, a failure receipt and an error" || fail "first pass: $(outstanding_count) outstanding, $(last_receipt | jq -c '{outcome, step}')"
writer; note_size
grep -q '"event":"checkpoint-full"' "$work/pass.out" && grep -q '"event":"outstanding-retry-failed"' "$work/pass.out" \
  && pass "every pass: the refusal logged again, the outstanding work retried" || fail "second pass: $(grep -E 'checkpoint-full|outstanding' "$work/pass.out" | cut -c1-120)"
! grep -qE '"event":"pass-failed"|checkpoint would be' "$work/writer.log" "$work/writer.err" && [ "$max_bytes" -le 737280 ] \
  && pass "the checkpoint stayed under its bound (largest $max_bytes bytes, bound 720 KiB) and every save succeeded" || fail "checkpoint size $max_bytes, or a save failed"
# The operator's way out (README, "Limits"): the TSPA's refusal fixed; the retries clear the
# outstanding work, then the waiting commits go through in order, the corrective one last.
echo 0 > "$work/forbid-writes"; writer; note_size; writer; note_size
[ "$(outstanding_count)" = 0 ] && [ "$(state | jq -r .commit)" = "$(git -C "$work/upstream" rev-parse HEAD)" ] \
  && [ -z "$(entry "$(certs_of zone-k1/gateway)")" ] && [ -n "$(entry "$(certs_of zone-n15/gateway)")" ] && [ "$max_bytes" -le 737280 ] \
  && pass "refusal fixed: outstanding cleared, the three batches applied, the first withdrawn (largest checkpoint $max_bytes bytes)" \
  || fail "after the fix: $(outstanding_count) outstanding, commit $(state | jq -r .commit), $(last_receipt | jq -c '{outcome, step}')"
git -C "$work/upstream" rm -r -q $(for p in zone-l zone-m zone-n; do for i in $(seq 1 15); do echo "$mdir/$p$i"; done; done)
ucommit "Remove the batches"
[ "$(outstanding_count)" = 0 ] || fail "batch removal left work outstanding"

echo "== a checkpoint beyond the walk-back limit (D15)"
cp_before=$(state | jq -r .commit)
for i in $(seq 1 201); do git -C "$work/upstream" commit -q --allow-empty -m "Filler $i"; done
rc=0; writer || rc=$?
[ "$rc" = 3 ] && grep -q '"event":"history-lost"' "$work/pass.out" && [ "$(state | jq -r .commit)" = "$cp_before" ] \
  && pass "201 commits past the checkpoint: exit 3, history-lost, checkpoint unmoved" || fail "walk limit: rc $rc, $(cat "$work/pass.out")"

echo "== what was never the writer's"
[ "$(entry "$foreign_uuid")" = "$foreign" ] && pass "the entry without the marker is byte for byte unchanged" || fail "the unmarked entry changed"
if grep -rqF -e "$OIDC_CLIENT_SECRET" -e "$(sed -n 2p "$work/app.pem")" "$work/writer.log" "$work/writer.err" "$work/state" "$work/gh/check-runs.jsonl" "$work/gh/requests.log"; then
  fail "a secret reached an output"
else
  pass "no client secret and no App key in the writer's output, its records, the check runs or the requests"
fi

verdict=1
[ "$failures" = 0 ] && echo "verdict: PASS" || { echo "verdict: FAIL ($failures)"; cat "$work/writer.err" >&2; exit 1; }
