# shellcheck shell=bash disable=SC2154,SC2034 # the variables of verify.sh, which sources this file
# verify.sh --publication: the gateway's measurement in TRAIN before the gateway, on an install and on an
# upgrade, for both roles (ZT-35). Sourced by verify.sh once zone A has its base releases, its TRAIN
# stand-in and an empty list. It runs twice, once per form the lifecycle step has:
#   publish   the deployment publishes its own measurement (LIFECYCLE_PUBLISH_RECORD);
#   verify    the framework's one writer publishes and the deployment proves it (LIFECYCLE_VERIFY_RECORD),
#             with no token of its own.
# Each form installs a first version and upgrades to a second: another image digest and another attested
# configuration, so another measurement. Every attempt is the same installer command, the attester's new
# material, the attester and the gateway in one run; what changes is the record it is given or TRAIN's
# answer. After a refusal the release's revision, the pods of both roles, the attester's pods and its
# material must be the ones from before (a running attester reads its log on every report, so new material
# alone already changes what the running gateway presents), and the refusal's reason the one the case is about.
# Two cases lose TRAIN later than the run's first question. In one the second question, the gateway's own step,
# goes without an answer: nothing on the cluster may have been written. In the other the new pods have started
# and their entry is under another identity than the one their certificate carries, which is the one a peer looks
# up: they must not serve, and the gateway in service must be left with the attester it was deployed with. What
# the attester gives, and so what the gateway in service presents, is read from it before and after every attempt.
# Every deployment is held to a publication of its own, by its id. One case in each form has the measurement in
# TRAIN since an earlier publication and this deployment's never made: the write answered 200 and not stored, or
# the writer's never sent. Another gives a deployment the publication an earlier one was deployed on, and is tried
# again at the end, with the gateway uninstalled and its namespace deleted: what was used stays used. Two more are
# of an upgrade, when TRAIN holds both versions and one publication: the version in service with the publication
# made for the new one, and the new one with a publication made for the version in service. And the new version
# built again, another image digest with the same measurement, does not go in on the new version's publication
# either. The new version then goes in on its own, and the gateway goes back to the first version with a publication of its own. Before any of
# it the cluster has no namespace for the marks of what was used: the deployment stops until its operator makes it.

gateway_release=ztd-atls-gateway
list_url() { echo "$TSPA_URL/tspa/v1/$train_framework/trust-list"; }
# in_train: the gateway's measurements as a reader of the list sees them, a JSON array.
in_train() {
  curl -sS --max-time 10 "$(list_url)" | jq -cS --arg name "spiffe://zone-a/gateway" '
    [(.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [])[]
     | select(tojson | contains($name)) | .. | objects | select(.Type? == "TEEM-sha256") | .Value] | sort'
}
# entry: the gateway's entry in the list, whatever it is under: its identity and its measurements.
entry() {
  curl -sS --max-time 10 "$(list_url)" | jq -c '[(.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [])[] | select(.TSPTradeName == "zone-a-atls-gateway")
    | {uuid: .UUID, identity: ([.. | objects | .ServiceTypeIdentifier? // empty][0]), values: [.. | objects | select(.Type? == "TEEM-sha256") | .Value]}][0]'
}
# stale_reads true|false: from now on every read of the list answers with the list as it is now,
# whatever is written after; false ends it.
stale_reads() {
  curl -sS --max-time 10 -o /dev/null -X POST --data-binary "{\"on\": $1}" "${TSPA_URL%/tspa-service}/__fake/stale-reads"
}
# drop_writes true|false: from now on the list's server answers every write of an entry as stored and stores nothing.
drop_writes() {
  curl -sS --max-time 10 -o /dev/null -X POST --data-binary "{\"on\": $1}" "${TSPA_URL%/tspa-service}/__fake/drop-writes"
}
# for_publication RECORD FILE [ID]: the same record, for the publication ID or a new one.
for_publication() { jq --arg p "${3:-$(python3 -c 'import uuid; print(uuid.uuid4())')}" '.publication = $p' "$1" >"$2"; }
# published_as RECORD, version_of RECORD: the publication as the list holds it for the record, its id with the
# version it is made for, and that version alone.
version_of() { jq -r '"image-digest=\(.image | sub("^[^@]*@"; ""));TEEM-sha256=\(.measurement.value)"' "$1"; }
published_as() { echo "$(jq -r .publication "$1");$(version_of "$1")"; }
# used: the publications deployments have used, as the lifecycle step marked them. Read in every namespace, so
# that a cluster without the marks' one gives an answer.
marks=ztd-publications
used() {
  local objects
  objects=$(read_state k a get configmaps --all-namespaces -l ztd.facis.io/used-publication=true -o json) || return 1
  jq -c --arg n "$marks" '[.items[] | select(.metadata.namespace == $n) | .metadata.name | ltrimstr("ztd-publication-")] | sort' <<<"$objects"
}
# read_state COMMAND...: the answer of a read, asked again while the API server gives none: a busy machine is
# not a result. Without an answer the run stops.
read_state() {
  local answer
  for _ in 1 2 3 4 5 6; do
    if answer=$("$@" 2>/dev/null) && [ -n "$answer" ]; then echo "$answer"; return; fi
    sleep 5
  done
  echo "no answer from the cluster: $*" >&2
  return 1
}
revision() {
  local releases
  releases=$(read_state helm --kubeconfig "$work/kubeconfig-a" list -n ztd-data -o json) || return 1
  jq --arg r "$gateway_release" '([.[] | select(.name == $r) | .revision | tonumber] | first) // 0' <<<"$releases"
}
# attester_releases: the revision of each of the attester's two releases; one that is not there is left out.
attester_releases() {
  local releases
  releases=$(read_state helm --kubeconfig "$work/kubeconfig-a" list -n ztd-mgmt -o json) || return 1
  jq -cS '[.[] | select(.name == "ztd-estserver" or .name == "ztd-cmcd") | {(.name): (.revision | tonumber)}] | add // {}' <<<"$releases"
}
# gateway_pods: the pods of both roles that are not going away: role, uid, image digest, ready.
gateway_pods() {
  local pods
  pods=$(read_state k a -n ztd-data get pods -l app.kubernetes.io/name=atls-gateway -o json) || return 1
  jq -cS '[.items[] | select(.metadata.deletionTimestamp == null)
    | {role: .metadata.labels["app.kubernetes.io/component"], uid: .metadata.uid, name: .metadata.name,
       image: (.spec.containers[] | select(.name == "atls-gateway") | .image | sub(".*@"; "")),
       ready: any(.status.conditions[]?; .type == "Ready" and .status == "True")}] | sort_by(.role, .uid)' <<<"$pods"
}
# attester_pods: the pods that hold the zone's attestation material and are not going away.
attester_pods() {
  local pods
  pods=$(read_state k a -n ztd-mgmt get pods -l 'app.kubernetes.io/name in (cmcd, estserver)' -o json) || return 1
  jq -cS '[.items[] | select(.metadata.deletionTimestamp == null)
    | {role: .metadata.labels["app.kubernetes.io/name"], uid: .metadata.uid, name: .metadata.name,
       ready: any(.status.conditions[]?; .type == "Ready" and .status == "True")}] | sort_by(.role, .uid)' <<<"$pods"
}
# material: the Secret and the ConfigMap the attester and its server read, each with its version on the cluster
# and a digest of its content.
material() {
  local objects name kind version
  objects=$(read_state k a -n ztd-mgmt get secrets,configmaps --no-headers -o custom-columns=NAME:.metadata.name,KIND:.kind,VERSION:.metadata.resourceVersion) || return 1
  while read -r name kind version; do
    case $name in cmcd-material|attestation-metadata) ;; *) continue ;; esac
    jq -n --arg n "$name" --arg v "$version" --arg c "$(read_state k a -n ztd-mgmt get "$kind" "$name" -o json | jq -cS .data | openssl dgst -sha256 -r | cut -d' ' -f1)" '{name: $n, version: $v, content: $c}'
  done <<<"$objects" | jq -cs 'sort_by(.name)'
}
# presented: the measurement in a fresh report of the attester, verified as a gateway verifies it at its
# start: what the gateway in service presents. One of the two versions', or "" without an attester.
presented() {
  local port="" pf n answer=""
  if [ "$(attester_pods)" = "[]" ]; then return; fi
  : >"$work/cmcd.log"
  kubectl --kubeconfig "$work/kubeconfig-a" -n ztd-mgmt port-forward deploy/ztd-cmcd :9955 >"$work/cmcd.log" 2>&1 &
  pf=$!
  for _ in $(seq 1 60); do
    port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$work/cmcd.log" | head -1)
    [ -z "$port" ] || break
    sleep 0.5
  done
  for _ in 1 2 3; do
    for n in 1 2; do
      if timeout 30 "$work/bin/attestation-provision" check --zone "$work/config-$n/zone-a.json" --cmcd "127.0.0.1:$port" --ca "$pki/metadata-ca.pem" >/dev/null 2>>"$out/presented.txt"; then
        answer=$(jq -r .measurement.value "$out/record-$n.json")
      fi
    done
    [ -z "$answer" ] || break
    sleep 3
  done
  kill "$pf" 2>/dev/null || true; wait "$pf" 2>/dev/null || true
  echo "${answer:-unverified}"
}
# starts PODS: how each of the pods started: the decision it recorded, with its own identity and TRAIN's entry.
starts() {
  local role uid name
  while read -r role uid name; do
    k a -n ztd-data logs "$name" -c atls-gateway --tail=-1 2>/dev/null | grep '^{' | jq -c --arg role "$role" --arg uid "$uid" \
      'select(.decision == "started") | {role: $role, uid: $uid, reason, identity, entry: .train.entryUUID, expected: .train.expectedCount}' | head -1
  done < <(jq -r '.[] | "\(.role) \(.uid) \(.name)"' <<<"$1") | jq -cs .
}
# writer ACTION RECORD: the publisher run by the list's own writer, outside the deployment.
writer() {
  OIDC_CLIENT_ID=publisher OIDC_CLIENT_SECRET=$train_secret OIDC_TOKEN_URL=${TSPA_URL%/tspa-service}/realms/test/protocol/openid-connect/token \
    scripts/train-publish/publish.sh "$1" --record "$2" --out "$work/writer" >>"$out/$form-writer.txt" 2>&1
}
# state_before, state_after: the release, the pods of both roles, the attester's pods, its material and what it
# gives, into before_* and after_*.
state_before() { before_revision=$(revision) before_releases=$(attester_releases) before_pods=$(gateway_pods) before_attester=$(attester_pods) before_material=$(material) before_presented=$(presented); before_used=$(used); }
state_after() { after_revision=$(revision) after_releases=$(attester_releases) after_pods=$(gateway_pods) after_attester=$(attester_pods) after_material=$(material) after_presented=$(presented); after_used=$(used); }
# readable NAME: what the attester gives was read, before and after: a value of neither version says nothing.
readable() { [ "$before_presented" != unverified ] && [ "$after_presented" != unverified ] || { fail "$form, $stage, $1: the attester's report could not be read, or is of neither version (${before_presented:0:12}, ${after_presented:0:12})"; return 1; }; }
# line NAME: one line in publication.jsonl, of the state before and after, rc, message, evidence, outcomes, asked_for,
# started and refused_starts.
line() {
  jq -cn --arg form "$form" --arg stage "$stage" --arg case "$1" --argjson exit "$rc" --arg message "${message//"$work"/<work>}" \
    --argjson evidence "${evidence:-null}" --argjson outcomes "$outcomes" --argjson started "$pod_starts" --argjson refused "$refused_starts" \
    --argjson rb "$before_revision" --argjson ra "$after_revision" --argjson lb "$before_releases" --argjson la "$after_releases" \
    --argjson pb "$before_pods" --argjson pa "$after_pods" --argjson ab "$before_attester" --argjson aa "$after_attester" \
    --argjson moved "${moved:-null}" --argjson back "$(grep -q 'the attester is back: ' "$out/$form-$stage-$1.txt" 2>/dev/null && echo true || echo false)" \
    --arg given "$(jq -r '.publication // empty' "${LIFECYCLE_PUBLISH_RECORD:-${LIFECYCLE_VERIFY_RECORD:-/dev/null}}" 2>/dev/null)" \
    --arg namespace "$(read_state k a get namespace ztd-data -o 'jsonpath={.metadata.uid}')" --argjson ids "$asked_for" --argjson ub "$before_used" --argjson ua "$after_used" \
    --argjson mb "$before_material" --argjson ma "$after_material" --arg vb "$before_presented" --arg va "$after_presented" \
    '{form: $form, stage: $stage, case: $case, exit: $exit, message: $message, train: $evidence, train_outcomes: $outcomes,
      namespace_uid: $namespace, publication_given: $given, train_publications: $ids, publications_used: {before: $ub, after: $ua},
      release_revision: {before: $rb, after: $ra}, attester_releases: {before: $lb, after: $la}, pods: {before: $pb, after: $pa}, attester: {before: $ab, after: $aa},
      material: {before: $mb, after: $ma}, presented: {before: $vb, after: $va}, started: $started, refused_starts: $refused,
      entry_moved_to: $moved, attester_put_back: $back}' >>"$out/publication.jsonl"
}
# attempt NAME: the installer's command for the attester and the gateway, with the environment it is called
# in. The evidence kept is of the publication before the run's first release (the gateway's own step repeats it);
# the outcome of every question of the run to TRAIN is in outcomes, the publication each asked for in asked_for.
# It leaves the state before and after in before_* and after_*, the exit status in rc, the refusal in
# message, the publisher's evidence in evidence, and one line in publication.jsonl.
attempt() {
  local name=$1 log=$out/$form-$stage-$1.txt
  rc=0 pod_starts="[]" refused_starts="[]" moved=null
  state_before
  install_releases a "$log" ztd-estserver ztd-cmcd "$gateway_release" || rc=$?
  [ -z "${watcher:-}" ] || { kill "$watcher" 2>/dev/null || true; wait "$watcher" 2>/dev/null || true; watcher=""; }
  state_after
  message=$(sed -nE 's/^(install-zone: |step .* FAILED: release [^:]*: )//p' "$log" | tail -1)
  evidence=$(sed -nE 's/^TRAIN (publish|verify): //p' "$log" | head -1)
  outcomes=$(sed -nE 's/^TRAIN (publish|verify): //p' "$log" | jq -cs 'map(.outcome)')
  asked_for=$(sed -nE 's/^TRAIN (publish|verify): //p' "$log" | jq -cs 'map(.publication.record // "" | split(";")[0] // "")')
  [ "$rc" != 0 ] || pod_starts=$(starts "$after_pods")
  if [ -s "$work/new-starts" ]; then
    refused_starts=$(sort -u "$work/new-starts" | jq -cs 'map(select(.reason == "own_measurement_refused") | {role, uid, reason, identity, code})')
    pod_starts=$(sort -u "$work/new-starts" | jq -cs --argjson before "$before_pods" 'map(select(.decision == "started" and (.uid as $u | all($before[]; .uid != $u))) | del(.decision, .code))')
  fi
  [ ! -s "$work/moved" ] || moved=$(cat "$work/moved")
  line "$name"
}
# unchanged: the release, its pods, the attester, its material and what it gives are those from before.
unchanged() {
  readable "$1" || return 1
  if [ "$before_revision" != "$after_revision" ] || [ "$before_pods" != "$after_pods" ]; then
    fail "$form, $stage, $1: refused, but the release or its pods changed: revision $before_revision to $after_revision"; return 1
  elif [ "$before_releases" != "$after_releases" ] || [ "$before_attester" != "$after_attester" ] || [ "$before_material" != "$after_material" ] || [ "$before_presented" != "$after_presented" ]; then
    fail "$form, $stage, $1: refused, but the attester or its material changed: $before_releases, $before_attester, $before_material, ${before_presented:0:12} to $after_releases, $after_attester, $after_material, ${after_presented:0:12}"; return 1
  elif [ "$before_used" != "$after_used" ]; then
    fail "$form, $stage, $1: refused, but a publication was used: $before_used to $after_used"; return 1
  fi
}
# left: what a refusal left, in words.
left() { echo "release at revision $after_revision, $(jq -r 'group_by(.role) | map("\(length) \(.[0].role)") | if . == [] then "no pod of either role" else join(" and ") + " pod as before" end' <<<"$after_pods"), $([ -z "$after_presented" ] && echo "no attester" || echo "the attester and its material as before, giving ${after_presented:0:12}…")"; }
# refused NAME REASON [OUTCOME] [STATUS]: the attempt failed for REASON (words of its message), with the
# publisher's OUTCOME and HTTP STATUS when it got that far, and left the release and both roles alone.
refused() {
  local name=$1 reason=$2 outcome=${3:-none} status=${4:-}
  attempt "$name"
  local got
  got=$(jq -r '.outcome // "none"' <<<"${evidence:-null}")
  if [ "$rc" = 0 ]; then fail "$form, $stage, $name: the gateway was deployed"
  elif [[ "$message" != *"$reason"* ]] || [ "$got" != "$outcome" ]; then
    fail "$form, $stage, $name: refused for another reason ($got): $message"
  elif [ -n "$status" ] && [ "$(jq -r '.tspa.status' <<<"$evidence")" != "$status" ]; then
    fail "$form, $stage, $name: TRAIN answered $(jq -r '.tspa.status' <<<"$evidence"), not $status"
  elif unchanged "$name"; then
    pass "$form, $stage, $name: refused$([ "$got" = none ] || echo " ($got)"); $(left)"
  fi
}
# second_question_lost: TRAIN answers the run's question before its first release and not the one of the
# gateway's own step: the connection the run asks through ends once the first proof is in its log.
second_question_lost() {
  # The form that writes to the list asks for its token first, so that is the question without an answer.
  local name=second-question-lost log=$out/$form-$stage-second-question-lost.txt first=verified lost=transport-failure
  [ "$form" = verify ] || { first=published; lost=token-failed; }
  ( until grep -q '^TRAIN ' "$log" 2>/dev/null; do sleep 0.1; done; kill "$tspa_pf" ) &
  watcher=$!
  attempt "$name"
  tspa_close; tspa_open a || { fail "$form, $stage, $name: no TRAIN stand-in"; return; }
  # The form whose deployment has no token of its own goes on without one.
  [ "$form" = publish ] || unset OIDC_TOKEN_URL OIDC_CLIENT_ID OIDC_CLIENT_SECRET
  if [ "$rc" = 0 ]; then fail "$form, $stage, $name: the gateway was deployed"
  elif [ "$outcomes" != "[\"$first\",\"$lost\"]" ] || [[ "$message" != *"$not_proven"* ]]; then fail "$form, $stage, $name: not the case: TRAIN answered $outcomes: $message"
  elif unchanged "$name"; then pass "$form, $stage, $name: TRAIN answered the run's first question ($first) and not its second; neither the gateway nor the attester was written: $(left)"
  fi
}
# publication_omitted: the measurement is in TRAIN, from an earlier publication, and this deployment's never was: the
# writer's was not made, or the deployment's own write is answered 200 and never stored.
publication_omitted() {
  local name=publication-omitted ids
  [ "$form" = verify ] || name=write-never-stored
  for_publication "$record" "$work/earlier.json"
  writer publish "$work/earlier.json" || fail "$form, $stage, $name: the earlier publication: $(tail -1 "$out/$form-writer.txt")"
  if [ "$form" = publish ]; then drop_writes true; refused "$name" "$not_proven" not-published-for-this-deployment 200; drop_writes false
  else refused "$name" "$not_proven" not-published-for-this-deployment; fi
  ids=$(jq -c .publication.listed <<<"${evidence:-null}")
  if [ "$ids" = "[\"$(published_as "$work/earlier.json")\"]" ] && jq -e --arg v "$value" 'index($v) != null' <<<"$(in_train)" >/dev/null; then
    pass "$form, $stage, $name: the measurement was in TRAIN all the while, under the earlier publication"
  else fail "$form, $stage, $name: not the case: TRAIN holds $(in_train), publications $ids"; fi
}
# publication_used_before: the writer publishes the measurement again under the id of a publication an earlier
# deployment of the gateway went ahead on.
publication_used_before() {
  for_publication "$record" "$work/used.json" "$last_used"
  writer publish "$work/used.json" || fail "$form, $stage, publication-used-before: $(tail -1 "$out/$form-writer.txt")"
  LIFECYCLE_VERIFY_RECORD=$work/used.json refused publication-used-before "the publication $last_used of the measurement record has already served a deployment"
}
# other_version NAME RECORD PUBLISHED: the record, under the publication the list holds for PUBLISHED, the record of
# the other version: refused, with both versions in TRAIN, the message naming the version that publication is for.
other_version() {
  local name=$1 published=$3
  LIFECYCLE_VERIFY_RECORD=$2 refused "$name" "was made for $(version_of "$published"), and this deployment is of $(version_of "$2")" publication-of-another-version
  if [ "$(jq -c .publication.listed <<<"${evidence:-null}")" = "[\"$(published_as "$published")\"]" ] \
      && [ "$(in_train)" = "$(jq -cs 'map(.measurement.value) | sort' "$out/record-1.json" "$out/record-2.json")" ]; then
    pass "$form, $stage, $name: TRAIN held both versions all the while, and that one publication"
  else fail "$form, $stage, $name: not the case: TRAIN holds $(in_train), publications $(jq -c .publication.listed <<<"${evidence:-null}")"; fi
}
# new_version_on_the_old_publication: the writer publishes the version in service again, for a deployment of its
# own, and the new version is given that publication.
new_version_on_the_old_publication() {
  for_publication "$other_record" "$work/older.json"
  writer publish "$work/older.json" || fail "$form, $stage, publication-of-the-older-version: $(tail -1 "$out/$form-writer.txt")"
  for_publication "$record" "$work/newer.json" "$(jq -r .publication "$work/older.json")"
  other_version publication-of-the-older-version "$work/newer.json" "$work/older.json"
}
# old_version_on_the_new_publication: the writer has published the new version ($given) and nobody has deployed it
# yet: the version in service, its own material and zone file, is given that publication.
old_version_on_the_new_publication() {
  version 1
  for_publication "$record" "$work/older.json" "$(jq -r .publication "$given")"
  other_version publication-of-the-newer-version "$work/older.json" "$given"
  version 2
}
# rebuilt_image_on_the_publication: the new version built again, so the same measurement under another image digest,
# is given the publication the writer made for the new version ($given).
rebuilt_image_on_the_publication() {
  digest_gateway=${digests[3]}
  zone_file a
  for_publication "$out/record-3.json" "$work/rebuilt.json" "$(jq -r .publication "$given")"
  other_version publication-of-the-same-measurement "$work/rebuilt.json" "$given"
  version 2
}
# rolled_back: the first version again, as any deployment: with a publication of its own.
rolled_back() {
  stage=rollback
  step "Back to the first version, with a publication of its own"
  version 1
  tspa_open a || { fail "no TRAIN stand-in"; finish verify-train-publication; }
  unset OIDC_TOKEN_URL OIDC_CLIENT_ID OIDC_CLIENT_SECRET
  for_publication "$record" "$given"
  writer publish "$given" || fail "$form, $stage: the writer's publication: $(tail -1 "$out/$form-writer.txt")"
  LIFECYCLE_VERIFY_RECORD=$given deployed "$form"
  writer prune "$record" || fail "$form, $stage: the writer's prune: $(tail -1 "$out/$form-writer.txt")"
  if [ "$(in_train)" = "[\"$value\"]" ]; then pass "$form, $stage: the entry holds the running version's measurement alone"
  else fail "$form, $stage: the entry holds $(in_train)"; fi
  tspa_close
}
# entry_moved: the measurement leaves the gateway's entry for one under another identity once the run has
# brought the attester to the new material; the new pods then ask. Their refusals are kept as they come, since the
# pods go when helm rolls back.
entry_moved() {
  local name=entry-under-another-identity pod role version=$work/material-before
  k a -n ztd-mgmt get secret cmcd-material -o jsonpath='{.metadata.resourceVersion}' >"$version"
  rm -f "$work/moved"; : >"$work/new-starts"
  (
    until now=$(k a -n ztd-mgmt get secret cmcd-material -o jsonpath='{.metadata.resourceVersion}' 2>/dev/null) && [ "$now" != "$(cat "$version")" ]; do sleep 1; done
    writer remove "$record" || true; writer publish "$work/elsewhere.json" || true
    entry >"$work/moved" || true
    while sleep 2; do
      k a -n ztd-data get pods -l app.kubernetes.io/name=atls-gateway --no-headers -o custom-columns=NAME:.metadata.name,ROLE:.metadata.labels.'app\.kubernetes\.io/component',UID:.metadata.uid 2>/dev/null | while read -r pod role uid; do
        k a -n ztd-data logs "$pod" -c atls-gateway --tail=-1 2>/dev/null </dev/null | grep '^{' | jq -c --arg role "$role" --arg uid "$uid" \
          'select(.reason == "own_measurement_refused" or .decision == "started") | {role: $role, uid: $uid, decision, reason, identity, code, entry: .train.entryUUID, expected: .train.expectedCount}' >>"$work/new-starts" || true
      done || true
    done
  ) &
  watcher=$!
  STEP_TIMEOUT=2m attempt "$name"
  rm -f "$work/new-starts" "$work/moved"
  readable "$name" || true
  # TRAIN as it was before the case.
  writer remove "$work/elsewhere.json" || true; writer publish "$other_record" || fail "$form, $stage, $name: the list was not put back: $(tail -1 "$out/$form-writer.txt")"
  if [ "$rc" = 0 ]; then fail "$form, $stage, $name: the gateway was deployed"; return
  elif ! jq -e --arg v "$value" '.identity == "spiffe://elsewhere.example/gateway" and (.values | index($v) != null)' <<<"$moved" >/dev/null; then
    fail "$form, $stage, $name: the list did not hold the measurement under another identity: $moved"; return
  elif [ "$pod_starts" != "[]" ]; then fail "$form, $stage, $name: a new pod served: $pod_starts"; return
  elif ! jq -e --arg id "$(jq -r .serviceTypeIdentifier "$record")" --argjson before "$before_pods" 'length > 0 and ([.[].role] | unique) == ["egress", "ingress"]
      and all(.identity == $id and .code == "CHAN-MEASUREMENT-UNPUBLISHED" and (.uid as $u | all($before[]; .uid != $u)))' <<<"$refused_starts" >/dev/null; then
    fail "$form, $stage, $name: the new pods did not refuse to serve for want of their own entry: $refused_starts: $message"; return
  elif [ "$after_revision" != $((before_revision + 2)) ]; then fail "$form, $stage, $name: not an upgrade that helm rolled back: revision $before_revision to $after_revision"; return
  elif [ "$before_pods" != "$after_pods" ]; then fail "$form, $stage, $name: the pods in service changed: $before_pods to $after_pods"; return
  elif ! jq -en --argjson b "$before_releases" --argjson a "$after_releases" '($b | keys) == ["ztd-cmcd", "ztd-estserver"] and $a == ($b | map_values(. + 2))' >/dev/null; then
    fail "$form, $stage, $name: not an upgrade of the attester's two releases that was rolled back: $before_releases to $after_releases"; return
  elif ! grep -q 'the attester is back: ' "$out/$form-$stage-$name.txt" || ! jq -e --argjson before "$before_material" 'all(.version as $v | all($before[]; .version != $v))' <<<"$after_material" >/dev/null \
      || ! jq -e --argjson before "$before_attester" 'all(.uid as $u | all($before[]; .uid != $u))' <<<"$after_attester" >/dev/null; then
    fail "$form, $stage, $name: the attester was not changed and put back: $before_material to $after_material, $before_attester to $after_attester"; return
  elif [ "$(jq -c 'map({name, content})' <<<"$before_material")" != "$(jq -c 'map({name, content})' <<<"$after_material")" ] || [ "$before_presented" != "$after_presented" ] \
      || ! jq -e '([.[].role] | unique) == ["cmcd", "estserver"] and all(.ready)' <<<"$after_attester" >/dev/null; then
    fail "$form, $stage, $name: the gateway in service was left with another attester: $before_material, ${before_presented:0:12} to $after_material, ${after_presented:0:12}, $after_attester"; return
  fi
  if [ "$after_used" != "$(jq -c --argjson ids "$asked_for" '. + $ids[-1:] | sort' <<<"$before_used")" ]; then
    fail "$form, $stage, $name: the publication was not marked as used: $before_used to $after_used"; return
  fi
  pass "$form, $stage, $name: the new pods of both roles asked TRAIN under the identity of their certificate, found no entry and did not serve; helm rolled back (revision $before_revision to $after_revision), the pods in service are the ones from before, and the attester, upgraded and put back, gives ${after_presented:0:12}… again, from the material of before"
  # A pod of the version in service that starts again: it serves only if the attester gives its own version.
  local old serving
  name=serving-version-starts-again rc=0 message="" evidence="" outcomes="[]" asked_for="[]" pod_starts="[]" refused_starts="[]" moved=null
  state_before
  old=$(jq -r 'map(select(.role == "ingress"))[0].name' <<<"$before_pods")
  k a -n ztd-data delete pod "$old" --wait=true >/dev/null
  k a -n ztd-data rollout status deploy/ztd-atls-gateway-ingress --timeout=180s >/dev/null || rc=1
  state_after
  serving=$(jq -c --argjson before "$before_pods" 'map(select(.uid as $u | all($before[]; .uid != $u)))' <<<"$after_pods")
  pod_starts=$(starts "$serving")
  line "$name"
  if [ "$rc" = 0 ] && jq -e --arg id "$(jq -r .serviceTypeIdentifier "$record")" 'length == 1 and all(.role == "ingress" and .reason == "evidence_verified" and .identity == $id and .expected > 0)' <<<"$pod_starts" >/dev/null \
      && jq -e 'length == 1 and all(.ready)' <<<"$serving" >/dev/null && [ "$after_presented" = "$before_presented" ]; then
    pass "$form, $stage, $name: a pod of the version in service, deleted, came back ready on its own measurement"
  else
    fail "$form, $stage, $name: $pod_starts, $after_pods"
  fi
}
# deployed ACTION: the attempt went ahead on the publisher's proof, and both roles run the new version:
# every pod is new, ready, of the version's image, and started on evidence it verified and on its own
# measurement in TRAIN, under the identity of its certificate and in the entry the publisher proved.
deployed() {
  local outcome role pod uid n=0 ok=true
  [ "$1" = publish ] && outcome=published || outcome=verified
  attempt confirmed
  if [ "$rc" != 0 ]; then fail "$form, $stage, confirmed: refused: $message"; return; fi
  if ! jq -e --arg v "$value" --arg o "$outcome" '.outcome == $o and (.after | index($v) != null)
      and ($o != "published" or (.before | index($v) == null))' <<<"${evidence:-null}" >/dev/null; then
    fail "$form, $stage, confirmed: deployed without the proof that this run published it: $evidence"; return
  fi
  if ! jq -e --argjson before "$before_attester" '([.[].role] | unique) == ["cmcd", "estserver"] and all(.ready and (.uid as $u | all($before[]; .uid != $u)))' \
      <<<"$after_attester" >/dev/null || ! jq -e --argjson before "$before_material" 'length == 2 and all(.version as $v | all($before[]; .version != $v))' \
      <<<"$after_material" >/dev/null; then
    fail "$form, $stage, confirmed: the same run did not bring the attester to the new material: $before_attester, $before_material to $after_attester, $after_material"; return
  fi
  if [ "$after_presented" != "$value" ]; then fail "$form, $stage, confirmed: the attester gives ${after_presented:0:12}, not the version's measurement"; return; fi
  last_used=$(jq -r '.[-1] // ""' <<<"$asked_for")
  if [ -z "$last_used" ] || [ "$after_used" != "$(jq -c --arg p "$last_used" '. + [$p] | sort' <<<"$before_used")" ]; then
    fail "$form, $stage, confirmed: not deployed on a publication of its own: asked for $asked_for, used $before_used to $after_used"; return
  fi
  if [ "$after_revision" != $((before_revision + 1)) ]; then fail "$form, $stage, confirmed: revision $before_revision to $after_revision"; return; fi
  for role in ingress egress; do
    jq -e --arg role "$role" --arg image "$digest_gateway" --argjson before "$before_pods" '
      [.[] | select(.role == $role)] | length > 0 and all(.ready and .image == $image and (.uid as $u | all($before[]; .uid != $u)))' \
      <<<"$after_pods" >/dev/null || { ok=false; fail "$form, $stage, confirmed, $role: not a new, ready pod of the version's image: $after_pods"; }
    for pod in $(jq -r --arg role "$role" '.[] | select(.role == $role) | .name' <<<"$after_pods"); do
      uid=$(jq -r --arg p "$pod" '.[] | select(.name == $p) | .uid' <<<"$after_pods")
      if jq -e --arg uid "$uid" --arg id "$(jq -r .serviceTypeIdentifier "$record")" --arg entry "$(jq -r .uuid <<<"$evidence")" \
          'any(.[]; .uid == $uid and .reason == "evidence_verified" and .identity == $id and .entry == $entry)' <<<"$pod_starts" >/dev/null; then n=$((n + 1))
      else ok=false; fail "$form, $stage, confirmed, $role: the pod did not start on evidence it verified and its own entry in TRAIN: $pod_starts"; fi
    done
  done
  [ "$ok" = false ] || pass "$form, $stage, confirmed ($outcome ${value:0:12}…): revision $before_revision to $after_revision, both roles on new, ready pods ($n) of the version's image, on a publication used by no deployment before, started on evidence they verified and on their own entry in TRAIN, under $(jq -r .serviceTypeIdentifier "$record"); the attester on its new material in the same run, giving ${after_presented:0:12}…"
}
# version N: what the run deploys from now on: the zone file, the configuration, the signed material, and
# the measurement record.
version() {
  config_dir=$work/config-$1 material=$work/material-$1 record=$out/record-$1.json
  digest_gateway=${digests[$1]} other_record=$out/record-$((3 - $1)).json
  value=$(jq -r .measurement.value "$record")
  zone_file a
}

step "Two versions of the gateway: two image digests, two attested configurations, two measurements"
digests=("" "$digest_gateway")
for n in 2 3; do   # 3: the second version built again, with another label and so another digest
  docker build -q --platform "$platform" --label ztd.facis.io/proof-version=$n -f deployment/docker/atls-gateway/Dockerfile \
    -t "$host_reg/atls-gateway:atls-$n" . >/dev/null
  docker push -q "$host_reg/atls-gateway:atls-$n" >/dev/null
  digests+=("$(docker image inspect --format '{{json .RepoDigests}}' "$host_reg/atls-gateway:atls-$n" | jq -r --arg r "$host_reg/atls-gateway@" '[.[] | select(startswith($r))][0] | sub(".*@"; "")')")
done
mkdir "$work/config-1" "$work/config-2"
cp deployment/attestation/zone-a.json "$work/config-1/"
jq '(.components[] | select(.name == "atls-gateway") | .oci_config.process.env) += ["PROOF_VERSION=2"]' deployment/attestation/zone-a.json >"$work/config-2/zone-a.json"
for n in 1 2; do
  scripts/attestation-provision/sign.sh --key "$pki/signer.key" --cert "$pki/signer.pem" --ca "$pki/metadata-ca.pem" \
    --zone "$work/config-$n/zone-a.json" --out "$work/material-$n" --signed-at "$started" --bin "$work/bin" >>"$out/sign-a.log" 2>&1
  digest_gateway=${digests[$n]}
  record a "$out/record-$n.json" "" "$work/material-$n"
done
digest_gateway=${digests[3]}
record a "$out/record-3.json" "" "$work/material-2"
if jq -es '.[0].image != .[1].image and .[0].measurement.value != .[1].measurement.value
    and (.[2].image | IN($two[0].image, $two[1].image) | not) and .[2].measurement == .[1].measurement' \
    --slurpfile two <(cat "$out/record-1.json" "$out/record-2.json") "$out/record-1.json" "$out/record-2.json" "$out/record-3.json" >/dev/null; then
  pass "the two versions differ in image digest and in measurement ($(jq -r '.measurement.value[:12]' "$out/record-1.json")…, $(jq -r '.measurement.value[:12]' "$out/record-2.json")…), and the second built again in the digest alone"
else
  fail "the two versions are not two versions"; finish verify-train-publication
fi
k a -n ztd-data create secret tls atls-gateway-tls --cert="$pki/gateway-a.pem" --key="$pki/gateway-a.key" >/dev/null

last_used=""   # the publication of the last deployment that went ahead
for form in publish verify; do
  for stage in install upgrade; do
    step "$stage, $([ "$form" = publish ] && echo "the deployment publishes" || echo "another writer publishes and the deployment proves it")"
    version "$([ "$stage" = install ] && echo 1 || echo 2)"
    tspa_open a || { fail "no TRAIN stand-in"; finish verify-train-publication; }
    train_before=$(in_train)
    # The deployment's record, for a publication of its own.
    given=$work/given.json
    for_publication "$record" "$given"
    named=LIFECYCLE_PUBLISH_RECORD
    if [ "$form" = verify ]; then named=LIFECYCLE_VERIFY_RECORD; fi
    # The record: none; this version's measurement with another version's image; this image with another
    # version's measurement, which is not the one of the material the same run delivers.
    refused no-record "deployed only with its measurement in TRAIN"
    if [ "$form:$stage" = publish:install ]; then
      export "$named=$given"
      refused marks-namespace-missing "(kubectl --context kind-$(cluster_of a) create namespace $marks); if it was there before, the marks are gone with it"
      if k a get namespace "$marks" >/dev/null 2>&1; then fail "$form, $stage, marks-namespace-missing: the run made the namespace $marks"; fi
      k a create namespace "$marks" >/dev/null   # the operator's step, once in the cluster's life
    fi
    jq --slurpfile o "$other_record" '.image = $o[0].image' "$given" >"$work/mixed-image.json"
    export "$named=$work/mixed-image.json"
    refused record-of-another-image "not of the image this release runs"
    jq --slurpfile o "$other_record" '.measurement = $o[0].measurement' "$given" >"$work/mixed-configuration.json"
    export "$named=$work/mixed-configuration.json"
    refused record-of-another-configuration "not of the attestation material this run delivers"
    # The version's own measurement, published where no peer looks for it.
    jq '.serviceTypeIdentifier = "spiffe://elsewhere.example/gateway"' "$given" >"$work/elsewhere.json"
    export "$named=$work/elsewhere.json"
    refused record-of-another-identity "the identity its peers look up"
    export "$named=$given"
    not_proven="not proven published in TRAIN"
    TSPA_URL=http://127.0.0.1:1/tspa-service refused train-unreachable "$not_proven" transport-failure
    if [ "$form" = publish ]; then
      OIDC_CLIENT_ID=weak refused write-refused "$not_proven" write-rejected 403
      OIDC_CLIENT_ID=ghost refused write-ignored "$not_proven" write-unconfirmed 200
    else
      unset OIDC_TOKEN_URL OIDC_CLIENT_ID OIDC_CLIENT_SECRET
      refused not-published-yet "$not_proven" not-published
    fi
    if [ "$(in_train)" = "$train_before" ]; then pass "$form, $stage: TRAIN still holds $train_before after these refusals"
    else fail "$form, $stage: TRAIN changed from $train_before to $(in_train)"; fi
    # The read that diverges: the write is stored, and readers are still answered with the list from before.
    stale_reads true
    if [ "$form" = verify ] && writer publish "$given"; then fail "$form, $stage: the writer called a write it could not read back published"; fi
    refused read-diverges "$not_proven" not-published
    seen=$(in_train)
    stale_reads false
    if [ "$seen" = "$train_before" ] && jq -e --arg v "$value" 'index($v) != null' <<<"$(in_train)" >/dev/null; then
      pass "$form, $stage, read-diverges: the write was stored and readers were still given $seen, which is what the refusal was for"
    else
      fail "$form, $stage, read-diverges: readers were given $seen, and the list holds $(in_train)"
    fi
    second_question_lost
    if [ "$stage" = upgrade ]; then entry_moved; fi
    for_publication "$record" "$given"
    publication_omitted
    # The form that publishes makes its own id on every run, so nobody can give it a used one.
    if [ "$form" = verify ]; then
      publication_used_before
      if [ "$stage" = upgrade ]; then new_version_on_the_old_publication; fi
    fi
    # The list back as it was before the stage, so that the next run cannot find the
    # measurement already there.
    if [ "$stage" = install ]; then writer remove "$record" || true; else writer prune "$other_record" || true; fi
    if [ "$(in_train)" != "$train_before" ]; then fail "$form, $stage: the list was not put back to $train_before: $(in_train)"; fi
    # The same command again, with TRAIN's answer the only difference.
    if [ "$form" = verify ]; then
      writer publish "$given" || fail "$form, $stage: the writer's publication: $(tail -1 "$out/$form-writer.txt")"
      if [ "$stage" = upgrade ]; then rebuilt_image_on_the_publication; old_version_on_the_new_publication; fi
    fi
    deployed "$form"
    if [ "$form" = verify ]; then writer prune "$record" || fail "$form, $stage: the writer's prune: $(tail -1 "$out/$form-writer.txt")"; fi
    if [ "$(in_train)" = "[\"$value\"]" ]; then pass "$form, $stage: the entry holds the running version's measurement alone"
    else fail "$form, $stage: the entry holds $(in_train)"; fi
    unset "$named"
    tspa_close
  done
  if [ "$form" = verify ]; then rolled_back; fi
  # The next form starts as this one did: no release, no entry.
  tspa_open a
  KUBECONFIG="$work/kubeconfig-a" LIFECYCLE_RELEASE=$gateway_release LIFECYCLE_NAMESPACE=ztd-data scripts/lifecycle.sh uninstall >"$out/$form-uninstall.txt" 2>&1 \
    || fail "$form: the uninstall: $(tail -1 "$out/$form-uninstall.txt")"
  writer remove "$record" || fail "$form: the removal of the entry: $(tail -1 "$out/$form-writer.txt")"
  k a -n ztd-data wait --for=delete pod -l app.kubernetes.io/name=atls-gateway --timeout=120s >/dev/null 2>&1 || true
  if [ "$(revision):$(gateway_pods):$(in_train)" = "0:[]:[]" ]; then pass "$form: uninstalled, no pod of either role, no entry in TRAIN"
  else fail "$form: left behind: revision $(revision), pods $(gateway_pods), TRAIN $(in_train)"; fi
  tspa_close
done
# The zone's uninstall goes further: it takes the gateway's namespace, with every object in it. The record of the
# last deployment again, its measurement published again under the same id.
step "The gateway's namespace deleted too, and the publication of the last deployment given again"
stage=namespace-deleted
tspa_open a || { fail "no TRAIN stand-in"; finish verify-train-publication; }
unset OIDC_TOKEN_URL OIDC_CLIENT_ID OIDC_CLIENT_SECRET
namespace_before=$(read_state k a get namespace ztd-data -o 'jsonpath={.metadata.uid}')
k a delete namespace ztd-data --timeout=240s >"$out/$form-$stage.txt" 2>&1 || fail "$form, $stage: the namespace was not deleted: $(tail -1 "$out/$form-$stage.txt")"
k a create namespace ztd-data >/dev/null
k a -n ztd-data create secret tls atls-gateway-tls --cert="$pki/gateway-a.pem" --key="$pki/gateway-a.key" >/dev/null
namespace_after=$(read_state k a get namespace ztd-data -o 'jsonpath={.metadata.uid}')
if [ -n "$namespace_before" ] && [ -n "$namespace_after" ] && [ "$namespace_before" != "$namespace_after" ]; then pass "$form, $stage: the gateway's namespace is another object than before, made empty but for its certificate"
else fail "$form, $stage: the namespace is the one from before: $namespace_before, $namespace_after"; fi
publication_used_before
tspa_close
digest_gateway=${digests[1]}
