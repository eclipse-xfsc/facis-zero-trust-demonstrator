#!/usr/bin/env bash
# Deploy or uninstall one Helm release. The ORCE lifecycle Builder Node runs this script; it can
# also be run by hand to reproduce a single step.
#
#   LIFECYCLE_RELEASE=r LIFECYCLE_NAMESPACE=ns LIFECYCLE_CHART=path|oci://… \
#   LIFECYCLE_VALUES_FILE=values.json scripts/lifecycle.sh deploy
#   LIFECYCLE_RELEASE=r LIFECYCLE_NAMESPACE=ns scripts/lifecycle.sh uninstall
#   (the variables of deploy, with a record) scripts/lifecycle.sh prove
#
# prove is a deploy that stops where helm would start: what deploy checks of the record is checked, its
# measurement is published, or proven published, in TRAIN, and nothing is changed on the cluster. The zone installer
# runs it before the first release of a run that installs the attested gateway; the ORCE node offers
# deploy and uninstall only.
#
# Optional: LIFECYCLE_TIMEOUT (default 5m); LIFECYCLE_WAIT_FOR_JOBS=true also waits for the
# release's Jobs to complete (the zone installer sets it for the zone-policy release);
# LIFECYCLE_POST_RENDERER names an installed Helm post-renderer plugin for the dry run and the
# deploy (the zone installer's admission release: ztd-webhook-scope); LIFECYCLE_TAKE_OWNERSHIP=true
# adopts objects another release or kubectl created (helm --take-ownership) and turns the rollback on
# failure off - rolling back an adoption would delete the adopted objects, which are in the new
# revision only; a failed adoption is re-run instead.
# LIFECYCLE_PUBLISH_RECORD=<measurement record> adds the TRAIN publication step around a deploy
# (scripts/train-publish/publish.sh, docs/train-publish.md): the record's reference measurement is
# published, and proven published, before the server dry-run, and the entry is pruned to it once
# the release is ready. Each run publishes under a new publication id of its own, and the list read back must
# hold that one: a write the list's server answers and never stores is seen although an earlier publication
# left the measurement there. The publisher reads its own variables from the environment (TSPA_URL,
# TSPA_FRAMEWORK, OIDC_TOKEN_URL with OIDC_CLIENT_ID and OIDC_CLIENT_SECRET, or TSPA_TOKEN_FILE).
# A publication that is not proven fails the deployment before helm runs anything. An uninstall
# leaves the TRAIN entry as it is: removing a component's measurement is an operator's decision.
# LIFECYCLE_VERIFY_RECORD=<measurement record> is the other form, for a framework whose list one
# writer keeps (scripts/train-writer): the deploy writes nothing and proves that the record's
# measurement is already published (TSPA_URL and TSPA_FRAMEWORK only, no token), by the publication made for
# this deployment: the record names it (publication, a UUID) and the entry must hold it, with the image and the
# measurement it was made for. The measurement left there by an earlier publication does not count, nor does
# the publication of the other version during an upgrade, while the entry holds both.
# A publication serves one deployment in the whole cluster, in either form: before anything is written, deploy
# marks its id as used, a ConfigMap ztd-publication-<id> in the namespace ztd-publications, created once or not
# at all. That namespace is the cluster operator's, made once before the first deployment, and belongs to no
# release, so removing one, or its namespace, does not take the mark away; without it a deployment with a record
# is refused, since the marks may have gone with it. The caller's identity needs get on it, and get and create
# on the ConfigMaps in it. A record whose publication is marked is refused, by prove too.
# A deployment that fails after that mark has used its publication: in the second form the next attempt needs
# a record with a new id, published by the writer.
# LIFECYCLE_BEFORE_DEPLOY=<executable> is run once, after the publication is proven and the server
# dry-run is accepted and before helm changes anything: what has to be in place with the release and must
# not be there without it (the zone installer's new attestation material). It failing stops the deployment.
# An attested endpoint, a chart with the annotation ztd.facis.io/attested-endpoint, is deployed only
# with one of the two, on every deployment, upgrades included (ZT-35), and only with the record of
# what is about to run: the component the annotation names, the one image the chart renders, and the
# measurement computed again from the attestation configuration it renders. Without a record:
# publicationRequired, and nothing is created.
#
# Protocol on stdout: zero or more `EVENT_JSON=<json>` progress lines, then exactly one
# `RESULT_JSON=<json>` line, also on failure. Exit status 0 means ok:true, 1 a reported failure.
# Everything else goes to stderr. Secrets are masked before anything is printed.
#
# The namespace must already exist: this script never creates or deletes namespaces. The BDD
# pool chart provisions them together with the bindings this identity needs.
set -euo pipefail

action="${1:-}"
release="${LIFECYCLE_RELEASE:-}"
namespace="${LIFECYCLE_NAMESPACE:-}"
chart="${LIFECYCLE_CHART:-}"
values_file="${LIFECYCLE_VALUES_FILE:-}"
timeout="${LIFECYCLE_TIMEOUT:-5m}"
wait_for_jobs=()
[ "${LIFECYCLE_WAIT_FOR_JOBS:-false}" = true ] && wait_for_jobs=(--wait-for-jobs)
render_flags=()
[ -z "${LIFECYCLE_POST_RENDERER:-}" ] || render_flags+=(--post-renderer "$LIFECYCLE_POST_RENDERER")
rollback=(--rollback-on-failure)
if [ "${LIFECYCLE_TAKE_OWNERSHIP:-false}" = true ]; then render_flags+=(--take-ownership); rollback=(); fi
publish_record="${LIFECYCLE_PUBLISH_RECORD:-}"
verify_record="${LIFECYCLE_VERIFY_RECORD:-}"
before_deploy="${LIFECYCLE_BEFORE_DEPLOY:-}"
record="${publish_record:-$verify_record}"
publisher="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/train-publish/publish.sh"
marks_namespace=ztd-publications   # where a publication is marked as used
marked=""   # the id of this deployment's publication, once it is marked as used
publication='{}'   # the publisher's evidence line per step, carried in the result

work="$(mktemp -d)"
result_printed=false

# Exactly one result line, whatever happens: an unexpected failure after this point still
# reports ok:false instead of leaving the caller without an outcome.
finish() {
  local status=$?
  if [ "$result_printed" = false ]; then
    printf 'RESULT_JSON=%s\n' "$(jq -cn --arg action "$action" \
      '{ok: false, action: $action, error: {code: "systemError", message: "the lifecycle script stopped unexpectedly"}}')"
    status=1
  fi
  rm -rf "$work"
  exit "$status"
}
trap finish EXIT

event() {
  printf 'EVENT_JSON=%s\n' "$(jq -cn --arg action "$action" --arg step "$1" --arg status "$2" \
    '{action: $action, step: $step, status: $status}')"
}

# Mask anything that looks like a credential before it can reach a log, the ORCE context or
# the evidence: key=value and key: value pairs, quoted or not (Helm output quotes values), bearer
# tokens, and JWTs. The Builder Node masks the same way.
mask() {
  sed -E \
    -e 's/((password|passwd|secret|token|apikey|api-key|client-secret)[^=:]{0,20}[=:][[:space:]]*["'"'"']?)[^[:space:],"'"'"'}]+/\1[masked]/Ig' \
    -e 's/(Bearer[[:space:]]+)[A-Za-z0-9._~+/=-]+/\1[masked]/g' \
    -e 's/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/[masked-jwt]/g'
}

# sha256sum in the ORCE image, shasum on a developer's Mac.
sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

cluster_id() {
  kubectl get namespace kube-system -o jsonpath='{.metadata.uid}' 2>/dev/null || true
}

# result <ok> <extra-json>: print the one result line and exit accordingly.
result() {
  local ok="$1" extra="$2" output=""
  [ -f "$work/helm.out" ] && output="$(mask <"$work/helm.out" | tail -c 8000)"
  result_printed=true
  printf 'RESULT_JSON=%s\n' "$(jq -cn \
    --argjson ok "$ok" --arg action "$action" --arg release "$release" \
    --arg namespace "$namespace" --arg cluster "$(cluster_id)" \
    --arg helm "$(helm version --short 2>/dev/null || true)" --arg output "$output" \
    --argjson extra "$extra" --argjson publication "$publication" \
    '{ok: $ok, action: $action, release: $release, namespace: $namespace,
      clusterId: $cluster, helmVersion: $helm, output: $output} + $extra
     + (if $publication == {} then {} else {publication: $publication} end)')"
  [ "$ok" = true ] && exit 0 || exit 1
}

# fail <code> <message> [field]: a reported failure. A field names the parameter at fault.
fail() {
  local field="${3:-}"
  event "$action" failed
  result false "$(jq -cn --arg code "$1" --arg message "$2" --arg field "$field" \
    '{error: ({code: $code, message: $message} + (if $field == "" then {} else {field: $field} end))}')"
}

# train_publish <publish|prune|verify>: the TRAIN publication step with the record. The publisher proves
# its own action by reading the trust list back and writes one evidence line, with no secret in
# it; that line lands in the result under publication.<step>. Its exit status is returned:
# 0 proven, 1 not proven or the TSPA unreachable, 2 a record or configuration it refused.
train_publish() {
  local step="$1" rc=0 line
  event "$step" running
  "$publisher" "$step" --record "$record" --out "$work/train-publish" \
    >"$work/$step.out" 2>"$work/$step.err" || rc=$?
  line="$(sed -n 's/^EVENT_JSON=//p' "$work/$step.out" | tail -1)"
  if ! jq -e . <<<"$line" >/dev/null 2>&1; then line='{"outcome": "none"}'; fi   # refused before any call
  publication="$(jq -c --arg s "$step" --argjson e "$line" '. + {($s): $e}' <<<"$publication")"
  return "$rc"
}
# train_note: what a failure after a proven publication leaves in TRAIN, or asks of the next attempt, for its message.
train_note() {
  if [ -n "$marked" ] && [ -n "$verify_record" ]; then
    printf '; the publication %s is used: another attempt needs a record with a new one, published' "$marked"
  fi
  if [ "$(jq -r '.publish.outcome // empty' <<<"$publication")" = published ]; then
    printf '; the TRAIN entry keeps the previous and the new measurement until the next proven publication or a prune by hand'
  fi
}

# The parameters are checked here as well as in the Builder Node, so a hand-run of the script
# refuses the same inputs.
[[ "$action" == deploy || "$action" == uninstall || "$action" == prove ]] \
  || fail invalidAction "action must be deploy, uninstall or prove" action
[[ "$release" =~ ^[a-z0-9]([-a-z0-9]{0,51}[a-z0-9])?$ ]] \
  || fail invalidParameter "release must be a DNS-1123 label of at most 53 characters" release
[[ "$namespace" =~ ^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$ ]] \
  || fail invalidParameter "namespace must be a DNS-1123 label" namespace

event validate running
# prove writes nothing into the namespace, which a release of the same run may still have to create.
if [ "$action" != prove ] && ! kubectl get namespace "$namespace" -o name >"$work/ns.out" 2>&1; then
  if grep -qi forbidden "$work/ns.out"; then
    fail namespaceNotPermitted "this identity may not deploy into namespace $namespace" namespace
  fi
  if grep -qi notfound "$work/ns.out"; then
    fail namespaceNotFound "namespace $namespace does not exist; it is provisioned, never created here" namespace
  fi
  fail clusterUnreachable "the Kubernetes API could not be reached"
fi

if [ "$action" = uninstall ]; then
  event uninstall running
  if ! helm status "$release" --namespace "$namespace" >/dev/null 2>&1; then
    fail releaseNotFound "no release $release in namespace $namespace"
  fi
  if ! helm uninstall "$release" --namespace "$namespace" --wait=watcher --timeout "$timeout" \
      >"$work/helm.out" 2>&1; then
    fail uninstallFailed "helm uninstall did not complete"
  fi
  event uninstall succeeded
  result true '{}'
fi

# deploy, and prove up to the publication
[ -n "$chart" ] || fail invalidParameter "chart is required" chart
[ -f "$values_file" ] || fail invalidParameter "values file is required" values
# What is checked is what is deployed and published: the values and the record are read once.
cp "$values_file" "$work/values"
values_file="$work/values"

# The release hash evidence: what was deployed (chart) with what (values).
if [ -d "$chart" ]; then
  chart_digest="sha256:$(cd "$chart" && find . -type f -print0 | LC_ALL=C sort -z \
    | xargs -0 bash -c "$(declare -f sha256); sha256 \"\$@\"" _ | sha256 | cut -d' ' -f1)"
elif [ -f "$chart" ]; then
  chart_digest="sha256:$(sha256 "$chart" | cut -d' ' -f1)"
elif [[ "$chart" == oci://*@sha256:* ]]; then
  chart_digest="${chart##*@}"
else
  fail invalidParameter "chart must be a local chart or an oci:// reference pinned by digest" chart
fi
values_hash="sha256:$(sha256 "$values_file" | cut -d' ' -f1)"

# rejected <what>: helm refused the chart with these values, before anything was persisted.
rejected() {
  if grep -q "values don't meet the specifications of the schema" "$work/helm.out"; then
    fail valuesSchemaRejected "the chart rejected the deployment values; nothing was created$(train_note)"
  fi
  fail dryRunRejected "$1 refused the release; nothing was created$(train_note)"
}

# record_matches <component>: the record is of that component of $work/zone.json and of its zone, with the
# measurement that configuration gives: sha256(config || rootfs), config being the sha256 of the OCI
# configuration as canonical JSON, the computation of internal/atls/provision (CMC's CalculateSpecHash).
# A configuration the two write differently refuses a good record, never accepts another one.
record_matches() {
  python3 - "$work/zone.json" "$record" "$1" 2>/dev/null <<'PY'
import hashlib, json, sys
zone, record = (json.load(open(p, encoding="utf-8")) for p in sys.argv[1:3])
sha = lambda b: hashlib.sha256(b).hexdigest()
component, = [c for c in zone["components"] if c["name"] == sys.argv[3]]
config = sha(json.dumps(component["oci_config"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())
rootfs = component["rootfs_sha256"]
value = sha(bytes.fromhex(config) + bytes.fromhex(rootfs))
m = record["measurement"]
sys.exit(not (record["component"] == sys.argv[3] and zone["zone"] == record["zone"]
              and (m["value"], m["configSha256"], m["rootfsSha256"]) == (value, config, rootfs)))
PY
}

# record_identity: the identity the record publishes under is the one the peers look up, the URI of the
# certificate the endpoint presents to them, read from the Secret its rendering names (annotation
# ztd.facis.io/identity-secret). Published under another, the measurement is in TRAIN and no peer finds it.
record_identity() {
  local secret uris identity
  command -v openssl >/dev/null || fail systemError "openssl is needed to read the endpoint's certificate; nothing was created"
  secret="$(sed -nE 's#^[[:space:]]+"?ztd\.facis\.io/identity-secret"?:[[:space:]]*"?([a-z0-9.-]+)"?[[:space:]]*$#\1#p' "$work/rendered.yaml" | sort -u)"
  [[ "$secret" =~ ^[a-z0-9.-]+$ ]] \
    || fail publishRefused "the chart names no single Secret of the certificate its pods present (ztd.facis.io/identity-secret), so the record's identity cannot be held to it; nothing was created"
  uris="$(kubectl get secret "$secret" --namespace "$namespace" -o jsonpath='{.data.tls\.crt}' 2>"$work/identity.err" | base64 -d 2>/dev/null \
    | openssl x509 -noout -text 2>/dev/null | sed -n '/Subject Alternative Name/{n;p;}' | tr ',' '\n' | sed -n 's/^ *URI://p')" || true
  [ -n "$uris" ] \
    || fail publishRefused "the endpoint's certificate $namespace/$secret could not be read, or carries no URI identity, so the record's identity cannot be held to it$(sed 's/^/: /' "$work/identity.err" | mask | head -1); nothing was created"
  identity="$(jq -r '.serviceTypeIdentifier // empty' "$record" 2>/dev/null)" || true
  [ "$uris" = "$identity" ] \
    || fail publishRefused "the measurement record publishes under \"$identity\", and the endpoint's certificate $namespace/$secret carries \"${uris//$'\n'/ }\", the identity its peers look up: they would not find the measurement; nothing was created"
}

[ -z "$publish_record" ] || [ -z "$verify_record" ] \
  || fail publishRefused "LIFECYCLE_PUBLISH_RECORD and LIFECYCLE_VERIFY_RECORD are both set: this run either publishes the measurement or proves another writer's publication; nothing was created"
train_step=publish
[ -n "$publish_record" ] || train_step=verify
if [ -n "$record" ]; then
  [ -f "$record" ] \
    || fail publishRefused "LIFECYCLE_$([ "$train_step" = publish ] && echo PUBLISH || echo VERIFY)_RECORD names no existing measurement record ($record); nothing was created"
  cp "$record" "$work/record.json"
  record="$work/record.json"
  # This run's own publication, never another's: a file that is no JSON object goes to the publisher as it is.
  if [ "$train_step" = publish ] \
      && jq --arg p "$(python3 -c 'import uuid; print(uuid.uuid4())')" '.publication = $p' "$record" >"$work/record.new" 2>/dev/null; then
    mv "$work/record.new" "$record"
  fi
  publication_id="$(jq -r '.publication | strings' "$record" 2>/dev/null)" || true
fi
# publication_used [BY]: the refusal of a publication that another deployment, BY, has already used.
publication_used() {
  fail publishRefused "the publication $publication_id of the measurement record has already served a deployment${1:-}: each deployment needs one of its own, a record with a new publication published in TRAIN; nothing was created"
}

# An attested endpoint says so in its chart (annotations: ztd.facis.io/attested-endpoint: <component>). Its
# peers accept it only by the measurement TRAIN holds, so it is not deployed, or upgraded, without one.
helm show chart "$chart" >"$work/chart.yaml" 2>"$work/helm.out" \
  || fail invalidParameter "the chart's metadata could not be read; nothing was created" chart
annotation='^[[:space:]]+ztd\.facis\.io/attested-endpoint:'
if grep -qE "$annotation" "$work/chart.yaml"; then
  [ -n "$record" ] \
    || fail publicationRequired "the chart is an attested endpoint, deployed only with its measurement in TRAIN: name its measurement record in LIFECYCLE_PUBLISH_RECORD (this run publishes it) or in LIFECYCLE_VERIFY_RECORD (the framework's writer has published it); nothing was created"
  component="$(sed -nE "s#${annotation}[[:space:]]*\"?([a-z0-9-]+)\"?[[:space:]]*\$#\\1#p" "$work/chart.yaml")"
  # The record must be of what is about to run, not merely a valid one: not another zone's, nor the one
  # of an earlier image or configuration. The chart renders the zone's attestation configuration as the
  # file zone.json; a rendering without it cannot be matched, and is refused.
  helm template "$release" "$chart" --namespace "$namespace" --values "$values_file" \
    ${LIFECYCLE_POST_RENDERER:+--post-renderer "$LIFECYCLE_POST_RENDERER"} >"$work/rendered.yaml" 2>"$work/helm.out" \
    || rejected "rendering the chart"
  sed -nE 's/^[[:space:]]*(- )?"?image"?:[[:space:]]*//p' "$work/rendered.yaml" | sed -E 's/^"(.*)"$/\1/' | sort -u >"$work/images"
  awk '/^  zone\.json: \|/ { on = 1; next } on && /^    / { print substr($0, 5); next } on { exit }' "$work/rendered.yaml" >"$work/zone.json"
  # Every value of a key `image` in the rendering, as it is written, is the record's image: one is the
  # container's, and an older one beside it, in an annotation, must not let the older image's record pass.
  record_image="$(jq -er '.image | strings' "$record" 2>/dev/null)" || record_image=""
  if [ -z "$record_image" ] || [ "$(cat "$work/images")" != "$record_image" ]; then
    fail publishRefused "the measurement record is not of the image this release runs ($(paste -sd' ' "$work/images")); nothing was created"
  fi
  record_matches "$component" \
    || fail publishRefused "the measurement record is not of the component, the zone and the configuration this release renders: its measurement is another one than theirs; nothing was created"
  record_identity
elif [ "$action" = prove ] && [ -z "$record" ]; then
  fail publicationRequired "there is nothing to prove: the chart is no attested endpoint and no measurement record is named"
fi

# The TRAIN publication step, when a record is named: the reference measurement of the version
# about to roll out is published, and proven published, before anything is persisted, so a peer
# can resolve it the moment the new pods serve (ZT-35). What is written now is the union of the
# values in force, so both versions of a rolling update are accepted; the entry is pruned to the
# new value once the release is ready. With LIFECYCLE_VERIFY_RECORD nothing is written: the step
# proves the publication another writer made. Not proven means the deployment stops here.
# The record is this script's environment, not a field of the command, so no failure here names a
# field: the node would ask the caller to correct one it never sent.
if [ -n "$record" ]; then
  # Never made here: one that is missing may have been deleted, and every mark with it, so a person decides.
  if ! kubectl get namespace "$marks_namespace" -o name >/dev/null 2>"$work/marks.err"; then
    # The command names this cluster, for whoever copies it with another one selected. In a pod there is no context.
    context="$(kubectl config current-context 2>/dev/null)" || context=""
    ! grep -qi notfound "$work/marks.err" \
      || fail publishRefused "the namespace $marks_namespace, where each publication a deployment uses is marked, does not exist: the cluster's operator creates it once, before the first deployment (kubectl ${context:+--context $(printf %q "$context") }create namespace $marks_namespace); if it was there before, the marks are gone with it and publications already used would pass again (docs/train-publish.md); nothing was created"
    fail publishRefused "the namespace $marks_namespace, where each publication a deployment uses is marked, could not be read: $(mask <"$work/marks.err" | tail -1); nothing was created"
  fi
  if [ "$train_step" = verify ]; then
    [[ "$publication_id" =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] \
      || fail publishRefused "the measurement record names no publication made for this deployment (publication, a UUID; attestation-provision record writes a new one): that its measurement is in TRAIN would not say that anyone published it for this deployment; nothing was created"
    marks="$(kubectl get configmap "ztd-publication-$publication_id" --namespace "$marks_namespace" --ignore-not-found -o json 2>"$work/marks.err")" \
      || fail publishRefused "whether the publication $publication_id has already served a deployment could not be read: $(mask <"$work/marks.err" | tail -1); nothing was created"
    [ -z "$marks" ] || publication_used "$(jq -r '" (release \(.data.release), namespace \(.data.namespace))"' <<<"$marks" 2>/dev/null)"
  fi
  # The publisher lives beside this script (the ORCE image copies both); a missing one is this
  # installation's fault, not the record's, and must not read as a publication that was not proven.
  [ -x "$publisher" ] \
    || fail systemError "the TRAIN publication step is not installed beside this script ($publisher); nothing was created"
  rc=0; train_publish "$train_step" || rc=$?
  case "$rc" in
    0) event "$train_step" succeeded ;;
    2) event "$train_step" failed
       fail publishRefused "the publication step refused its record (${publish_record:-$verify_record}) or configuration ($(mask <"$work/$train_step.err" | tail -1)); nothing was created" ;;
    *) event "$train_step" failed
       fail publishNotProven "the reference measurement was not proven published in TRAIN (outcome: $(jq -r --arg s "$train_step" '.[$s].outcome // "none"' <<<"$publication"))$(jq -r '
         (.verify | select(.outcome == "publication-of-another-version") | .publication | .record as $mine
          | ($mine | split(";")) as [$id]
          | first(.listed[] | select(startswith($id + ";") and . != $mine and test("^[^;]+;image-digest=sha256:[0-9a-f]{64};TEEM-sha256=[0-9a-f]{64}\\z"))) as $its
          | "; the publication \($id) was made for \($its[$id | length + 1:]), and this deployment is of \($mine[$id | length + 1:])") //
         if (.publish.tspa.status // 0) / 100 | floor == 2 then "; its server accepted the write, so the entry may hold the new measurement" else "" end' <<<"$publication"); nothing was created" ;;
  esac
fi

[ "$action" != prove ] || result true '{}'

# Server-side dry-run first: the chart's schema, rendering and the API server's admission are all
# checked before anything is persisted (the TDR's QA dry-run, on every deployment).
event dry-run running
if ! helm upgrade "$release" "$chart" --install --namespace "$namespace" \
    --values "$values_file" ${render_flags[@]+"${render_flags[@]}"} --dry-run=server >"$work/helm.out" 2>&1; then
  rejected "the server-side dry-run"
fi

# From here on the cluster is written: the publication is this deployment's, and no other's after it. The API
# server creates the object for one caller only, whatever else runs at the same time.
if [ -n "$record" ]; then
  if ! jq --arg id "$publication_id" --arg in "$marks_namespace" --arg release "$release" --arg namespace "$namespace" '
      {apiVersion: "v1", kind: "ConfigMap", metadata: {name: "ztd-publication-\($id)", namespace: $in, labels: {"ztd.facis.io/used-publication": "true"}},
       data: {release: $release, namespace: $namespace, image: .image, measurement: .measurement.value}}' "$record" \
      | kubectl create --namespace "$marks_namespace" -f - >/dev/null 2>"$work/marks.err"; then
    ! grep -qi 'already exists\|AlreadyExists' "$work/marks.err" || publication_used
    fail publishRefused "the publication $publication_id could not be marked as used by this deployment: $(mask <"$work/marks.err" | tail -1); nothing was created$(train_note)"
  fi
  marked="$publication_id"
fi

if [ -n "$before_deploy" ]; then
  event before-deploy running
  "$before_deploy" >&2 </dev/null \
    || fail deployFailed "what goes in before this release ($(basename "$before_deploy")) failed; the release itself was not touched$(train_note)"
  event before-deploy succeeded
fi

event deploy running
if ! helm upgrade "$release" "$chart" --install --namespace "$namespace" \
    --values "$values_file" ${render_flags[@]+"${render_flags[@]}"} ${rollback[@]+"${rollback[@]}"} --wait=watcher \
    ${wait_for_jobs[@]+"${wait_for_jobs[@]}"} --timeout "$timeout" >"$work/helm.out" 2>&1; then
  if grep -q "values don't meet the specifications of the schema" "$work/helm.out"; then
    fail valuesSchemaRejected "the chart rejected the deployment values; nothing was created$(train_note)"
  fi
  [ ${#rollback[@]} -gt 0 ] || fail deployFailed "helm did not reach a ready release (an adoption: not rolled back, re-run it)$(train_note)"
  fail deployFailed "helm did not reach a ready release and rolled it back$(train_note)"
fi

# The expected inventory: every top-level object the release rendered, with its live identity.
# It is returned so that absence can still be checked after the release record is gone.
helm get manifest "$release" --namespace "$namespace" >"$work/manifest.yaml"
# Rendered objects usually carry no namespace; they live in the release namespace. A chart that
# also renders objects into other namespaces (the umbrella) names them explicitly, which
# `kubectl --namespace` refuses. The manifest is split on Helm's `---` separators into the objects
# whose metadata names a namespace and the others, and each part is read on its own, so the step
# needs no kubeconfig context or namespace of its own (in-cluster credentials work as before).
awk -v named="$work/named.yaml" -v unnamed="$work/unnamed.yaml" '
  function flush() { if (doc != "") printf "---\n%s", doc > (ns ? named : unnamed); doc = ""; ns = 0; meta = 0 }
  /^---/ { flush(); next }
  /^metadata:/ { meta = 1 }
  /^[^ #]/ && !/^metadata:/ { meta = 0 }
  meta && /^  namespace:/ { ns = 1 }
  { doc = doc $0 "\n" }
  END { flush() }' "$work/manifest.yaml"
for part in unnamed named; do
  [ -s "$work/$part.yaml" ] || continue
  if [ "$part" = unnamed ]; then
    kubectl get --namespace "$namespace" --filename "$work/$part.yaml" --output json || exit 1
  else
    kubectl get --filename "$work/$part.yaml" --output json || exit 1
  fi
done | jq -s '{apiVersion: "v1", kind: "List", items: [.[] | (.items // [.])[]]}' >"$work/live.json"
revision="$(helm status "$release" --namespace "$namespace" --output json | jq '.version')"
inventory="$(jq -c --arg chart "$chart_digest" --arg values "$values_hash" --argjson revision "$revision" \
  '{revision: $revision, chartDigest: $chart, valuesHash: $values,
    expected: [(.items // [.])[] | {apiVersion, kind, namespace: .metadata.namespace,
                           name: .metadata.name, uid: .metadata.uid}]}' "$work/live.json")"

# The release is ready: the previous measurement leaves the TRAIN entry, so it does not become a
# standing allow-list. A prune that is not proven is reported as a failure of this step, with the
# release left as it is (deployed, ready, its inventory in the result all the same): the entry
# still accepts the new version, and the leftover is seen rather than swallowed.
if [ -n "$publish_record" ]; then
  rc=0; train_publish prune || rc=$?
  if [ "$rc" != 0 ]; then
    event prune failed
    result false "$(jq -cn --argjson inv "$inventory" --arg revision "$revision" \
      --arg outcome "$(jq -r '.prune.outcome // "none"' <<<"$publication")" \
      '$inv + {error: {code: "pruneNotProven", message: ("the release is deployed and ready (revision " + $revision + "), but the TRAIN entry was not proven pruned to the new measurement (outcome: " + $outcome + "); run prune again")}}')"
  fi
  event prune succeeded
fi
event deploy succeeded
result true "$inventory"
