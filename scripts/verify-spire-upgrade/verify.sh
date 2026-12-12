#!/usr/bin/env bash
# Evidence that a zone's SPIRE upgrades from the release the zones run (chart spire 0.30.2, SPIRE v1.15.3,
# controller-manager 0.7.0) to the repository's pin (scripts/install-zone/install.sh) and rolls back,
# keeping its CA, its trust bundle and its registrations. On a disposable kind cluster of its own
# (scripts/dev/kind-cilium-up.sh), the proof installs the zone's mesh releases (ztd, spire-crds, spire,
# istio-base, istiod, istio-cni, zone-policy) with the installer of this checkout and the zones' SPIRE:
# a copy of the checkout whose SPIRE pin is 0.30.2 and whose deployment/helm/values/spire.yaml is
# fixtures/spire-0.30.2.yaml, the values file of that release. Three stand-ins of
# scripts/verify-mesh-identity/fixtures/stand-ins.yaml give it registered, meshed workloads. Then:
#   1. upgrade: `install.sh install spire-crds`, then `install.sh install spire`, with this checkout;
#   2. rollback: `install.sh install spire`, then `install.sh install spire-crds`, with the copy.
# At each of the three points (before, after the upgrade, after the rollback) it records and compares:
#   - the trust bundle: the SHA-256 fingerprints of its X.509 roots and the key ids of its JWT keys
#     (spire-server bundle show), and the same roots in the bundle ConfigMap; a new root fails, an added
#     root as much as a replaced one;
#   - the X.509 CA: the active authority's id (spire-server localauthority x509 show) and the server's
#     volume (the PersistentVolumeClaim's uid), which holds its keys;
#   - the agents: one per node, each with a new agent SVID serial (re-attested), on the expected image;
#   - the registrations: the SPIFFE IDs of the entries; and the controller-manager at work: a stand-in
#     deleted and created again gets an entry for its new pod uid, and the old pod's entry goes;
#   - the TLS versions the server's listener accepts (cmd/tls-probe through a port-forward): before the
#     upgrade and after the rollback it accepts TLS 1.2, after the upgrade only TLS 1.3.
# A sampler runs from before the upgrade to after the rollback, every few seconds: the call of the
# allow-matrix lane ztd-policy-evaluator -> tsa-policy-engine through both proxies, the SVID the caller's
# proxy holds (istioctl proxy-config secret: serial, validity, chain to the roots recorded before the
# upgrade), and the readiness of the server and the agents. A gap is any sample with a failed call, or
# without a read SVID that is valid at that moment and chains to those roots; the run fails on one.
# Writes evidence.md, samples.tsv and environment.json to a run directory outside the repository (see
# ZTD_EVIDENCE_DIR below) and prints that directory as its last line. Never run by CI.
#
# Usage:
#   scripts/verify-spire-upgrade/verify.sh           run the proof (creates and deletes its cluster)
#   scripts/verify-spire-upgrade/verify.sh --help    this text; touches nothing
#
# Exit status:
#   0        every check passed
#   1-124    the number of failed checks (capped at 124); the evidence is written
#   125      refused or not run (an argument, CI, an existing cluster of that name, a missing tool, a
#            run directory inside the repository): nothing created, nothing written
#   130/143  interrupted (INT/TERM); the cluster is deleted unless KEEP_CLUSTER=1; no evidence
#
# Environment:
#   KIND_CLUSTER       the disposable cluster (default: ztd-spire-upgrade); refused when it already exists
#   KIND_NODE_IMAGE    the node image (default: KIND_NODE_IMAGE of scripts/tools/pins.env)
#   KEEP_CLUSTER       1 keeps the cluster at the end (default: deleted)
#   TIMEOUT            seconds each wait may take before it fails the run (default: 600)
#   SAMPLE_SECONDS     the pause between two samples (default: 3)
#   TLS_PROBE          a built cmd/tls-probe (default: built with go)
#   ZTD_EVIDENCE_DIR   the run directory: created if missing, used as given, refused inside the
#                      repository. Default: a new directory per run,
#                      ${XDG_STATE_HOME:-$HOME/.local/state}/ztd/verify-spire-upgrade/<context>/<UTC start>/
#
# The kubectl context of the caller is left as found: every command names the cluster's context.
# shellcheck disable=SC1091,SC2317,SC2319
set -uo pipefail
usage() { sed -n '2,/^# shellcheck/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
case $# in
  0) ;;
  1) case $1 in -h|--help) usage; exit 0;; esac; usage >&2; echo "verify-spire-upgrade: unknown argument: $1" >&2; exit 125;;
  *) usage >&2; echo "verify-spire-upgrade: takes no arguments" >&2; exit 125;;
esac
refuse() { echo "verify-spire-upgrade: refusing: $*" >&2; exit 125; }
[ -z "${CI:-}" ] || refuse "under CI; the evidence is the record of a run on a cluster"
[ -n "${ZTD_EVIDENCE_DIR:-}" ] && ZTD_EVIDENCE_DIR=$(realpath -m -- "$ZTD_EVIDENCE_DIR")
[ -n "${TLS_PROBE:-}" ] && TLS_PROBE=$(realpath -m -- "$TLS_PROBE")
cd "$(dirname "$0")" || exit 125
HERE=$(pwd)
REPO=$(git rev-parse --show-toplevel)
requested_image=${KIND_NODE_IMAGE:-}
. "$REPO/scripts/tools/pins.env"
KIND_NODE_IMAGE=${requested_image:-$KIND_NODE_IMAGE}
CLUSTER=${KIND_CLUSTER:-ztd-spire-upgrade}
CONTEXT=kind-$CLUSTER
TIMEOUT=${TIMEOUT:-600}
SAMPLE_SECONDS=${SAMPLE_SECONDS:-3}
for tool in kind kubectl helm istioctl jq openssl docker python3 git; do
  command -v "$tool" >/dev/null || refuse "missing tool: $tool"
done
kind get clusters 2>/dev/null | grep -qx "$CLUSTER" \
  && refuse "the cluster $CLUSTER exists; the proof creates its own disposable cluster (kind delete cluster --name $CLUSTER)"
if [ -n "${ZTD_EVIDENCE_DIR:-}" ]; then EVID=$ZTD_EVIDENCE_DIR
else EVID=$(realpath -m -- "${XDG_STATE_HOME:-$HOME/.local/state}")/ztd/verify-spire-upgrade/$CONTEXT; fi
case $EVID/ in "$REPO"/*) refuse "run directory '$EVID' is inside the repository, which holds no record of a run";; esac

# The release the zones run, and the pin of this checkout (read from its installer).
FROM_VERSION=0.30.2
FROM_SHA256=aadaeabe1dfecbcd803d541580ab41c229d99c0075ace3b6e050b0ceef36aa8d
FROM_VALUES=$HERE/fixtures/spire-0.30.2.yaml
INSTALL=$REPO/scripts/install-zone/install.sh
TO_VERSION=$(sed -n 's/^SPIRE_VERSION=\([0-9.]*\).*/\1/p' "$INSTALL")
{ [ -n "$TO_VERSION" ] && [ "$TO_VERSION" != "$FROM_VERSION" ]; } || refuse "the installer's SPIRE pin is '${TO_VERSION:-unread}', not a later release than $FROM_VERSION"
image_tag() { # image_tag <values file> <top key> [<key>...]: the tag of an image in a SPIRE values file
  python3 -c 'import sys,yaml
v=yaml.safe_load(open(sys.argv[1]))
for k in sys.argv[2:]: v=v[k]
print(v["image"]["tag"].split("@")[0])' "$@"
}
FROM_SERVER=$(image_tag "$FROM_VALUES" spire-server); FROM_CM=$(image_tag "$FROM_VALUES" spire-server controllerManager)
TO_SERVER=$(image_tag "$REPO/deployment/helm/values/spire.yaml" spire-server); TO_CM=$(image_tag "$REPO/deployment/helm/values/spire.yaml" spire-server controllerManager)
FROM_AGENT=$(image_tag "$FROM_VALUES" spire-agent); TO_AGENT=$(image_tag "$REPO/deployment/helm/values/spire.yaml" spire-agent)

CHART=$REPO/deployment/helm/ztd
ZONE_VALUES=$CHART/ci/values.yaml
FIXTURE=$REPO/scripts/verify-mesh-identity/fixtures/stand-ins.yaml
yaml_get() { python3 -c 'import sys,yaml
v=yaml.safe_load(open(sys.argv[1]))
for k in sys.argv[2:]: v=v[k]
print(v)' "$@"; }
MGMT=$(yaml_get "$CHART/values.yaml" planes management namespace)
DATA=$(yaml_get "$CHART/values.yaml" planes data namespace)
TD=$(yaml_get "$ZONE_VALUES" zone trustDomain)
SPIRE_NS=spire-system

work=$(mktemp -d)
prev_context=$(kubectl config current-context 2>/dev/null || true)
created=0; sampler=""; forward=""
restore_context() {
  if [ -n "$prev_context" ]; then kubectl config use-context "$prev_context" >/dev/null 2>&1
  else kubectl config unset current-context >/dev/null 2>&1; fi
}
# shellcheck disable=SC2317  # called from the EXIT trap only
finish() {
  [ -n "$sampler" ] && kill "$sampler" 2>/dev/null
  [ -n "$forward" ] && kill "$forward" 2>/dev/null
  if [ "$created" = 1 ] && [ "${KEEP_CLUSTER:-}" != 1 ]; then kind delete cluster --name "$CLUSTER" >/dev/null 2>&1; fi
  restore_context
  rm -rf "$work"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [ -z "${TLS_PROBE:-}" ]; then
  command -v go >/dev/null || refuse "no go to build cmd/tls-probe, and no TLS_PROBE given"
  TLS_PROBE=$work/tls-probe
  (cd "$REPO" && CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$TLS_PROBE" ./cmd/tls-probe) || refuse "cmd/tls-probe does not build"
fi
[ -x "$TLS_PROBE" ] || refuse "no executable $TLS_PROBE"

OUT=$work/evidence.md
SAMPLES=$work/samples.tsv
: >"$SAMPLES"
failures=0
commit=$(git rev-parse HEAD)
dirty=false; [ -n "$(git status --porcelain)" ] && dirty=true
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
if [ -z "${ZTD_EVIDENCE_DIR:-}" ]; then
  base=$EVID/$(date -u -d "$started" +%Y%m%dT%H%M%SZ); EVID=$base; n=1
  while [ -e "$EVID" ]; do EVID=$base-$n; n=$((n+1)); done
fi
k() { kubectl --context "$CONTEXT" "$@"; }
ss() { k -n "$SPIRE_NS" exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server "$@"; }
say() { printf '%s\n' "$@" >> "$OUT"; }
code() { say '' '```'; say "$@"; say '```' ''; }
check() { # check <PASS-condition exit status> <title> <detail...>
  local status=$1; shift; local title=$1; shift
  if [ "$status" -eq 0 ]; then say "- PASS: $title"; else say "- **FAIL**: $title"; failures=$((failures+1)); fi
  [ $# -gt 0 ] && say "  $*"
  return 0
}
section() { say '' "## $1" ''; echo "== $1"; }
wait_until() { # wait_until <seconds> <command...>
  local end=$(( $(date +%s) + $1 )); shift
  until "$@" >/dev/null 2>&1; do [ "$(date +%s)" -ge "$end" ] && return 1; sleep 5; done
}
lane() { # lane: the HTTP code of ztd-policy-evaluator -> tsa-policy-engine, or err(<curl exit>)
  local out rc
  out=$(timeout 20 kubectl --context "$CONTEXT" --request-timeout=15s -n "$DATA" exec ztd-policy-evaluator -c app -- curl -sS -m 5 -o /dev/null -w '%{http_code}' "http://tsa-policy-engine.$MGMT.svc:8080/hostname" 2>/dev/null); rc=$?
  [ $rc -eq 0 ] && echo "$out" || echo "err($rc)"
}
leaf() { # leaf <ns> <pod> <out.pem>: the certificate of the proxy's default secret
  timeout 20 istioctl --context "$CONTEXT" proxy-config secret "$2" -n "$1" -o json 2>/dev/null \
    | jq -r '.dynamicActiveSecrets[]? | select(.name == "default") | .secret.tlsCertificate.certificateChain.inlineBytes // empty' \
    | base64 -d 2>/dev/null | openssl x509 -out "$3" 2>/dev/null && [ -s "$3" ]
}
roots() { # roots <pem file>: the sorted SHA-256 fingerprints of the certificates in it
  local d; d=$(mktemp -d -p "$work")
  awk -v d="$d" '/BEGIN CERTIFICATE/{n++} n{print > (d "/" n ".pem")}' "$1"
  for f in "$d"/*.pem; do [ -s "$f" ] && openssl x509 -noout -fingerprint -sha256 -in "$f" | sed 's/.*=//'; done | sort
}
# snapshot <name>: the server's view of the trust domain, into $work/<name>/
snapshot() {
  local d=$work/$1; mkdir -p "$d"
  ss bundle show -format pem >"$d/bundle.pem" 2>"$d/bundle.err"
  roots "$d/bundle.pem" >"$d/roots.txt"
  ss bundle show -format spiffe >"$d/bundle.json" 2>/dev/null
  jq -r '[.keys[]? | select(.use == "jwt-svid") | .kid] | sort | join(" ")' "$d/bundle.json" >"$d/jwt.txt" 2>/dev/null
  # The chart's bundle publisher writes the bundle in the SPIFFE format, under bundle.spiffe: its X.509
  # roots are the x5c of the keys for x509-svid.
  k -n "$SPIRE_NS" get cm spire-bundle -o jsonpath='{.data.bundle\.spiffe}' 2>/dev/null \
    | jq -r '.keys[]? | select(.use == "x509-svid") | .x5c[0]' \
    | while read -r der; do base64 -d <<<"$der" | openssl x509 -inform DER -noout -fingerprint -sha256 | sed 's/.*=//'; done | sort >"$d/cm-roots.txt"
  ss localauthority x509 show -output json >"$d/authority.json" 2>"$d/authority.err"
  jq -r '.active.authority_id // .active.authorityId // empty' "$d/authority.json" >"$d/authority.txt" 2>/dev/null
  k -n "$SPIRE_NS" get pvc "$(k -n "$SPIRE_NS" get pod spire-server-0 -o json | jq -r '[.spec.volumes[] | select(.persistentVolumeClaim) | .persistentVolumeClaim.claimName][0]')" \
    -o jsonpath='{.metadata.name} {.metadata.uid}' >"$d/pvc.txt" 2>/dev/null
  ss agent list -output json >"$d/agents.json" 2>/dev/null
  jq -r '.agents[]? | [.id.path, (.x509svid_serial_number // .x509svidSerialNumber), (.x509svid_expires_at // .x509svidExpiresAt | tostring)] | @tsv' "$d/agents.json" | sort >"$d/agents.tsv"
  ss entry show -output json >"$d/entries.json" 2>/dev/null
  jq -r '[.entries[]? | "spiffe://" + .spiffe_id.trust_domain + .spiffe_id.path] | unique | .[]' "$d/entries.json" >"$d/entries.txt"
  k -n "$SPIRE_NS" get pods -o json | jq -r '.items[] | .metadata.name as $p | .spec.containers[] | "\($p) \(.name) \(.image | split("@")[0])"' | sort >"$d/images.txt"
}
# images_on <server tag> <controller-manager tag> <agent tag>: every SPIRE pod runs those images and is ready
images_on() {
  local js; js=$(k -n "$SPIRE_NS" get pods -o json) || return 1
  jq -e --arg s ":$1" --arg c ":$2" --arg a ":$3" '
    ([.items[] | .spec.containers[] | select(.name == "spire-server") | .image | split("@")[0] | endswith($s)] | all and length == 1) and
    ([.items[] | .spec.containers[] | select(.name == "spire-controller-manager") | .image | split("@")[0] | endswith($c)] | all and length == 1) and
    ([.items[] | .spec.containers[] | select(.name == "spire-agent") | .image | split("@")[0] | endswith($a)] | all and length >= 1) and
    ([.items[] | select(.metadata.deletionTimestamp) ] | length == 0) and
    ([.items[] | .status.containerStatuses[]? | select(.ready | not)] | length == 0)' <<<"$js"
}
# reattested <before agents.tsv> <nodes>: as many agents as nodes, each with a serial other than before
reattested() {
  local now; now=$(ss agent list -output json 2>/dev/null | jq -r '.agents[]? | [.id.path, (.x509svid_serial_number // .x509svidSerialNumber)] | @tsv' | sort)
  [ "$(grep -c . <<<"$now")" -eq "$2" ] || return 1
  ! awk -F'\t' 'NR==FNR {old[$1]=$2; next} ($1 in old) && old[$1] == $2 {found=1} END {exit !found}' "$1" - <<<"$now"
}
tls_probe() { # tls_probe <name> <local port>: the probe's JSON on the server's listener through a port-forward
  local port=$2 out
  # kubectl itself in the background (not the function k, whose subshell a kill would leave the
  # port-forward running), on a port of its own for each probe
  kubectl --context "$CONTEXT" -n "$SPIRE_NS" port-forward pod/spire-server-0 "$port:8081" >"$work/forward-$1.log" 2>&1 & forward=$!
  wait_until 30 bash -c "exec 3<>/dev/tcp/127.0.0.1/$port"
  out=$("$TLS_PROBE" -server-name "spire-server.$SPIRE_NS" "127.0.0.1:$port" 2>&1)
  kill "$forward" 2>/dev/null; wait "$forward" 2>/dev/null; forward=""
  printf '%s\n' "$out" >"$work/tls-$1.json"
}
tls_outcome() { jq -r --arg v "$2" '.attempts[]? | select(.version == $v) | .outcome' "$work/tls-$1.json" 2>/dev/null; }
# controller_manager <phase>: data-plain deleted and created again; its new pod uid gets an entry, the old one's goes
controller_manager() {
  local old new
  old=$(k -n "$DATA" get pod data-plain -o jsonpath='{.metadata.uid}')
  k -n "$DATA" delete pod data-plain --wait=true >/dev/null 2>&1
  k apply -f "$work/data-plain.yaml" >/dev/null 2>&1
  k -n "$DATA" wait --for=condition=Ready pod/data-plain --timeout=300s >/dev/null 2>&1
  new=$(k -n "$DATA" get pod data-plain -o jsonpath='{.metadata.uid}')
  entry_for() { ss entry show -selector "k8s:pod-uid:$1" -output json 2>/dev/null | jq -r '.entries[]? | "spiffe://" + .spiffe_id.trust_domain + .spiffe_id.path'; }
  wait_until 120 bash -c "[ -n \"\$(kubectl --context $CONTEXT -n $SPIRE_NS exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server entry show -selector k8s:pod-uid:$new -output json 2>/dev/null | jq -r '.entries[]?.id')\" ]"
  wait_until 120 bash -c "[ -z \"\$(kubectl --context $CONTEXT -n $SPIRE_NS exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server entry show -selector k8s:pod-uid:$old -output json 2>/dev/null | jq -r '.entries[]?.id')\" ]"
  local got gone; got=$(entry_for "$new"); gone=$(entry_for "$old")
  [ "$got" = "spiffe://$TD/ns/$DATA/sa/data-plain" ] && [ -z "$gone" ]
  check $? "$1: the controller-manager reconciles: data-plain, created again (pod uid $new), has its entry, and the entry of its old pod ($old) is gone" "new pod's entry: ${got:-none}; old pod's entry: ${gone:-gone}"
}
server_log() { # server_log <phase>: the filtered log of the current server container, or why it was not read
  local out
  if out=$(k --request-timeout=30s -n "$SPIRE_NS" logs spire-server-0 -c spire-server 2>&1); then
    printf '%s: %s line(s) read, matching:\n%s\n' "$1" "$(grep -c . <<<"$out")" "$(grep -iE 'handshake|tls|attest.*(fail|error)' <<<"$out" | tail -15)"
  else printf '%s: log not read: %s\n' "$1" "$(head -1 <<<"$out")"; fi
}
# sample: one line of samples.tsv
sample() {
  local t code serial na valid chain server agents
  t=$(date -u +%s)
  code=$(lane)
  if leaf "$DATA" ztd-policy-evaluator "$work/sample.pem" || leaf "$DATA" ztd-policy-evaluator "$work/sample.pem"; then
    serial=$(openssl x509 -noout -serial -in "$work/sample.pem" | sed 's/serial=//')
    na=$(openssl x509 -noout -enddate -in "$work/sample.pem" | sed 's/notAfter=//')
    openssl x509 -noout -checkend 0 -in "$work/sample.pem" >/dev/null && valid=yes || valid=no
    openssl verify -CAfile "$work/before/bundle.pem" "$work/sample.pem" >/dev/null 2>&1 && chain=yes || chain=no
  else serial=unread; na=-; valid=no; chain=no; fi
  server=$(k --request-timeout=10s -n "$SPIRE_NS" get pod spire-server-0 -o jsonpath='{.status.containerStatuses[?(@.name=="spire-server")].ready}' 2>/dev/null)
  agents=$(k --request-timeout=10s -n "$SPIRE_NS" get ds spire-agent -o jsonpath='{.status.numberReady}/{.status.desiredNumberScheduled}' 2>/dev/null)
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$t" "$(cat "$work/phase" 2>/dev/null)" "$code" "$serial" "$na" "$valid" "$chain" "${server:-none}" "${agents:-none}" >>"$SAMPLES"
}
# renewed <phase> <serial>: a sample of the phase read an SVID with another serial
renewed() { awk -F'\t' -v p="$1" -v s="$2" '$2 == p && $4 != "unread" && $4 != s {f = 1} END {exit !f}' "$SAMPLES"; }
# first_new <phase> <serial>: when the first sample with another serial was taken, from the phase's first sample
first_new() {
  awk -F'\t' -v p="$1" -v s="$2" '$2 == p && !t0 {t0 = $1} $2 == p && $4 != "unread" && $4 != s {print "first sample with serial " $4 ", " $1 - t0 "s after the phase'"'"'s first sample"; exit}' "$SAMPLES"
}
sampler_loop() { trap - EXIT INT TERM; while [ ! -e "$work/stop" ]; do sample; sleep "$SAMPLE_SECONDS"; done; }
# gaps <phase>: the samples of a phase, and the checks on them
gaps() {
  local rows bad serials
  rows=$(awk -F'\t' -v p="$1" '$2 == p' "$SAMPLES")
  bad=$(awk -F'\t' '$3 != "200" || $6 != "yes" || $7 != "yes"' <<<"$rows")
  [ -n "$rows" ] && [ -z "$bad" ]
  check $? "$1: no gap: every sample's lane call answered 200 and the caller's proxy held an SVID valid at that moment that chains to the roots recorded before the upgrade" \
    "$(grep -c . <<<"$rows") samples from $(date -u -d "@$(head -1 <<<"$rows" | cut -f1)" +%T) to $(date -u -d "@$(tail -1 <<<"$rows" | cut -f1)" +%T) UTC; $(grep -c . <<<"$bad") with a gap"
  [ -n "$bad" ] && code "$(head -20 <<<"$bad")"
  # Every call in a sample is bounded (20 s each); a longer interval between two samples is a stretch
  # nothing observed, and counts as a gap.
  local limit=$(( SAMPLE_SECONDS + 75 )) widest
  widest=$(awk -F'\t' 'NR > 1 && $1 - t > w {w = $1 - t} {t = $1} END {print w + 0}' <<<"$rows")
  [ -n "$rows" ] && [ "$widest" -le "$limit" ]
  check $? "$1: no stretch without a sample: the widest interval between two samples is at most ${limit}s" "widest ${widest}s"
  serials=$(cut -f4 <<<"$rows" | grep -v unread | uniq | tr '\n' ' ')
  say "  Serials of the caller's SVID during the $1, in order: $serials"
  say "  Not ready: the server in $(awk -F'\t' '$8 != "true"' <<<"$rows" | grep -c .) samples, an agent in $(awk -F'\t' '{split($9,a,"/")} a[1] != a[2]' <<<"$rows" | grep -c .) samples (about ${SAMPLE_SECONDS}s and one call each)."
}
# compare <name> <label>: the trust domain at <name> against before
compare() {
  local b=$work/before d=$work/$1
  [ -s "$d/roots.txt" ] && cmp -s "$b/roots.txt" "$d/roots.txt"
  check $? "$2: the trust bundle holds the same X.509 roots, no more and no fewer" "$(tr '\n' ' ' <"$d/roots.txt")"
  [ -s "$d/jwt.txt" ] && cmp -s "$b/jwt.txt" "$d/jwt.txt"
  check $? "$2: the trust bundle holds the same JWT keys" "key ids: $(cat "$d/jwt.txt")"
  [ -s "$d/cm-roots.txt" ] && cmp -s "$b/cm-roots.txt" "$d/cm-roots.txt" && cmp -s "$b/roots.txt" "$d/cm-roots.txt"
  check $? "$2: the bundle ConfigMap spire-bundle holds the same roots" "$(tr '\n' ' ' <"$d/cm-roots.txt")"
  [ -s "$d/authority.txt" ] && cmp -s "$b/authority.txt" "$d/authority.txt"
  check $? "$2: the active X.509 authority is the same (no new CA)" "authority $(cat "$d/authority.txt")"
  [ -s "$d/pvc.txt" ] && cmp -s "$b/pvc.txt" "$d/pvc.txt"
  check $? "$2: the server keeps its volume (keys and datastore)" "$(cat "$d/pvc.txt")"
  [ -s "$d/entries.txt" ] && cmp -s "$b/entries.txt" "$d/entries.txt"
  check $? "$2: the registration entries name the same SPIFFE IDs" "$(grep -c . <"$d/entries.txt") SPIFFE IDs"
}

# write_result: the result, environment.json and the run directory; exits with the number of failures
write_result() {
  say '' '## Result' ''
  if [ "$failures" -eq 0 ]; then say 'All checks passed.'; else say "**$failures check(s) failed.**"; fi
  say '' "Cluster: $([ "${KEEP_CLUSTER:-}" = 1 ] && echo "kept (\`$CONTEXT\`)" || echo "deleted at the end of the run")."
  jq -n --arg commit "$commit" --argjson dirty "$dirty" --arg date "$started" --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg context "$CONTEXT" --arg server "$server" --arg nodeImage "$KIND_NODE_IMAGE" --arg zone "${ZONE_VALUES#"$REPO"/}" \
    --arg from "$FROM_VERSION" --arg to "$TO_VERSION" --arg fromServer "$FROM_SERVER" --arg toServer "$TO_SERVER" \
    --arg fromCM "$FROM_CM" --arg toCM "$TO_CM" --arg fromAgent "$FROM_AGENT" --arg toAgent "$TO_AGENT" \
    --arg roots "$(tr '\n' ' ' 2>/dev/null <"$work/before/roots.txt")" --arg authority "$(cat 2>/dev/null "$work/before/authority.txt")" \
    --arg probe "$(sha256sum "$TLS_PROBE" | cut -d' ' -f1)" --argjson samples "$(grep -c . "$SAMPLES")" \
    --arg kind "$(kind version 2>/dev/null)" --arg helm "$(helm version --short 2>/dev/null)" \
    --arg kubectl "$(kubectl version --client -o json 2>/dev/null | jq -r .clientVersion.gitVersion)" \
    --arg istioctl "$(istioctl version --remote=false 2>/dev/null | sed 's/^client version: //' | head -1)" \
    --argjson failures "$failures" '{
      commit: $commit, dirty: $dirty, date: $date, finished: $finished,
      cluster: { context: $context, kind: "kind", kubernetes: $server, kindNodeImage: $nodeImage },
      zone: { file: $zone },
      spire: { from: { chart: $from, server: $fromServer, controllerManager: $fromCM, agent: $fromAgent },
               to: { chart: $to, server: $toServer, controllerManager: $toCM, agent: $toAgent },
               roots: $roots, activeAuthority: $authority },
      samples: $samples, tlsProbeSha256: $probe,
      tools: { kind: $kind, helm: $helm, kubectl: $kubectl, istioctl: $istioctl },
      result: { failures: $failures }
    }' >"$work/environment.json"
  if ! { mkdir -p "$EVID" && cp "$OUT" "$EVID/evidence.md" && cp "$SAMPLES" "$EVID/samples.tsv" && cp "$work/environment.json" "$EVID/environment.json"; }; then
    echo "verify-spire-upgrade: the evidence could not be written to $EVID" >&2
    failures=$((failures+1))
    exit $(( failures > 124 ? 124 : failures ))
  fi
  echo "evidence written ($failures failure(s)); run directory:"
  echo "$EVID"
  exit $(( failures > 124 ? 124 : failures ))
}

say "# SPIRE upgrade from the zones' release to the pin, and back" ''
say "Run of \`scripts/verify-spire-upgrade/verify.sh\` at commit \`$commit\`$([ "$dirty" = true ] && echo ' (working tree with uncommitted changes)'), started $started." ''
say "Chart spire $FROM_VERSION (server $FROM_SERVER, agents $FROM_AGENT, controller-manager $FROM_CM; the zones' release) is upgraded to $TO_VERSION (server $TO_SERVER, agents $TO_AGENT, controller-manager $TO_CM; the installer's pin) and rolled back, on the disposable kind cluster \`$CLUSTER\`, with the zone installed from \`${ZONE_VALUES#"$REPO"/}\`." ''

# --------------------------------------------------------------------------------------------
section "1. The cluster, and the zone at SPIRE $FROM_VERSION"
# The zones' installer: this checkout with the SPIRE pin and values of the zones' release.
FROM_TREE=$work/from
mkdir -p "$FROM_TREE"
(cd "$REPO" && git archive HEAD) | tar -x -C "$FROM_TREE"
cp "$FROM_VALUES" "$FROM_TREE/deployment/helm/values/spire.yaml"
sed -i -e "s/^SPIRE_VERSION=.*/SPIRE_VERSION=$FROM_VERSION/" -e "s/^SPIRE_SHA256=.*/SPIRE_SHA256=$FROM_SHA256/" "$FROM_TREE/scripts/install-zone/install.sh"
grep -qx "SPIRE_VERSION=$FROM_VERSION" "$FROM_TREE/scripts/install-zone/install.sh"
check $? "the zones' installer: this commit with SPIRE_VERSION=$FROM_VERSION and fixtures/spire-0.30.2.yaml as its spire.yaml" "$(cd "$REPO" && git diff --no-index --stat deployment/helm/values/spire.yaml "$FROM_VALUES" | tail -1)"
FROM_INSTALL=$FROM_TREE/scripts/install-zone/install.sh
# The umbrella's dependencies (charts/ is not committed), from its Chart.lock, with a repository
# configuration of the proof's own: the caller's Helm repositories are neither read nor changed.
url=$(sed -n 's/^ *repository: *"\{0,1\}\(https:[^"]*\)"\{0,1\}$/\1/p' "$FROM_TREE/deployment/helm/ztd/Chart.yaml" | head -1)
{ HELM_REPOSITORY_CONFIG=$work/repositories.yaml HELM_REPOSITORY_CACHE=$work/repository helm repo add umbrella-dependency "$url" \
  && HELM_REPOSITORY_CONFIG=$work/repositories.yaml HELM_REPOSITORY_CACHE=$work/repository helm dependency build "$FROM_TREE/deployment/helm/ztd"; } >"$work/deps.log" 2>&1
check $? "the umbrella's dependencies are built from its Chart.lock in the copy" "$(tail -1 "$work/deps.log")"
# One control plane and one worker: the upgrade restarts the agent of every node it runs on, and a third
# node would only take disk. scripts/dev/kind-cilium-up.sh installs Cilium on the cluster it finds.
created=1
kind create cluster --name "$CLUSTER" --image "$KIND_NODE_IMAGE" --config - >"$work/kind-create.log" 2>&1 <<KIND
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
nodes:
  - role: control-plane
  - role: worker
KIND
KIND_CLUSTER=$CLUSTER KIND_NODE_IMAGE=$KIND_NODE_IMAGE "$REPO/scripts/dev/kind-cilium-up.sh" >"$work/kind.log" 2>&1; rc=$?
restore_context
check $rc "the cluster $CLUSTER is created (one control plane, one worker) and Cilium installed (scripts/dev/kind-cilium-up.sh)" "$(tail -1 "$work/kind.log")"
[ $rc -ne 0 ] && code "$(tail -20 "$work/kind.log")"
server=$(k version -o json 2>/dev/null | jq -r .serverVersion.gitVersion)
KUBE_CONTEXT=$CONTEXT ZONE_VALUES=$ZONE_VALUES "$FROM_INSTALL" install ztd spire-crds spire istio-base istiod istio-cni zone-policy >"$work/install.log" 2>&1; rc=$?
check $rc "the zone is installed with the zones' installer (ztd spire-crds spire istio-base istiod istio-cni zone-policy)" "$(tail -1 "$work/install.log")"
if [ $rc -ne 0 ]; then code "$(tail -30 "$work/install.log")"; say '' '**The zone did not install: nothing after this point was run.**'; write_result; fi
sed -e "s/__DATA__/$DATA/g" -e "s/__MGMT__/$MGMT/g" "$FIXTURE" | python3 -c 'import sys,yaml
want = {"ztd-policy-evaluator", "data-plain", "tsa-policy-engine"}
yaml.safe_dump_all([d for d in yaml.safe_load_all(sys.stdin) if d and d["metadata"]["name"] in want], sys.stdout, sort_keys=False)' >"$work/stand-ins.yaml"
python3 -c 'import sys,yaml
yaml.safe_dump_all([d for d in yaml.safe_load_all(open(sys.argv[1])) if d and d["kind"] == "Pod" and d["metadata"]["name"] == "data-plain"], sys.stdout)' "$work/stand-ins.yaml" >"$work/data-plain.yaml"
k apply -f "$work/stand-ins.yaml" >/dev/null 2>"$work/stand-ins.err"
k -n "$DATA" wait --for=condition=Ready pod/ztd-policy-evaluator pod/data-plain --timeout=300s >/dev/null 2>&1 \
  && k -n "$MGMT" wait --for=condition=Ready pod/tsa-policy-engine --timeout=300s >/dev/null 2>&1
check $? "the stand-ins ztd-policy-evaluator, data-plain ($DATA) and tsa-policy-engine ($MGMT) are Ready, meshed and registered" "$(head -1 "$work/stand-ins.err")"
code "$(k get nodes -o wide | sed 's/  */ /g')"

# --------------------------------------------------------------------------------------------
section "2. Before the upgrade (chart $FROM_VERSION)"
nodes=$(k -n "$SPIRE_NS" get ds spire-agent -o jsonpath='{.status.desiredNumberScheduled}' 2>/dev/null)
wait_until "$TIMEOUT" images_on "$FROM_SERVER" "$FROM_CM" "$FROM_AGENT"
check $? "every SPIRE pod is ready on the zones' images" "$(k -n "$SPIRE_NS" get pods --no-headers 2>/dev/null | awk '{print $1, $2}' | tr '\n' ';')"
snapshot before
[ "$(grep -c . <"$work/before/roots.txt")" -ge 1 ] && [ -s "$work/before/authority.txt" ]
[ -s "$work/before/cm-roots.txt" ] && cmp -s "$work/before/roots.txt" "$work/before/cm-roots.txt"
check $? "the bundle ConfigMap spire-bundle (bundle.spiffe) holds the server's roots" "$(tr '\n' ' ' <"$work/before/cm-roots.txt")"
[ "$(grep -c . <"$work/before/roots.txt")" -ge 1 ] && [ -s "$work/before/authority.txt" ]
check $? "the trust bundle and the X.509 CA are recorded" "roots: $(tr '\n' ' ' <"$work/before/roots.txt"); active authority $(cat "$work/before/authority.txt"); $(cat "$work/before/pvc.txt")"
[ "$(grep -c . <"$work/before/agents.tsv")" -eq "$nodes" ]
check $? "one attested agent per node of the agent DaemonSet ($nodes)" "$(cut -f1,2 "$work/before/agents.tsv" | tr '\n' ';')"
grep -qx "spiffe://$TD/ns/$DATA/sa/ztd-policy-evaluator" "$work/before/entries.txt" && grep -qx "spiffe://$TD/ns/$MGMT/sa/tsa-policy-engine" "$work/before/entries.txt"
check $? "the stand-ins are registered" "$(grep -c . <"$work/before/entries.txt") SPIFFE IDs in the entries"
r=$(lane); [ "$r" = 200 ]; check $? "the lane ztd-policy-evaluator -> tsa-policy-engine answers through both proxies" "-> $r"
leaf "$DATA" ztd-policy-evaluator "$work/leaf-before.pem" && openssl verify -CAfile "$work/before/bundle.pem" "$work/leaf-before.pem" >/dev/null 2>&1
check $? "the caller's proxy holds an SVID that chains to the bundle" "$(openssl x509 -noout -serial -enddate -in "$work/leaf-before.pem" 2>/dev/null | tr '\n' ' ')"
tls_probe before 18081
[ "$(tls_outcome before 'TLS 1.3')" = accepted ] && [ "$(tls_outcome before 'TLS 1.2')" = accepted ]
check $? "the server's listener accepts TLS 1.2 as well as TLS 1.3 (the release the zones run; the check below can fail)" "$(jq -c '[.attempts[]? | {version, outcome, error}]' "$work/tls-before.json" 2>/dev/null || cat "$work/tls-before.json")"
code "$(cat "$work/before/images.txt")"

echo upgrade >"$work/phase"
sampler_loop & sampler=$!
sleep $((SAMPLE_SECONDS * 3))

# --------------------------------------------------------------------------------------------
section "3. The upgrade to chart $TO_VERSION: spire-crds first, then spire"
crd_gen() { k get crd -o json | jq -r '.items[] | select(.spec.group == "spire.spiffe.io") | "\(.metadata.name) \(.metadata.generation) \(.metadata.resourceVersion)"' | sort; }
crd_gen >"$work/crd-before.txt"
t0=$(date +%s)
KUBE_CONTEXT=$CONTEXT ZONE_VALUES=$ZONE_VALUES "$INSTALL" install spire-crds >"$work/upgrade-crds.log" 2>&1; rc=$?
check $rc "install.sh install spire-crds (this commit)" "$(tail -1 "$work/upgrade-crds.log")"
crd_gen >"$work/crd-after.txt"
diff <(awk '{print $1, $2}' "$work/crd-before.txt") <(awk '{print $1, $2}' "$work/crd-after.txt") >/dev/null
check $? "the CRDs keep their generation: the CRD chart is the same (spire-crds $(sed -n 's/^SPIRE_CRDS_VERSION=//p' "$INSTALL") on both sides), the step changes no schema" "$(tr '\n' ';' <"$work/crd-after.txt")"
KUBE_CONTEXT=$CONTEXT ZONE_VALUES=$ZONE_VALUES "$INSTALL" install spire >"$work/upgrade.log" 2>&1; rc=$?
check $rc "install.sh install spire (this commit, chart $TO_VERSION)" "$(tail -1 "$work/upgrade.log")"
[ $rc -ne 0 ] && code "$(tail -30 "$work/upgrade.log")"
wait_until "$TIMEOUT" images_on "$TO_SERVER" "$TO_CM" "$TO_AGENT"
check $? "every SPIRE pod is ready on the pinned images (server $TO_SERVER, controller-manager $TO_CM, agents $TO_AGENT)" "$(( $(date +%s) - t0 ))s after the upgrade started"
wait_until "$TIMEOUT" reattested "$work/before/agents.tsv" "$nodes"
check $? "every node's agent has re-attested: $nodes agents, each with a new agent SVID serial" "$(( $(date +%s) - t0 ))s after the upgrade started"
snapshot upgraded
code "$(paste "$work/before/agents.tsv" "$work/upgraded/agents.tsv" | awk -F'\t' '{print $1, "serial", $2, "->", $5}')"
# The proxies take the SVIDs of their node's new agent; wait for the caller's to change before reading it.
prev=$(openssl x509 -noout -serial -in "$work/leaf-before.pem" 2>/dev/null | sed 's/serial=//')
[ -n "$prev" ] && wait_until "$TIMEOUT" renewed upgrade "$prev"
check $? "the caller's SVID is renewed after the upgrade (a serial other than ${prev:-unread})" "$(first_new upgrade "$prev")"
sleep $((SAMPLE_SECONDS * 3))

section "4. After the upgrade (chart $TO_VERSION)"
server_log upgrade >"$work/log-upgrade.txt"
compare upgraded "after the upgrade"
tls_probe upgraded 18082
[ "$(tls_outcome upgraded 'TLS 1.3')" = accepted ] && [ "$(tls_outcome upgraded 'TLS 1.2')" = refused ] \
  && [ "$(tls_outcome upgraded 'TLS 1.1')" = refused ] && [ "$(tls_outcome upgraded 'TLS 1.0')" = refused ]
check $? "the server's listener accepts TLS 1.3 and refuses TLS 1.2, 1.1 and 1.0" "$(jq -c '[.attempts[]? | {version, outcome, error}]' "$work/tls-upgraded.json" 2>/dev/null || cat "$work/tls-upgraded.json")"
controller_manager "after the upgrade"
echo rollback >"$work/phase"
gaps upgrade
code "$(cat "$work/upgraded/images.txt")"

prev=$(awk -F'\t' '$2 == "upgrade" && $4 != "unread" {s = $4} END {print s}' "$SAMPLES")

# --------------------------------------------------------------------------------------------
section "5. The rollback to chart $FROM_VERSION: spire first, then spire-crds"
t0=$(date +%s)
KUBE_CONTEXT=$CONTEXT ZONE_VALUES=$ZONE_VALUES "$FROM_INSTALL" install spire >"$work/rollback.log" 2>&1; rc=$?
check $rc "install.sh install spire (the zones' installer, chart $FROM_VERSION)" "$(tail -1 "$work/rollback.log")"
[ $rc -ne 0 ] && code "$(tail -30 "$work/rollback.log")"
KUBE_CONTEXT=$CONTEXT ZONE_VALUES=$ZONE_VALUES "$FROM_INSTALL" install spire-crds >"$work/rollback-crds.log" 2>&1; rc=$?
check $rc "install.sh install spire-crds (the zones' installer)" "$(tail -1 "$work/rollback-crds.log")"
crd_gen >"$work/crd-rollback.txt"
diff <(awk '{print $1, $2}' "$work/crd-before.txt") <(awk '{print $1, $2}' "$work/crd-rollback.txt") >/dev/null
check $? "the CRDs still keep their generation after the rollback" "$(tr '\n' ';' <"$work/crd-rollback.txt")"
wait_until "$TIMEOUT" images_on "$FROM_SERVER" "$FROM_CM" "$FROM_AGENT"
check $? "every SPIRE pod is ready on the zones' images again" "$(( $(date +%s) - t0 ))s after the rollback started"
wait_until "$TIMEOUT" reattested "$work/upgraded/agents.tsv" "$nodes"
check $? "every node's agent has re-attested again: $nodes agents, each with a new agent SVID serial" "$(( $(date +%s) - t0 ))s after the rollback started"
snapshot rolledback
[ -n "$prev" ] && wait_until "$TIMEOUT" renewed rollback "$prev"
check $? "the caller's SVID is renewed after the rollback (a serial other than ${prev:-unread})" "$(first_new rollback "$prev")"
sleep $((SAMPLE_SECONDS * 3))

section "6. After the rollback (chart $FROM_VERSION)"
compare rolledback "after the rollback"
tls_probe rolledback 18083
[ "$(tls_outcome rolledback 'TLS 1.3')" = accepted ] && [ "$(tls_outcome rolledback 'TLS 1.2')" = accepted ]
check $? "the server's listener accepts TLS 1.2 again, as the zones' release does" "$(jq -c '[.attempts[]? | {version, outcome, error}]' "$work/tls-rolledback.json" 2>/dev/null || cat "$work/tls-rolledback.json")"
controller_manager "after the rollback"
touch "$work/stop"; wait "$sampler" 2>/dev/null; sampler=""
gaps rollback
code "$(cat "$work/rolledback/images.txt")"
say '' "The server's log: the lines that name TLS, a handshake or an attestation error, of the server container running at the end of each phase (an empty block is no evidence that no handshake failed: the server may not log one at its log level):" ''
code "$(cat "$work/log-upgrade.txt")" "$(server_log rollback)"

# --------------------------------------------------------------------------------------------
write_result
