#!/usr/bin/env bash
# Signed-image admission proof in zone B's ztd-m3-b.
#
#   prove.sh check <kubeconfig> <record dir>   reads only: the state the proof relies on
#   prove.sh run   <kubeconfig> <record dir>   the same reads, then creates and deletes the proof pods
#
# The record directory must not exist. Exit 0: every check passed (VERDICT PASS). Exit 1: a check failed
# (VERDICT FAIL). Exit 3: nothing was disproved, but an answer was mixed or missing, or a create or a
# deletion could not be confirmed (VERDICT INCONCLUSIVE). Only 0 is a proof.
# The record holds selected fields only: no address, no Secret, no token.
set -uo pipefail
umask 077
export LC_ALL=C    # text is matched byte by byte: in another locale grep can drop a line with an invalid byte (see also readable)
NS=ztd-m3-b
CLUSTER_UID=a39ae8ea-ac02-4aec-9c13-cda127b17e2d   # zone B's kube-system namespace
TRUST_DOMAIN=zone-b.trust.facis.cloud
IDENTITY="spiffe://$TRUST_DOMAIN/ns/$NS/sa/default"
TRIES="${TRIES:-6}" PAUSE="${PAUSE:-5}"
SETTLE="${SETTLE:-40}"   # seconds after which an unanswered create (30 s limit) can no longer store its pod
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/../../../.." && pwd)
manifests=$(cd "$here/../manifests" && pwd)
key="$repo/docs/contracts/keys/interim-cosign.pub"
[ $# -eq 3 ] || { sed -n '2,10p' "$0" >&2; exit 2; }
mode=$1; export KUBECONFIG=$2; out=$3
case "$mode" in check|run) ;; *) echo "first argument: check or run" >&2; exit 2 ;; esac
[ -r "$KUBECONFIG" ] || { echo "kubeconfig not readable" >&2; exit 2; }
for tool in kubectl jq openssl git; do command -v "$tool" >/dev/null || { echo "$tool is missing" >&2; exit 2; }; done
[ ! -e "$out" ] || { echo "the record directory exists: give a new one" >&2; exit 2; }
mkdir -p "$out" || exit 2

# Every run has its own pod names and writes its id in an annotation: a pod is this run's only when both match.
run=$(openssl rand -hex 8)
[[ "$run" =~ ^[0-9a-f]{16}$ ]] || { echo "no random run id" >&2; exit 2; }
OWNER=facis.ztd/admission-proof-run
SIGNED=ztd-admission-proof-signed-$run UNSIGNED=ztd-admission-proof-unsigned-$run
failures=0; doubts=0; asked=""; cleaned=0; due_signed=0; due_unsigned=0; sending=""
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
# Addresses (IPv4, also with - or _, and IPv6), hosts in URLs, with a port or in network errors, and local paths.
mask() {
  local own_home=${HOME:-}; own_home=${own_home%/}
  sed -E -e "s#${repo}#<repository>#g" -e "s#${own_home:-/nonexistent}(/|\$|[ \"'])#<home>\1#g" -e 's#(/home|/Users)/[^/" ]+#<home>#g' \
    -e 's#(https?://|dial tcp )[^/" ]+#\1<host>#g' -e 's/lookup [^ :"]+/lookup <host>/g' \
    -e 's/(connection to the server )[^ ]+/\1<host>/g' -e 's/x509: .*/x509: <certificate error>/' \
    -e 's/([0-9]{1,3}[._-]){3}[0-9]{1,3}/<address>/g' -e 's/[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+:[0-9]{1,5}/<host>/g' \
    -e 's/([0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}/<address>/g' -e 's/([0-9a-fA-F]{1,4}:)+:[0-9a-fA-F:]*/<address>/g'
}
note() { echo "$(now) $(mask <<<"$*")" | tee -a "$out/verdict.txt"; }
pass() { note "PASS  $*"; }
fail() { note "FAIL  $*"; failures=$((failures + 1)); }
doubt() { note "DOUBT $*"; doubts=$((doubts + 1)); }
expect() { if [ -n "$2" ] && [ "$2" = "$3" ]; then pass "$1: $2"; else fail "$1: expected '$3', read '$2'"; fi; }
# Bash drops a NUL byte without a word when it stores a command's output: a damaged text would look whole. Every
# text is therefore stored with that byte, and the two that Bash uses as marks of its own, replaced by another
# control character, which no check accepts.
visible() { tr '\0\1\177' '\32\32\32'; }
jq() { command jq "$@" | visible; }
k() { kubectl --request-timeout=30s "$@" | visible; }
# ask <kubectl arguments>: sets raw to all that kubectl wrote, in its order, and status to its exit status.
ask() { raw=$(kubectl --request-timeout=30s "$@" 2>&1 | visible; exit "${PIPESTATUS[0]}"); status=$?; }
# record <file> <jq filter> <kubectl arguments>: writes the selected fields of a read. An unread, empty
# or invalid answer is a failure and is recorded as null: no later check takes it for a good one.
record() {
  local file=$1 filter=$2 raw fields; shift 2
  if raw=$(k "$@" -o json 2>/dev/null) && fields=$(jq "$filter" <<<"$raw" 2>/dev/null) \
    && jq -e 'length > 0' <<<"$fields" >/dev/null 2>&1; then
    mask <<<"$fields" > "$out/$file"
  else
    echo null > "$out/$file"; fail "$file: not read"; return 1
  fi
}
# field <jq filter> <kubectl arguments>: prints one field of a read, or nothing when kubectl or jq ended with an
# error, whatever it wrote before.
field() {
  local filter=$1 raw value; shift
  raw=$(k "$@" -o json 2>/dev/null) && value=$(jq -r "$filter" <<<"$raw" 2>/dev/null) && echo "$value"
}
fingerprint() { # fails when the key does not decode: the hash of an empty input is never a fingerprint
  local der
  der=$(openssl pkey -pubin -outform DER 2>/dev/null | openssl base64 -A 2>/dev/null) && [ -n "$der" ] || return 1
  openssl base64 -d -A <<<"$der" | openssl dgst -sha256 2>/dev/null | awk '{print $NF}'
}
workloads() { # file: every other pod of the namespace, its identity and restarts
  local raw
  raw=$(k -n "$NS" get pods -o json 2>/dev/null) && jq -r --arg a "$SIGNED" --arg b "$UNSIGNED" '.items[]
    | select(.metadata.name != $a and .metadata.name != $b)
    | [.metadata.name, .metadata.uid, ([.status.containerStatuses[]?, .status.initContainerStatuses[]? | .restartCount] | add // 0)] | @tsv' \
    <<<"$raw" | sort > "$1" && [ -s "$1" ]
}
# look <pod name>: sets found to own (this run's annotation), foreign, absent (the API server answered
# NotFound) or unread, and uid to the pod's UID.
look() {
  local raw status owner; uid=""
  ask -n "$NS" get pod "$1" -o json
  if [ "$status" -eq 0 ]; then
    if ! uid=$(jq -r '.metadata.uid // empty' <<<"$raw" 2>/dev/null) || [ -z "$uid" ] \
      || ! owner=$(jq -r --arg a "$OWNER" '.metadata.annotations[$a] // empty' <<<"$raw" 2>/dev/null); then found=unread; uid=""
    elif [ "$owner" = "$run" ]; then found=own
    else found=foreign; fi
  elif [ "$raw" = "Error from server (NotFound): pods \"$1\" not found" ]; then found=absent
  else found=unread; fi
}
# Deletes this run's pods. Every name that was sent is read again: a pod without this run's annotation is
# left alone, and the deletion names the UID just read, so the API server refuses it for any other pod.
# A pod whose create was not answered may still appear, even when a later attempt was answered: until due_* (in
# SECONDS, SETTLE after the last such command ended) it does not count as absent.
remove() {
  local p n unread admitted due
  [ "$cleaned" -eq 0 ] || return 0
  trap '' INT TERM HUP
  cleaned=1
  [ -z "$sending" ] || eval "due_$sending=$((SECONDS + SETTLE))"    # interrupted during a create
  [ -z "$asked" ] || note "cleaning up; signals are ignored until it ends (minutes, if the API server does not answer)"
  for p in $asked; do
    unread=0; admitted=0; due=$due_signed; [ "$p" != "$UNSIGNED" ] || due=$due_unsigned
    for n in 1 2 3 4 5 6 7 8 9 10 11 12; do
      look "$p"
      case "$found" in
        own)
          [ "$p" != "$UNSIGNED" ] || [ "$admitted" -eq 1 ] || { admitted=1; fail "an unsigned pod of this run exists"; }
          printf '{"apiVersion":"v1","kind":"DeleteOptions","preconditions":{"uid":"%s"}}' "$uid" \
            | k delete --raw "/api/v1/namespaces/$NS/pods/$p" -f - >/dev/null 2>&1 ;;
        absent)
          while [ "$found" = absent ] && [ "$SECONDS" -lt "$due" ]; do
            sleep 1; look "$p"
          done
          [ "$found" != absent ] || break ;;
        foreign) break ;;
        *) unread=$((unread + 1)); [ "$unread" -lt 4 ] || break ;;
      esac
      sleep "$PAUSE"
    done
    [ "$found" != own ] || look "$p"    # the last deletion may have worked
    case "$found" in
      absent) pass "$p gone" ;;
      foreign) doubt "$p is not this run's pod: left alone" ;;
      own) doubt "LEFT BEHIND: pod $p, uid $uid, run $run: delete it as README says" ;;
      *) doubt "LEFT BEHIND, or could not be read: pod $p, run $run: read it and delete it as README says" ;;
    esac
  done
}
verdict() {
  if [ "$failures" -gt 0 ]; then note "VERDICT FAIL ($failures)"; exit 1; fi
  if [ "$doubts" -gt 0 ]; then note "VERDICT INCONCLUSIVE ($doubts)"; exit 3; fi
  note "VERDICT PASS"; exit 0
}
# shellcheck disable=SC2317  # called by the trap
interrupted() { trap '' INT TERM HUP; remove; note "VERDICT FAIL: interrupted"; exit 130; }
trap remove EXIT
trap interrupted INT TERM HUP

# --- The state the proof relies on (reads) ---
changed=$(git -C "$repo" status --porcelain -- "$here" "$manifests" "$key" 2>/dev/null)
note "mode $mode, run $run, namespace $NS, commit $(git -C "$repo" rev-parse HEAD 2>/dev/null || echo unknown)${changed:+, with uncommitted changes to the script, the manifests or the key}"
[ "$mode" = check ] || note "up to $TRIES tries, $PAUSE s apart; an unclear create is waited for $SETTLE s"
expect "cluster (kube-system UID)" "$(field .metadata.uid get ns kube-system)" "$CLUSTER_UID"
[ "$failures" -eq 0 ] || { note "VERDICT FAIL: not zone B, or not reachable; nothing else was read"; exit 1; }
expect "trust domain of the mesh" "$(field .data.mesh -n istio-system get configmap istio | awk '$1 == "trustDomain:" {print $2}' | tr -d '"')" "$TRUST_DOMAIN"
record namespace.json '{name: .metadata.name, uid: .metadata.uid, labels: .metadata.labels}' get ns "$NS"
expect "$NS labelled for admission" "$(jq -r '.labels["facis.ztd/admission-proof"]? // "none"' "$out/namespace.json")" true
expect "$NS injects the sidecar" "$(jq -r '.labels["istio-injection"]? // "none"' "$out/namespace.json")" enabled
if others=$(k -n "$NS" get pods -o json 2>/dev/null | jq -r '[.items[].metadata.name | select(startswith("ztd-admission-proof-"))] | join(" ")'); then
  if [ -z "$others" ]; then pass "no pod of another proof run"; else fail "pods of another proof run exist: $others"; fi
else
  fail "the namespace's pods could not be read"
fi

record webhook.json '[.webhooks[] | select(.name == "validation.gatekeeper.sh")
  | {name, failurePolicy, timeoutSeconds, namespaceSelector, rules}]' \
  get validatingwebhookconfiguration gatekeeper-validating-webhook-configuration
expect "webhook failure policy" "$(jq -r '.[0].failurePolicy?' "$out/webhook.json")" Fail
record constraints.json '[.items[] | {kind, name: .metadata.name, uid: .metadata.uid, generation: .metadata.generation,
  enforcementAction: .spec.enforcementAction, match: .spec.match, parameters: .spec.parameters,
  auditTimestamp: .status.auditTimestamp, totalViolations: .status.totalViolations}]' get constraints
expect "constraints that deny" "$(jq -r '[.[]? | select(.enforcementAction == "deny") | .name] | sort | join(" ")' "$out/constraints.json")" \
  "ztd-allowed-repositories ztd-image-digest ztd-naming ztd-verified-images"
note "      last audit of ztd-verified-images: $(jq -r '.[]? | select(.name == "ztd-verified-images") | "\(.totalViolations) violations at \(.auditTimestamp)"' "$out/constraints.json") (recorded, not judged: see verifier-timeouts.md)"
record policy-source.json '[.items[] | select(.metadata.name | test("admission")) | {name: .metadata.name,
  targetRevision: .spec.source.targetRevision, revision: .status.sync.revision, sync: .status.sync.status, health: .status.health.status}]' \
  -n argocd get applications.argoproj.io
expect "policy applications Synced and Healthy" "$(jq -r '[.[]? | select(.sync == "Synced" and .health == "Healthy") | .name] | sort | join(" ")' "$out/policy-source.json")" \
  "admission-constraints admission-exemptions admission-templates ztd-admission"
record admission-images.json '[.items[] | {name: .metadata.name, desired: .spec.replicas, ready: (.status.readyReplicas // 0), images: [.spec.template.spec.containers[].image]}]' \
  -n gatekeeper-system get deploy
expect "admission components ready, every image by digest" "$(jq -r '[.[]? | select(.desired > 0 and .ready == .desired and (.images | length > 0 and all(test("@sha256:[0-9a-f]{64}$")))) | .name] | sort | join(" ")' "$out/admission-images.json")" \
  "gatekeeper-audit gatekeeper-controller-manager ztd-admission-provider"
expect "verification provider, replicas desired/ready" "$(jq -r '.[]? | select(.name == "ztd-admission-provider") | "\(.desired)/\(.ready)"' "$out/admission-images.json")" 2/2
record provider-endpoints.json '[.items[].endpoints[]? | {pod: .targetRef.name, ready: (.conditions.ready == true)}] | unique' \
  -n gatekeeper-system get endpointslices.discovery.k8s.io -l kubernetes.io/service-name=ztd-admission-provider
expect "ready endpoints of the provider's Service" "$(jq -r '[.[]? | select(.ready and .pod != null) | .pod] | unique | length' "$out/provider-endpoints.json")" 2
record sidecar.json '[.items[].spec | (.initContainers[]?, .containers[]) | select(.name == "istio-proxy") | .image] | unique' -n "$NS" get pods
sidecar=$(jq -r 'if length == 1 then .[0] else "several" end' "$out/sidecar.json" 2>/dev/null)
if [[ "$sidecar" =~ @sha256:[0-9a-f]{64}$ ]]; then pass "one sidecar image in $NS: $sidecar"; else fail "sidecar images in $NS: expected one, by digest"; fi

# The trust policy: one key, the committed interim key, and no image admitted without a signature.
trust=$(field '.data["policy.json"]' -n gatekeeper-system get configmap ztd-admission-provider-trust)
live=$(jq -r '.publicKeys | if type == "array" then join("\n") else . end' <<<"$trust" 2>/dev/null)
expect "keys the provider trusts" "$(grep -c 'BEGIN PUBLIC KEY' <<<"$live")" 1
if ! live_fp=$(fingerprint <<<"$live") || ! repo_fp=$(fingerprint < "$key") \
  || ! [[ "$live_fp" =~ ^[0-9a-f]{64}$ && "$repo_fp" =~ ^[0-9a-f]{64}$ ]]; then
  fail "a public key could not be decoded: no fingerprint was recorded"
  note "VERDICT FAIL: the trusted key is unknown, no pod was created"; exit 1
fi
expect "trusted key fingerprint equals the interim key's" "$live_fp" "$repo_fp"
if fields=$(jq --arg live "$live_fp" --arg repo "$repo_fp" '{key: "interim key (docs/contracts/keys/interim-cosign.pub), not the client trust chain",
    fingerprint: "SHA-256 of the public key in DER form", liveFingerprint: $live, repositoryFingerprint: $repo,
    trustedRepositories: .repositories, allowedDigests: (.allowedDigests // [])}' <<<"$trust" 2>/dev/null) && [ -n "$fields" ]; then
  mask <<<"$fields" > "$out/trust.json"
  expect "images admitted without a signature (allowedDigests)" "$(jq '.allowedDigests | length' "$out/trust.json")" 0
else
  echo null > "$out/trust.json"; fail "trust.json: not read"
fi

# kubectl sends a create again by itself when the API server answers 5xx with Retry-After, and shows only the
# last answer. These two log modules show every request, so that attempt() can count them. The output must be whole
# records of one request each, then the answer. A piece of that log (LOG_PIECE) in the answer, or a byte that is not
# printable ASCII, means that the count is not known.
LOG='--vmodule=round_trippers=6,with_retry=6'
# One address, so that two joined ones do not pass for it: of a server, of a request and of a connection. What
# follows the "?" of a request is not its path, and a server's name holds no "?": the path of the create is written out.
SERVER='https://([A-Za-z0-9._-]+|\[[0-9a-f:]+\])(:[0-9]+)?'
URL="$SERVER/[^\": ]*" PODS_URL="$SERVER/api/v1/namespaces/$NS/pods(\\?[^\": ]*)?"
ADDRESS='([0-9.]+|\[[0-9a-f:]+\]):[0-9]+'
RECORD='^I[0-9]{4} [0-9:.]+ +[0-9]+ round_trippers\.go:[0-9]+\] "Response" verb="(GET|POST)" url="'$URL'" status="[^"]*" milliseconds=[0-9]+$'
LOG_PIECE='[IWEF][0-9]{4} +[0-9]{2}:[0-9]{2}|round_trippers|with_retry|Retry-After|"Response"|verb="|milliseconds='
readable() { case "$1" in *[!\ -~$'\n\t']*) return 1 ;; esac; }
# split_output <output>: sets records (the whole records it begins with) and answer (all that follows them).
split_output() {
  local line
  records="" answer=""
  while IFS= read -r line; do
    if [ -z "$answer" ] && [[ "$line" =~ $RECORD ]]; then records+="$line"$'\n'; else answer+="$line"$'\n'; fi
  done <<<"$1"
  answer=${answer%$'\n'}
}
ask "$LOG" get ns "$NS" -o name; split_output "$raw"
if [ "$status" -eq 0 ] && readable "$raw" && [ "$answer" = "namespace/$NS" ] && grep -q ' verb="GET" .* status="200 OK"' <<<"$records"; then
  pass "this kubectl shows the requests it sends"
else
  fail "this kubectl does not show the requests it sends, or not in the known form"
fi

# The two pods may differ only in their name and in the repository of the image.
strip() { sed -e 's/ztd-admission-proof-signed-RUN/NAME/; s/ztd-admission-proof-unsigned-RUN/NAME/' -e 's#/fixtures/app@#/fixtures/X@#; s#/fixtures/unsigned@#/fixtures/X@#' "$1"; }
image() { awk '$1 == "image:" {print $2}' "$1"; }
unsigned_image=$(image "$manifests/pod-unsigned.yaml")
if [ "$(strip "$manifests/pod-signed.yaml")" = "$(strip "$manifests/pod-unsigned.yaml")" ] \
  && grep -qx "    $OWNER: \"RUN\"" "$manifests/pod-signed.yaml" \
  && [[ "$unsigned_image" =~ /fixtures/unsigned@sha256:[0-9a-f]{64}$ ]]; then
  pass "the manifests differ only in name and image repository"
else
  fail "the manifests differ in more than name and image repository"
fi
if workloads "$out/workloads-before.tsv"; then pass "the namespace's other pods listed"; else fail "the namespace's other pods could not be listed"; fi

if [ "$mode" = check ]; then
  note "check only: nothing was created; failures: $failures"
  [ "$failures" -eq 0 ]; exit
fi
[ "$failures" -eq 0 ] || { note "VERDICT FAIL: the state is not the expected one, no pod was created"; exit 1; }

# --- The proof (writes) ---
# The one answer that proves the refusal, whole: one denial, of one rule, with one code, for this image.
REFUSED='Error from server (Forbidden): error when creating "STDIN": admission webhook "validation.gatekeeper.sh" denied the request: '
REFUSED+="[ztd-verified-images] ADM-UNSIGNED: no valid signature by a trusted key for $unsigned_image"
# stored_or_not <exit status> <answer>: whether the answer settles that the pod was stored, or that it was not.
# It must be one line, the answer to the only request sent (sent, see count_requests). Any other server error, such as (Timeout), leaves
# it open.
stored_or_not() {
  [ "$1" -ne 0 ] || return 0
  [ "$sent" = 1 ] || return 1
  [[ "$2" != *$'\n'* ]] && grep -qE '^Error from server (\((Forbidden|Invalid|BadRequest|AlreadyExists)\)|\(InternalError\): .*failed calling webhook)' <<<"$2"
}
# The first words of an answer of kubectl.
KNOWN='(Error from server |The Pod "|Unable to connect to the server: |The connection to the server |error: |(Get|Post) "https://)'
# A lost answer of a create, whole, in the words of kubectl. One in other words is not taken for a lost one.
LOST='^error: error when creating "STDIN": Post "'$URL'": (EOF|read tcp '$ADDRESS-\>$ADDRESS': read: connection reset by peer|(net/http: request canceled|context deadline exceeded) \(Client\.Timeout exceeded while awaiting headers\)|http2: client connection lost)$'
# count_requests <exit status> <pod name>: from the output raw, sets answer and sent: "1" only when the log is whole
# and holds one POST, to the path of the namespace's pods, with the HTTP status of the answer; a success must be
# answered with the pod's name alone.
count_requests() {
  local records want=""
  split_output "$raw"
  posts=$(grep -E "$RECORD" <<<"$raw" | grep ' verb="POST" ')    # also those after the answer began, for the message
  sent=$(grep -c . <<<"$posts")
  if ! readable "$raw"; then sent="$sent, unreadable log"; return; fi
  if grep -q 'Retry-After' <<<"$answer"; then sent="$sent, sent again by kubectl"; return; fi
  if grep -qE "$LOG_PIECE" <<<"$answer"; then sent="$sent, incomplete log"; return; fi
  [ "$sent" = 1 ] || return
  if ! grep -qE " url=\"$PODS_URL\" status=" <<<"$posts"; then sent="1, for another address"; return; fi
  if [ "$1" -eq 0 ] && [ "$answer" != "pod/$2" ]; then sent="1, with more than the pod's name"; return; fi
  code=$(sed -nE 's/.* status="([0-9]{3})( [^"]*)?" milliseconds=[0-9]+$/\1/p' <<<"$posts")    # never the server's text
  if [ "$1" -eq 0 ]; then want=201
  else case "$answer" in
    'Error from server (Forbidden)'*) want=403 ;;
    'Error from server (Invalid)'*) want=422 ;;
    'Error from server (BadRequest)'*) want=400 ;;
    'Error from server (AlreadyExists)'*) want=409 ;;
    'Error from server (InternalError)'*) want=500 ;;
  esac; fi
  [ -z "$want" ] || [ "$code" = "$want" ] || sent="1, with another answer (HTTP ${code:-none})"
}
# For the record: a line that is no known part of an answer may be a piece of the log, with a host that mask() cannot see.
only_known() {
  local line
  while IFS= read -r line; do
    if readable "$line" && [[ "$line" =~ ^($KNOWN|\[ztd-|Warning:\ |pod/) ]] && ! grep -qE "$LOG_PIECE" <<<"$line"; then echo "$line"; else echo "<a line of ${#line} bytes that is not a known answer>"; fi
  done <<<"$1"
}
# attempt signed|unsigned <pod name>: sends the create and sets result to
#   created    the pod is in the API server with this run's annotation, whatever the answer was
#   refused    no pod, and the whole answer is the expected refusal
#   other      no pod, and the API server refused it for something else
#   unknown    a mixed answer, no verdict, or a create that could not be confirmed
# A refusal because the verifier or the webhook did not answer proves nothing: the request is sent again, up to
# TRIES times. That is the only answer sent again, for either pod, and it must be whole: the single request
# got one line that is NO_VERDICT from its first to its last character. Any other unclear answer is final, because a
# later one would hide it, and so is a create that succeeded, whatever the read says.
# A duration as Go writes it, below one minute: the verifier's limit. The webhook's is 1 to 30 whole seconds.
DURATION='(([1-9]|[1-5][0-9])(\.[0-9]{0,8}[1-9])?s|[1-9][0-9]{0,2}(\.[0-9]{0,5}[1-9])?ms)'
HOOK_URL="$SERVER/[^\"?: ]*\\?timeout=([1-9]|[12][0-9]|30)s"
NO_VERDICT='^Error from server (\(Forbidden\): error when creating "STDIN": admission webhook "validation\.gatekeeper\.sh" denied the request: \[ztd-verified-images\] ADM-PROVIDER-DOWN: (verification did not finish within '$DURATION'|verification still in progress; retry|verification capacity exhausted|too many verifications in progress)'
NO_VERDICT+='|\(InternalError\): error when creating "STDIN": Internal error occurred: failed calling webhook "validation\.gatekeeper\.sh": (failed to call webhook: Post "'$HOOK_URL'": )?(context deadline exceeded|dial tcp '$ADDRESS': connect: connection refused))$'
attempt() {
  local n=1 raw answer status sent posts code pod url
  pod=$(sed "s/RUN/$run/" "$manifests/pod-$1.yaml")
  asked="$asked $2"
  while :; do
    sending=$1
    ask "$LOG" create -o name -f - <<<"$pod"
    count_requests "$status" "$2"
    printf '%s attempt %s requests %s exit %s\n%s\n' "$(now)" "$n" "$sent" "$status" "$(only_known "$answer" | mask)" >> "$out/$1-create.txt"
    stored_or_not "$status" "$answer" || eval "due_$1=$((SECONDS + SETTLE))"
    sending=""
    look "$2"
    if [ "$status" -eq 0 ] && [ "$found" = absent ]; then
      doubt "$1: the create succeeded, but the pod is not found"; eval "due_$1=$((SECONDS + SETTLE))"
    fi
    if [ "$1" = unsigned ] && [ "$status" -eq 0 ]; then result=created; return; fi
    result=unknown
    case "$found" in
      own) if [ "$status" -ne 0 ]; then
          # Lost means no HTTP status at all, and an error that names the URL of the recorded request: any other
          # answer contradicts a single create that stored the pod.
          url=${posts#* url=\"}; url=${url%%\"*}
          if [[ "$sent" = 1 && "$posts" == *' status="" '* && "$answer" != *$'\n'* && "$answer" =~ $LOST && "$answer" == *" Post \"$url\": "* ]]; then
            note "      $1: the create's answer was lost; the pod has this run's annotation"
          else
            sent="$sent, with an answer that is not a lost one"
          fi
        fi
        [ "$sent" = 1 ] || doubt "$1: the pod exists, but not shown to come from a single create (requests: $sent)"
        result=created; return ;;
      foreign) note "      $1: a pod with this name exists and is not this run's"; return ;;
      unread) note "      $1: whether the pod exists could not be read" ;;
      absent)
        if [ "$status" -ne 0 ] && [ "$sent" = 1 ]; then
          if [ "$answer" = "$REFUSED" ]; then result=refused; return; fi
          if stored_or_not "$status" "$answer" && grep -qE "$NO_VERDICT" <<<"$answer"; then
            [ "$n" -lt "$TRIES" ] || return
            note "      $1: no verdict (attempt $n), sent again"; n=$((n + 1)); sleep "$PAUSE"; continue
          fi
          if grep -qE '^Error from server \((Forbidden|Invalid|BadRequest)\)' <<<"$answer" \
            && ! grep -qE 'ADM-PROVIDER-DOWN|InternalError|failed calling webhook|context deadline exceeded|[Tt]imeout|timed out|connection re|was refused|EOF' <<<"$answer" \
            && ! { grep -qF 'ADM-UNSIGNED' <<<"$answer" && grep -qF "$unsigned_image" <<<"$answer"; }; then
            result=other; return
          fi
        fi ;;
    esac
    note "      $1: unclear answer (attempt $n, requests: $sent), not sent again"; return
  done
}

attempt signed "$SIGNED"; signed_uid=$uid
if [ "$result" = unknown ]; then
  doubt "no verdict on the signed pod: see signed-create.txt"
elif [ "$result" != created ]; then
  fail "signed pod refused: see signed-create.txt"
else
  if k -n "$NS" wait --for=condition=Ready "pod/$SIGNED" --timeout=180s --request-timeout=200s >/dev/null 2>&1; then
    pass "signed pod admitted and Ready"
  else
    fail "signed pod admitted but not Ready in 180 s"
  fi
  if record signed-pod.json '{name: .metadata.name, namespace: .metadata.namespace, uid: .metadata.uid,
    created: .metadata.creationTimestamp, serviceAccount: .spec.serviceAccountName, phase: .status.phase,
    images: [(.spec.initContainers[]?, .spec.containers[]) | {name, image}],
    running: [(.status.initContainerStatuses[]?, .status.containerStatuses[]?) | {name, imageID, ready, started, state: (.state | keys[0])}]}' \
    -n "$NS" get pod "$SIGNED"; then
    expect "the pod read is the one created (UID)" "$(jq -r .uid "$out/signed-pod.json")" "$signed_uid"
    expect "signed pod phase" "$(jq -r .phase "$out/signed-pod.json")" Running
    expect "signed pod's sidecar" "$(jq -r '.running[] | select(.name == "istio-proxy") | "\(.state) ready=\(.ready)"' "$out/signed-pod.json")" "running ready=true"
    expect "signed pod's sidecar image" "$(jq -r '.images[] | select(.name == "istio-proxy") | .image' "$out/signed-pod.json")" "$sidecar"
    expect "signed pod's image" "$(jq -r '.images[] | select(.name == "app") | .image' "$out/signed-pod.json")" "$(image "$manifests/pod-signed.yaml")"
    # kubelet reports the digest it runs: every container must be reported, with its declared digest.
    expect "containers running their declared digest" "$(jq -r '. as $p | [.images[] as $i | $p.running[] | select(.name == $i.name)
      | select((.imageID | split("@")[1]) == ($i.image | split("@")[1]))] | length' "$out/signed-pod.json")" "$(jq '.images | length' "$out/signed-pod.json")"
  fi
  # The certificate the sidecar holds names the workload: the pod is in the mesh, not only beside a proxy.
  certificate=""
  k -n "$NS" exec "$SIGNED" -c istio-proxy -- pilot-agent request GET certs 2>/dev/null \
    | jq '[.certificates[]?.cert_chain[]? | {identity: [.subject_alt_names[]?.uri], validFrom: .valid_from, expires: .expiration_time}]' \
      > "$out/signed-pod-identity.json" 2>/dev/null || { certificate=unread; echo null > "$out/signed-pod-identity.json"; }
  for n in 1 2 3; do look "$SIGNED"; [ "$found" = unread ] || break; sleep "$PAUSE"; done
  if [ "$found" = unread ]; then
    doubt "the signed pod could not be read again after its certificate"
  elif [ "$found" != own ] || [ "$uid" != "$signed_uid" ]; then
    fail "the signed pod changed while its certificate was read"
  elif [ "$certificate" = unread ]; then
    doubt "the certificate of the signed pod's sidecar could not be read"
  elif jq -e --arg id "$IDENTITY" '[.[].identity[]? | select(. == $id)] | length > 0' "$out/signed-pod-identity.json" >/dev/null 2>&1; then
    pass "signed pod holds its mesh identity: $IDENTITY"
  else
    fail "the sidecar of the signed pod does not show the identity $IDENTITY"
  fi
fi

attempt unsigned "$UNSIGNED"
case "$result" in
  created) fail "unsigned pod admitted" ;;
  other) fail "unsigned pod refused for another reason: see unsigned-create.txt" ;;
  unknown) doubt "no verdict on the unsigned pod, or a mixed answer: see unsigned-create.txt" ;;
  refused)
    pass "unsigned pod refused only because $unsigned_image has no valid signature (ztd-verified-images, ADM-UNSIGNED)"
    pass "no unsigned pod was created (NotFound)" ;;
esac

# --- Clean-up ---
remove
trap interrupted INT TERM HUP
if ! workloads "$out/workloads-after.tsv"; then
  fail "the namespace's other pods could not be listed after the proof"
elif cmp -s "$out/workloads-before.tsv" "$out/workloads-after.tsv"; then
  pass "the namespace's other pods are the same, with no restart"
else
  fail "the namespace's other pods changed: compare workloads-before.tsv and workloads-after.tsv"
fi
verdict
