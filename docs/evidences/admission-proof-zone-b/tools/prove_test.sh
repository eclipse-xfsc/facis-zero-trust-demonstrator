#!/usr/bin/env bash
# Tests prove.sh against a simulated kubectl: no cluster is contacted and no request is forwarded.
# Each case changes one answer; only "normal", "cold", "lost", "lostreset", "losttimeout", "delonce" and "blink" may end in VERDICT PASS.
#
#   prove_test.sh [work directory]    default: a new temporary directory, kept for reading
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/../../../.." && pwd)
work=${1:-$(mktemp -d)}; mkdir -p "$work/bin" && work=$(cd "$work" && pwd)
export STATE="$work/state" KEY="$repo/docs/contracts/keys/interim-cosign.pub"
REAL_OPENSSL=$(command -v openssl); REAL_JQ=$(command -v jq); export REAL_OPENSSL REAL_JQ
R=ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator
D=$(printf 'a%.0s' $(seq 64)); F=sha256:3e9b4b680bfc9fb5269227cffbd6d42be39fbf7c0b908123913864aa4447e764
export R D F
: > "$work/kubeconfig"

cat > "$work/bin/openssl" <<'STUB'
#!/usr/bin/env bash
[ "$CASE" != openssl ] || [ "$1" != pkey ] || exit 1
exec "$REAL_OPENSSL" "$@"
STUB
cat > "$work/bin/jq" <<'STUB'
#!/usr/bin/env bash
"$REAL_JQ" "$@"; status=$?
# shellcheck disable=SC2016  # the text of the filter that reads the annotation: it ends with an error once, after its output
[ "$CASE" != ownererror ] || [[ "$*" != *'.metadata.annotations[$a]'* ]] || [ -e "$STATE/once-owner" ] || { : > "$STATE/once-owner"; exit 5; }
exit "$status"
STUB
# A stored pod is the file $STATE/signed or $STATE/unsigned: its UID, then the run id of its annotation.
cat > "$work/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
args="$*"
nf() { [[ "$args" =~ ztd-admission-proof-(un)?signed-[a-z0-9-]+ ]]; echo "Error from server (NotFound): pods \"${BASH_REMATCH[0]}\" not found" >&2; exit 1; }
api=https://api.zone.example.test:443/api/v1/namespaces/ztd-m3-b
posturl="$api/pods?fieldManager=kubectl-create&fieldValidation=Strict"    # in the log and, as kubectl does, in a lost answer
request() { # what kubectl logs with --vmodule for one request: <verb> <HTTP status>
  [[ "$args" != *"--vmodule=round_trippers=6,with_retry=6 "* ]] || echo "I1217 01:02:03.000004 5 round_trippers.go:632] \"Response\" verb=\"$1\" url=\"$([ "$1" = GET ] && echo "$api" || echo "$posturl")\" status=\"$2\" milliseconds=4" >&2
}
answered() { [ "$CASE" != wrongstatus ] || [[ "$name" != *-unsigned-* ]] || { request POST '504 Gateway Timeout'; return; }; request POST "$1"; }
created() { answered '201 Created'; echo "pod/$name"; exit 0; }
internal() { answered '500 Internal Server Error'; echo "Error from server (InternalError): error when creating \"STDIN\": Internal error occurred: failed calling webhook \"validation.gatekeeper.sh\": $1" >&2; exit 1; }
denied='Error from server (Forbidden): error when creating "STDIN": admission webhook "validation.gatekeeper.sh" denied the request: '
raw_deny() { answered '403 Forbidden'; printf '%s%b' "$denied" "$1" >&2; exit 1; }    # with the escapes of printf: \0 is a NUL byte
posted() { echo "I1217 01:02:03.000003 5 round_trippers.go:632] \"Response\" verb=\"POST\" url=\"https://api.zone.example.test$1\" status=\"$2\" milliseconds=4" >&2; args=""; }    # one request to another address
deny() { answered '403 Forbidden'; printf '%s%s\n' "$denied" "$1" >&2; exit 1; }
exists() { answered '409 Conflict'; echo 'Error from server (AlreadyExists): error when creating "STDIN": pods already exists' >&2; exit 1; }
lost() { answered ''; echo "error: error when creating \"STDIN\": Post \"${2:-$posturl}\": ${1:-EOF}" >&2; exit 1; }
unsigned="[ztd-verified-images] ADM-UNSIGNED: no valid signature by a trusted key for $R/fixtures/unsigned@$F"
other="[ztd-verified-images] ADM-UNSIGNED: no valid signature by a trusted key for $R/proxy-runtime@sha256:$D"
down='[ztd-verified-images] ADM-PROVIDER-DOWN: verification did not finish within 1s'
reset='read tcp 192.0.2.7:50000->192.0.2.8:443: read: connection reset by peer'
badtime=(1.2.3s ..s 0s 01s 1.50s 60s 1000ms)
badhook=('/v1/admit?timeout=..s' '/v1/admit?timeout=0s' '/v1/admit?timeout=31s' '/v1/admit?timeout=3')
once() { [ -e "$STATE/once-$1" ] && return 1; : > "$STATE/once-$1"; }
interrupt() { # TERM to prove.sh itself, above the subshell that runs this command
  local p=$PPID up
  while up=$(ps -o ppid= -p "$p" | tr -d ' ') && ps -o args= -p "$up" | grep -q '/prove\.sh run'; do p=$up; done
  kill -TERM "$p"
}
pods() { printf '{"items":[{"metadata":{"name":"ztd-guard-1","uid":"u1"},"spec":{"initContainers":[{"name":"istio-proxy","image":"%s/proxy-runtime@sha256:%s"}],"containers":[{"name":"g","image":"x"}]},"status":{"containerStatuses":[{"restartCount":%s}]}}%s]}\n' "$R" "$D" "$1" "${2:-}"; }
kind=""; case "$args" in *ztd-admission-proof-signed-*) kind=signed ;; *ztd-admission-proof-unsigned-*) kind=unsigned ;; esac
case "$args" in
  *" create -o name -f -"*)
    body=$(cat); id=$(awk '$1 == "facis.ztd/admission-proof-run:" {gsub("\"", "", $2); print $2}' <<<"$body")
    name=$(awk '$1 == "name:" {print $2; exit}' <<<"$body"); echo "$name $id" >> "$STATE/sent"
    case "$CASE-$name" in
      resent-*-unsigned-*|resentdown-*-unsigned-*) request POST '504 Gateway Timeout'    # kubectl itself sends it again
        echo 'I1217 01:02:03.000005 5 with_retry.go:234] "Got a Retry-After response" delay="1s" attempt=1 url="https://api.zone.example.test:443/x"' >&2 ;;
    esac
    [ "$CASE" != nolog ] || [[ "$name" != *-unsigned-* ]] || args=""    # the create's request is not logged
    case "$CASE-$name" in    # the record of a first POST is cut short: by itself, in the retry, or joined to the next record
      cut-*-unsigned-*|cutsigned-*-signed-*) echo 'I1217 01:02:03.000003 5 round_trippers.go:632] "Response" verb="POST" url="https://api.zone.exam' >&2 ;;
      cutretry-*-unsigned-*) echo 'I1217 01:02:03.000003 5 with_retry.go:234] "Got a Ret' >&2 ;;
      joined-*-unsigned-*) printf '%s' 'I1217 01:02:03.000003 5 round_trippers.go:632] "Response" verb="POST" url="https://api.zone.example.test:443/x" status="504 Gateway Timeout" milliseconds=4' >&2 ;;
    esac
    case "$CASE-$name" in    # damaged bytes, pieces without a word of the log, and the server's own text
      bytes-*-unsigned-*) request POST $'504 Gateway Timeout\377' ;;
      byteslate-*-unsigned-*) request POST $'504 Gateway Timeout\377'; (sleep 3; echo "uid-u $id" > "$STATE/unsigned") > /dev/null 2>&1 & ;;
      spliced-*-unsigned-*) echo 'I1217 01:02:03.000003 5 round_trippers.go:632] "Response" verb="POST" url="https://api.zone.exam'"https://api.zone.example.test:443/api/v1/namespaces/ztd-m3-b/pods\" status=\"403 Forbidden\" milliseconds=4" >&2; args="" ;;
      address-*-unsigned-*) posted ':443/api' '403 Forbidden' ;;
      query-*-unsigned-*) posted ':443/api/v1/namespaces/other/pods?x=/api/v1/namespaces/ztd-m3-b/pods' '403 Forbidden' ;;    # the pods' path, but not as the path
      querypath-*-unsigned-*) posted ':443/?/api/v1/namespaces/ztd-m3-b/pods?x=y' '403 Forbidden' ;;
      queryhost-*-unsigned-*) posted '?/api/v1/namespaces/ztd-m3-b/pods' '403 Forbidden' ;;
      prefix-*-unsigned-*) posted ':443/other/api/v1/namespaces/ztd-m3-b/pods' '403 Forbidden' ;;
      querysigned-*-signed-*) posted ':443/api/v1/namespaces/other/pods?x=/api/v1/namespaces/ztd-m3-b/pods' '201 Created' ;;
      nullog-*-unsigned-*) printf 'I1217 01:02:03.000003 5 round_trippers.go:632] "Response" verb="POST" url="https://api.zone.example.test:443/api/v1/namespaces/ztd-m3-b/pods" status="403 For\0bidden" milliseconds=4\n' >&2; args="" ;;
      verb-*-unsigned-*) echo 'I1217 01:02:03.000003 5 round_trippers.go:632] "Response" verb="PO" url="https://api.zone.example.test:443/api/v1/namespaces/ztd-m3-b/pods" status="504 Gateway Timeout" milliseconds=4' >&2 ;;
      head-*-signed-*) echo 'I1217 01:02:03.000003 5 round_trip' >&2 ;;
      statustext-*-unsigned-*) request POST '504 gw node-7.internal.example.test 192.0.2.9'; args="" ;;
    esac
    case "$name" in
      "ztd-admission-proof-unsigned-$id")
        case "$CASE" in
          downlost) ! once down || deny "$down"$'\n''Get "https://api.zone.example.test:443/x": net/http: request timed out' ;;
          ghostlate) if once late; then (sleep 3; echo "uid-u $id" > "$STATE/unsigned") > /dev/null 2>&1 & created; fi ;;    # created, found only later
          resentdown) deny "$down" ;;
          otherhook) answered '403 Forbidden'; echo 'Error from server (Forbidden): error when creating "STDIN": admission webhook "x.example" denied the request: failed calling webhook "y"' >&2; exit 1 ;;
          admitted) echo "uid-u $id" > "$STATE/unsigned"; created ;;
          down) deny "$down" ;;
          webhook) internal 'failed to call webhook: Post "https://hook.example.test:443/v1/admit?timeout=3s": context deadline exceeded' ;;
          bytesmixed) deny "$unsigned"$'\n[ztd-naming] bad name \377' ;;
          bytesdown) ! once line || deny "$down"$'\n[ztd-naming] bad name \377' ;;
          nul) raw_deny "$unsigned"'\0\n' ;;    # the expected refusal, with a byte that Bash drops
          nulmid) raw_deny "${unsigned% for *}"'\0'" for ${unsigned##* for }\n" ;;
          nuldown) ! once line || raw_deny "$down"'\0\n' ;;
          badtime*) ! once line || deny "${down% *} ${badtime[${CASE#badtime}]}" ;;    # no duration: not a known time-out
          badhook*) ! once line || internal "failed to call webhook: Post \"https://hook.example.test:443${badhook[${CASE#badhook}]}\": context deadline exceeded" ;;
          forged) deny "$unsigned"$'\n''I1217 01:02:03.000004 5 round_trippers.go:632] "Response" verb="GET" url="hidden" status="[ztd-naming] bad name" milliseconds=4' ;;
          lineother) ! once line || deny "$down; [ztd-naming] bad name" ;;    # a mixed refusal on one line; then the whole refusal
          lineunsigned) ! once line || deny "$down $unsigned" ;;
          twohooks) ! once line || internal 'failed to call webhook: Post "https://hook.exahttps://hook.example.test:443/v1/admit?timeout=3s": context deadline exceeded' ;;
          linehook) ! once line || internal 'context deadline exceeded; [ztd-naming] bad name' ;;
          network) answered ''; echo 'Unable to connect to the server: dial tcp 192.0.2.7:443: i/o timeout' >&2; exit 1 ;;
          refusedconn) answered ''; echo 'The connection to the server api.zone.example.test:443 was refused - did you specify the right host or port?' >&2; exit 1 ;;
          appears) if once late; then (sleep 3; echo "uid-u $id" > "$STATE/unsigned") > /dev/null 2>&1 & lost; fi ;;    # stored after the next attempt was refused
          servertimeout) if once late; then (sleep 3; echo "uid-u $id" > "$STATE/unsigned") > /dev/null 2>&1 &    # the same, after a server time-out
            answered '504 Gateway Timeout'; echo 'Error from server (Timeout): error when creating "STDIN": the server was unable to return a response in the time allotted' >&2; exit 1; fi ;;
          late) if once late; then echo "uid-u $id" > "$STATE/unsigned"; lost; fi; exists ;;
          lateforeign) if once late; then echo "uid-f other" > "$STATE/unsigned"; lost; fi; exists ;;
          mesh) answered '403 Forbidden'; echo 'Error from server (Forbidden): pods is forbidden: ValidatingAdmissionPolicy proxy-takes-spire-socket denied request: capture rule' >&2; exit 1 ;;
          two) deny "$unsigned"$'\n''[ztd-naming] bad name' ;;
          otherimage) deny "$other" ;;
          both) deny "$unsigned"$'\n'"$other" ;;
          mixed) deny "$unsigned"$'\n''Get "https://api.zone.example.test:443/x": net/http: request timed out' ;;
          mixeddown) deny "$down"$'\n'"$unsigned" ;;
          warnedhost) deny "$unsigned"$'\n''Warning: zone.example.test:443/x' ;;
          warned) deny "$unsigned"$'\n''Warning: something else' ;;
          ghost) ! once ghost || created ;;                                     # created, yet not found; then the refusal
          mixedthen) ! once mixed || deny "$unsigned"$'\n''Get "https://api.zone.example.test:443/x": net/http: request timed out' ;;    # then the whole refusal
          mixedlate) if once mixed; then (sleep 3; echo "uid-u $id" > "$STATE/unsigned") > /dev/null 2>&1 &    # the same, and the pod is stored later
            deny "$unsigned"$'\n''Get "https://api.zone.example.test:443/x": net/http: request timed out'; fi ;;
          lostthen) ! once lost || lost ;;
          existsthen) ! once exists || exists ;;                                # the name exists, yet not found; then the refusal
          cold) once cold && deny "$down" ;;
        esac
        deny "$unsigned" ;;
      "ztd-admission-proof-signed-$id")
        case "$CASE" in
          signedghost) ! once ghost || created ;;    # created, yet not found; then created
          signedline) ! once line || deny "$down; [ztd-naming] bad name" ;;
          signedmixed) ! once mixed || deny "$down"$'\n'"[ztd-verified-images] ADM-UNSIGNED: no valid signature by a trusted key for $R/fixtures/app@$F" ;;
          nulname) echo "uid-s $id" > "$STATE/signed"; answered '201 Created'; printf 'pod/%s\0\n' "$name"; exit 0 ;;
          refused) deny "[ztd-verified-images] ADM-UNSIGNED: no valid signature by a trusted key for $R/fixtures/app@$F" ;;
          tail) echo "uid-s $id" > "$STATE/signed"; answered '201 Created'; echo 'zone.example.test:443/api/v1/namespaces/x/pods" status="504 Gateway Timeout"' >&2; echo "pod/$name"; exit 0 ;;
          signedexists) echo "uid-s $id" > "$STATE/signed"; exists ;;    # the first answer says that the pod was already there
          signeddenied) echo "uid-s $id" > "$STATE/signed"; deny "$down"$'\n''Get "https://api.zone.example.test:443/x": net/http: request timed out' ;;
          taillost) echo "uid-s $id" > "$STATE/signed"; answered ''; echo 'I1217 01:02:03.000005 5 round_trip' >&2; args=""; lost ;;
          joinedlost) echo "uid-s $id" > "$STATE/signed"; lost "${reset}I1217 01:02:03.000003 5 round_tri" ;;    # a piece of a record, joined to the end of a lost answer
          joinedhead) echo "uid-s $id" > "$STATE/signed"; lost "${reset}I1217 01:" ;;
          joinedtail) echo "uid-s $id" > "$STATE/signed"; lost "${reset}le.test:443/api/v1/namespaces/x/pods\" status=\"504 Gateway Timeout\"" ;;
          splitlost) echo "uid-s $id" > "$STATE/signed"; lost $'read tcp 192.0.2.7:50000->192.0.2.8:443\nle.test:443/x: read: connection reset by peer' ;;
          spliturl) echo "uid-s $id" > "$STATE/signed"; answered ''; echo "error: error when creating \"STDIN\": Post \"${posturl/example/exam$'\n'ple}\": EOF" >&2; exit 1 ;;
          twourls) echo "uid-s $id" > "$STATE/signed"; answered ''; echo "error: error when creating \"STDIN\": Post \"https://api.zone.exam$posturl\": EOF" >&2; exit 1 ;;
          twoaddresses) echo "uid-s $id" > "$STATE/signed"; lost 'read tcp 192.0.2.7:5->le.test:443/x"status="504": read: connection reset by peer' ;;
          losturl) echo "uid-s $id" > "$STATE/signed"; lost EOF https://api.zone.example.test:443/x ;;    # not the URL of the recorded request
          lostreset) echo "uid-s $id" > "$STATE/signed"; lost "$reset" ;;
          losttimeout) echo "uid-s $id" > "$STATE/signed"; lost 'net/http: request canceled (Client.Timeout exceeded while awaiting headers)' ;;
          lost) if once lost; then echo "uid-s $id" > "$STATE/signed"; lost; fi; exists ;;
          foreign) if once lost; then echo "uid-f other" > "$STATE/signed"; lost; fi; exists ;;       # the answer is lost, then another's pod has the name
          foreignint) echo "uid-f other" > "$STATE/signed"; interrupt; lost ;;
          tardy) (sleep 3; echo "uid-s $id" > "$STATE/signed") > /dev/null 2>&1 & interrupt; lost ;;    # stored after the interruption
          slow) interrupt; sleep 5; (sleep 2; echo "uid-s $id" > "$STATE/signed") > /dev/null 2>&1 & lost ;;    # the create itself outlasts the wait
          lostint) echo "uid-s $id" > "$STATE/signed"; interrupt; lost ;;
        esac
        echo "uid-s $id" > "$STATE/signed"; created ;;
    esac ;;
  *" delete --raw "*) body=$(cat); echo "$args $body" >> "$STATE/deleted"; [ "$CASE" != nodelete ] || exit 1
    [ "$CASE" != delonce ] || ! once del || exit 1
    [ "$CASE" != swap ] || ! once swap || echo "uid-f other" > "$STATE/$kind"    # replaced after it was read
    [ -e "$STATE/$kind" ] || nf
    read -r uid _ < "$STATE/$kind"
    [ "$(jq -r '.preconditions.uid' <<<"$body")" = "$uid" ] || { echo 'Error from server (Conflict): the UID in the precondition does not match' >&2; exit 1; }
    mv "$STATE/$kind" "$STATE/gone-$kind"; exit 0 ;;
  *" wait "*) [ "$CASE" != interrupted ] || { interrupt; sleep 1; }
    [ "$CASE" != notready ]; exit ;;
  *" exec "*) [ "$CASE" != exchanged ] || echo "uid-f other" > "$STATE/signed"
    : > "$STATE/exec"; sa=default; [ "$CASE" != identity ] || sa=other
    printf '{"certificates":[{"cert_chain":[{"subject_alt_names":[{"uri":"spiffe://zone-b.trust.facis.cloud/ns/ztd-m3-b/sa/%s"}],"valid_from":"a","expiration_time":"b"}]}]}\n' "$sa"
    [ "$CASE" != execexit ]; exit ;;
  *"get pod ztd-admission-proof-"*" -o json"*)
    [ "$CASE" != nulabsent ] || [ "$kind" != unsigned ] || { printf 'Error from server (NotFound): pods "%s" not\0 found\n' "ztd-admission-proof-unsigned-${args#*-unsigned-}" | sed 's/ -o json//' >&2; exit 1; }
    [ "$CASE" != unread ] || [ "$kind" != unsigned ] || { echo 'Unable to connect to the server: EOF' >&2; exit 1; }
    [ "$CASE" != blink ] || [ ! -e "$STATE/exec" ] || ! once blink || { echo 'Unable to connect to the server: EOF' >&2; exit 1; }
    [ "$CASE" != blind ] || [ ! -e "$STATE/exec" ] || [ "$kind" != signed ] || [ "$(wc -l < "$STATE/exec")" -ge 3 ] || { echo x >> "$STATE/exec"; echo 'Unable to connect to the server: EOF' >&2; exit 1; }
    [ -e "$STATE/$kind" ] || nf
    read -r uid id < "$STATE/$kind"
    [ "$CASE" != nulrun ] || id="$id\\u0000"    # jq writes this as a NUL byte: not this run's id
    run=$F; [ "$CASE" != digest ] || run=sha256:$D
    side=$D; [ "$CASE" != sidecar ] || side=$(printf 'b%.0s' $(seq 64))
    printf '{"metadata":{"name":"s","uid":"%s","annotations":{"facis.ztd/admission-proof-run":"%s"}},"spec":{"initContainers":[{"name":"istio-proxy","image":"%s/proxy-runtime@sha256:%s"}],"containers":[{"name":"app","image":"%s/fixtures/app@%s"}]},"status":{"phase":"Running","initContainerStatuses":[{"name":"istio-proxy","imageID":"p@sha256:%s","ready":true,"started":true,"state":{"running":{}}}],"containerStatuses":[{"name":"app","imageID":"a@%s","ready":true,"started":true,"state":{"running":{}}}]}}\n' "$uid" "$id" "$R" "$side" "$R" "$F" "$side" "$run"
    [ "$CASE" != podtail ] || ! once tail || echo 'error: unexpected EOF' >&2    # the first read: a whole pod, then something else
    exit 0 ;;
  *"get ns kube-system"*) uid=a39ae8ea-ac02-4aec-9c13-cda127b17e2d; [ "$CASE" != cluster ] || uid=other
    echo "{\"metadata\":{\"uid\":\"$uid\"}}"; [ "$CASE" != clusterexit ]; exit ;;
  *"get ns ztd-m3-b"*) [ "$CASE" = quiet ] || request GET '200 OK'
    [ "$CASE" != badlog ] || printf 'I1217 01:02:03.000003 5 round_trip\377\n' >&2
    [[ "$args" != *" -o name" ]] || { echo namespace/ztd-m3-b; [ "$CASE" != logexit ]; exit; }
    echo '{"metadata":{"name":"ztd-m3-b","uid":"n","labels":{"facis.ztd/admission-proof":"true","istio-injection":"enabled"}}}'; exit 0 ;;
  *"get configmap istio "*) td=zone-b.trust.facis.cloud; [ "$CASE" != trustdomain ] || td=zone-b.trust.invalid
    jq -n --arg m "accessLogFile: x"$'\n'"trustDomain: $td" '{data: {mesh: $m}}'; [ "$CASE" != meshexit ]; exit ;;
  *validatingwebhookconfiguration*) echo '{"webhooks":[{"name":"validation.gatekeeper.sh","failurePolicy":"Fail"}]}'; exit 0 ;;
  *"get constraints"*) act=deny; [ "$CASE" != dryrun ] || act=dryrun
    jq -n --arg a "$act" '{items: [("ztd-allowed-repositories", "ztd-image-digest", "ztd-naming", "ztd-verified-images") | {kind: "K", metadata: {name: .}, spec: {enforcementAction: $a}}]}'; exit 0 ;;
  *applications.argoproj.io*) [ "$CASE" != noapps ] || { echo '{"items":[]}'; exit 0; }
    jq -n '{items: [("admission-constraints", "admission-exemptions", "admission-templates", "ztd-admission") | {metadata: {name: .}, spec: {source: {targetRevision: "b"}}, status: {sync: {revision: "r", status: "Synced"}, health: {status: "Healthy"}}}]}'; exit 0 ;;
  *"gatekeeper-system get deploy"*) [ "$CASE" != images ] || exit 1
    want=2; ready=2; [ "$CASE" != onereplica ] || { want=1; ready=1; }; [ "$CASE" != halfready ] || ready=1
    jq -n --arg d "$D" --argjson w "$want" --argjson r "$ready" '{items: [["gatekeeper-audit", 1, 1], ["gatekeeper-controller-manager", 2, 2], ["ztd-admission-provider", $w, $r]] | map({metadata: {name: .[0]}, status: {readyReplicas: .[2]}, spec: {replicas: .[1], template: {spec: {containers: [{image: ("i@sha256:" + $d)}]}}}})}'; exit 0 ;;
  *"get endpointslices"*) second=true; [ "$CASE" != endpoint ] || second=false
    jq -n --argjson s "$second" '{items: [{endpoints: [{addresses: ["192.0.2.8"], targetRef: {name: "p1"}, conditions: {ready: true}}, {addresses: ["192.0.2.9"], targetRef: {name: "p2"}, conditions: {ready: $s}}]}]}'; exit 0 ;;
  *"get configmap ztd-admission-provider-trust"*) list='[]'; [ "$CASE" != allowlist ] || list="[\"$R/fixtures/app@$F\"]"
    jq -n --rawfile key "$KEY" --argjson list "$list" --arg r "$R" --arg c "$CASE" '(if $c == "badkey" then "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n" else $key end) as $k
      | {data: {"policy.json": ({repositories: [$r], publicKeys: $k, allowedDigests: $list} | tojson)}}'; [ "$CASE" != trustexit ]; exit ;;
  *"get pods"*) [ "$CASE" != nolist ] || exit 1
    [ "$CASE" != nulpods ] || ! grep -q unsigned "$STATE/sent" 2>/dev/null || { pods 0; printf '\0\n'; exit 0; }    # the list after the proof
    more=""; [ "$CASE" != otherrun ] || more=',{"metadata":{"name":"ztd-admission-proof-signed-0","uid":"o"},"spec":{"containers":[]},"status":{}}'
    if [ "$CASE" = restart ] && grep -q unsigned "$STATE/sent" 2>/dev/null; then pods 1; else pods 0 "$more"; fi; exit 0 ;;
esac
echo "the simulated kubectl has no answer for: $args" >&2; exit 9
STUB
chmod +x "$work/bin/kubectl" "$work/bin/openssl" "$work/bin/jq"

bad=0; n=0
wrong() { echo "BAD  $*"; bad=$((bad + 1)); }
# try <case> <expected exit> <pods left> <text the verdict must hold> [seconds an unanswered create is waited for]
try() {
  local status left text ok=ok
  n=$((n + 1)); STATE="$work/state-$1"; mkdir "$STATE"
  CASE=$1 PAUSE=0 TRIES=3 SETTLE=${5:-0} PATH="$work/bin:$PATH" "$here/prove.sh" run "$work/kubeconfig" "$work/record-$1" > "$work/$1.log" 2>&1; status=$?
  left=0; [ ! -e "$STATE/signed" ] || left=$((left + 1)); [ ! -e "$STATE/unsigned" ] || left=$((left + 1))
  text=$(cat "$work/record-$1/verdict.txt")
  [ "$status" -eq "$2" ] && [ "$left" -eq "$3" ] && grep -qF -- "$4" <<<"$text" || ok=BAD
  case "$2" in 0) grep -q 'VERDICT PASS' <<<"$text" || ok=BAD ;; 3) grep -q 'VERDICT INCONCLUSIVE' <<<"$text" || ok=BAD ;; *) grep -q 'VERDICT FAIL' <<<"$text" || ok=BAD ;; esac
  [ "$2" -eq 0 ] || ! grep -q 'VERDICT PASS' <<<"$text" || ok=BAD
  # Nothing the run writes may hold an address, a host or a local path.
  ! grep -rqE '192\.0\.2\.|le\.test|/home/|/Users/' "$work/record-$1" || ok=BAD
  ! grep -rqF -- "$repo" "$work/record-$1" || ok=BAD
  [ "$ok" = ok ] || bad=$((bad + 1))
  printf '%-4s %-12s exit %s, pods left %s\n' "$ok" "$1" "$status" "$left"
}
try normal 0 0 'unsigned pod refused only because'
try cold 0 0 'no verdict (attempt 1), sent again'
try lost 0 0 "the create's answer was lost; the pod has this run's annotation"
for c in lostreset losttimeout; do try "$c" 0 0 "the create's answer was lost; the pod has this run's annotation"; done    # in kubectl's other words
# The unsigned pod exists, or is refused for something else: FAIL.
try admitted 1 0 'unsigned pod admitted'
try late 1 0 'unsigned pod admitted'
try appears 1 0 'an unsigned pod of this run exists' 8    # seen only at clean-up
try mixedlate 1 0 'an unsigned pod of this run exists' 8
try ghost 1 0 'unsigned pod admitted'
try ghostlate 1 0 'unsigned pod admitted' 8; [ -e "$work/state-ghostlate/gone-unsigned" ] || wrong "ghostlate: the late pod was not deleted"
try servertimeout 1 0 'an unsigned pod of this run exists' 8
try mesh 1 0 'refused for another reason'
try otherimage 1 0 'refused for another reason'
# No whole, single and confirmed refusal: INCONCLUSIVE.
# An unclear answer is not cleared by the whole refusal that a later attempt would get.
for c in mixedthen lostthen existsthen downlost; do try "$c" 3 0 'not sent again'; done
for c in resent resentdown; do try "$c" 3 0 '(attempt 1, requests: 2, sent again by kubectl), not sent again'; done
# A log that is not whole: two creates may look like one.
for c in cut cutretry; do try "$c" 3 0 '(attempt 1, requests: 1, incomplete log), not sent again'; done
try joined 3 0 '(attempt 1, requests: 0, incomplete log), not sent again'
try wrongstatus 3 0 '(attempt 1, requests: 1, with another answer (HTTP 504)), not sent again'
try cutsigned 3 0 'not shown to come from a single create (requests: 1, incomplete log)'
# The same with damaged bytes, in a locale in which grep drops such a line (the cases below run in each of both).
utf8=$(locale -a 2>/dev/null | grep -iE '^(C|en_US)\.utf-?8$' | head -1)
[ -n "$utf8" ] || wrong "no UTF-8 locale on this machine: the cases with damaged bytes prove less"
for c in bytes bytesmixed bytesdown; do LC_ALL=$utf8 try "$c" 3 0 'unreadable log), not sent again'; done
LC_ALL=$utf8 try byteslate 1 0 'an unsigned pod of this run exists' 8; [ -e "$work/state-byteslate/gone-unsigned" ] || wrong "byteslate: the late pod was not deleted"
# A piece of a record that holds no word of the log: before the record, before the pod's name, before a lost answer.
try head 3 0 'not shown to come from a single create (requests: 1, incomplete log)'
try tail 3 0 "not shown to come from a single create (requests: 1, with more than the pod's name)"
for c in taillost joinedlost; do try "$c" 3 0 'not shown to come from a single create (requests: 1, incomplete log'; done
for c in joinedhead joinedtail splitlost spliturl twourls twoaddresses; do try "$c" 3 0 'not shown to come from a single create (requests: 1, with an answer that is not a lost one)'; done
try losturl 3 0 'not shown to come from a single create (requests: 1, with an answer that is not a lost one)'
# The signed pod exists, but the create's answer contradicts it.
for c in signedexists signeddenied; do try "$c" 3 0 'not shown to come from a single create (requests: 1, with an answer that is not a lost one)'; done
# Two records joined inside the address, a request to another address, a damaged verb.
try spliced 3 0 '(attempt 1, requests: 0, incomplete log), not sent again'
try address 3 0 '(attempt 1, requests: 1, for another address), not sent again'
for c in query querypath prefix; do try "$c" 3 0 '(attempt 1, requests: 1, for another address), not sent again'; done
try queryhost 3 0 '(attempt 1, requests: 0, incomplete log), not sent again'
try querysigned 3 0 'not shown to come from a single create (requests: 1, for another address)'
# A byte that Bash drops, in the answer, in the log or in a read of the pod.
for c in nul nulmid nullog nuldown; do try "$c" 3 0 'unreadable log), not sent again'; done
try nulname 3 0 'not shown to come from a single create (requests: 1, unreadable log)'
try nulabsent 3 0 'LEFT BEHIND, or could not be read'
try nulrun 3 1 "is not this run's pod: left alone"
try nulpods 1 0 "other pods could not be listed after the proof"
try verb 3 0 '(attempt 1, requests: 1, incomplete log), not sent again'
try forged 3 0 'incomplete log), not sent again'    # a line like a record, after the refusal
try statustext 3 0 'with another answer (HTTP 504)), not sent again'    # try checks that its host and address are not recorded
# A mixed refusal on one line, which begins as a time-out does.
for c in lineother lineunsigned linehook twohooks signedline; do try "$c" 3 0 '(attempt 1, requests: 1), not sent again'; done
# A time-out with a limit that is no duration is not a known time-out.
for c in badtime{0..6} badhook{0..3}; do try "$c" 3 0 '(attempt 1, requests: 1), not sent again'; done
try nolog 3 0 '(attempt 1, requests: 0), not sent again'
try otherhook 3 0 'not sent again'
for c in down webhook network refusedconn two both mixed mixeddown warned warnedhost; do try "$c" 3 0 'no verdict on the unsigned pod, or a mixed answer'; done
try unread 3 0 'LEFT BEHIND, or could not be read'
# Another's pod under this run's name, after a lost answer, at an interruption or just before the deletion: it stays.
try foreign 3 1 "is not this run's pod: left alone"
try lateforeign 3 1 "is not this run's pod: left alone"
try swap 3 1 "is not this run's pod: left alone"
try foreignint 130 1 "is not this run's pod: left alone"
try interrupted 130 0 'VERDICT FAIL: interrupted'
try lostint 130 0 'VERDICT FAIL: interrupted'
try tardy 130 0 'VERDICT FAIL: interrupted' 8; [ -e "$work/state-tardy/gone-signed" ] || wrong "tardy: the late pod was not deleted"
try slow 130 0 'VERDICT FAIL: interrupted' 4; [ -e "$work/state-slow/gone-signed" ] || wrong "slow: the late pod was not deleted"
try nodelete 3 1 'LEFT BEHIND'
try delonce 0 0 'VERDICT PASS'
# The signed pod. An unclear answer is final here too.
try signedghost 3 0 'the create succeeded, but the pod is not found'
try signedmixed 3 0 'signed: unclear answer (attempt 1, requests: 1), not sent again'
# A read that gives the right answer and then ends with an error.
for c in podtail ownererror; do try "$c" 3 0 'signed: whether the pod exists could not be read'; done
try execexit 3 0 "the certificate of the signed pod's sidecar could not be read"
try refused 1 0 'signed pod refused'
try notready 1 0 'not Ready in 180 s'
try identity 1 0 'does not show the identity'
try exchanged 1 1 'the signed pod changed while its certificate was read'
try blink 0 0 'VERDICT PASS'    # one failed read after the exec
try blind 3 0 'could not be read again'
try digest 1 0 'containers running their declared digest: expected'
try sidecar 1 0 "signed pod's sidecar image: expected"
try restart 1 0 "other pods changed"
# The state before the proof: nothing may be sent. In the cases "...exit" kubectl gives the right answer, then ends with an error.
for c in cluster:'not zone B' clusterexit:'not zone B' meshexit:'trust domain of the mesh: expected' trustexit:'could not be decoded' logexit:'this kubectl does not show the requests it sends' quiet:'this kubectl does not show the requests it sends' badlog:'this kubectl does not show the requests it sends' trustdomain:'trust domain of the mesh: expected' images:'admission-images.json: not read' noapps:'policy-source.json: not read' \
  openssl:'could not be decoded' badkey:'could not be decoded' nolist:'could not be read' otherrun:'pods of another proof run exist' allowlist:'allowedDigests' dryrun:'constraints that deny' \
  onereplica:"replicas desired/ready: expected '2/2', read '1/1'" halfready:"replicas desired/ready: expected '2/2', read '2/1'" endpoint:"ready endpoints of the provider's Service: expected '2', read '1'"; do
  try "${c%%:*}" 1 0 "${c#*:}"
  [ ! -e "$work/state-${c%%:*}/sent" ] || wrong "${c%%:*}: a create was sent"
done
for c in ghost ghostlate mixedthen lostthen existsthen downlost resent resentdown nolog otherhook cut cutretry joined wrongstatus lineother lineunsigned linehook twohooks bytes byteslate bytesmixed bytesdown forged statustext spliced address verb query querypath queryhost prefix nul nulmid nullog nuldown nulabsent \
  badtime{0..6} badhook{0..3}; do
  [ "$(grep -c -- '-unsigned-' "$work/state-$c/sent")" -eq 1 ] || wrong "$c: the unsigned create was sent again"
done
for c in signedghost signedmixed signedline cutsigned head tail taillost joinedlost joinedhead joinedtail splitlost spliturl twourls twoaddresses losturl podtail ownererror signedexists signeddenied querysigned nulname nulrun; do
  [ "$(grep -c -- '-signed-' "$work/state-$c/sent")" -eq 1 ] || wrong "$c: the signed create was sent again"
done
for c in openssl badkey; do [ ! -e "$work/record-$c/trust.json" ] || wrong "$c: a fingerprint was recorded"; done
for c in foreign lateforeign foreignint; do
  k=signed; [ "$c" != lateforeign ] || k=unsigned
  ! grep -q "proof-$k-" "$work/state-$c/deleted" 2>/dev/null || wrong "$c: a deletion was sent for another's pod"
done
[ "$(cut -d' ' -f2 "$work"/state-*/sent | sort -u | wc -l)" -eq "$(find "$work" -name sent | wc -l)" ] || wrong "two runs used the same id"
echo "$n cases, $bad bad; records in $work"
[ "$bad" -eq 0 ]
