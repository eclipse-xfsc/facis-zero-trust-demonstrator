#!/usr/bin/env bash
# The policy puller's lane to the registry, case by case, on a cluster where the puller is installed:
# a zone. The lane is by the registry's name (the CiliumNetworkPolicy of deployment/helm/policy-puller).
# A kind cluster shows it against a test registry on the kind network; this run shows it against the
# registry the cluster really reads: on a public host, over HTTPS, at a name that may have several
# addresses. Short-lived curl pods ask, some with the labels the lane selects, some without:
#
#   control-registry  no policy (the control namespace)  the registry, by name, on its port  connects
#   control-host      no policy                          another host, the same port         connects
#   control-port      no policy                          the registry, another port          connects
#   registry          the puller's labels                the registry, by name, on its port  connects
#   other-host        the puller's labels                the other host, the same port       does not
#   other-port        the puller's labels                the registry, the other port        does not
#   not-the-puller    other labels, the same namespace   the registry, by name, on its port  does not
#   every-address     the puller's labels                each address the name resolves to   connects
#
# "Connects" is the TCP connection (curl's time_connect above zero): the lane is a rule on names and
# ports. What came after it, TLS verification and the HTTP status, is reported and not judged. Each
# pod asks REQUESTS times, a second apart, and every answer counts. The three controls show that what
# a pod could not reach was there to be reached; a case whose control did not connect shows nothing
# and fails. every-address resolves the name inside the pod with the pod's own resolver, as curl and the
# puller do, and then connects to each IPv4 address of the answer in turn.
#
# Before the cases, read from the cluster:
#   lane          the lane goes to one name on one TCP port, to no other destination, and holds no address
#   repository    that name and port are the registry of the CronJob's --repository
#   labels        the CronJob's pods carry the labels the lane selects
#   dns-ports     the lane's DNS rule names every port the cluster DNS pods listen on (Cilium applies a
#                 policy to the pods' port, not the Service's; a rule that misses it opens nothing)
#   puller        the puller itself has read the registry since the lane was created: a verified digest
#                 on the parent Application and no refusal, or a run of the CronJob that succeeded
#
#   KUBE_CONTEXT=<context> OTHER_HOST=<host> [OTHER_PORT=<port>] scripts/argocd/lane-cases.sh [--no-application] --out <dir>
#
# Environment: KUBE_CONTEXT (required; KUBECONFIG as usual). OTHER_HOST (required): a host outside the
# cluster that is not the registry and accepts connections on the registry's port. OTHER_PORT: another
# port the registry's host accepts connections on; without it the two other-port cases are left out.
# CONTROL_NAMESPACE (default: default): a namespace whose pods no policy holds. REQUESTS (default 5).
# PLAIN_HTTP=1 for a test registry without TLS. CLUSTER_NAME: what the record calls the cluster.
# --no-application leaves the puller check out: a cluster with the chart and no Argo CD.
#
# Creates pods named ztd-lane-<case>-<run> in the Argo CD namespace and the control namespace, each
# for under a minute, and deletes them; nothing else is changed. Writes into --out: transcript.txt,
# verdict.txt (one PASS, FAIL or NOTE line per check), answers.txt (every answer of every pod),
# lane.json, policies.txt, environment.json. The registry's host, the other host and every address
# are written as <registry>, <other-host> and <address>, on the terminal as in the files, so that the
# directory can be committed as a record. Needs kubectl and jq.
# Exit status: the number of failed checks; 64 usage; 125 the run could not be set up.
set -uo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. "$root/scripts/tools/pins.env"

out="" application=true
while [ $# -gt 0 ]; do
  case $1 in
    --out) out=${2:-}; shift; [ $# -eq 0 ] || shift ;;
    --no-application) application=false; shift ;;
    *) echo "lane-cases: unknown argument $1" >&2; exit 64 ;;
  esac
done
usage() { echo "lane-cases: $*" >&2; exit 64; }
[ -n "$out" ] || usage '--out <dir> is required'
[ -n "${KUBE_CONTEXT:-}" ] || usage 'KUBE_CONTEXT names the kubectl context of the cluster'
other_host=${OTHER_HOST:-}
[[ $other_host =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || usage 'OTHER_HOST names a host outside the cluster that is not the registry'
! [[ $other_host =~ ^[0-9.]+$ ]] || usage 'OTHER_HOST is a name, not an address'
other_port=${OTHER_PORT:-}
[ -z "$other_port" ] || [[ $other_port =~ ^[1-9][0-9]{0,4}$ ]] || usage 'OTHER_PORT is one TCP port'
requests=${REQUESTS:-5}
[[ $requests =~ ^[1-9][0-9]?$ ]] || usage 'REQUESTS is a number from 1 to 99'
control_ns=${CONTROL_NAMESPACE:-default}
if [ -n "${PLAIN_HTTP:-}" ]; then scheme=http; else scheme=https; fi
for tool in kubectl jq; do command -v "$tool" >/dev/null || { echo "lane-cases: $tool is missing" >&2; exit 125; }; done

ns=argocd
lane_name=ztd-policy-puller-registry-egress
cronjob=ztd-policy-puller
run="$(date -u +%H%M%S)-$$"
# Read before the record is written: --out may be a directory of this checkout.
if [ -z "$(git -C "$root" status --porcelain 2>/dev/null)" ]; then tree=clean; else tree=modified; fi
mkdir -p "$out"
out=$(cd "$out" && pwd)
transcript=$out/transcript.txt
: >"$transcript"; : >"$out/verdict.txt"; : >"$out/answers.txt"
work=$(mktemp -d)
kc() { kubectl --context "$KUBE_CONTEXT" "$@"; }
# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
  kc -n "$ns" delete pods -l "ztd-lane-cases-run=$run" --wait=false --ignore-not-found >/dev/null 2>&1 || true
  kc -n "$control_ns" delete pods -l "ztd-lane-cases-run=$run" --wait=false --ignore-not-found >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

# Everything said or written passes here: the two hosts and any address leave as placeholders. The
# registry's host is known once the lane is read; nothing before that names a host.
reg_host=""
redact() {
  local longer=$reg_host shorter=$other_host longer_as='<registry>' shorter_as='<other-host>'
  if [ ${#other_host} -gt ${#reg_host} ]; then longer=$other_host shorter=$reg_host longer_as='<other-host>' shorter_as='<registry>'; fi
  sed -E -e "s/${longer//./\\.}/${longer_as}/g" ${shorter:+-e "s/${shorter//./\\.}/${shorter_as}/g"} \
    -e 's/([0-9]{1,3}\.){3}[0-9]{1,3}/<address>/g'
}
say() { printf '%s\n' "$*" | redact | tee -a "$transcript"; }
die() { say "set-up failed: $*"; exit 125; }
failures=0
pass() { say "PASS  $1: $2"; }
fail() { say "FAIL  $1: $2"; failures=$((failures + 1)); }
note() { say "NOTE  $1: $2"; }

say "start: $(date -u +%Y-%m-%dT%H:%M:%SZ)"

# --- the lane, as it is in the cluster -------------------------------------------------------------
if ! kc -n "$ns" get ciliumnetworkpolicy "$lane_name" -o json >"$work/lane.json" 2>"$work/lane.err"; then
  cat "$work/lane.err" >&2
  if kc -n "$ns" get networkpolicy "$lane_name" >/dev/null 2>&1; then
    die "the lane $lane_name in $ns is a NetworkPolicy by address (a cluster whose CNI is not Cilium); these cases are for the lane by name"
  fi
  die "no CiliumNetworkPolicy $lane_name in $ns: the puller is not installed here, or the cluster did not answer"
fi
# What the lane names. A rule to the cluster DNS pods through Cilium's DNS proxy is the lane's own
# DNS rule; any other rule that is not to a name, and any address anywhere, is named.
jq '
  def fqdn: [.spec.egress[]? | select(has("toFQDNs"))];
  def dns: [.spec.egress[]? | select(has("toEndpoints") and ([(.toPorts // [])[] | has("rules")] | (length > 0 and all)))];
  { names: [fqdn[] | .toFQDNs[] | (.matchName // "the pattern \(.matchPattern)")],
    ports: [fqdn[] | (.toPorts // [])[] | .ports[] | "\(.port)/\(.protocol // "ANY")"],
    dnsPorts: ([dns[] | .toPorts[] | .ports[] | .port | tostring] | unique),
    dnsNamespace: ([dns[] | .toEndpoints[] | .matchLabels["k8s:io.kubernetes.pod.namespace"] // empty] | first // "kube-system"),
    others: ([.spec.egress[]? | select((has("toFQDNs") or (has("toEndpoints") and ([(.toPorts // [])[] | has("rules")] | (length > 0 and all)))) | not) | keys | join("+")]
             + [.spec | keys[] | select(. != "endpointSelector" and . != "egress")] + (if has("specs") then ["specs"] else [] end)),
    addresses: ([.. | strings | select(test("^[0-9]{1,3}(\\.[0-9]{1,3}){3}"))] | length),
    selector: ((.spec.endpointSelector.matchLabels // {}) | with_entries(.key |= sub("^(k8s|any):"; "")) | del(.["io.kubernetes.pod.namespace"])),
    created: .metadata.creationTimestamp }' "$work/lane.json" >"$work/lane-facts.json" || die "the lane could not be read"
[ "$(jq '.names | length' "$work/lane-facts.json")" -eq 1 ] && [ "$(jq '.ports | length' "$work/lane-facts.json")" -eq 1 ] \
  || die "the lane names $(jq -r '.names | length' "$work/lane-facts.json") registries and $(jq -r '.ports | length' "$work/lane-facts.json") ports: the cases need one of each"
reg_host=$(jq -r '.names[0]' "$work/lane-facts.json")
[[ $reg_host =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || { reg_host=""; die "the lane goes to a pattern, not to one name"; }
reg_port=$(jq -r '.ports[0]' "$work/lane-facts.json"); reg_proto=${reg_port#*/}; reg_port=${reg_port%/*}
lane_created=$(jq -r .created "$work/lane-facts.json")
[ "$other_host" != "$reg_host" ] || usage 'OTHER_HOST is the registry: name another host'
[ "$other_port" != "$reg_port" ] || usage "OTHER_PORT is the registry's port: name another port"

jq '{apiVersion, kind, metadata: {name: .metadata.name, namespace: .metadata.namespace, creationTimestamp: .metadata.creationTimestamp}, spec}' \
  "$work/lane.json" | redact >"$out/lane.json"
kc -n "$ns" get networkpolicies,ciliumnetworkpolicies -o name 2>/dev/null | redact >"$out/policies.txt"
say "the lane $lane_name in $ns, created $lane_created: to $reg_host $reg_port/$reg_proto; the namespace holds $(wc -l <"$out/policies.txt" | tr -d ' ') policies (policies.txt)"

say "== read from the cluster"
others=$(jq -r '.others | join(", ")' "$work/lane-facts.json")
addresses=$(jq -r .addresses "$work/lane-facts.json")
if [ "$reg_proto" = TCP ] && [ -z "$others" ] && [ "$addresses" -eq 0 ]; then
  pass lane "one name on one TCP port ($reg_host $reg_port/TCP), no other destination, no address"
else
  fail lane "to $reg_host $reg_port/$reg_proto; other destinations: ${others:-none}; addresses written in it: $addresses"
fi

# The CronJob: the registry it reads, the labels its pods carry, the Application it writes.
app_name=ztd-admission
if kc -n "$ns" get cronjob "$cronjob" -o json >"$work/cronjob.json" 2>/dev/null; then
  repository=$(jq -r '[.spec.jobTemplate.spec.template.spec.containers[].args[]? | select(startswith("--repository=")) | sub("^--repository="; "")] | first // ""' "$work/cronjob.json")
  repo_host=${repository%%/*}; repo_port=443
  case $repo_host in *:*) repo_port=${repo_host##*:}; repo_host=${repo_host%%:*} ;; esac
  if [ "$repo_host" = "$reg_host" ] && [ "$repo_port" = "$reg_port" ]; then
    pass repository "the lane's name and port are the registry of the CronJob's --repository ($reg_host, $reg_port)"
  else
    # A host that is not the lane's has no placeholder: it is said to differ, and not written.
    if [ "$repo_host" = "$reg_host" ]; then fail repository "the CronJob's --repository is on port $repo_port; the lane opens $reg_host on $reg_port"
    else fail repository "the CronJob's --repository names another host than the lane, which goes to $reg_host $reg_port"; fi
  fi
  missing=$(jq -r --slurpfile lane "$work/lane-facts.json" \
    '.spec.jobTemplate.spec.template.metadata.labels as $have | [$lane[0].selector | to_entries[] | select($have[.key] != .value) | "\(.key)=\(.value)"] | join(", ")' "$work/cronjob.json")
  if [ -z "$missing" ] && [ "$(jq '.selector | length' "$work/lane-facts.json")" -gt 0 ]; then
    pass labels "the CronJob's pods carry the labels the lane selects ($(jq -r '.selector | to_entries | map("\(.key)=\(.value)") | join(", ")' "$work/lane-facts.json"))"
  else
    fail labels "the lane selects labels the CronJob's pods do not carry: ${missing:-the lane selects every pod of the namespace}"
  fi
  app_name=$(jq -r '[.spec.jobTemplate.spec.template.spec.containers[].args[]? | select(startswith("--application=")) | sub("^--application="; "")] | first // "ztd-admission"' "$work/cronjob.json")
else
  fail repository "no CronJob $cronjob in $ns: the lane is there and the puller is not"
  fail labels "no CronJob $cronjob in $ns"
  echo '{}' >"$work/cronjob.json"
fi

# The ports the cluster DNS pods listen on, from the Service's EndpointSlices: what a policy sees once
# Cilium has resolved the Service.
dns_ns=$(jq -r .dnsNamespace "$work/lane-facts.json")
dns_service=${DNS_SERVICE:-kube-dns}
pod_ports=$(kc -n "$dns_ns" get endpointslices -l "kubernetes.io/service-name=$dns_service" -o json 2>/dev/null \
  | jq -r '[.items[].ports[]? | select(((.name // "") | test("^dns")) or .protocol == "UDP") | .port | tostring] | unique | join(",")' 2>/dev/null) || pod_ports=""
rule_ports=$(jq -r '.dnsPorts | join(",")' "$work/lane-facts.json")
missed=$(jq -rn --arg pods "$pod_ports" --arg rule "$rule_ports" '($pods | split(",")) - ($rule | split(",")) | map(select(. != "")) | join(",")')
if [ -z "$pod_ports" ]; then
  fail dns-ports "the ports of the cluster DNS pods could not be read (Service $dns_service in $dns_ns)"
elif [ -z "$missed" ]; then
  pass dns-ports "the cluster DNS pods listen on $pod_ports; the lane's DNS rule names $rule_ports"
else
  fail dns-ports "the cluster DNS pods listen on $pod_ports; the lane's DNS rule names ${rule_ports:-no port} and misses $missed: lookups do not pass Cilium's DNS proxy and the lane opens nothing"
fi

# The puller itself, since the lane was created. A run reads the tag's manifest and the signature from
# the registry whether or not the digest changed; the digest's verification time moves only when the
# digest does, so the CronJob's last successful run counts as well (a run of the schedule, or a Job
# created from the CronJob, as the installer's first pull is). RFC 3339 UTC times compare as text.
if [ "$application" = true ]; then
  if kc -n "$ns" get applications.argoproj.io "$app_name" -o json >"$work/app.json" 2>/dev/null; then
    digest=$(jq -r '.metadata.annotations["facis.ztd/policy-digest"] // ""' "$work/app.json")
    verified=$(jq -r '.metadata.annotations["facis.ztd/policy-verified"] // ""' "$work/app.json")
    refused=$(jq -r '.metadata.annotations["facis.ztd/policy-refused"] // ""' "$work/app.json")
    succeeded=$(jq -r '.status.lastSuccessfulTime // ""' "$work/cronjob.json")
    since=""
    [ -z "$verified" ] || [[ $verified < $lane_created ]] || since="verified $verified"
    [ -z "$succeeded" ] || [[ $succeeded < $lane_created ]] || since="${since:+$since, }the CronJob's last successful run $succeeded"
    if [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] && [ -z "$refused" ] && [ -n "$since" ]; then
      pass puller "the puller has read the registry through the lane: $app_name follows $digest, $since, no refusal"
    else
      fail puller "$app_name: digest '${digest:-none}', verified '${verified:-never}', the CronJob's last successful run '${succeeded:-none}', refusal '${refused:-none}'; nothing since the lane was created ($lane_created) shows the puller reading the registry"
    fi
  else
    fail puller "no Application $app_name in $ns"
  fi
else
  note puller "left out (--no-application)"
fi

# --- the cases ---------------------------------------------------------------------------------------
puller_labels=$(jq -c '.selector' "$work/lane-facts.json")
other_labels='{"app.kubernetes.io/name":"ztd-lane-cases-not-the-puller"}'
control_labels='{"app.kubernetes.io/name":"ztd-lane-cases-control"}'
# One line per request: the HTTP status, curl's exit code, the time to the TCP connection, the result
# of the TLS verification.
answer='%{http_code} %{exitcode} %{time_connect} %{ssl_verify_result}\n'
# shellcheck disable=SC2016 # the pod's shell expands these
ask_script='i=0; while [ "$i" -lt "$2" ]; do i=$((i + 1)); curl -s -o /dev/null -w "$3" --connect-timeout 3 --max-time 6 "$1"; sleep 1; done'
# The name resolved in the pod, then every IPv4 address of the answer in turn: "addresses N", then one
# line per request, led by the address's place in the answer (the address itself stays in the pod).
# By the pod's resolver (getent), the one curl uses: the image's nslookup found no address for a
# one-label name that curl resolved in the same pod network.
# shellcheck disable=SC2016
addresses_script='addrs=$(getent ahostsv4 "$1" 2>/dev/null | awk "{print \$1}" | grep -E "^[0-9]+(\.[0-9]+){3}\$" | sort -u)
set -- "$1" "$2" "$3" "$4" "$5" $addrs
echo "addresses $(($# - 5))"
host=$1 port=$2 n=$3 format=$4 scheme=$5; shift 5
i=0; while [ "$i" -lt "$n" ]; do i=$((i + 1)); k=0
  for a in "$@"; do k=$((k + 1)); printf "%s " "$k"; curl -s -o /dev/null -w "$format" --connect-timeout 3 --max-time 6 --connect-to "$host:$port:$a:$port" "$scheme://$host:$port/v2/"; done
  sleep 1
done'

# ask CASE NAMESPACE LABELS SCRIPT ARGS...: one pod; its output in $work/CASE.out, 1 when it did not finish.
ask() {
  local name=$1 namespace=$2 labels=$3 script=$4 phase="" reason pod
  shift 4
  pod="ztd-lane-$name-${run##*-}"
  : >"$work/$name.out"
  jq -n --arg name "$pod" --arg ns "$namespace" --argjson labels "$labels" --arg run "$run" --arg image "$CURL_IMAGE" --arg script "$script" \
    '{apiVersion: "v1", kind: "Pod", metadata: {name: $name, namespace: $ns, labels: ($labels + {"ztd-lane-cases-run": $run})},
      spec: {restartPolicy: "Never", automountServiceAccountToken: false, activeDeadlineSeconds: 600,
        securityContext: {runAsNonRoot: true, runAsUser: 100, runAsGroup: 101, seccompProfile: {type: "RuntimeDefault"}},
        containers: [{name: "curl", image: $image, command: (["sh", "-c", $script, "sh"] + $ARGS.positional),
          resources: {requests: {cpu: "10m", memory: "16Mi"}, limits: {memory: "64Mi"}},
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}}]}}' \
    --args "$@" >"$work/$name.pod.json"
  if ! kc create -f "$work/$name.pod.json" >/dev/null; then echo "the pod was not created" >"$work/$name.why"; return 1; fi
  for _ in $(seq 150); do
    phase=$(kc -n "$namespace" get pod "$pod" -o jsonpath='{.status.phase}' 2>/dev/null) || true
    case $phase in Succeeded | Failed) break ;; esac
    sleep 2
  done
  kc -n "$namespace" logs "$pod" >"$work/$name.out" 2>/dev/null || true
  reason=$(kc -n "$namespace" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].state.waiting.reason}{.status.reason}' 2>/dev/null) || true
  kc -n "$namespace" delete pod "$pod" --wait=false >/dev/null 2>&1 || true
  { echo "== $name"; cat "$work/$name.out"; } | redact >>"$out/answers.txt"
  case $phase in
    Succeeded) return 0 ;;
    *) echo "the pod did not finish (${phase:-no phase}${reason:+, $reason})" >"$work/$name.why"; return 1 ;;
  esac
}
joined() { awk '{printf "%s%s", (NR > 1 ? "," : ""), $0}'; }   # lines, as one comma-separated line
# tally FILE: "asked connected unresolved"; then what came after the connection, in words.
tally() { awk '{n++; if ($3 + 0 > 0) c++; if ($2 == 6) u++} END {printf "%d %d %d", n, c, u}' "$1"; }
after() {
  local file=$1 asked=${2:-$scheme} codes exits tls text
  codes=$(awk '$3 + 0 > 0 && $1 != "000" {print $1}' "$file" | sort -u | joined)
  exits=$(awk '$2 != 0 {print $2}' "$file" | sort -u | joined)
  tls=$(awk '$3 + 0 > 0 {print $4}' "$file" | sort -u | joined)
  text=${codes:+HTTP $codes}
  [ -z "$exits" ] || text="${text:+$text, }curl exit $exits"
  if [ "$asked" = https ] && [ -n "$tls" ]; then
    if [ "$tls" = 0 ]; then text="${text:+$text, }TLS verified"; else text="${text:+$text, }TLS not verified (result $tls)"; fi
  fi
  echo "${text:-nothing}"
}
asked() { case $1 in *-port) echo http ;; *) echo "$scheme" ;; esac; }   # the other port is asked over plain HTTP
# connects CASE WHAT [CONTROL]: every answer connected; 1 when not. CONTROL is what its control did.
connects() {
  local name=$1 what=$2 control=${3:-} n c _
  if [ -s "$work/$name.why" ]; then fail "$name" "$what: $(cat "$work/$name.why")"; return 1; fi
  read -r n c _ <<<"$(tally "$work/$name.out")"
  if [ "$n" -eq "$requests" ] && [ "$c" -eq "$n" ]; then
    pass "$name" "$what: connected $c of $n [$(after "$work/$name.out" "$(asked "$name")")]"
  else
    fail "$name" "$what: connected $c of $n, wanted every one [$(after "$work/$name.out" "$(asked "$name")")]${control:+; its control $control}"; return 1
  fi
}
# holds CASE WHAT CONTROL-OK: no answer connected, the name resolved, and the control connected.
holds() {
  local name=$1 what=$2 control=$3 n c u
  if [ -s "$work/$name.why" ]; then fail "$name" "$what: $(cat "$work/$name.why")"; return; fi
  read -r n c u <<<"$(tally "$work/$name.out")"
  if [ "$n" -ne "$requests" ] || [ "$c" -ne 0 ]; then
    fail "$name" "$what: connected $c of $n, wanted none [$(after "$work/$name.out" "$(asked "$name")")]"
  elif [ "$u" -ne 0 ]; then
    fail "$name" "$what: the name did not resolve in $u of $n: the case shows nothing [$(after "$work/$name.out" "$(asked "$name")")]"
  elif [ "$control" != true ]; then
    fail "$name" "$what: connected 0 of $n, and its control did not connect either: the case shows nothing"
  else
    pass "$name" "$what: connected 0 of $n [$(after "$work/$name.out" "$(asked "$name")")]"
  fi
}

say "== cases ($requests requests each, a second apart; pods $(basename "${CURL_IMAGE%%@*}"))"
reg_url="$scheme://$reg_host:$reg_port/v2/"
other_url="$scheme://$other_host:$reg_port/"
port_url="http://$reg_host:$other_port/"
ok_control_registry=false ok_control_host=false ok_control_port=false
ask control-registry "$control_ns" "$control_labels" "$ask_script" "$reg_url" "$requests" "$answer"
! connects control-registry "a pod no policy holds ($control_ns), to the registry" || ok_control_registry=true
ask control-host "$control_ns" "$control_labels" "$ask_script" "$other_url" "$requests" "$answer"
! connects control-host "a pod no policy holds, to the other host on port $reg_port" || ok_control_host=true
if [ -n "$other_port" ]; then
  ask control-port "$control_ns" "$control_labels" "$ask_script" "$port_url" "$requests" "$answer"
  ! connects control-port "a pod no policy holds, to the registry on port $other_port" || ok_control_port=true
fi
ask registry "$ns" "$puller_labels" "$ask_script" "$reg_url" "$requests" "$answer"
if [ "$ok_control_registry" = true ]; then control_said=connected
else control_said='did not connect either: the registry is not reached from this cluster at all'; fi
connects registry "a pod with the puller's labels, to the registry" "$control_said" || true
ask other-host "$ns" "$puller_labels" "$ask_script" "$other_url" "$requests" "$answer"
holds other-host "a pod with the puller's labels, to the other host on port $reg_port" "$ok_control_host"
if [ -n "$other_port" ]; then
  ask other-port "$ns" "$puller_labels" "$ask_script" "$port_url" "$requests" "$answer"
  holds other-port "a pod with the puller's labels, to the registry on port $other_port" "$ok_control_port"
else
  note other-port "left out: no OTHER_PORT"
fi
ask not-the-puller "$ns" "$other_labels" "$ask_script" "$reg_url" "$requests" "$answer"
holds not-the-puller "a pod with other labels in $ns, to the registry" "$ok_control_registry"

# Every address of the name, after the refusals: the first line is the count, the rest one per request.
if ask every-address "$ns" "$puller_labels" "$addresses_script" "$reg_host" "$reg_port" "$requests" "$answer" "$scheme"; then
  count=$(awk 'NR == 1 && $1 == "addresses" {print $2}' "$work/every-address.out")
  awk 'NR > 1 {print $2, $3, $4, $5}' "$work/every-address.out" >"$work/every-address.answers"
  read -r n c _ <<<"$(tally "$work/every-address.answers")"
  per=$(awk 'NR > 1 {n[$1]++; if ($4 + 0 > 0) c[$1]++} END {for (k in n) printf "%s%d of %d", (s++ ? ", " : ""), c[k], n[k]}' "$work/every-address.out")
  if [ "${count:-0}" -ge 1 ] && [ "$n" -eq $((count * requests)) ] && [ "$c" -eq "$n" ]; then
    pass every-address "the name resolved in the pod to $count IPv4 address(es); a pod with the puller's labels connected to each ($per) [$(after "$work/every-address.answers")]"
  else
    fail every-address "the name resolved in the pod to ${count:-0} IPv4 address(es); connected $c of $n, wanted every one (${per:-nothing asked}) [$(after "$work/every-address.answers")]"
  fi
else
  fail every-address "a pod with the puller's labels, to each address of the registry's name: $(cat "$work/every-address.why")"
fi

# --- the record --------------------------------------------------------------------------------------
cilium_image=$(kc -n kube-system get daemonset cilium -o jsonpath='{.spec.template.spec.containers[?(@.name=="cilium-agent")].image}' 2>/dev/null) || cilium_image=""
cilium_image=${cilium_image%%@*}; cilium_tag=${cilium_image##*/}
case $cilium_tag in *:*) cilium_tag=${cilium_tag##*:} ;; *) cilium_tag="" ;; esac
kc -n kube-system get configmap cilium-config -o json 2>/dev/null \
  | jq '.data | with_entries(select(.key | test("^(kube-proxy-replacement|bpf-lb-sock|bpf-lb-sock-hostns-only|enable-l7-proxy|routing-mode|enable-policy)$")))' \
  >"$work/cilium-config.json" 2>/dev/null || echo null >"$work/cilium-config.json"
[ -s "$work/cilium-config.json" ] || echo null >"$work/cilium-config.json"
jq -n --arg cluster "${CLUSTER_NAME:-not named}" --arg commit "$(git -C "$root" rev-parse HEAD 2>/dev/null)" \
  --arg tree "$tree" \
  --arg server "$(kc version -o json 2>/dev/null | jq -r '.serverVersion.gitVersion // ""')" \
  --arg kubectl "$(kubectl version --client -o json 2>/dev/null | jq -r '.clientVersion.gitVersion // ""')" \
  --arg cilium "$cilium_tag" --slurpfile config "$work/cilium-config.json" --arg curl "$CURL_IMAGE" \
  --arg scheme "$scheme" --arg port "$reg_port" --arg otherPort "$other_port" --arg control "$control_ns" \
  --argjson requests "$requests" --argjson application "$application" --arg created "$lane_created" \
  --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  '{proof: "policy-puller-registry-lane-cases", cluster: $cluster, commit: $commit, tree: $tree, kubernetes: $server, kubectl: $kubectl,
    cilium: $cilium, ciliumConfig: $config[0], curlImage: $curl, registry: {scheme: $scheme, port: $port, otherPort: $otherPort},
    laneCreated: $created, controlNamespace: $control, requestsPerPod: $requests, pullerCheck: $application, finishedAt: $at}' \
  | redact >"$out/environment.json"
say "end: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
say "$failures check(s) failed"
grep -E '^(PASS|FAIL|NOTE)  ' "$transcript" >"$out/verdict.txt"
echo "$failures check(s) failed" >>"$out/verdict.txt"
# The record names no host and no address: checked, not assumed.
if grep -rlE -e "${reg_host//./\\.}" -e "${other_host//./\\.}" -e '([0-9]{1,3}\.){3}[0-9]{1,3}' "$out" >"$work/named" 2>/dev/null; then
  echo "lane-cases: a file of the record names a host or an address; do not commit it: $(tr '\n' ' ' <"$work/named")" >&2
  exit 125
fi
exit "$failures"
