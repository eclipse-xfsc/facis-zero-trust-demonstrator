#!/usr/bin/env bash
# Run on kind on 10 December 2026 from commit b65e45fe, setup, preflight, steps, retry, mcd and teardown
# once each (restore did not run): its record is docs/evidences/tamper-probe-zone-gateway-kind-2026-12-10.
# Not run on the zones. This script differs from b65e45fe's in its comments and in three pieces of code
# changed after the run, each of which ran in that run only in its b65e45fe form: teardown's ownership
# proof (now the registry bounded by the run's logs on both sides; images matched by the exact references
# the run makes, and an image whose ownership cannot be proven left and printed, not removed); the name
# of the file teardown writes (RUN/removed-<time> then, RUN/teardown-<time> now, since it also names
# what it left); and with_ts, whose b65e45fe form formatted every step's records and left out a line it
# could not parse without saying so, where this one counts and reports such lines. Whether that run's
# with_ts left a line out is not in its raw output.
# b65e45fe is that commit before the branch's rebase, no longer on the branch; a4429bcc carries it: this
# script at a4429bcc is b65e45fe's byte for byte, and the other files the run used differ, if at all, in
# comments only (the record says which).
#
# The tamper scenario's probe and the journey's A -> B call through the Connector's zone gateway, on the
# two kind zones of scripts/verify-connector-channel: a measurement, not a check. The zone gateway
# (deployment/helm/connector-gateway, channel mode) keeps HTTP/1.1 connections to the attested egress
# in a pool, and each of those connections is one attested channel, verified (TRAIN included) at its
# handshake only. This script measures the zone window's runbook as written
# (docs/environments/zone-window.md, "The tamper probe's caller, from S6"): the probe sent from ztd-caller
# through zone A's ztd-connector-gateway (TAMPER_PROBE_CALLER=deploy/ztd-caller,
# TAMPER_PROBE_URL=http://ztd-connector-gateway:8080/echo), and a restart of that zone gateway at three
# moments, each against the same moment without the restart:
#   A  before the baseline probe (by-hand.sh tamper),
#   B  before the journey's A -> B call, after the tamper's cache window,
#   C  before the restore probe, during the restore's cache window (by-hand.sh restore);
# then what a restart costs, and what each probe leaves on zone B; and two alternatives to the restart,
# each a step of its own: the probe retried with a cap, and a short egress.peer.maxConnectionDuration.
#
#   gateway-pool-kind.sh setup     --out RUN   the composition and the tamper's stand-ins (below)
#   gateway-pool-kind.sh preflight --out RUN   the checks below and by-hand.sh preflight; changes nothing
#   gateway-pool-kind.sh steps     --out RUN   the three cycles and steps 4b and 4a, into RUN/steps
#   gateway-pool-kind.sh retry     --out RUN   step 5: the probe retried with a cap instead of a restart
#   gateway-pool-kind.sh mcd       --out RUN   step 4c: egress.peer.maxConnectionDuration instead of a restart
#   gateway-pool-kind.sh restore   --out RUN   a run left tampered: the zone gateway restarted, then the restore
#   gateway-pool-kind.sh teardown  --out RUN   the two kind clusters and the registry that setup of RUN made,
#                                              each proven to be this run's (below), or nothing; the images
#                                              setup recorded, any other left and printed
#
# steps, retry and mcd each need setup only, not each other, and each may be run alone, so a run can
# stop after the main cycles when disk or time runs short. Each sets zone A's entry ztd-edge to no pod
# for its length and gives it back the replicas it had, on every way out (step 4a starts it on purpose).
#
#   setup      a disk pre-flight first (below), and a refusal when a kind cluster ztd-atls-a or ztd-atls-b
#              or the registry kind-registry-atls exists; then the IDs of the containers and images that
#              exist, and RUN/owned with the time, which teardown needs ("ownership" below). Then KEEP=1 scripts/verify-connector-channel/kind.sh into RUN/composition (both directions;
#              its checks are its own and their verdict is kept beside this run's). Then
#              scripts/verify-atls-gateway/train-tamper-by-hand.sh --prepare on a copy of the kept
#              two-zone run whose zone-a.yaml is the zone A file the composition installed last
#              (b-a/zone-a.yaml): the prepare mode upgrades zone A's attested gateway from that file, train
#              block added, and the two-zone proof's own file predates the composition (its egress admits
#              ztd-caller, not the zone gateways). The prepare mode makes the caller again from
#              probe-caller.yaml. The composition already names ztd-caller as a caller of both zone gateways
#              (verify-connector-channel/kind.sh, egress.callers), and not of the attested egress. Zone A's
#              entry ztd-edge, whose trust-list reader opens one A -> B channel every 30 s through the zone
#              gateway's tunnel port (refresh 1m, each read half a refresh ahead), is scaled to no pod. Once kind.sh has ended without refusing, the IDs
#              of the clusters' node containers, the registry's container and the run's images are recorded
#              in RUN/owned, each proven first; when kind.sh refuses or fails, nothing is recorded.
#   teardown   removes, by ID, only what it proves this run made (the section "ownership" of this script:
#              not there before setup's time, made within this run's kind create or before the end of its
#              registry start as the run's logs show, and among what setup recorded when it recorded):
#              every node container of both clusters with its volumes, the registry's container with its
#              volume, and the images setup recorded under the exact references the run makes (its five
#              127.0.0.1:5007/... images, and the kind node and registry images as scripts/tools/pins.env
#              pins them) that did not exist before. When one container cannot be proven, it removes
#              nothing, prints what to look at and exits 125. An image whose ownership cannot be proven
#              (setup recorded nothing, or not among what it recorded) is left and printed, never removed:
#              a note on disk space, not a failure. The Docker network kind, the build cache and any image
#              not of those references are left. It writes RUN/teardown-<time>, its lines: "container
#              <cluster or registry> <id>", removed; "image <id> <reference>", an image setup recorded,
#              whose tags of the run's references it removes before the image by ID (a failure said on
#              standard error, exit 125); "left image ...", an image it left, and why (an image that also
#              carries another name has both lines). RUN/owned becomes RUN/owned.removed-<time>.
#   steps      cycle 1, no restart where the runbook restarts (each comparison's control):
#                A0 the zone gateway warmed, then the tamper, its probe through the warm gateway;
#                A1 the zone gateway restarted, then the tamper again (the runbook's moment A, needed for
#                   the rest of the cycle);
#                B0 after the tamper's result: calls and probes through the warm gateway, no restart;
#                C0 the restore, no restart; if it is not proven, the zone gateway restarted and the
#                   restore run again, so the next cycle starts untampered;
#              cycle 2, the runbook as written:
#                A1 restart, then the tamper; B1 restart after its result, then the journey's calls;
#                C1 the restore, the zone gateway restarted from a second process once the restore prints
#                   its cache-expiry event as running; the restore's cache window is RESTORE_TTL;
#              cycle 3, C's control: A1 and B1 as in cycle 2, then the restore without a restart (after
#                B1 the pool holds no accepted channel, so C1 alone does not show what its restart adds);
#              4b what each probe through the gateway left on zone B (attested ingress, entry, allow
#                list, Participant), against 20 s without a probe;
#              4a the restart's cost: zone A's entry back with its reader, a restart of the zone gateway
#                timed just before the reader's next read, A -> B calls every half second throughout
#                (status and duration of each).
#   retry      step 5, no restart anywhere: the probe repeated until the attested egress records a new
#              decision (established or refused) for the peer after a try's start, at most RETRY_TRIES
#              tries and RETRY_SECONDS seconds (defaults 20 and 300; a try with no record takes 11 s or
#              more, the probe's own reads). A loop of this script around probe-kubectl.sh, which is not
#              changed, given to the worker as TAMPER_PROBE_CMD. On a warm pool, at three moments:
#                R1 the tamper, its baseline probe retried; R2 after the tamper's result, the retried
#                probe alone and the journey's calls; R3 the restore, its probe retried.
#              Each moment's tries and seconds until a new record, or that none came within the cap, are
#              in RUN/steps/5-retry/retry-<moment>.jsonl; a cap reached is a result, not an error (with
#              --concurrency 2 and no idle timeout a pooled connection may outlive any cap). When R1 or
#              R3 is refused on it, the zone gateway is restarted and the step run again with the plain
#              probe, so the run ends untampered.
#   mcd        step 4c, the listed zone gateway restarted once right after its upgrade, so that the new
#              value is in force, and not again while the setting is in force; once more after the values
#              are given back (mcd_back), so that the old value is in force again: its release upgraded
#              with egress.peer.maxConnectionDuration MCD_DURATION (default 1m) over the values it runs
#              with (kind values of this run only); the rendered max_connection_duration read back. Then
#              the attested egress's new channels counted while idle for MCD_IDLE seconds and under one
#              call every MCD_INTERVAL seconds for MCD_STEADY seconds (defaults 180, 2 and 180); then the
#              tamper (its probes through the unlisted zone gateway, restarted before each, so the listed
#              pool is untouched), and from the tamper's result one call every MCD_INTERVAL seconds
#              through the listed zone gateway until one is refused, at most the duration plus 120 s: the
#              time from the result (which comes after the cache window) to the first refusal. Then the
#              restore, the release upgraded back with the values it ran with, and the rendered value
#              read back against the one before; an interrupt or a refusal after the upgrade gives the
#              values back too.
#
# Disk, in GiB (1024^3 bytes; df's 1K blocks / 1024 / 1024): the host needs MIN_FREE_GB free before setup
# starts (default 20): a full run, two kind clusters with the composition's images and a local registry,
# needs roughly 15 to 18 GiB, and an earlier attempt went from 11.0 to 5.9 free during cluster creation
# alone; 20 is that estimate's top plus a margin. Setup refuses to start below it. During the run, free
# space under DISK_FLOOR_GB (default 10, the floor this host keeps) stops the run: the long set-up
# commands run under a guard that ends them, and each step checks before it starts. With both defaults a
# full setup can reach the floor and stop; a run that must complete starts with 28 GiB or more free.
# Free space is read for Docker's root directory and for RUN, the lower of the two. Docker must answer
# without sudo (kind.sh needs it so too): setup refuses when docker info cannot be read; elsewhere, when
# it cannot, /var/lib/docker is read instead.
#
# Every step writes the time (UTC), each call's status, the probe's output, by-hand.sh's output and the
# decision records of zone A's attested egress, zone B's attested ingress, the zone gateways' access
# records and zone B's entry and allow list, under RUN/steps/<step>/. Cluster addresses are written as
# <cluster-address>, local paths as <run> and <repository>.
#
# Only the kind clusters ztd-atls-a and ztd-atls-b are reached, and the script refuses to start a step
# otherwise:
#   - its first lines remove every shell function the environment exported (BASH_FUNC_*), in POSIX mode,
#     where unset and set go before any function. Then it runs itself again under env -i, keeping only
#     these names: PATH, the locale, TERM, TMPDIR, USER, LOGNAME, Docker's DOCKER_HOST, DOCKER_CONTEXT and
#     DOCKER_CONFIG, the proxy variables, Go's directories (GOPATH, GOCACHE, GOMODCACHE, GOENV, as go env
#     gives them) and settings, and its own settings above; every other variable is dropped (KUBECONFIG,
#     HELM_*, KUBERNETES_SERVICE_*, BAO_*, TAMPER_*, TSPA_*, OIDC_*, ZONE_*, TRAIN_FRAMEWORK, KUBE_CONTEXT,
#     DOCKER_CERT_PATH, DOCKER_TLS_VERIFY, ...). It skips that only when GATEWAY_POOL_KIND_CLEARED is its
#     own process ID, which the env -i sets and exec keeps, and the environment it started with
#     (/proc/<pid>/environ) names nothing else: a flag preset in the operator's shell does not skip it.
#     HOME is RUN/home, so no kubeconfig of the operator's home is read, and KUBECONFIG is
#     RUN/home/kubeconfig-none (no cluster: a kubectl that named no kubeconfig would fall back to
#     http://localhost:8080; no call of this script does, each names RUN's) until the kind kubeconfigs are
#     checked, then zone A's;
#   - Docker is this machine's: DOCKER_HOST, when set, and the endpoint of the context the client uses
#     (DOCKER_CONTEXT or DOCKER_CONFIG's currentContext) must be a local socket, unix://; any other is
#     refused before anything runs;
#   - kubeconfig-a and kubeconfig-b of RUN/prepare must each hold one context, kind-ztd-atls-<zone>, one
#     cluster at https://127.0.0.1:<port> where <port> is the one Docker publishes for the node
#     container ztd-atls-<zone>-control-plane, one user with no exec plugin and no auth provider, and no
#     proxy; and every node the API server lists must be that kind cluster's (provider ID);
#   - by-hand.env is read, never sourced: each line must be one of the lines the prepare mode writes,
#     and every kubeconfig in it (ZONE_A_KUBECONFIG, ZONE_B_KUBECONFIG, TAMPER_TSPA_KUBECONFIG,
#     TAMPER_PROBE_KUBECONFIG and the one of the BAO_TOKEN line) must be RUN/prepare's own, and
#     TAMPER_RECORD and TAMPER_STATE_DIR, resolved (realpath -m) and with no . or .., under RUN/prepare;
#     the operator token is fetched from zone B's kind cluster by this script, as that line would;
#   - the writer's TSPA_URL and OIDC_TOKEN_URL in zone B's kind cluster must name a Service of the
#     cluster (http://<service>.<namespace>.svc...), the URLs by-hand.sh port-forwards to;
#   - by-hand.sh (and through it tamper.sh, probe-kubectl.sh and client-openbao.sh) and the retry loop run
#     with every exported variable cleared, then only these set: PATH, HOME, TMPDIR and the locale as
#     above, KUBECONFIG, ZONE_A_KUBECONFIG, TAMPER_TSPA_KUBECONFIG and TAMPER_PROBE_KUBECONFIG
#     (kubeconfig-a), ZONE_B_KUBECONFIG and BAO_KUBECONFIG (kubeconfig-b), TAMPER_RECORD,
#     TAMPER_STATE_DIR and TAMPER_TTL_SECONDS (by-hand.env, under RUN/prepare), BAO_TOKEN, TAMPER_PROBE_PEER,
#     TAMPER_PROBE_NAMESPACE, TAMPER_PROBE_CALLER, TAMPER_PROBE_CALLER_CONTAINER and TAMPER_PROBE_URL
#     (an address inside zone A's cluster), GATEWAY_POOL_KIND_WORKER (which the retry loop requires), and
#     TAMPER_PROBE_CMD and RETRY_* in step 5 only;
#   - every kubectl and helm of this script names RUN's kubeconfig. The harness scripts of setup make their
#     own clusters and kubeconfigs and name them; an unnamed one among their calls reads KUBECONFIG
#     (kubeconfig-none) or RUN/home/.kube/config, which does not exist.
# A run left tampered (an interrupt, a refusal) is said on exit, with the restore to run.
#
# Needs what kind.sh and train-tamper-by-hand.sh need, and df, setsid, stat and realpath (GNU). Exit status: 0 when every step
# ran (whatever it measured), 125 when set-up is refused or fails or the disk guard stops the run.
# Functions the environment exported (BASH_FUNC_*) are defined before the first line runs, and a function
# goes before a command of that name, even a builtin: every one is removed first. In POSIX mode the special
# builtins (unset, set) go before functions, so these lines cannot be bent by one; then the mode is left.
POSIXLY_CORRECT=1
unset -f compgen
for _f in $(compgen -A function); do unset -f "$_f"; done
set +o posix
unset POSIXLY_CORRECT _f
set -euo pipefail

self="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
root="$(cd "$(dirname "$self")/../.." && pwd)"

# ---- retry-probe: step 5's loop, which the worker runs as TAMPER_PROBE_CMD --------------------------------
# Not a command for an operator: it runs only in the worker's environment this script sets (below), and
# refuses otherwise. It prints the first record a try of probe-kubectl.sh prints, or nothing at the cap;
# it exits 2 when a try could not run, as probe-kubectl.sh does. Each try is a line of RETRY_LOG.
if [ "${1:-}" = retry-probe ]; then
  [ "${GATEWAY_POOL_KIND_WORKER:-}" = 1 ] || { echo "retry-probe: runs only as gateway-pool-kind.sh's TAMPER_PROBE_CMD" >&2; exit 2; }
  if [ -z "${TAMPER_PROBE_KUBECONFIG:-}" ] || [ "${TAMPER_PROBE_KUBECONFIG}" != "${KUBECONFIG:-}" ]; then
    echo "retry-probe: TAMPER_PROBE_KUBECONFIG is not the run's zone A kubeconfig" >&2; exit 2
  fi
  [ "$(kubectl --kubeconfig "$TAMPER_PROBE_KUBECONFIG" config view -o jsonpath='{.contexts[*].name}' 2>/dev/null)" = kind-ztd-atls-a ] \
    || { echo "retry-probe: TAMPER_PROBE_KUBECONFIG is not kind-ztd-atls-a's alone" >&2; exit 2; }
  tries=${RETRY_TRIES:-20} limit=${RETRY_SECONDS:-300} log=${RETRY_LOG:-/dev/null}
  case "$tries$limit" in *[!0-9]*) echo "retry-probe: RETRY_TRIES and RETRY_SECONDS are whole numbers" >&2; exit 2 ;; esac
  start=$(date -u +%s) n=0
  while :; do
    n=$((n + 1)); t=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ); rc=0
    out=$(bash "$root/scripts/scenario-tamper/probe-kubectl.sh") || rc=$?
    el=$(( $(date -u +%s) - start ))
    jq -cn --arg ts "$t" --argjson try "$n" --argjson el "$el" --argjson rc "$rc" --arg r "$out" \
      '{ts: $ts, try: $try, elapsedSeconds: $el, probeExit: $rc, decision: (($r | fromjson? // {}) | .decision // null)}' >>"$log"
    [ "$rc" = 0 ] || exit "$rc"
    if [ -n "$out" ]; then printf '%s\n' "$out"; exit 0; fi
    if [ "$n" -ge "$tries" ] || [ "$el" -ge "$limit" ]; then
      jq -cn --argjson try "$n" --argjson el "$el" '{cap: true, tries: $try, elapsedSeconds: $el}' >>"$log"
      exit 0
    fi
  done
fi

# ---- a cleared environment ---------------------------------------------------------------------------------
# The script runs itself again with only what kind, Docker, Go and the image pulls need, and its own
# settings: no variable of the operator's shell can point it, or a script it runs, at another cluster.
# The run again is env -i with GATEWAY_POOL_KIND_CLEARED set to this process's ID, which exec keeps: the
# second process takes itself as cleared only when the flag is its own ID and the environment it was
# started with (/proc/<pid>/environ, which holds exported functions as BASH_FUNC_* names, unlike
# compgen -e) names nothing outside the list below. A flag preset in the operator's shell is not this
# process's ID, so it runs itself again; where /proc cannot be read, the flag alone decides, and it was
# set by env -i.
passed=(PATH LANG LC_ALL TZ TERM TMPDIR USER LOGNAME
  DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG
  HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy
  GOFLAGS GOPROXY GOSUMDB GONOSUMDB GOPRIVATE GONOPROXY GOTOOLCHAIN
  MIN_FREE_GB DISK_FLOOR_GB RESTORE_TTL RETRY_TRIES RETRY_SECONDS MCD_DURATION MCD_IDLE MCD_STEADY MCD_INTERVAL)
cleared=1
[ "${GATEWAY_POOL_KIND_CLEARED:-}" = "$$" ] || cleared=0
if [ "$cleared" = 1 ] && [ -r "/proc/$$/environ" ]; then
  while IFS= read -r -d '' kv; do
    case " ${passed[*]} GOPATH GOCACHE GOMODCACHE GOENV HOME KUBECONFIG GATEWAY_POOL_KIND_CLEARED " in
      *" ${kv%%=*} "*) ;;
      *) cleared=0 ;;
    esac
  done <"/proc/$$/environ"
fi
if [ "$cleared" != 1 ]; then
  keep=()
  for v in "${passed[@]}"; do
    [ -z "${!v+x}" ] || keep+=("$v=${!v}")
  done
  # Go's and Docker's own directories and settings default under HOME, which is the run's below: kept
  # where they are.
  if command -v go >/dev/null; then
    for v in GOPATH GOCACHE GOMODCACHE GOENV; do keep+=("$v=$(go env "$v")"); done
  fi
  [ -n "${DOCKER_CONFIG+x}" ] || [ ! -d "${HOME:-/nonexistent}/.docker" ] || keep+=("DOCKER_CONFIG=$HOME/.docker")
  exec env -i "${keep[@]}" HOME=/nonexistent KUBECONFIG=/nonexistent GATEWAY_POOL_KIND_CLEARED="$$" bash "$self" "$@"
fi
unset GATEWAY_POOL_KIND_CLEARED
cd "$root"

die() { echo "gateway-pool-kind: $*" >&2; exit 125; }
# Docker on this machine only: DOCKER_HOST, when set, and the endpoint of the context the client uses
# (DOCKER_CONTEXT, or the currentContext of DOCKER_CONFIG's config.json) must be a local socket, unix://.
case "${DOCKER_HOST:-unix://}" in unix://*) ;; *) die "DOCKER_HOST is not a local socket (unix://): Docker on this machine only" ;; esac
docker_endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null) || docker_endpoint=""
[ -z "${DOCKER_HOST:-}" ] || docker_endpoint=$DOCKER_HOST
case "$docker_endpoint" in unix://*) ;; *) die "Docker's endpoint '${docker_endpoint:-none}' (context $(docker context show 2>/dev/null || echo unknown)) is not a local socket (unix://): Docker on this machine only" ;; esac
cmd=${1:-}; shift || true
run=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) run=${2:-}; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done
case "$cmd" in setup|preflight|steps|retry|mcd|restore|teardown) ;; *) die "unknown command: ${cmd:-none} (setup, preflight, steps, retry, mcd, restore, teardown)" ;; esac
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
nowf() { date -u +%Y-%m-%dT%H:%M:%S.%3NZ; }

# ---- the run directory: refused before anything is made ------------------------------------------------------
[ -n "$run" ] || die "--out RUN is required"
parent=$(cd "$(dirname "$run")" 2>/dev/null && pwd) || die "the parent directory of $run does not exist"
base=$(basename "$run")
case "$base" in .|..|/) die "--out names a directory, not . or .." ;; esac
run=$parent/$base
case $run/ in "$root"/*) die "the run directory is inside the repository" ;; esac
[[ "$run" =~ ^[A-Za-z0-9._/+-]+$ ]] || die "the run directory's path is letters, digits and . _ / + - only (by-hand.env is read as written)"
mkdir -p "$run/home"
export HOME=$run/home KUBECONFIG=$run/home/kubeconfig-none
printf 'apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n' >"$KUBECONFIG"
comp=$run/composition
prep=$run/prepare           # the copy of the kept two-zone run that the prepare mode works on
tth=$prep/train-tamper-by-hand
ka=$prep/kubeconfig-a kb=$prep/kubeconfig-b
clusters=(ztd-atls-a ztd-atls-b) registry=kind-registry-atls

# ---- disk ----------------------------------------------------------------------------------------------
# A full run needs roughly 15 to 18 GiB (two kind clusters, the composition's images, the local registry);
# an earlier attempt went from 11.0 to 5.9 free during cluster creation alone. 20 GiB is the top of that
# estimate plus a margin; 10 GiB is the floor this host keeps free.
MIN_FREE_GB=${MIN_FREE_GB:-20}
DISK_FLOOR_GB=${DISK_FLOOR_GB:-10}
case "$MIN_FREE_GB$DISK_FLOOR_GB" in *[!0-9]*) die "MIN_FREE_GB and DISK_FLOOR_GB are whole numbers of GiB" ;; esac
# free_gb [DIR...]: the lowest free space, in whole GiB, of Docker's root directory and the directories given.
free_gb() {
  local docker_root low="" d kb gb
  docker_root=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null) || docker_root=""
  for d in "${docker_root:-/var/lib/docker}" "$@"; do
    [ -e "$d" ] || d=$(dirname "$d")
    kb=$(df -Pk "$d" 2>/dev/null | awk 'NR == 2 {print $4}') || kb=""
    [ -n "$kb" ] || continue
    gb=$((kb / 1024 / 1024))
    if [ -z "$low" ] || [ "$gb" -lt "$low" ]; then low=$gb; fi
  done
  echo "${low:-0}"
}
# disk_guard WHAT: stop the run when free space is under the floor.
disk_guard() {
  local f
  f=$(free_gb "$run")
  [ "$f" -ge "$DISK_FLOOR_GB" ] || die "disk guard: $f GiB free before $1, under DISK_FLOOR_GB=$DISK_FLOOR_GB; the run stops here"
}

# ---- what this script started, ended on every way out ----------------------------------------------------
# guarded_pid: the session of a guarded set-up command; sessions: other sessions of this script (the
# background restore); subshells: background loops of this script. Only these are ended, nothing else.
guarded_pid="" sessions=() subshells=() edge_replicas="" exit_checks=0 mcd_pending=0
# shellcheck disable=SC2317,SC2329 # invoked by the traps
end_own() {
  local p
  [ -z "$guarded_pid" ] || { kill -TERM -- "-$guarded_pid" 2>/dev/null || true; }
  for p in "${sessions[@]:-}"; do [ -z "$p" ] || kill -TERM -- "-$p" 2>/dev/null || true; done
  for p in "${subshells[@]:-}"; do [ -z "$p" ] || { pkill -TERM -P "$p" 2>/dev/null || true; kill -TERM "$p" 2>/dev/null || true; }; done
}
# shellcheck disable=SC2317,SC2329 # invoked by the EXIT trap
on_exit() {
  local rc=$? locked
  trap - EXIT INT TERM
  end_own
  if [ "$exit_checks" = 1 ]; then
    if [ "$mcd_pending" = 1 ]; then
      mcd_pending=0
      mcd_back || echo "gateway-pool-kind: $listed's values were NOT given back; RUN/steps/4c-max-connection-duration/values-before.yaml holds them" >&2
    fi
    edge_give_back || echo "gateway-pool-kind: zone A's ztd-edge was not given back its $edge_replicas replica(s)" >&2
    locked=$(worker scripts/scenario-tamper/by-hand.sh status 2>/dev/null | sed -n 's/^RESULT_JSON=//p' | jq -r '.data.locked' 2>/dev/null) || locked=""
    if [ "$locked" = true ]; then
      echo "gateway-pool-kind: the run is left TAMPERED: a tamper is recorded in $e_state and not restored." >&2
      echo "  Restore it before another step: gateway-pool-kind.sh restore --out $run (or teardown --out $run)" >&2
    elif [ "$locked" != false ]; then
      echo "gateway-pool-kind: whether the run is left tampered could not be read (by-hand.sh status)" >&2
    fi
  fi
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT TERM
# guarded LOG WHAT CMD...: CMD (named WHAT in messages) in a session of its own, its output to LOG;
# every 10 s free space is read, and under the floor the whole session is ended and the run stops.
# Returns CMD's exit status otherwise. An interrupt of this script ends the session too, so no kind.sh
# is left filling the disk.
guarded() {
  local log=$1 what=$2 rc=0 f; shift 2
  setsid "$@" >"$log" 2>&1 &
  guarded_pid=$!
  while kill -0 "$guarded_pid" 2>/dev/null; do
    f=$(free_gb "$run")
    if [ "$f" -lt "$DISK_FLOOR_GB" ]; then
      echo "$(now) disk guard: $f GiB free, under DISK_FLOOR_GB=$DISK_FLOOR_GB: ending $what" | tee -a "$log" >&2
      kill -TERM -- "-$guarded_pid" 2>/dev/null || true
      sleep 10
      kill -KILL -- "-$guarded_pid" 2>/dev/null || true
      wait "$guarded_pid" 2>/dev/null || true
      guarded_pid=""
      die "disk guard: the run stopped during $what; run teardown --out RUN to free the space"
    fi
    sleep 10
  done
  wait "$guarded_pid" || rc=$?
  guarded_pid=""
  return "$rc"
}

# ---- ownership: what setup made, proven before anything is removed ----------------------------------------
# kind.sh's own guard ("owned") lives in its process only. Before kind.sh starts, setup writes the IDs of
# every container and image that exist then (RUN/pre-containers, RUN/pre-images) and the time (RUN/owned,
# its "marker" line, written last). teardown removes a thing only when this run proves it made it:
#   - a cluster's node containers (every container with the label io.x-k8s.kind.cluster=<cluster>, not
#     only its control plane): none existed before the marker, each was created after it and no later than
#     the last write of the run's own kind create log (RUN/composition/atls-gateway/kind-create-<zone>.txt,
#     scripts/verify-atls-gateway/verify.sh), and that log shows the nodes prepared and no error (a kind
#     create that found a cluster of that name prints an error and creates nothing);
#   - the registry container: not there before the marker, created after it and no later than the last
#     write of the run's verify-atls-gateway.txt (RUN/composition, kind.sh), which holds the line verify.sh
#     prints only once its docker run of the registry has succeeded ("zone a: worker ..."): the registry is
#     created before that line is written, so a registry created after the file's last write is not this
#     run's;
#   - images: not there before the marker, and carrying one of the exact references the run makes: the
#     five images verify.sh and kind.sh build and push, 127.0.0.1:5007/{atls-gateway,cmcd,estserver}:atls
#     and 127.0.0.1:5007/{connector,tspa}:channel (or their digests in that registry), and the kind node
#     image and the registry image as scripts/tools/pins.env pins them (tag or digest). An image found so
#     is removed only when setup recorded it; otherwise its ownership is not proven, and it is left and
#     printed, never removed: an image of these references pulled or built by another session between the
#     marker and the record cannot be told from the run's own.
# Once kind.sh has ended without refusing (exit status other than 125), setup proves the same and records
# the IDs in RUN/owned; teardown then also refuses any container that is not among them. When kind.sh
# exits 125 (a refusal, or a set-up that failed), or setup is ended before that, nothing is recorded:
# teardown proves the containers from the logs alone, and removes no image. A container that cannot be
# proven stops teardown before it removes anything: it prints what it could not prove and the commands to
# look, removes nothing and exits 125. An image left behind is a note on disk space, not a failure.
# Containers are removed with their anonymous volumes (docker rm -f -v) by ID, never by name.
# shellcheck source=scripts/tools/pins.env disable=SC1091
. "$root/scripts/tools/pins.env"
# shellcheck disable=SC2001 # a set of characters, not one string
re_quote() { sed 's/[].[^$*+?(){}|\\]/\\&/g' <<<"$1"; }
# The exact references, as Docker lists them in RepoTags and RepoDigests: NAME:TAG and NAME@DIGEST.
own_pin_refs=()
for p in "$KIND_NODE_IMAGE" "$REGISTRY_IMAGE"; do own_pin_refs+=("$(re_quote "${p%@*}")" "$(re_quote "${p%%:*}@${p#*@}")"); done
own_image_refs="^(127\.0\.0\.1:5007/(atls-gateway|cmcd|estserver):atls|127\.0\.0\.1:5007/(connector|tspa):channel|127\.0\.0\.1:5007/(atls-gateway|cmcd|estserver|connector|tspa)@sha256:[0-9a-f]{64}|$(IFS='|'; echo "${own_pin_refs[*]}"))$"
unset p
epoch_of() { date -u -d "$1" +%s 2>/dev/null || echo 0; }
# prove: one line per thing found, "container <what> <id>", "image <id> <ref>", or "unproven <what>: <why>".
prove() {
  local marker z c log ids id created upper refs reg_log
  marker=$(sed -n 's/^marker \([0-9]*\) .*/\1/p' "$run/owned")
  [ -n "$marker" ] || { echo "unproven $run/owned: no marker line"; return 0; }
  for z in a b; do
    c=ztd-atls-$z log=$comp/atls-gateway/kind-create-$z.txt
    ids=$(docker ps -aq --no-trunc --filter "label=io.x-k8s.kind.cluster=$c") || { echo "unproven $c: docker ps failed"; continue; }
    [ -n "$ids" ] || continue
    if [ ! -f "$log" ]; then echo "unproven $c: no kind create log of this run ($log)"; continue; fi
    if grep -q 'ERROR' "$log" || ! grep -q '✓ Preparing nodes' "$log"; then echo "unproven $c: this run's kind create log shows an error or no nodes prepared"; continue; fi
    upper=$(( $(stat -c %Y "$log") + 5 ))
    for id in $ids; do
      if grep -qxF "$id" "$run/pre-containers"; then echo "unproven $c: container $id existed before the marker"; continue; fi
      created=$(epoch_of "$(docker inspect -f '{{.Created}}' "$id" 2>/dev/null)")
      if [ "$created" -lt "$marker" ] || [ "$created" -gt "$upper" ]; then echo "unproven $c: container $id was created outside this run's kind create"; continue; fi
      echo "container $c $id"
    done
  done
  if id=$(docker inspect -f '{{.Id}}' "$registry" 2>/dev/null); then
    created=$(epoch_of "$(docker inspect -f '{{.Created}}' "$id" 2>/dev/null)")
    reg_log=$comp/verify-atls-gateway.txt
    if grep -qxF "$id" "$run/pre-containers"; then echo "unproven $registry: container $id existed before the marker"
    elif [ "$created" -lt "$marker" ]; then echo "unproven $registry: container $id was created before the marker"
    elif [ ! -f "$reg_log" ] || ! grep -q '^zone a: worker ' "$reg_log"; then echo "unproven $registry: this run's verify-atls-gateway.txt does not show its registry started"
    elif upper=$(( $(stat -c %Y "$reg_log") + 5 )); [ "$created" -gt "$upper" ]; then echo "unproven $registry: container $id was created after the last write of this run's verify-atls-gateway.txt"
    else echo "container $registry $id"; fi
  fi
  for id in $(docker images -aq --no-trunc | sort -u); do
    grep -qxF "$id" "$run/pre-images" && continue
    refs=$(docker image inspect -f '{{join .RepoTags " "}} {{join .RepoDigests " "}}' "$id" 2>/dev/null | tr ' ' '\n' | grep -E "$own_image_refs" | head -1) || true
    [ -z "$refs" ] || echo "image $id $refs"
  done
}
look() { # what to check by hand when teardown refuses
  echo "  docker ps -a --no-trunc --filter label=io.x-k8s.kind.cluster=ztd-atls-a --format '{{.ID}} {{.Names}} {{.CreatedAt}}'" >&2
  echo "  docker ps -a --no-trunc --filter label=io.x-k8s.kind.cluster=ztd-atls-b --format '{{.ID}} {{.Names}} {{.CreatedAt}}'" >&2
  echo "  docker inspect -f '{{.Id}} {{.Created}}' $registry" >&2
  echo "  $run/owned, $run/pre-containers, $comp/atls-gateway/kind-create-*.txt, $comp/verify-atls-gateway.txt" >&2
}
if [ "$cmd" = teardown ]; then
  if [ ! -f "$run/owned" ] || [ ! -f "$run/pre-containers" ] || [ ! -f "$run/pre-images" ]; then
    die "teardown: $run/owned does not exist: this run's setup made nothing before it ended, nothing is removed"
  fi
  found=$(prove) proven=""
  recorded=0
  ! grep -q '^recorded ' "$run/owned" || recorded=1
  # Containers: one not proven, or not the one setup recorded when it recorded, stops everything. Images:
  # removed only when setup recorded them; any other is left and said ("left image ...").
  while read -r typ what id rest; do
    case "$typ" in
      '') ;;
      container)
        if [ "$recorded" = 1 ] && ! grep -qxF "container $what $id" "$run/owned"; then proven+="unproven $what: container $id is not the one setup recorded"$'\n'
        else proven+="container $what $id"$'\n'; fi ;;
      image)
        if [ "$recorded" = 0 ]; then proven+="left image $what $id: setup recorded nothing, so whose it is cannot be proven"$'\n'
        elif ! grep -q "^image $what " "$run/owned"; then proven+="left image $what $id: not among the images setup recorded"$'\n'
        else proven+="image $what $id"$'\n'; fi ;;
      *) proven+="$typ $what $id${rest:+ $rest}"$'\n' ;;
    esac
  done <<<"$found"
  if grep -q '^unproven ' <<<"$proven"; then
    echo "gateway-pool-kind: teardown: what this run made cannot be proven, so nothing is removed:" >&2
    grep '^unproven ' <<<"$proven" | sed 's/^unproven /  /' >&2
    echo "Check by hand, and remove only what is this run's:" >&2
    look
    exit 125
  fi
  ids=$(awk '$1 == "container" {print $3}' <<<"$proven")
  # shellcheck disable=SC2086 # one word per ID
  [ -z "$ids" ] || docker rm -f -v $ids
  rc=0
  # An image: its tags of the run's references removed one by one, then the image by ID once no tag is
  # left; an image that also carries another name is left, and said.
  while read -r id; do
    [ -n "$id" ] || continue
    for t in $(docker image inspect -f '{{join .RepoTags " "}}' "$id" 2>/dev/null); do
      ! grep -qE "$own_image_refs" <<<"$t" || docker rmi "$t" >/dev/null || true
    done
    docker image inspect "$id" >/dev/null 2>&1 || continue
    if [ -n "$(docker image inspect -f '{{join .RepoTags " "}}' "$id")" ]; then
      proven+="left image $id: it carries a name that is not one of the run's references"$'\n'
    else
      docker rmi "$id" >/dev/null || { echo "gateway-pool-kind: teardown: the image $id was not removed" >&2; rc=125; }
    fi
  done < <(awk '$1 == "image" {print $2}' <<<"$proven")
  if grep -q '^left image ' <<<"$proven"; then
    echo "gateway-pool-kind: teardown: images left, not removed (disk space only; remove them by hand once they are known to be no one else's):" >&2
    grep '^left image ' <<<"$proven" | sed 's/^left image /  /' >&2
  fi
  # What it found and did, removed or left: not "removed", since it names what it left too.
  printf '%s' "$proven" | sed '/^$/d' >"$run/teardown-$(date -u +%Y%m%dT%H%M%SZ)"
  mv "$run/owned" "$run/owned.removed-$(date -u +%Y%m%dT%H%M%SZ)"
  exit "$rc"
fi

if [ "$cmd" = setup ]; then
  [ ! -e "$comp" ] || die "$comp exists"
  [ ! -e "$run/owned" ] || die "$run/owned exists: this run directory holds an earlier setup"
  for tool in df setsid docker kind stat realpath; do command -v "$tool" >/dev/null || die "$tool is required"; done
  docker info --format '{{.DockerRootDir}}' >/dev/null 2>&1 || die "docker info cannot be read: Docker must answer without sudo (kind.sh needs it so)"
  for c in "${clusters[@]}"; do ! kind get clusters 2>/dev/null | grep -Fxq "$c" || die "kind cluster $c exists: not this run's"; done
  ! docker inspect "$registry" >/dev/null 2>&1 || die "the registry $registry exists: not this run's"
  free=$(free_gb "$run")
  [ "$free" -ge "$MIN_FREE_GB" ] || die "disk pre-flight: $free GiB free, under MIN_FREE_GB=$MIN_FREE_GB (a full run needs roughly 15 to 18 GiB); nothing was started"
  docker ps -aq --no-trunc >"$run/pre-containers" || die "docker ps cannot be read"
  docker images -aq --no-trunc | sort -u >"$run/pre-images" || die "docker images cannot be read"
  echo "marker $(date -u +%s) $(now): what exists now is not this run's" >"$run/owned"
  echo "setup started $(now), commit $(git rev-parse HEAD), dirty: $(git status --porcelain | wc -l | tr -d ' ') path(s), $free GiB free" | tee "$run/setup.txt"
  rc=0
  guarded "$run/kind.txt" kind.sh env ZTD_EVIDENCE_DIR="$comp" KEEP=1 scripts/verify-connector-channel/kind.sh || rc=$?
  echo "kind.sh exit $rc at $(now)" | tee -a "$run/setup.txt"
  if [ "$rc" -eq 125 ]; then
    tail -5 "$run/kind.txt" >&2
    die "the composition was not set up; nothing is recorded as this run's: teardown --out $run proves from the logs or refuses"
  fi
  proven=$(prove)
  if grep -q '^unproven ' <<<"$proven"; then
    grep '^unproven ' <<<"$proven" >&2; look
    die "setup cannot prove that these are this run's; nothing is recorded"
  fi
  { echo "recorded $(now)"; printf '%s\n' "$proven" | sed '/^$/d'; } >>"$run/owned"
  [ -f "$comp/b-a/zone-a.yaml" ] || die "the composition left no b-a/zone-a.yaml"
  mkdir -p "$prep"
  cp "$comp/atls-gateway/kubeconfig-a" "$comp/atls-gateway/kubeconfig-b" "$comp/atls-gateway/environment.json" "$prep/"
  cp "$comp/b-a/zone-a.yaml" "$prep/zone-a.yaml"
fi

# ---- the kind kubeconfigs: one context, the local node's published port, the kind cluster's nodes ---------
kind_kubeconfig() { # ZONE: refuses unless RUN/prepare/kubeconfig-ZONE reaches kind cluster ztd-atls-ZONE alone
  local z=$1 c=ztd-atls-$1 f=$prep/kubeconfig-$1 cfg server port published nodes node id
  [ -f "$f" ] || die "no $f (run setup first)"
  cfg=$(kubectl --kubeconfig "$f" config view --raw -o json 2>/dev/null) || die "$f cannot be read as a kubeconfig"
  jq -e --arg ctx "kind-$c" '(.contexts | length) == 1 and .contexts[0].name == $ctx and ."current-context" == $ctx
      and (.clusters | length) == 1 and .contexts[0].context.cluster == .clusters[0].name
      and (.clusters[0].cluster | has("proxy-url") | not)
      and (.users | length) == 1 and .contexts[0].context.user == .users[0].name
      and (.users[0].user | (has("exec") or has("auth-provider")) | not)' <<<"$cfg" >/dev/null \
    || die "$f is not kind-$c's alone (one context, one cluster without a proxy, one user without exec or auth provider)"
  server=$(jq -r '.clusters[0].cluster.server' <<<"$cfg")
  [[ "$server" =~ ^https://127\.0\.0\.1:([0-9]+)$ ]] || die "$f's server is not https://127.0.0.1:<port>"
  port=${BASH_REMATCH[1]}
  published=$(docker port "$c-control-plane" 6443/tcp 2>/dev/null) || die "the node container $c-control-plane publishes no API port"
  grep -qx "127.0.0.1:$port" <<<"$published" || die "$f's port $port is not the one $c-control-plane publishes"
  nodes=$(kubectl --kubeconfig "$f" --request-timeout=20s get nodes -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.providerID}{"\n"}{end}' 2>/dev/null) \
    || nodes=""
  [ -n "$nodes" ] || die "zone $z's nodes could not be read through $f"
  while read -r node id; do
    [[ "$id" =~ ^kind://[a-z]+/$c/ ]] || die "$f reaches the node $node (provider ID '${id:-none}'), not one of kind cluster $c"
  done <<<"$nodes"
}
if [ "$cmd" = setup ]; then
  for z in a b; do kind_kubeconfig "$z"; done
  rc=0
  guarded "$run/prepare.txt" train-tamper-by-hand.sh scripts/verify-atls-gateway/train-tamper-by-hand.sh --out "$prep" --prepare || rc=$?
  echo "train-tamper-by-hand.sh --prepare exit $rc at $(now)" | tee -a "$run/setup.txt"
  [ "$rc" -eq 0 ] || { tail -5 "$run/prepare.txt" >&2; die "the prepare mode failed"; }
fi
[ -f "$tth/by-hand.env" ] || die "no prepared run under $run (run setup first)"
for z in a b; do kind_kubeconfig "$z"; done
export KUBECONFIG=$ka
a() { kubectl --kubeconfig "$ka" --request-timeout=60s "$@"; }
b() { kubectl --kubeconfig "$kb" --request-timeout=60s "$@"; }

# ---- by-hand.env: read, never sourced ------------------------------------------------------------------------
# Each line is one the prepare mode writes (train-tamper-by-hand.sh, "--prepare"); any other is refused.
e_record="" e_state="" e_ttl="" e_peer="" e_measurement="" e_bao=0
while IFS= read -r line; do
  case "$line" in ''|'#'*) continue ;; esac
  if [[ "$line" =~ ^export\ (ZONE_A_KUBECONFIG|TAMPER_TSPA_KUBECONFIG)=([^[:space:]]+)$ ]]; then
    [ "${BASH_REMATCH[2]}" = "$ka" ] || die "by-hand.env: ${BASH_REMATCH[1]} is not $ka"
  elif [[ "$line" =~ ^export\ ZONE_B_KUBECONFIG=([^[:space:]]+)$ ]]; then
    [ "${BASH_REMATCH[1]}" = "$kb" ] || die "by-hand.env: ZONE_B_KUBECONFIG is not $kb"
  elif [[ "$line" =~ ^export\ TAMPER_RECORD=([^[:space:]]+)$ ]]; then e_record=${BASH_REMATCH[1]}
  elif [[ "$line" =~ ^export\ TAMPER_STATE_DIR=([^[:space:]]+)$ ]]; then e_state=${BASH_REMATCH[1]}
  elif [[ "$line" =~ ^export\ TAMPER_TTL_SECONDS=([0-9]+)$ ]]; then e_ttl=${BASH_REMATCH[1]}
  elif [[ "$line" =~ ^BAO_TOKEN=\$\(kubectl\ --kubeconfig\ ([^[:space:]]+)\ -n\ ztd-mgmt\ get\ secret\ tamper-operator-token\ -o\ jsonpath=\{\.data\.token\}\ \|\ base64\ -d\)$ ]]; then
    [ "${BASH_REMATCH[1]}" = "$kb" ] || die "by-hand.env: the operator token's kubeconfig is not $kb"
    e_bao=1
  elif [ "$line" = "export BAO_TOKEN" ]; then :
  elif [[ "$line" =~ ^export\ TAMPER_PROBE_KUBECONFIG=([^[:space:]]+)\ TAMPER_PROBE_PEER=(spiffe://[a-z0-9./-]+)$ ]]; then
    [ "${BASH_REMATCH[1]}" = "$ka" ] || die "by-hand.env: TAMPER_PROBE_KUBECONFIG is not $ka"
    e_peer=${BASH_REMATCH[2]}
  elif [[ "$line" =~ ^export\ TAMPER_MEASUREMENT=([0-9a-f]{64})$ ]]; then e_measurement=${BASH_REMATCH[1]}
  else
    die "by-hand.env: a line the prepare mode does not write: ${line:0:80}"
  fi
done <"$tth/by-hand.env"
# The two paths resolved (realpath -m: symbolic links followed, . and .. taken out) before they are
# compared, and a path that names . or .. refused outright.
for p in "$e_record" "$e_state"; do
  case "/$p/" in */../*|*/./*) die "by-hand.env: $p names . or .." ;; esac
done
e_record=$(realpath -m -- "$e_record") e_state=$(realpath -m -- "$e_state")
case "$e_record" in "$(realpath -m -- "$tth")"/*) [ -r "$e_record" ] || die "by-hand.env: TAMPER_RECORD $e_record is not readable" ;; *) die "by-hand.env: TAMPER_RECORD is not under $tth" ;; esac
case "$e_state" in "$(realpath -m -- "$prep")"/*) ;; *) die "by-hand.env: TAMPER_STATE_DIR is not under $prep" ;; esac
if [ -z "$e_ttl" ] || [ -z "$e_peer" ] || [ -z "$e_measurement" ] || [ "$e_bao" != 1 ]; then die "by-hand.env lacks one of its lines"; fi
TAMPER_MEASUREMENT=$e_measurement
# The URLs by-hand.sh takes from the writer: a Service of the cluster, which it port-forwards to through
# its kubeconfigs; any other address curl would reach from this machine directly.
writer_env=$(b -n ztd-train-writer get deployment train-writer -o json 2>/dev/null \
  | jq -r '[.spec.template.spec.containers[].env[]? | select(.name == "TSPA_URL" or .name == "OIDC_TOKEN_URL") | .value // ""] | .[]') \
  || die "zone B's kind cluster: the writer ztd-train-writer/train-writer cannot be read"
[ "$(grep -c . <<<"$writer_env")" = 2 ] || die "the writer does not name TSPA_URL and OIDC_TOKEN_URL"
while read -r u; do
  [[ "$u" =~ ^http://[a-z0-9-]+\.[a-z0-9-]+\.svc(\.cluster\.local)?(:[0-9]+)?(/|$) ]] || die "the writer's URL $u is not a Service of the cluster"
done <<<"$writer_env"
bao_token=""
fetch_token() {
  [ -z "$bao_token" ] || return 0
  bao_token=$(b -n ztd-mgmt get secret tamper-operator-token -o jsonpath='{.data.token}' | base64 -d) || bao_token=""
  [ -n "$bao_token" ] || die "zone B's kind cluster: the operator token ztd-mgmt/tamper-operator-token cannot be read"
  [[ "$bao_token" != *[[:space:]]* ]] || die "the operator token holds white space"
}

# ---- the worker's environment ---------------------------------------------------------------------------
# worker CMD...: CMD with every exported variable cleared, then only the kind run's settings. extra_env
# (NAME=VALUE...) is added for one call; probe_url is the probe's request address.
w_path=$PATH
listed=ztd-connector-gateway unlisted=ztd-unlisted-gateway
gw_url() { echo "http://$1:8080/echo"; }
probe_url=$(gw_url "$listed")
extra_env=()
pin_worker_env() {
  local v keep_tmp=${TMPDIR:-} keep_lang=${LANG:-} keep_lc=${LC_ALL:-}
  for v in $(compgen -e); do unset "$v" 2>/dev/null || true; done
  export PATH="$w_path" HOME="$run/home" KUBECONFIG="$ka" GATEWAY_POOL_KIND_WORKER=1 \
    ZONE_A_KUBECONFIG="$ka" TAMPER_TSPA_KUBECONFIG="$ka" TAMPER_PROBE_KUBECONFIG="$ka" \
    ZONE_B_KUBECONFIG="$kb" BAO_KUBECONFIG="$kb" BAO_TOKEN="$bao_token" \
    TAMPER_RECORD="$e_record" TAMPER_STATE_DIR="$e_state" TAMPER_TTL_SECONDS="$e_ttl" TAMPER_PROBE_PEER="$e_peer" \
    TAMPER_PROBE_NAMESPACE=ztd-data TAMPER_PROBE_CALLER=deploy/ztd-caller TAMPER_PROBE_CALLER_CONTAINER=caller \
    TAMPER_PROBE_URL="$probe_url"
  [ -z "$keep_tmp" ] || export TMPDIR="$keep_tmp"
  [ -z "$keep_lang" ] || export LANG="$keep_lang"
  [ -z "$keep_lc" ] || export LC_ALL="$keep_lc"
  [ "${#extra_env[@]}" -eq 0 ] || export "${extra_env[@]}"
}
worker() ( pin_worker_env; exec "$@" )

# ---- zone A's entry: no pod for a step's length, its replicas given back ------------------------------------
edge_quiet() {
  edge_replicas=$(a -n ztd-data get deploy/ztd-edge -o jsonpath='{.spec.replicas}') || die "zone A's ztd-edge cannot be read"
  echo "$edge_replicas" >"$run/edge-replicas"
  a -n ztd-data scale deploy/ztd-edge --replicas=0 >/dev/null
  a -n ztd-data wait --for=delete pod -l app.kubernetes.io/name=ztd-edge --timeout=120s >/dev/null 2>&1 || true
}
# shellcheck disable=SC2317,SC2329 # invoked by on_exit
edge_give_back() {
  [ -n "$edge_replicas" ] || return 0
  a -n ztd-data scale deploy/ztd-edge --replicas="$edge_replicas" >/dev/null || return 1
  edge_replicas=""
}

# ---- records -------------------------------------------------------------------------------------------
# with_ts: kubectl logs --timestamps lines as JSON objects with .ts, the runtime's receive time. Each line
# is parsed on its own (fromjson?): one that is not a JSON object is left out, and the number left out is
# said on standard error, so a malformed line neither stops the lines after it nor goes unsaid.
with_ts() {
  local lines parsed n_in n_out
  lines=$(sed -n 's/^\([0-9][^ ]*\) \({.*\)$/\1\t\2/p')
  [ -n "$lines" ] || return 0
  parsed=$(jq -R -c 'index("\t") as $i | (.[$i + 1:] | fromjson?) as $r | select($r | type == "object") | $r + {ts: .[:$i]}' <<<"$lines" 2>/dev/null) || true
  [ -z "$parsed" ] || printf '%s\n' "$parsed"
  n_in=$(grep -c . <<<"$lines") n_out=$(grep -c . <<<"$parsed" || true)
  [ "$n_in" = "$n_out" ] || echo "gateway-pool-kind: with_ts: $((n_in - n_out)) of $n_in log line(s) not parsed as a JSON object, left out" >&2
  return 0
}
redact() { sed -E -e "s#$run#<run>#g" -e "s#$root#<repository>#g" \
  -e 's/(^|[^0-9.])[0-9]{1,3}([.][0-9]{1,3}){3}([^0-9.]|$)/\1<cluster-address>\3/g' \
  -e 's/(^|[^0-9.])[0-9]{1,3}([.][0-9]{1,3}){3}([^0-9.]|$)/\1<cluster-address>\3/g'; }
egress_a() { a -n ztd-data logs -l app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress -c atls-gateway --since-time="$1" --tail=-1 --timestamps 2>/dev/null | with_ts; }
ingress_b() { b -n ztd-m3-b logs -l app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=ingress -c atls-gateway --since-time="$1" --tail=-1 --timestamps 2>/dev/null | with_ts; }
gateway_a() { a -n ztd-data logs -l "app.kubernetes.io/name=$1" -c envoy --since-time="$2" --tail=-1 --timestamps 2>/dev/null | with_ts; }
entry_b() { b -n ztd-m3-b logs -l 'app.kubernetes.io/name=ztd-edge,!ztd.facis.io/probe' -c "$1" --since-time="$2" --tail=-1 --timestamps 2>/dev/null | with_ts; }
reader_a() { a -n ztd-data logs -l app.kubernetes.io/name=ztd-edge -c admit-peers --since-time="$1" --tail=-1 --timestamps 2>/dev/null | with_ts; }
participant_b() { b -n ztd-m3-b logs -l app.kubernetes.io/name=ztd-participant --all-containers --since-time="$1" --tail=-1 --timestamps 2>/dev/null | grep -c . || true; }
# collect DIR SINCE: every record since SINCE (taken before a pod is replaced, whose log goes with it).
collect() {
  local d=$1 s=$2
  sleep 12   # Envoy flushes its access log every 10 s
  egress_a "$s" | redact >"$d/egress-a.jsonl"
  ingress_b "$s" | redact >"$d/ingress-b.jsonl"
  gateway_a "$listed" "$s" | redact >"$d/gateway-a-listed.jsonl"
  gateway_a "$unlisted" "$s" | redact >"$d/gateway-a-unlisted.jsonl"
  entry_b envoy "$s" | redact >"$d/entry-b.jsonl"
  entry_b admit-peers "$s" | redact >"$d/allow-list-b.jsonl"
  reader_a "$s" | redact >"$d/reader-a.jsonl"
  jq -c 'select(.decision != null) | {ts, decision, reason, code, binding: ((.binding // "")[:16])}' "$d/egress-a.jsonl" >"$d/egress-a-decisions.txt" || true
  echo "$(now) collected since $s: egress-a established $(grep -c '"established"' "$d/egress-a-decisions.txt" || true), refused $(grep -c '"refused"' "$d/egress-a-decisions.txt" || true); ingress-b $(grep -c '"decision"' "$d/ingress-b.jsonl" || true); listed gateway records $(grep -c '"role"' "$d/gateway-a-listed.jsonl" || true)" | tee -a "$d/summary.txt"
}
# call DIR LABEL [GATEWAY]: one A -> B request of ztd-caller through a zone gateway; prints the status.
call() {
  local d=$1 label=$2 gw=${3:-$listed} t out code
  t=$(nowf)
  out=$(a -n ztd-data exec deploy/ztd-caller -c caller -- curl -s -m 40 -o /dev/null -w '%{http_code} %{time_total}' "$(gw_url "$gw")?msg=$label" 2>/dev/null) || true
  code=${out%% *}
  echo "$t $gw $label ${out:-000}" >>"$d/calls.txt"
  echo "${code:-000}"
}
established_count() { egress_a "$1" | jq -s '[.[] | select(.decision == "established")] | length'; }
# warm DIR: calls through the listed gateway until four in a row open no new channel at the egress.
warm() {
  local d=$1 s n=0 quiet=0 before after
  s=$(now); sleep 1
  before=0
  while [ "$quiet" -lt 4 ] && [ "$n" -lt 30 ]; do
    n=$((n + 1))
    call "$d" "warm-$n" >/dev/null
    sleep 1
    after=$(established_count "$s")
    if [ "$after" = "$before" ]; then quiet=$((quiet + 1)); else quiet=0; fi
    before=$after
  done
  echo "$(now) warm: $n calls, $before channel(s) established at zone A's egress" | tee -a "$d/summary.txt"
}
gw_since=$(now)
restart() { # DIR GATEWAY
  # The replaced pod's access records go with it: kept first, since the last restart.
  gateway_a "$2" "$gw_since" | redact >"$1/gateway-a-$2-before-restart-$(date -u +%H%M%S).jsonl" || true
  echo "$(nowf) restart $2 started" | tee -a "$1/summary.txt"
  a -n ztd-data rollout restart "deploy/$2" >/dev/null
  a -n ztd-data rollout status "deploy/$2" --timeout=300s >/dev/null
  # the old pod gone, so no request is sent to it; the runbook's bound, 120 s
  for _ in $(seq 1 120); do
    [ "$(a -n ztd-data get pods -l "app.kubernetes.io/name=$2" -o name | wc -l)" = 1 ] && break; sleep 1
  done
  gw_since=$(now)
  echo "$(nowf) restart $2 ready ($(a -n ztd-data get pods -l "app.kubernetes.io/name=$2" -o name | wc -l | tr -d ' ') pod(s))" | tee -a "$1/summary.txt"
}
operator=kind-operator
last_rc=0
# byhand DIR NAME ARGS...: by-hand.sh in the worker's environment; the probe's URL as probe_url gives it.
byhand() {
  local d=$1 name=$2 rc=0; shift 2
  last_rc=0
  echo "$(nowf) by-hand $name (TAMPER_PROBE_URL=$probe_url${extra_env[*]:+, ${extra_env[*]}}) started" | redact | tee -a "$d/summary.txt"
  worker scripts/scenario-tamper/by-hand.sh "$@" --operator "$operator" --yes </dev/null >"$d/by-hand-$name.raw" 2>&1 || rc=$?
  redact <"$d/by-hand-$name.raw" >"$d/by-hand-$name.txt"; rm -f "$d/by-hand-$name.raw"
  last_rc=$rc
  echo "$(nowf) by-hand $name exit $rc: $(sed -n 's/^RESULT_JSON=//p' "$d/by-hand-$name.txt" | tail -1 | jq -c '{status, code: (.code // .error.code // null)}' 2>/dev/null)" | tee -a "$d/summary.txt"
}
# The restore's cache window for the runbook's moment C. The kind gateway keeps a resolved list for 10 s
# (by-hand.env waits 12), too short for a rollout of the zone gateway to end inside it; a longer wait only
# delays the restore's probe. 300 s on the zones.
RESTORE_TTL=${RESTORE_TTL:-60}
case "$RESTORE_TTL" in ''|*[!0-9]*) die "RESTORE_TTL is whole seconds" ;; esac
RETRY_TRIES=${RETRY_TRIES:-20} RETRY_SECONDS=${RETRY_SECONDS:-300}
case "$RETRY_TRIES$RETRY_SECONDS" in *[!0-9]*) die "RETRY_TRIES and RETRY_SECONDS are whole numbers" ;; esac
MCD_DURATION=${MCD_DURATION:-1m} MCD_IDLE=${MCD_IDLE:-180} MCD_STEADY=${MCD_STEADY:-180} MCD_INTERVAL=${MCD_INTERVAL:-2}
if [ -z "$MCD_DURATION" ] || ! [[ "$MCD_DURATION" =~ ^([0-9]{1,4}m)?([0-9]{1,4}s)?$ ]]; then die "MCD_DURATION is <n>m, <n>s or <n>m<n>s, as the chart takes it"; fi
case "$MCD_IDLE$MCD_STEADY$MCD_INTERVAL" in *[!0-9]*) die "MCD_IDLE, MCD_STEADY and MCD_INTERVAL are whole seconds" ;; esac
# restore_restarting DIR NAME: the runbook's moment C. by-hand.sh restore runs in the background, in a
# session of its own, with the cache window RESTORE_TTL; once it prints its cache-expiry event as running,
# the zone gateway is restarted from here, as from a second terminal, and nothing else is sent through it
# before the restore's result.
restore_restarting() {
  local d=$1 name=$2 rc=0 pid seen=0 i
  last_rc=0
  echo "$(nowf) by-hand $name (TAMPER_PROBE_URL=$probe_url, TAMPER_TTL_SECONDS=$RESTORE_TTL) started" | tee -a "$d/summary.txt"
  extra_env=("TAMPER_TTL_SECONDS=$RESTORE_TTL")
  ( pin_worker_env; exec setsid scripts/scenario-tamper/by-hand.sh restore --operator "$operator" --yes ) </dev/null >"$d/by-hand-$name.raw" 2>&1 &
  pid=$!
  extra_env=()
  sessions+=("$pid")
  for i in $(seq 1 600); do
    if sed -n 's/^EVENT_JSON=//p' "$d/by-hand-$name.raw" | jq -e -s 'any(.[]; .step == "cache-expiry" and .status == "running")' >/dev/null 2>&1; then seen=1; break; fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.5
  done
  if [ "$seen" = 1 ]; then
    echo "$(nowf) $name: the restore's cache window started (after $i polls); restarting $listed" | tee -a "$d/summary.txt"
    restart "$d" "$listed"
  else
    echo "$(nowf) $name: no cache-expiry event seen; the zone gateway was not restarted" | tee -a "$d/summary.txt"
  fi
  wait "$pid" || rc=$?
  sessions=()
  redact <"$d/by-hand-$name.raw" >"$d/by-hand-$name.txt"; rm -f "$d/by-hand-$name.raw"
  last_rc=$rc
  echo "$(nowf) by-hand $name exit $rc: $(sed -n 's/^RESULT_JSON=//p' "$d/by-hand-$name.txt" | tail -1 | jq -c '{status, code: (.code // .error.code // null)}' 2>/dev/null); probe event at $(sed -n 's/^EVENT_JSON=//p' "$d/by-hand-$name.txt" | jq -r 'select(.step == "probe") | .ts' 2>/dev/null | tail -1)" | tee -a "$d/summary.txt"
}
# calls DIR LABEL N: N A -> B calls of ztd-caller through the listed gateway, a second apart, and the
# attested egress's decisions since the first.
calls() {
  local d=$1 label=$2 n=$3 i s
  s=$(now); sleep 1
  for i in $(seq 1 "$n"); do echo "$label-$i: $(call "$d" "$label-$i")" | tee -a "$d/summary.txt"; sleep 1; done
  sleep 3
  echo "$(now) $label: egress decisions since the first call: $(egress_a "$s" | jq -c -s '[.[] | select(.decision != null) | .decision + ":" + (.code // .reason)]')" | tee -a "$d/summary.txt"
}
# probe DIR NAME GATEWAY: probe-kubectl.sh as the hook runs it, in the worker's environment, its request
# through GATEWAY.
probe() {
  local d=$1 name=$2 gw=$3 rc=0 out
  echo "$(nowf) probe $name through $gw" >>"$d/summary.txt"
  extra_env=("TAMPER_PROBE_URL=$(gw_url "$gw")")
  out=$(worker bash scripts/scenario-tamper/probe-kubectl.sh 2>"$d/probe-$name.err") || rc=$?
  extra_env=()
  printf '%s\n' "$out" | redact >"$d/probe-$name.txt"
  echo "$(nowf) probe $name exit $rc: ${out:-<no record>}" | cut -c1-400 | redact | tee -a "$d/summary.txt"
}
zone_b_counts() { # SINCE: what zone B recorded since SINCE
  echo "ingress-b decisions $(ingress_b "$1" | jq -s '[.[] | select(.decision != null)] | length'), entry-b requests $(entry_b envoy "$1" | jq -s 'length'), allow-list-b decisions $(entry_b admit-peers "$1" | jq -s '[.[] | select(.payload.state != null)] | length'), participant lines $(participant_b "$1")"
}
started() { # FILE WHAT: the step's first line
  echo "$2 started $(now), commit $(git rev-parse HEAD), dirty: $(git status --porcelain | wc -l | tr -d ' ') path(s)" | tee "$1"
}

if [ "$cmd" = setup ]; then
  st=$run/setup; mkdir -p "$st"
  # Zone A's reader quiet: no A -> B channel every 30 s from its tunnel reads (each step sets it again).
  a -n ztd-data scale deploy/ztd-edge --replicas=0 >/dev/null
  a -n ztd-data wait --for=delete pod -l app.kubernetes.io/name=ztd-edge --timeout=120s >/dev/null 2>&1 || true
  a -n ztd-data get configmap ztd-atls-gateway-egress -o jsonpath='{.data.gateway\.json}' | jq -c '{role, target: "<peer>", train}' >"$st/egress-config.json"
  a -n ztd-data get authorizationpolicies,ciliumnetworkpolicies -o json \
    | jq -c '.items[] | select(.metadata.name | test("atls-gateway-egress|atls-gateway.*callers")) | {kind, name: .metadata.name, spec}' | redact >"$st/egress-callers.jsonl" || true
  for gw in $listed $unlisted; do
    a -n ztd-data get configmap "$gw" -o jsonpath='{.data.envoy\.yaml}' | redact >"$st/$gw-envoy.yaml"
  done
  # The negative control: ztd-caller directly at the attested egress, which does not admit it.
  s=$(now); sleep 1
  out=$(a -n ztd-data exec deploy/ztd-caller -c caller -- curl -s -m 15 -o /dev/null -w '%{http_code}' "http://ztd-atls-gateway-egress:8080/echo?msg=direct" 2>&1) || true
  sleep 3
  echo "$(now) ztd-caller directly at ztd-atls-gateway-egress:8080: status ${out:-none}; egress records since: $(egress_a "$s" | jq -s length)" | tee -a "$st/summary.txt"
  echo "setup done $(now)" | tee -a "$run/setup.txt"
  exit 0
fi

fetch_token
exit_checks=1
if [ "$cmd" = preflight ]; then
  rc=0
  worker scripts/scenario-tamper/by-hand.sh preflight </dev/null >"$run/preflight.raw" 2>&1 || rc=$?
  redact <"$run/preflight.raw" | tee "$run/preflight.txt"; rm -f "$run/preflight.raw"
  echo "preflight: the kubeconfigs, by-hand.env and the writer's URLs hold; by-hand.sh preflight exit $rc"
  exit 0
fi

steps=$run/steps; mkdir -p "$steps"
if [ "$cmd" = steps ]; then
  started "$steps/started.txt" steps
  edge_quiet
  # Each comparison: the same moment without the restart (cycle 1) and with it (cycle 2). The probe is the
  # runbook's: from ztd-caller through the listed zone gateway.
  # ---- cycle 1: no restart where the runbook restarts -----------------------------------------------------
  d=$steps/1-no-restart; mkdir -p "$d"; s=$(now)
  disk_guard "cycle 1"
  restart "$d" "$listed"
  warm "$d"
  # A0: the tamper, its baseline probe through the warm gateway (expected: no new channel, so 409
  # TAMPER-BASELINE-NOT-REPORTED and nothing changed; measured, not assumed).
  byhand "$d" A0-tamper-warm tamper --measurement "$TAMPER_MEASUREMENT"
  if [ "$last_rc" -ne 0 ]; then
    # A1: the runbook's moment A, so that the rest of the cycle has a tamper in place.
    restart "$d" "$listed"
    byhand "$d" A1-tamper-after-restart tamper --measurement "$TAMPER_MEASUREMENT"
    [ "$last_rc" -eq 0 ] || die "cycle 1, A1: the tamper did not take place after a restart; the steps after it need it"
  fi
  # B0: the journey's calls after the tamper's result, through the warm gateway, no restart.
  calls "$d" B0-journey-warm 10
  for n in 1 2 3; do probe "$d" "B0-tampered-warm-$n" "$listed"; done
  # C0: the restore, no restart: its probe rides what the pool holds.
  byhand "$d" C0-restore-warm restore
  if [ "$last_rc" -ne 0 ]; then
    # Back to untampered for cycle 2: a restart, then the restore again.
    restart "$d" "$listed"
    byhand "$d" C0-restore-again-after-restart restore
    [ "$last_rc" -eq 0 ] || die "cycle 1: the restore did not succeed after a restart; cycle 2 needs the baseline"
  fi
  calls "$d" C0-after-restore 3
  collect "$d" "$s"
  # ---- cycle 2: the runbook as written --------------------------------------------------------------------
  d=$steps/2-runbook; mkdir -p "$d"; s=$(now)
  disk_guard "cycle 2"
  warm "$d"
  # A1: restart immediately before the tamper; nothing else through the gateway until its result.
  restart "$d" "$listed"
  byhand "$d" A1-tamper-after-restart tamper --measurement "$TAMPER_MEASUREMENT"
  [ "$last_rc" -eq 0 ] || die "cycle 2, A1: the tamper did not take place after a restart"
  # B1: restart after the tamper's result, then the journey's calls.
  restart "$d" "$listed"
  calls "$d" B1-journey-after-restart 10
  probe "$d" B1-tampered-after-restart "$listed"
  # C1: the restore, the zone gateway restarted once its cache window starts.
  restore_restarting "$d" C1-restore-restarted
  if [ "$last_rc" -ne 0 ]; then
    restart "$d" "$listed"
    byhand "$d" C1-restore-again-after-restart restore
    [ "$last_rc" -eq 0 ] || die "cycle 2: the restore did not succeed; the steps after it need the baseline"
  fi
  calls "$d" C1-after-restore 3
  collect "$d" "$s"
  # ---- cycle 3: C's control with B restarted ----------------------------------------------------------------
  # After B1 every channel is refused, so the pool holds none at the restore: C1 alone cannot show what its
  # own restart adds. Here A1 and B1 as in cycle 2, then the restore without a restart.
  d=$steps/3-c-control; mkdir -p "$d"; s=$(now)
  disk_guard "cycle 3"
  warm "$d"
  restart "$d" "$listed"
  byhand "$d" A1-tamper-after-restart tamper --measurement "$TAMPER_MEASUREMENT"
  [ "$last_rc" -eq 0 ] || die "cycle 3, A1: the tamper did not take place after a restart"
  restart "$d" "$listed"
  calls "$d" B1-journey-after-restart 10
  byhand "$d" C0-restore-after-B1 restore
  if [ "$last_rc" -ne 0 ]; then
    restart "$d" "$listed"
    byhand "$d" C0-restore-again-after-restart restore
    [ "$last_rc" -eq 0 ] || die "cycle 3: the restore did not succeed; the steps after it need the baseline"
  fi
  collect "$d" "$s"
  # ---- 4b. what one probe through the gateway leaves on zone B ------------------------------------------
  d=$steps/4b-zone-b; mkdir -p "$d"
  disk_guard "step 4b"
  for n in 1 2 3; do
    s=$(now); sleep 1
    probe "$d" "zone-b-$n" "$listed"
    sleep 12
    echo "$(now) probe zone-b-$n through the gateway left on zone B: $(zone_b_counts "$s")" | tee -a "$d/summary.txt"
  done
  s=$(now); sleep 1; sleep 20
  echo "$(now) control, 20 s without a probe: $(zone_b_counts "$s")" | tee -a "$d/summary.txt"
  # ---- 4a. the restart's side effects: the tunnel reads and the calls in flight ------------------------
  d=$steps/4a-restart-side-effects; mkdir -p "$d"; s=$(now)
  disk_guard "step 4a"
  a -n ztd-data scale deploy/ztd-edge --replicas=1 >/dev/null
  a -n ztd-data rollout status deploy/ztd-edge --timeout=300s >/dev/null
  # wait for a verified read, then for the next to be due
  last=""
  for _ in $(seq 1 60); do
    last=$(reader_a "$s" | jq -r 'select(.msg == "trust-list refresh") | .ts' | tail -1)
    [ -n "$last" ] && break; sleep 5
  done
  echo "$(now) reader's first read since its start: ${last:-none}" | tee -a "$d/summary.txt"
  # restart the gateway 5 s before a read: one minute after the first read (the reader reads every 30 s
  # with refresh 1m, so a read is due then as well)
  if [ -n "$last" ]; then
    due=$(( $(date -u -d "$last" +%s) + 60 ))
    wait_s=$(( due - 5 - $(date -u +%s) ))
    [ "$wait_s" -gt 0 ] || wait_s=$(( wait_s + 60 ))
  else wait_s=30; fi
  ( end=$(( $(date -u +%s) + wait_s + 90 ))
    while [ "$(date -u +%s)" -lt "$end" ]; do
      t=$(nowf)
      # status and duration (s) of each call; exec-failed when the exec itself failed
      c=$(a -n ztd-data exec deploy/ztd-caller -c caller -- curl -s -m 10 -o /dev/null -w '%{http_code} %{time_total}' "$(gw_url "$listed")?msg=inflight" 2>/dev/null) || c="exec-failed -"
      echo "$t ${c:-000 -}" >>"$d/inflight.txt"
      sleep 0.5
    done ) &
  loop=$!
  subshells+=("$loop")
  sleep "$wait_s"
  restart "$d" "$listed"
  wait "$loop" || true
  subshells=()
  sleep 75   # a read after the restart
  ok=$(awk '$2 == "200"' "$d/inflight.txt" | wc -l | tr -d ' '); bad=$(awk '$2 != "200"' "$d/inflight.txt" | wc -l | tr -d ' ')
  echo "$(now) calls in flight: $ok answered 200, $bad not; first and last not 200: $(awk '$2 != "200"' "$d/inflight.txt" | sed -n '1p;$p' | paste -sd' ' -); longest call: $(awk '$3 != "-" {print $3}' "$d/inflight.txt" | sort -n | tail -1) s" | tee -a "$d/summary.txt"
  reader_a "$s" | jq -c 'select(.msg == "trust-list refresh")' | redact >"$d/reader-refresh.jsonl"
  echo "$(now) reader's reads: $(jq -c -s '[.[] | {ts, outcome}]' "$d/reader-refresh.jsonl")" | tee -a "$d/summary.txt"
  collect "$d" "$s"
  a -n ztd-data logs deploy/ztd-edge -c envoy --since-time="$s" --tail=-1 --timestamps 2>/dev/null | with_ts | redact >"$d/entry-a.jsonl"
  echo "steps done $(now)" | tee -a "$steps/started.txt"
  exit 0
fi

if [ "$cmd" = restore ]; then
  # A run left tampered: the zone gateway restarted, then the restore, its probe through it.
  d=$steps/restore-$(date -u +%Y%m%dT%H%M%SZ); mkdir -p "$d"
  started "$d/summary.txt" restore
  edge_quiet
  restart "$d" "$listed"
  byhand "$d" restore restore
  [ "$last_rc" -eq 0 ] || die "the restore did not succeed; $d holds its output"
  exit 0
fi

if [ "$cmd" = retry ]; then
  # ---- 5. the probe retried with a cap, no restart -----------------------------------------------------------
  d=$steps/5-retry; mkdir -p "$d"; s=$(now)
  started "$d/summary.txt" "step 5 (RETRY_TRIES=$RETRY_TRIES, RETRY_SECONDS=$RETRY_SECONDS)"
  disk_guard "step 5"
  edge_quiet
  printf -v retry_cmd 'bash %q retry-probe' "$self"
  retry_env() { extra_env=("TAMPER_PROBE_CMD=$retry_cmd" "RETRY_TRIES=$RETRY_TRIES" "RETRY_SECONDS=$RETRY_SECONDS" "RETRY_LOG=$d/retry-$1.jsonl"); }
  retry_said() { # MOMENT: the tries of one moment, one line
    echo "$(now) $1: $(jq -c -s '{tries: ([.[] | select(.try != null)] | length), seconds: ([.[] | .elapsedSeconds] | max), decision: ([.[] | select(.decision != null) | .decision] | last), capReached: any(.[]; .cap == true)}' "$d/retry-$1.jsonl" 2>/dev/null)" | tee -a "$d/summary.txt"
  }
  restart "$d" "$listed"
  warm "$d"
  # R1: the tamper, its baseline probe retried through the warm pool.
  retry_env R1-baseline
  byhand "$d" R1-tamper-retried tamper --measurement "$TAMPER_MEASUREMENT"
  extra_env=()
  retry_said R1-baseline
  if [ "$last_rc" -ne 0 ]; then
    restart "$d" "$listed"
    byhand "$d" R1-tamper-after-restart tamper --measurement "$TAMPER_MEASUREMENT"
    [ "$last_rc" -eq 0 ] || die "step 5, R1: the tamper did not take place after a restart"
  fi
  # R2: after the tamper's result, the pool as the tamper left it: the retried probe alone, then the
  # journey's calls.
  t=$(nowf); rc=0
  retry_env R2-tampered
  out=$(worker bash "$self" retry-probe 2>"$d/retry-R2-tampered.err") || rc=$?
  extra_env=()
  echo "$t R2 retried probe exit $rc: ${out:-<no record>}" | cut -c1-400 | redact | tee -a "$d/summary.txt"
  retry_said R2-tampered
  calls "$d" R2-journey 5
  # R3: the restore, its probe retried.
  retry_env R3-restore
  byhand "$d" R3-restore-retried restore
  extra_env=()
  retry_said R3-restore
  if [ "$last_rc" -ne 0 ]; then
    restart "$d" "$listed"
    byhand "$d" R3-restore-again-after-restart restore
    [ "$last_rc" -eq 0 ] || die "step 5: the restore did not succeed after a restart"
  fi
  calls "$d" R3-after-restore 3
  collect "$d" "$s"
  echo "step 5 done $(now)" | tee -a "$d/summary.txt"
  exit 0
fi

if [ "$cmd" = mcd ]; then
  # ---- 4c. a short egress.peer.maxConnectionDuration, no restart ------------------------------------------
  d=$steps/4c-max-connection-duration; mkdir -p "$d"; s=$(now)
  started "$d/summary.txt" "step 4c (MCD_DURATION=$MCD_DURATION)"
  disk_guard "step 4c"
  edge_quiet
  mcd_rendered() { a -n ztd-data get configmap "$listed" -o jsonpath='{.data.envoy\.yaml}' | grep -o 'max_connection_duration: [^}]*' | sort -u | paste -sd' ' -; }
  # The values the release runs with, given back at the end.
  helm --kubeconfig "$ka" -n ztd-data get values "$listed" -o yaml >"$d/values-before.yaml"
  before=$(mcd_rendered)
  echo "$(now) before: egress.peer.maxConnectionDuration $(helm --kubeconfig "$ka" -n ztd-data get values "$listed" -o json | jq -c '.egress.peer.maxConnectionDuration // null'); rendered: ${before:-none}" | tee -a "$d/summary.txt"
  mcd_back() {
    helm --kubeconfig "$ka" upgrade "$listed" deployment/helm/connector-gateway -n ztd-data -f "$d/values-before.yaml" --wait --timeout 5m >>"$d/helm-upgrade.txt" 2>&1 \
      || { echo "$(now) the release's values were NOT given back" | tee -a "$d/summary.txt"; return 1; }
    restart "$d" "$listed"
    echo "$(now) given back: rendered $(mcd_rendered); the same as before: $([ "$(mcd_rendered)" = "$before" ] && echo yes || echo NO)" | tee -a "$d/summary.txt"
  }
  # From here every way out gives the release its values back (on_exit), the normal one included.
  mcd_pending=1
  helm --kubeconfig "$ka" upgrade "$listed" deployment/helm/connector-gateway -n ztd-data -f "$d/values-before.yaml" \
    --set egress.peer.maxConnectionDuration="$MCD_DURATION" --wait --timeout 5m >"$d/helm-upgrade.txt" 2>&1 \
    || die "4c: the upgrade with egress.peer.maxConnectionDuration=$MCD_DURATION failed"
  echo "$(now) upgraded: rendered $(mcd_rendered)" | tee -a "$d/summary.txt"
  restart "$d" "$listed"; restart "$d" "$unlisted"
  mcd_s=0
  if [[ "$MCD_DURATION" =~ ([0-9]+)m ]]; then mcd_s=$(( 10#${BASH_REMATCH[1]} * 60 )); fi
  if [[ "$MCD_DURATION" =~ ([0-9]+)s ]]; then mcd_s=$(( mcd_s + 10#${BASH_REMATCH[1]} )); fi
  # The handshake rate at the egress: idle, then under a steady call rate.
  warm "$d"
  t0=$(now); sleep "$MCD_IDLE"
  echo "$(now) idle ${MCD_IDLE} s: $(established_count "$t0") channel(s) established at zone A's egress" | tee -a "$d/summary.txt"
  t0=$(now); end=$(( $(date -u +%s) + MCD_STEADY )); n=0
  while [ "$(date -u +%s)" -lt "$end" ]; do n=$((n + 1)); call "$d" "steady-$n" >/dev/null; sleep "$MCD_INTERVAL"; done
  echo "$(now) steady, one call every $MCD_INTERVAL s for $MCD_STEADY s ($n calls): $(established_count "$t0") channel(s) established" | tee -a "$d/summary.txt"
  # The tamper, its probes through the unlisted zone gateway (restarted first): the listed pool untouched.
  restart "$d" "$unlisted"
  probe_url=$(gw_url "$unlisted")
  byhand "$d" 4c-tamper-probe-through-unlisted tamper --measurement "$TAMPER_MEASUREMENT"
  [ "$last_rc" -eq 0 ] || die "4c: the tamper did not take place"
  result=$(date -u +%s)
  # From the tamper's result: a call every MCD_INTERVAL s until one is refused, at most the duration + 120 s.
  first=""; n=0
  while [ "$(( $(date -u +%s) - result ))" -le "$(( mcd_s + 120 ))" ]; do
    n=$((n + 1)); code=$(call "$d" "after-tamper-$n")
    if [ "$code" != 200 ]; then first=$(( $(date -u +%s) - result )); break; fi
    sleep "$MCD_INTERVAL"
  done
  echo "$(now) first call through $listed not answered 200 after the tamper's result: ${first:+$first s (call $n)}${first:-none within $(( mcd_s + 120 )) s ($n calls)}" | tee -a "$d/summary.txt"
  collect "$d" "$s"
  restart "$d" "$unlisted"
  byhand "$d" 4c-restore-probe-through-unlisted restore
  if [ "$last_rc" -ne 0 ]; then
    restart "$d" "$unlisted"
    byhand "$d" 4c-restore-again-after-restart restore
  fi
  probe_url=$(gw_url "$listed")
  mcd_pending=0
  mcd_back || die "4c: the release's values were not given back; $d/values-before.yaml holds them"
  echo "4c done $(now)" | tee -a "$d/summary.txt"
  exit 0
fi
