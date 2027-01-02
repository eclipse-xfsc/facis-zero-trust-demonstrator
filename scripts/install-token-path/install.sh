#!/usr/bin/env bash
# The token path's slice on a participant zone that is already laid out: PostgreSQL, the connector,
# the client registrations, the token store, the protected resource and the Participant, behind the
# guard the zone already runs. It is the install that scripts/verify-token-path-zone/verify.sh
# proves on kind, in the same order, from one values file per release.
#
#   EXPECTED_CLUSTER_UID=<uid> scripts/install-token-path/install.sh <command> --values DIR [--out DIR] [options]
#
#   preflight [--resume]            read-only: is the zone ready for the install; a table, exit 0 only
#                                   when every line is ready
#   install [--resume] [--dry-run]  preflight, then: ztd-postgres, ztd-connector, the registrations,
#                                   ztd-token-store, ztd-resource, the guard (waited for; restarted
#                                   once, only when its Deployment was read and reports unavailable
#                                   replicas after the wait; never reinstalled), ztd-participant.
#                                   --dry-run prints, in order, every object it would create and
#                                   every Helm command it would run, and writes nothing
#   prove                           the checks that decide row ZT-73 (authorized upstreaming) on the
#                                   installed slice, with the readiness of the three services
#   uninstall --yes [--dry-run]     the slice's releases in reverse order and the objects the install
#                                   created; the PostgreSQL claim, ztd-openbao and ztd-guard are left
#   revocation-route [--rollback] [--dry-run] [--overlay DIR]
#                                   after the revocation scenario's provisioning: the store's route of
#                                   slice.json's revocation_route, presenting the seeded credential
#                                   through the verification service, with the runner as its retire,
#                                   acquire and reset caller; --rollback undoes it (section below)
#
# --values DIR holds ztd-postgres.yaml, ztd-connector.yaml, ztd-token-store.yaml, ztd-resource.yaml,
# ztd-participant.yaml (the values of the five releases; charts: deployment/helm/ztd-postgres,
# connector, token-store, application-service twice) and slice.json: what no values file holds, the
# roles and scopes of the verification scope map, the store's routes with the client each acquires
# as, and the Participant's client. Zone A's are deployment/helm/values/token-path/zone-a; kind's are
# written by scripts/verify-token-path-zone/verify.sh with TOKEN_PATH_STOP_AFTER_ZONE=1.
# slice.json may name a second Participant, second_participant: {release, client_name, scope}, with
# its values file <release>.yaml in DIR (application-service chart; name and serviceAccount.name are
# the release; the same connector, guard, audience and outcome signer as ztd-participant; its own
# client Secret). The install registers its client (Secret of its secretMounts, ConfigMap
# <release>-client with its client id) and installs it after ztd-participant; preflight wants the
# guard to admit it (guard.values.additionalParticipantServiceAccounts); prove adds the cases S1-S5
# (and S6, S7 with caller_binding); uninstall removes it first. A release of that name is taken for this install's only when it is of
# the application-service chart, carries that name, mounts its client Secret and that Secret is this
# script's: otherwise preflight is NOT READY and uninstall stops with nothing removed.
# scripts/verify-second-participant/verify.sh rehearses it on kind.
# Without the block, none of this runs.
# slice.json's caller_binding (true or false, default false) registers each Participant's client
# with spiffe_id, the SPIFFE ID the guard admits it by (spiffe://<trust domain>/ns/<namespace>/sa/
# <account>): its tokens carry it and the guard refuses them from any other caller. It needs a
# connector that admits the member: an older one refuses the registration (dcr.members), and the
# install stops there. A client keeps the binding it was registered with: on a slice installed
# without it, binding the clients takes new registrations (uninstall, then install). With a second
# Participant, prove adds S6 and S7: a pod under the second Participant's account (the Pod
# second-probe) obtains a token of the first Participant's client with that client's Secret and
# fixture key, which prove reads from the Secret this script made into its private directory and
# writes nowhere under --out, and presents it to the guard: refused TOK-JKT-MISMATCH with another
# key's proof (S6), TOK-CALLER-MISMATCH with its own (S7).
# --out DIR (default .dev/install-token-path) takes the records: never a secret. Nothing in it is
# removed. The logs carry the run's start time in their names (<command>-<time>.log,
# install-<release>-<time>.log), so a later run never erases an earlier one's; the records of
# `prove` (cases.md, verdict.txt, environment.json and the answers) and values/ are replaced.
#
#   EXPECTED_CLUSTER_UID   required: the UID of the cluster's kube-system namespace. Every command
#                          prints the UID it finds and stops unless it is this one; the check runs
#                          again before every write.
#   KUBE_CONTEXT           the context (default: the current one when the script starts). The script
#                          works on a private copy of that one context, taken at the start, and names
#                          it in every kubectl and helm call: a context switched meanwhile changes
#                          nothing.
#   STEP_TIMEOUT           per release (default 6m);  GUARD_WAIT  for the guard (default 180s)
#
# What `install` creates in ztd-data, each labelled ztd.facis.io/created-by=install-token-path, and
# only when it is not there: the Secrets ztd-postgres-init, ztd-issuer-db, ztd-requester-db (the
# database's passwords, generated here: the database keeps its first ones, so they are never
# generated twice), ztd-connector-credentials, ztd-token-path-fixture (the fixture verifier's key,
# kept for the steps after the connector), ztd-token-store-credentials, ztd-participant-client; the
# ConfigMaps ztd-connector-verification, ztd-token-store-acquisition and ztd-token-path-clients (the
# Participant's client id, which is no secret: `prove` compares it with the client the resource
# saw). The names are the values files'. With --resume, after a failure: a deployed release is
# skipped, an object that exists is kept, a registration is made only when the Secret that holds
# its result is missing, and what a later step needs of an earlier one (the registrar's secret, the
# fixture key) is read back from the Secrets this script labelled, into its private directory. The
# one thing --resume rewrites is a release an earlier run left in status failed: `helm upgrade
# --install` of that release, which touches that release's own objects only.
#
# What a run creates for itself and removes when it ends, each labelled as above and with
# ztd.facis.io/run=<the run's random id>: the ConfigMap install-token-path-lock (install, prove and
# uninstall; it holds the run's id, its command and its start time, no secret; preflight and
# --dry-run take none), the ServiceAccount and the Pod operator (the registrations, and `prove`)
# and the Pods participant-probe and, with caller_binding and a second Participant, second-probe (`prove`). A run deletes these only by name AND by its own run
# label, in its trap too: never by name alone, never another run's. When it finds one of them
# already there it stops and creates nothing over it: one without the script's label is not the
# script's; one with the script's label and another run's id is of a run that is active or that
# died, and the run prints the kubectl command that removes it by that run's label, to be run by
# hand and only when no other run is active. One that is already being deleted is waited for.
#
# `install` never deletes, overwrites, patches or restarts an object it did not create, with one
# exception: the single restart of deployment/ztd-guard described above. A read that fails is never
# taken for "absent", "ready" or "none": it stops the run, makes a preflight line NOT READY or
# fails the case of `prove`, each time with "could not read" and what.
#
# Not here: OpenBao. The two roles and signing keys are written by the OpenBao bootstrap from the
# zone file's openbaoKubernetesAuth; preflight only reads whether they are applied, and names
# docs/secrets.md (Teardown, "The store alone") when they are not.
#
# Every secret is generated in the run, in a directory of mode 700 that is removed when the run
# ends; it reaches the cluster from files and curl from its standard input, never on a command
# line, in --out or on the terminal. Two Secrets the script did not create are looked at, for their
# key names only: protected-resource-cloud-api (the resource's token, the zone owner's) and
# ztd-mgmt/ztd-openbao-bootstrap. Their values are never printed or stored; reading their key names
# fetches the objects. Needs kubectl, helm, jq 1.6 or later, openssl, python3 with PyYAML.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
ns=ztd-data
mgmt=ztd-mgmt
created_by=install-token-path
STEP_TIMEOUT=${STEP_TIMEOUT:-6m}
GUARD_WAIT=${GUARD_WAIT:-180s}
releases=(ztd-postgres ztd-connector ztd-token-store ztd-resource ztd-participant)

usage() { sed -n '7,25p' "$root/scripts/install-token-path/install.sh" | sed 's/^# \{0,1\}//' >&2; exit 2; }
command=${1:-}; [ $# -gt 0 ] && shift
values_dir=""; overlay_dir=""; out=.dev/install-token-path; dry_run=false; resume=false; yes=false; rollback=false
while [ $# -gt 0 ]; do
  case "$1" in
    --values) [ $# -ge 2 ] || usage; values_dir=$2; shift 2 ;;
    --out) [ $# -ge 2 ] || usage; out=$2; shift 2 ;;
    --dry-run) dry_run=true; shift ;;
    --resume) resume=true; shift ;;
    --yes) yes=true; shift ;;
    --overlay) [ $# -ge 2 ] || usage; overlay_dir=$2; shift 2 ;;
    --rollback) rollback=true; shift ;;
    *) usage ;;
  esac
done
case "$command" in preflight | install | prove | uninstall | revocation-route) ;; *) usage ;; esac
if [ "$dry_run" = true ] && [ "$command" != install ] && [ "$command" != uninstall ] && [ "$command" != revocation-route ]; then echo "install-token-path: --dry-run is for install, uninstall and revocation-route" >&2; exit 2; fi
if [ "$rollback" = true ] && [ "$command" != revocation-route ]; then echo "install-token-path: --rollback is for revocation-route" >&2; exit 2; fi
[ -d "$values_dir" ] || { echo "install-token-path: --values DIR is required and must be a directory" >&2; exit 2; }
for tool in kubectl helm jq openssl python3; do
  command -v "$tool" >/dev/null || { echo "install-token-path: missing $tool" >&2; exit 2; }
done
# What the script uses of them, asked of each: PyYAML, and jq's --rawfile (jq 1.6 or later).
python3 -c 'import yaml' >/dev/null 2>&1 || { echo "install-token-path: python3 ($(command -v python3)) has no PyYAML: install it (python3 -m pip install pyyaml) or put a python3 that has it first in PATH" >&2; exit 2; }
jq -n --rawfile probe /dev/null '$probe' >/dev/null 2>&1 || { echo "install-token-path: jq 1.6 or later is needed (--rawfile); this one is $(jq --version 2>&1)" >&2; exit 2; }
umask 077
mkdir -p "$out"; out="$(cd "$out" && pwd)"
values_dir="$(cd "$values_dir" && pwd)"
if [ "$command" = revocation-route ] && [ "$rollback" = false ]; then
  overlay_dir=${overlay_dir:-$values_dir/revocation-route}
  [ -d "$overlay_dir" ] || { echo "install-token-path: --overlay $overlay_dir is not a directory" >&2; exit 2; }
  overlay_dir="$(cd "$overlay_dir" && pwd)"
fi

# The run's start: in the names of its logs, so that no run erases another's, and in its lock.
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
stamp=$(date -u +%Y%m%dT%H%M%SZ)
log="$out/$command-$stamp.log"
die() { printf 'install-token-path: %s\n' "$*" >&2; exit 1; }
say() { printf '%s\n' "$*" | tee -a "$log"; }
: >> "$log"

# ---------------------------------------------------------------- the cluster, pinned
work="$(mktemp -d)"
secret="$work/secret"   # everything that is or carries a secret
mkdir -p "$secret"
# The run's own id: the label of what it creates for itself (its lock, its pods, the account),
# and the only label it ever deletes those by.
run_id=$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')
by_label=ztd.facis.io/created-by
run_label=ztd.facis.io/run
lock=install-token-path-lock
operator_made=false; account_made=false; probe_made=false; second_probe_made=false; lock_made=false; proving=false
# drop KIND NAME WAIT: delete one of this run's own objects: by its name AND this run's label, so
# that an object of that name which is another run's, or nobody's, is never removed.
drop() { k -n "$ns" delete "$1" -l "$run_label=$run_id" --field-selector "metadata.name=$2" --ignore-not-found "--wait=$3"; }
finish() {
  rc=$?
  # What this run made for itself: each by name and by this run's label, never anything else. A
  # delete that fails here is said, with the command that does it by hand.
  local left="" kind name made pair
  # prove that did not reach its end: its verdict says so, and names the last section it began.
  if [ "${proving:-false}" = true ]; then
    { echo "token path on $ctx: FAIL (stopped before its end, during: $(grep '^== ' "$out/cases.md" 2>/dev/null | tail -1 | sed 's/^== //'); exit $rc) at $(date -u +%FT%TZ)"
      grep -E '^(PASS|FAIL) ' "$out/cases.md" 2>/dev/null; } > "$out/verdict.txt" || true
  fi
  # Each delete keeps its own error: a later one that succeeds does not hide an earlier failure.
  for pair in "pod second-probe $second_probe_made" "pod participant-probe $probe_made" "pod operator $operator_made" "serviceaccount operator $account_made" "configmap $lock $lock_made"; do
    read -r kind name made <<<"$pair"
    [ "$made" = true ] || continue
    if ! drop "$kind" "$name" false >/dev/null 2>"$work/drop-$kind-$name.err"; then
      left="$left
  $kind $name: $(tail -1 "$work/drop-$kind-$name.err" 2>/dev/null | cut -c1-200)"
    fi
  done
  if [ -n "$left" ]; then
    printf 'install-token-path: this run could not remove what it made:%s\n  remove it with: %s\n' "$left" "$(removal "$run_id")" >&2
  fi
  rm -rf "$work"
  exit "$rc"
}
trap finish EXIT
# A signal ends the run through the same trap, with the signal's exit status (128 + its number).
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
ctx=${KUBE_CONTEXT:-$(kubectl config current-context)}
# A private copy of that one context: what the kubeconfig or its current context become meanwhile
# does not reach this run.
kubectl config view --raw --minify --flatten --context "$ctx" > "$work/kubeconfig" || die "context $ctx is not in the kubeconfig"
export KUBECONFIG="$work/kubeconfig"
k() { kubectl --context "$ctx" "$@"; }
h() { helm --kube-context "$ctx" "$@"; }
# removal RUN: the command that removes what the run RUN made for itself, by that run's label.
removal() { printf 'kubectl --context %s -n %s delete pod,serviceaccount,configmap -l %s=%s,%s=%s' "$ctx" "$ns" "$by_label" "$created_by" "$run_label" "$1"; }

# ---------------------------------------------------------------- reading, never guessing
# A read that fails is never an answer. Three forms, all run in this shell (not in a command
# substitution, where a stop would only end the substitution):
#   ask WHAT COMMAND...        the output in $answer; a failed read stops the run
#   try WHAT COMMAND...        the output in $answer; false when the read failed, with the reason
#                              in $unread ("could not read WHAT: ..."), for a line of preflight
#                              or a case of prove to report
#   fetch FILE WHAT COMMAND... as try, with the output in FILE
try() {
  local what=$1
  shift
  unread=""
  if answer=$("$@" 2>"$work/read.err"); then return 0; fi
  answer=""
  unread="could not read $what: $(tail -1 "$work/read.err" | cut -c1-240)"
  return 1
}
ask() { try "$@" || die "$unread"; }
fetch() {
  local file=$1 what=$2
  shift 2
  unread=""
  if "$@" > "$file" 2>"$work/read.err"; then return 0; fi
  unread="could not read $what: $(tail -1 "$work/read.err" | cut -c1-240)"
  return 1
}

# confirmed WHAT: the cluster is still the expected one, read now. Before every write, and before
# every request this script sends into the cluster. An unreadable UID stops the run as a wrong one does.
confirmed() {
  ask "the UID of namespace kube-system (before: $1)" k get namespace kube-system -o jsonpath='{.metadata.uid}'
  [ "$answer" = "$EXPECTED_CLUSTER_UID" ] || die "the cluster of context $ctx is no longer the expected one (kube-system UID '$answer'): stopped before: $1"
}
if ! try "the UID of namespace kube-system" k get namespace kube-system -o jsonpath='{.metadata.uid}'; then
  say "context $ctx: kube-system UID not readable"
  die "the cluster of context $ctx does not answer: $unread"
fi
found_uid=$answer
say "context $ctx: kube-system UID ${found_uid:-not readable}"
[ -n "$found_uid" ] || die "the cluster of context $ctx answered no UID for kube-system"
[ -n "${EXPECTED_CLUSTER_UID:-}" ] || die "EXPECTED_CLUSTER_UID is not set: compare the UID above with the zone's, then set it"
[ "$found_uid" = "$EXPECTED_CLUSTER_UID" ] || die "this is not the expected cluster (EXPECTED_CLUSTER_UID=$EXPECTED_CLUSTER_UID): nothing was read or written beyond the UID"

# write WHAT -- COMMAND...: the one way this script changes the cluster. With --dry-run it prints
# WHAT and runs nothing; otherwise it confirms the cluster first.
write() {
  local what=$1
  shift 2
  if [ "$dry_run" = true ]; then say "would: $what"; return 0; fi
  confirmed "$what"
  "$@" >/dev/null
}

# take_lock: one run at a time. The lock is a ConfigMap created (never applied) as the run's first
# write, after its read-only checks: a second run's create fails, and it stops. It holds no secret. Removed by the
# trap, by this run's label. Not taken by preflight or with --dry-run, which write nothing.
take_lock() {
  if [ "$dry_run" = true ]; then say "would: create ConfigMap $ns/$lock (the run's lock: its id, its command, its start; removed when the run ends, by its run label); --dry-run takes none"; return 0; fi
  jq -n --arg n "$lock" --arg by "$created_by" --arg run "$run_id" --arg command "$command" --arg started "$started" --arg bl "$by_label" --arg rl "$run_label" \
    '{apiVersion: "v1", kind: "ConfigMap", metadata: {name: $n, labels: {($bl): $by, ($rl): $run}}, data: {run: $run, command: $command, started: $started}}' > "$work/lock.json"
  confirmed "create ConfigMap $ns/$lock"
  # Set before the create: if the create reaches the server and its answer is lost, the trap still
  # removes the lock, by this run's label (which no other run's lock carries).
  lock_made=true
  if k -n "$ns" create -f "$work/lock.json" >/dev/null 2>"$work/lock.err"; then return 0; fi
  # Not taken: say who holds it, when it can be read.
  if try "ConfigMap $ns/$lock" k -n "$ns" get configmap "$lock" --ignore-not-found -o jsonpath="{.metadata.labels.ztd\.facis\.io/created-by}|{.data.run}|{.data.command}|{.data.started}" && [ -n "$answer" ]; then
    local holder_by=${answer%%|*} rest=${answer#*|}
    local holder_run=${rest%%|*}
    # This run's own lock, made by a create whose answer was lost: taken.
    if [ "$holder_by" = "$created_by" ] && [ "$holder_run" = "$run_id" ]; then return 0; fi
    lock_made=false
    [ "$holder_by" = "$created_by" ] || die "a ConfigMap $ns/$lock exists that this script did not create: it is not removed; nothing was written"
    die "another run holds the lock $ns/$lock: run ${holder_run:-unnamed}, command '$(printf '%s' "$rest" | cut -d'|' -f2)', started $(printf '%s' "$rest" | cut -d'|' -f3). Nothing was written. If that run is no longer active (it died without its trap), remove what it left, lock included, and only then: $(removal "${holder_run:-<its run id>}")"
  fi
  die "could not take the lock $ns/$lock: $(tail -1 "$work/lock.err" | cut -c1-240)${unread:+; $unread}"
}

# ---------------------------------------------------------------- what the values say
# The facts this script needs, read from the values files and slice.json, and checked against each
# other: one JSON document, no secret in it.
python3 - "$values_dir" "$root" "$work/facts.json" <<'PY' || exit 1
import json, os, sys
import yaml

vdir, root, out = sys.argv[1:4]

def stop(msg):
    sys.exit(f"install-token-path: {msg}")

def load(name):
    path = os.path.join(vdir, name + ".yaml")
    if not os.path.isfile(path):
        stop(f"{path} is missing")
    return yaml.safe_load(open(path)) or {}

def get(doc, path, default=None):
    for part in path.split("."):
        if not isinstance(doc, dict) or part not in doc:
            return default
        doc = doc[part]
    return doc

def need(doc, path, where):
    value = get(doc, path)
    if value in (None, "", [], {}):
        stop(f"{where}: {path} is not set")
    return value

pg, co, ts, re_, pa = (load(n) for n in ("ztd-postgres", "ztd-connector", "ztd-token-store", "ztd-resource", "ztd-participant"))
slice_path = os.path.join(vdir, "slice.json")
if not os.path.isfile(slice_path):
    stop(f"{slice_path} is missing")
sl = json.load(open(slice_path))
for key in ("peer_zone", "store", "scope_map", "routes", "participant"):
    if not sl.get(key):
        stop(f"slice.json: {key} is not set")

domains = {n: d.get("trustDomain") for n, d in (("ztd-postgres", pg), ("ztd-connector", co), ("ztd-token-store", ts), ("ztd-participant", pa))}
if len(set(domains.values())) != 1 or not co.get("trustDomain"):
    stop(f"the values files do not name one trust domain: {domains}")

penv, renv = pa.get("env") or {}, re_.get("env") or {}
cred_file = need(pa, "env.PARTICIPANT_CREDENTIALS_FILE", "ztd-participant")
key_file = need(pa, "env.PARTICIPANT_OUTCOME_KEY_FILE", "ztd-participant")
client_dir = os.path.dirname(cred_file)
if os.path.dirname(key_file) != client_dir:
    stop("ztd-participant: the credentials file and the outcome key file are not in one directory")
mounts = [m for m in pa.get("secretMounts") or [] if m.get("mountPath", "").rstrip("/") == client_dir]
if len(mounts) != 1:
    stop(f"ztd-participant: no single secretMounts entry at {client_dir}")

names = {
    "pg_init": need(pg, "init.existingSecret", "ztd-postgres"),
    "issuer_db": need(co, "database.existingSecret", "ztd-connector"),
    "requester_db": need(ts, "database.existingSecret", "ztd-token-store"),
    "connector_credentials": need(co, "credentials.existingSecret", "ztd-connector"),
    "verification": need(co, "verifiedPresentation.existingConfigMap", "ztd-connector"),
    "fixture": "ztd-token-path-fixture",
    "acquisition": need(ts, "runtime.existingConfigMap", "ztd-token-store"),
    "store_credentials": need(ts, "runtime.credentialsSecret", "ztd-token-store"),
    "participant_client": mounts[0]["secretName"],
}
created = set(names.values())

# Secrets a values file names that the install does not create: they must be there already, with
# the keys the release reads (the files its environment names under the mount, or the secretEnv key).
external = []
for release, doc in (("ztd-resource", re_), ("ztd-participant", pa)):
    env = doc.get("env") or {}
    for m in doc.get("secretMounts") or []:
        if m["secretName"] in created:
            continue
        base = m["mountPath"].rstrip("/")
        keys = sorted({os.path.basename(v) for v in env.values() if isinstance(v, str) and os.path.dirname(v) == base})
        external.append({"release": release, "secret": m["secretName"], "keys": keys})
    for ref in (doc.get("secretEnv") or {}).values():
        if ref["name"] not in created:
            external.append({"release": release, "secret": ref["name"], "keys": [ref["key"]]})

connector_url = need(pa, "env.PARTICIPANT_CONNECTOR_URL", "ztd-participant").rstrip("/")
register_url = need(co, "oauth.registrationEndpoint", "ztd-connector")
if not register_url.startswith(connector_url + "/"):
    stop("the connector's registration endpoint is not under the Participant's connector URL")
published = need(pa, "env.PARTICIPANT_RESOURCE_URL", "ztd-participant").rstrip("/")
if renv.get("PROTECTED_RESOURCE_PUBLIC_BASE_URL", "").rstrip("/") != published:
    stop("the resource's public base URL is not the guard's address the Participant calls")
inbound = need(pa, "env.PARTICIPANT_AUDIENCE", "ztd-participant")
upstream = need(re_, "env.PROTECTED_RESOURCE_AUDIENCE", "ztd-resource")
audiences = need(co, "oauth.registrarAudiences", "ztd-connector")
for a in (register_url, inbound, upstream):
    if a not in audiences:
        stop(f"ztd-connector: oauth.registrarAudiences lacks {a}")
if need(co, "oauth.issuer", "ztd-connector") != renv.get("PROTECTED_RESOURCE_TOKEN_ISSUER"):
    stop("the connector's issuer is not the issuer the resource verifies")

roles = {entry["role"]: entry["scopes"] for entry in sl["scope_map"]}
delegable = get(co, "oauth.registrarDelegableScopes") or []
store_keys = [sl["store"]["outcome_key"]]
for r in sl["routes"]:
    for key in ("name", "tenant", "role", "scope", "client_name", "client_secret_key"):
        if not r.get(key):
            stop(f"slice.json: a route lacks {key}")
    if r["scope"] not in roles.get(r["role"], []):
        stop(f"slice.json: route {r['name']}: the scope map does not give role {r['role']} the scope {r['scope']}")
    store_keys.append(r["client_secret_key"])
for scope in [r["scope"] for r in sl["routes"]] + sl["participant"]["scope"].split():
    if scope not in delegable:
        stop(f"ztd-connector: oauth.registrarDelegableScopes lacks {scope}")
if sorted(store_keys) != sorted(get(ts, "runtime.credentialKeys") or []) or len(set(store_keys)) != len(store_keys):
    stop(f"ztd-token-store: runtime.credentialKeys is not the routes' client secret keys and the outcome key: {sorted(store_keys)}")
role = need(pa, "env.PARTICIPANT_OUTCOME_ROLE", "ztd-participant")
if not set(sl["participant"]["scope"].split()) <= set(roles.get(role, [])):
    stop(f"slice.json: the Participant's scope is not among the scopes of its role {role}")
guard_ids = get(ts, "runtime.replayCallers") or []
if len(guard_ids) != 1:
    stop("ztd-token-store: runtime.replayCallers must name the guard, and only it")

# The caller binding, only when slice.json asks for it: a boolean, default false.
if not isinstance(sl.get("caller_binding", False), bool):
    stop("slice.json: caller_binding must be true or false")

# A second Participant, only when slice.json names one: another release of the application-service
# chart beside ztd-participant, with its own account and client, the same connector, guard and
# outcome signer, and a role whose scopes hold the client's scope. Without the block, nothing of it.
second = None
sp = sl.get("second_participant")
if sp is not None:
    import re
    for key in ("release", "client_name", "scope"):
        if not isinstance(sp, dict) or not sp.get(key):
            stop(f"slice.json: second_participant lacks {key}")
    rel = sp["release"]
    if rel in ("ztd-postgres", "ztd-connector", "ztd-token-store", "ztd-resource", "ztd-participant", "ztd-guard") or not re.fullmatch(r"[a-z0-9]([-a-z0-9]{0,51}[a-z0-9])?", rel):
        stop(f"slice.json: second_participant.release {rel} is not the name of another release")
    if sp["client_name"] in [r["client_name"] for r in sl["routes"]] + [sl["participant"]["client_name"]]:
        stop(f"slice.json: second_participant.client_name {sp['client_name']} is already a client of the slice")
    pb = load(rel)
    if pb.get("trustDomain") != co["trustDomain"]:
        stop(f"{rel}: trustDomain is not the slice's {co['trustDomain']}")
    for var in ("PARTICIPANT_CONNECTOR_URL", "PARTICIPANT_RESOURCE_URL", "PARTICIPANT_AUDIENCE", "PARTICIPANT_OUTCOME_ISSUER", "PARTICIPANT_OUTCOME_KID"):
        if str(need(pb, "env." + var, rel)).rstrip("/") != str(need(pa, "env." + var, "ztd-participant")).rstrip("/"):
            stop(f"{rel}: env.{var} is not ztd-participant's: both Participants use one connector, one guard and the slice's outcome signer")
    b_cred = need(pb, "env.PARTICIPANT_CREDENTIALS_FILE", rel)
    b_key = need(pb, "env.PARTICIPANT_OUTCOME_KEY_FILE", rel)
    if os.path.dirname(b_key) != os.path.dirname(b_cred):
        stop(f"{rel}: the credentials file and the outcome key file are not in one directory")
    b_mounts = [m for m in pb.get("secretMounts") or [] if m.get("mountPath", "").rstrip("/") == os.path.dirname(b_cred)]
    if len(b_mounts) != 1:
        stop(f"{rel}: no single secretMounts entry at {os.path.dirname(b_cred)}")
    if b_mounts[0]["secretName"] in created:
        stop(f"{rel}: its client Secret {b_mounts[0]['secretName']} is another object of the slice")
    b_name = need(pb, "name", rel)
    b_account = get(pb, "serviceAccount.name") or ""
    if b_name != rel or b_account != rel:
        stop(f"{rel}: name and serviceAccount.name must both be {rel} (the guard admits a Participant by its account and selects its pods by that name)")
    if b_account == get(pa, "serviceAccount.name"):
        stop(f"{rel}: its ServiceAccount is ztd-participant's")
    b_role = need(pb, "env.PARTICIPANT_OUTCOME_ROLE", rel)
    if not set(sp["scope"].split()) <= set(roles.get(b_role, [])):
        stop(f"slice.json: the second Participant's scope is not among the scopes of its role {b_role}")
    for scope in sp["scope"].split():
        if scope not in delegable:
            stop(f"ztd-connector: oauth.registrarDelegableScopes lacks {scope}")
    if not any(r["scope"] == sp["scope"] for r in sl["routes"]):
        stop(f"slice.json: no route of the store has the second Participant's scope {sp['scope']}")
    oauth_callers = [c.get("name") for c in get(co, "callers.oauth") or []]
    if rel not in oauth_callers:
        stop(f"ztd-connector: callers.oauth does not name {rel}")
    # A Secret it names besides its client Secret: there already, with the keys it reads, as for the others.
    b_env = pb.get("env") or {}
    for m in pb.get("secretMounts") or []:
        if m["secretName"] in created or m is b_mounts[0]:
            continue
        base = m["mountPath"].rstrip("/")
        keys = sorted({os.path.basename(v) for v in b_env.values() if isinstance(v, str) and os.path.dirname(v) == base})
        external.append({"release": rel, "secret": m["secretName"], "keys": keys})
    for ref in (pb.get("secretEnv") or {}).values():
        if ref["name"] not in created:
            external.append({"release": rel, "secret": ref["name"], "keys": [ref["key"]]})
    second = {
        "release": rel, "name": b_name, "port": pb.get("port") or 8080, "account": b_account, "role": b_role,
        "client_name": sp["client_name"], "scope": sp["scope"], "secret": b_mounts[0]["secretName"],
        "clients_configmap": rel + "-client",
        "credentials_key": os.path.basename(b_cred), "outcome_key": os.path.basename(b_key),
    }

umbrella = yaml.safe_load(open(os.path.join(root, "deployment/helm/ztd/values.yaml")))
facts = {
    "trust_domain": co["trustDomain"],
    "names": names,
    "external": external,
    "pod_annotations": pa.get("podAnnotations") or {},
    "curl_image": need(umbrella, "verification.image", "deployment/helm/ztd/values.yaml"),
    "storage_class": get(pg, "storage.storageClass") or "",
    "connector": {
        "url": connector_url, "issuer": co["oauth"]["issuer"], "register_url": register_url, "token_url": connector_url + "/oauth2/token",
        "registrar": need(co, "oauth.registrarID", "ztd-connector"), "registrar_audiences": audiences,
        "db_key": get(co, "database.secretKey") or "url",
        "token_hmac": get(co, "credentials.keys.tokenHMAC") or "token-hmac",
        "registration_hmac": get(co, "credentials.keys.registrationHMAC") or "registration-hmac",
        "registrar_secret": get(co, "credentials.keys.registrarSecret") or "registrar-secret",
        "issuers_key": get(co, "verifiedPresentation.issuersKey") or "trusted-issuers.json",
        "scope_map_key": get(co, "verifiedPresentation.scopeMapKey") or "scope-map.json",
    },
    "store": {"db_key": get(ts, "database.secretKey") or "url", "guard_id": guard_ids[0], "credential_keys": sorted(store_keys)},
    "resource": {"name": need(re_, "name", "ztd-resource"), "audience": upstream},
    "participant": {
        "name": need(pa, "name", "ztd-participant"), "port": pa.get("port") or 8080, "account": get(pa, "serviceAccount.name") or "",
        "audience": inbound, "published": published, "credentials_key": os.path.basename(cred_file), "outcome_key": os.path.basename(key_file),
        "outcome_issuer": need(pa, "env.PARTICIPANT_OUTCOME_ISSUER", "ztd-participant"), "outcome_kid": need(pa, "env.PARTICIPANT_OUTCOME_KID", "ztd-participant"),
        "role": role,
    },
    "slice": sl,
    "second": second,
}
if not facts["participant"]["account"]:
    stop("ztd-participant: serviceAccount.name is not set")
json.dump(facts, open(out, "w"), indent=1)
PY
fact() { jq -r "$1" "$work/facts.json"; }
td=$(fact .trust_domain)
register_url=$(fact .connector.register_url); token_url=$(fact .connector.token_url)
registrar=$(fact .connector.registrar)
inbound=$(fact .participant.audience); upstream=$(fact .resource.audience); published=$(fact .participant.published)
resource=$(fact .resource.name); participant=$(fact .participant.name)
participant_url="http://$participant:$(fact .participant.port)"
participant_id="spiffe://$td/ns/$ns/sa/$(fact .participant.account)"
n_pg_init=$(fact .names.pg_init); n_issuer_db=$(fact .names.issuer_db); n_requester_db=$(fact .names.requester_db)
n_connector=$(fact .names.connector_credentials); n_verification=$(fact .names.verification); n_fixture=$(fact .names.fixture)
n_acquisition=$(fact .names.acquisition); n_store=$(fact .names.store_credentials); n_participant=$(fact .names.participant_client)
# The caller binding (slice.json caller_binding): the Participants' clients registered with their
# SPIFFE IDs, the ones the guard admits them by; false, or absent, registers them unbound.
caller_binding=$(fact '.slice.caller_binding // false')
# The second Participant, when slice.json names one (second_participant): its release after
# ztd-participant, its client Secret and the ConfigMap of its client id; otherwise all empty.
second=""; second_url=""; second_id=""; n_second=""; n_second_clients=""
if [ "$(fact '.second != null')" = true ]; then
  second=$(fact .second.release); n_second=$(fact .second.secret); n_second_clients=$(fact .second.clients_configmap)
  second_url="http://$(fact .second.name):$(fact .second.port)"
  second_id="spiffe://$td/ns/$ns/sa/$(fact .second.account)"
  releases+=("$second")
fi
chart_of() {
  case "$1" in
    ztd-postgres) echo deployment/helm/ztd-postgres ;;
    ztd-connector) echo deployment/helm/connector ;;
    ztd-token-store) echo deployment/helm/token-store ;;
    ztd-resource | ztd-participant) echo deployment/helm/application-service ;;
    *) [ -z "$second" ] || [ "$1" != "$second" ] || echo deployment/helm/application-service ;;
  esac
}

# ---------------------------------------------------------------- reading the cluster
# exists KIND NAME [NAMESPACE]: the object is there. ours KIND NAME: and this script created it.
# Both read with --ignore-not-found: "absent" is an empty answer of a read that succeeded, and a
# read that failed stops the run.
exists() { ask "$1 ${3:-$ns}/$2" k -n "${3:-$ns}" get "$1" "$2" --ignore-not-found -o name; [ -n "$answer" ]; }
ours() { ask "the labels of $1 $ns/$2" k -n "$ns" get "$1" "$2" --ignore-not-found -o jsonpath='{.metadata.labels.ztd\.facis\.io/created-by}'; [ "$answer" = "$created_by" ]; }
# keys_of KIND NAME [NAMESPACE]: the keys of a Secret or a ConfigMap, sorted, in $keys; never a
# value (the read fetches the object: kubectl prints its key names only, and nothing is stored).
# shellcheck disable=SC2016 # a go-template, not a shell expansion
keys_of() {
  ask "the key names of $1 ${3:-$ns}/$2" k -n "${3:-$ns}" get "$1" "$2" --ignore-not-found -o go-template='{{range $key, $value := .data}}{{$key}}{{"\n"}}{{end}}'
  keys=$(printf '%s\n' "$answer" | sort | tr '\n' ' ' | sed 's/^ *//; s/ *$//')
}
# release_status NAME [NAMESPACE]: deployed, failed, ..., unreadable, or nothing when there is no
# such release. Nothing only for Helm's own answer that the release does not exist, the exact line
# "Error: release: not found" (Helm's driver.ErrReleaseNotFound, as `helm status` prints it); any
# other failure, whatever its text, is "unreadable", with Helm's last line kept in $work/helm.err:
# an install over, or an uninstall around, a release that was not seen is what this must not allow.
# (helm status, not helm list: the flags of list differ between Helm 3 and Helm 4.)
release_status() {
  local answer_json
  if answer_json=$(h status "$1" -n "${2:-$ns}" -o json 2>"$work/helm.err"); then
    jq -er '.info.status | strings | select(. != "")' <<<"$answer_json" 2>>"$work/helm.err" || echo unreadable
  elif grep -Eqx '(Error: )?release: not found' "$work/helm.err"; then
    :
  else
    echo unreadable
  fi
}
helm_said() { tail -1 "$work/helm.err" 2>/dev/null | cut -c1-200; }
# group_state "KIND NAME"...: all, none or partly in $group, for objects that are created together.
group_state() {
  local have=0 pair
  for pair in "$@"; do
    # shellcheck disable=SC2086 # two words
    if exists $pair; then have=$((have + 1)); fi
  done
  if [ "$have" = $# ]; then group=all; elif [ "$have" = 0 ]; then group=none; else group=partly; fi
}
n_clients=ztd-token-path-clients   # the Participant's client id: no secret
database_group=("secret $n_pg_init" "secret $n_issuer_db" "secret $n_requester_db")
connector_group=("secret $n_connector" "configmap $n_verification" "secret $n_fixture")
store_group=("configmap $n_acquisition" "secret $n_store")
participant_group=("secret $n_participant" "configmap $n_clients")
second_group=()
[ -z "$second" ] || second_group=("secret $n_second" "configmap $n_second_clients")
# second_ours: the release $second, which exists, is this install's second Participant: its chart is
# application-service, its values carry that name and mount the client Secret $n_second, and that
# Secret is this script's. Another release that has the configured name is not: $why says what
# differs. A read that fails is never taken for "ours".
second_ours() {
  local chart values
  why=""
  if ! try "the metadata of release $second" h get metadata "$second" -n "$ns" -o json; then why=$unread; return 1; fi
  chart=$(jq -r '.chart // empty' <<<"$answer" 2>/dev/null) || chart=""
  if ! try "the values of release $second" h get values "$second" -n "$ns" -o json; then why=$unread; return 1; fi
  values=$(jq -c --arg s "$n_second" '{name, mounts: ((.secretMounts // []) | map(.secretName) | index($s) != null)}' <<<"$answer" 2>/dev/null) || values=""
  if [ "$chart" != application-service ]; then why="release $second is of the chart '${chart:-not read}', not application-service"; return 1; fi
  if [ "$values" != "$(jq -nc --arg n "$second" '{name: $n, mounts: true}')" ]; then why="release $second does not carry this install's values (name $second, mounting the Secret $n_second): read ${values:-nothing}"; return 1; fi
  if ! try "the labels of Secret $ns/$n_second" k -n "$ns" get secret "$n_second" --ignore-not-found -o jsonpath='{.metadata.name}|{.metadata.labels.ztd\.facis\.io/created-by}'; then why=$unread; return 1; fi
  if [ "$answer" != "$n_second|$created_by" ]; then why="the Secret $n_second that release $second mounts does not exist or was not created by this script"; return 1; fi
}
# helper_look KIND NAME: one of the run's own helper objects (the Pod and ServiceAccount operator,
# the Pods participant-probe and second-probe), as the cluster has it: $helper is absent, terminating, foreign (not
# this script's), stale (this script's, another run's or none's) or own; $helper_text says it, with
# the command that removes a stale one. Nothing is deleted here.
helper_look() {
  local labels by run
  helper_text=""
  ask "$1 $ns/$2" k -n "$ns" get "$1" "$2" --ignore-not-found -o jsonpath='{.metadata.name}|{.metadata.labels.ztd\.facis\.io/created-by}|{.metadata.labels.ztd\.facis\.io/run}|{.metadata.deletionTimestamp}'
  if [ -z "$answer" ]; then helper=absent; return 0; fi
  labels=${answer#*|}; by=${labels%%|*}; labels=${labels#*|}; run=${labels%%|*}
  if [ "$by" != "$created_by" ]; then
    helper=foreign; helper_text="$1 $ns/$2 exists and was not created by this script (no label $by_label=$created_by): it is not this script's to remove; whoever owns it removes it"
  elif [ "$run" = "$run_id" ]; then
    helper=own
  elif [ -n "${labels#*|}" ]; then
    helper=terminating; helper_text="$1 $ns/$2 of the run '${run:-unnamed}' is being deleted"
  elif [ -n "$run" ]; then
    helper=stale; helper_text="$1 $ns/$2 is of another run of this script (run $run): that run is active, or it died. It is not removed automatically. Only when no other run is active: $(removal "$run")"
  else
    helper=stale; helper_text="$1 $ns/$2 is of a run of this script that set no run label (an earlier version): it is not removed automatically. Only when no other run is active: kubectl --context $ctx -n $ns delete $1 -l $by_label=$created_by --field-selector metadata.name=$2"
  fi
}
# helper_free KIND NAME: nothing of that name is in the way. One that is being deleted is waited
# for (this run deletes nothing here); a foreign or a stale one stops the run.
helper_free() {
  helper_look "$1" "$2"
  if [ "$helper" = terminating ]; then
    say "waiting for $helper_text"
    k -n "$ns" wait --for=delete "$1/$2" --timeout=180s >/dev/null 2>"$work/read.err" || die "$helper_text and is still there after 180s: $(tail -1 "$work/read.err" | cut -c1-200)"
    helper_look "$1" "$2"
  fi
  [ "$helper" = absent ] || die "$helper_text"
}

# ---------------------------------------------------------------- preflight
# preflight: every line of the table; returns 0 only when all are ready. Reads only. A read that
# fails makes its line NOT READY ("could not read ..."); where the answer decides what the install
# would create or keep (does an object exist, whose is it), it stops the run.
preflight() {
  local not_ready=0 line status name state pair missing got want key plane admission object
  ready() { say "ready      $*"; }
  not() { say "NOT READY  $*"; not_ready=$((not_ready + 1)); }

  if ! try "namespace $ns" k get namespace "$ns" --ignore-not-found -o jsonpath='{.metadata.name}|{.metadata.labels.ztd\.facis\.io/plane}|{.metadata.labels.facis\.ztd/admission-proof}'; then
    not "namespace $ns: $unread"
  elif [ -z "$answer" ]; then
    not "namespace $ns does not exist (the umbrella lays it out)"
  else
    plane=${answer#*|}; admission=${plane#*|}; plane=${plane%%|*}
    if [ "$plane" = data ]; then ready "namespace $ns exists with the label ztd.facis.io/plane=data"
    else not "namespace $ns has the label ztd.facis.io/plane='$plane', not data (the umbrella lays it out)"; fi
    # The Gatekeeper constraints of deployment/admission apply to the namespaces that carry
    # facis.ztd/admission-proof=true (the umbrella sets it with admission.enforceDataPlane).
    if [ "$admission" = true ]; then
      not "namespace $ns carries facis.ztd/admission-proof=true: Gatekeeper would refuse the helper pods operator and participant-probe (ztd-naming: their names do not start with ztd-; ztd-allowed-repositories and ztd-verified-images: $(fact .curl_image) is outside the trusted repositories and carries no signature), so the registrations and prove cannot run; the five releases' images are judged by the same constraints"
    else
      ready "namespace $ns does not carry facis.ztd/admission-proof=true (label read: '${admission:-none}'): the Gatekeeper image and naming constraints do not judge the helper pods operator and participant-probe"
    fi
  fi
  for pair in "ztd ztd-system" "zone-policy istio-system" "ztd-openbao $mgmt" "ztd-guard $ns"; do
    status=$(release_status "${pair% *}" "${pair#* }")
    if [ "$status" = deployed ]; then ready "release ${pair% *} is deployed in ${pair#* }"
    elif [ "$status" = unreadable ]; then not "release ${pair% *} in ${pair#* }: could not read it with helm status: $(helm_said)"
    else not "release ${pair% *} in ${pair#* }: ${status:-not installed} (scripts/install-zone/install.sh installs it)"; fi
  done
  # The state and the key names in one read: a line that says what the Secret lacks has read it.
  # shellcheck disable=SC2016 # a go-template, not a shell expansion
  if ! try "Secret $mgmt/ztd-openbao-bootstrap" k -n "$mgmt" get secret ztd-openbao-bootstrap --ignore-not-found -o go-template='{{.metadata.name}}{{"\n"}}{{index .data "state"}}{{"\n"}}{{range $key, $value := .data}}{{$key}}{{"\n"}}{{end}}'; then
    not "OpenBao's bootstrap Secret: $unread"
  elif [ -z "$answer" ]; then
    not "OpenBao's bootstrap Secret $mgmt/ztd-openbao-bootstrap does not exist: OpenBao is not bootstrapped"
  else
    # The state is decoded from what was read; one that does not decode is shown as such.
    state=$(sed -n 2p <<<"$answer" | base64 -d 2>/dev/null) || state="not decodable"
    got=$(sed 1,2d <<<"$answer" | sort | tr '\n' ' ' | sed 's/^ *//; s/ *$//')
    if [ "$state" = configured ] && [[ " $got " == *" kubernetes-auth "* ]] && [[ " $got " != *" root-token "* ]]; then
      ready "OpenBao is bootstrapped (state configured, no root-token) and records a Kubernetes auth configuration (key kubernetes-auth; which roles it holds is not read here: the connector and the token store show it when they log in)"
    elif [ "$state" = configured ] && [[ " $got " != *" root-token "* ]]; then
      not "OpenBao's bootstrap Secret records no Kubernetes auth configuration (its keys, as read: '$got'; no kubernetes-auth). The roles are applied either by an administrator on the store as it is (docs/secrets.md, Kubernetes auth, \"A store configured earlier\"), or, only for a store nothing uses, by starting it over in an agreed window (docs/secrets.md, Teardown, \"The store alone\")"
    else
      not "OpenBao's bootstrap Secret $mgmt/ztd-openbao-bootstrap: state '$state', keys '$got' (wanted: configured, kubernetes-auth, no root-token)"
    fi
  fi
  if ! try "the ClusterRoleBindings" k get clusterrolebinding -o json; then
    not "system:auth-delegator: $unread"
  elif ! got=$(jq -er '[.items[] | select(.roleRef.name == "system:auth-delegator") | .subjects[]? | (.namespace // "") + "/" + .name] | join(" ")' <<<"$answer" 2>"$work/read.err"); then
    not "system:auth-delegator: could not read the ClusterRoleBindings' answer: $(tail -1 "$work/read.err" | cut -c1-200)"
  elif [[ " $got " == *" $mgmt/ztd-openbao "* ]]; then ready "system:auth-delegator is bound to $mgmt/ztd-openbao"
  else not "system:auth-delegator is not bound to $mgmt/ztd-openbao (bound to: '${got:-nothing}'): OpenBao cannot review the services' tokens"; fi
  # The lanes of the two services to OpenBao, as the zone installer renders them from the zone
  # file (allowMatrix rows connector-to-openbao and token-store-to-openbao): the mesh rule
  # allow-<row> and the ingress lane in the management plane (releases zone-policy and ztd), the
  # egress lane in the data plane (release ztd). A zone laid out before those rows has none.
  for object in "authorizationpolicy.security.istio.io $mgmt allow-connector-to-openbao" "authorizationpolicy.security.istio.io $mgmt allow-token-store-to-openbao" \
                "networkpolicy.networking.k8s.io $mgmt allow-connector-to-openbao-ingress" "networkpolicy.networking.k8s.io $mgmt allow-token-store-to-openbao-ingress" \
                "networkpolicy.networking.k8s.io $ns allow-connector-to-openbao-egress" "networkpolicy.networking.k8s.io $ns allow-token-store-to-openbao-egress"; do
    read -r key state name <<<"$object"
    if ! try "${key%%.*} $state/$name" k -n "$state" get "$key" "$name" --ignore-not-found -o name; then not "the OpenBao lane ${key%%.*} $state/$name: $unread"
    elif [ -n "$answer" ]; then ready "the OpenBao lane ${key%%.*} $state/$name exists"
    else not "the OpenBao lane ${key%%.*} $state/$name does not exist: the zone's releases ztd and zone-policy are older than the allowMatrix rows connector-to-openbao and token-store-to-openbao (scripts/install-zone/install.sh install ztd zone-policy); without it the service cannot log in to OpenBao and its release does not become ready"; fi
  done

  # The guard the zone runs must be the one these values are written for.
  want=$(jq -cS --arg p "$participant_id" '{issuer: .connector.issuer, inbound_audience: .participant.audience, upstream_audience: .resource.audience,
    published_base_url: .participant.published, peer_zone: .slice.peer_zone, participant: $p, tenants: ([.slice.routes[] | {(.scope): .tenant}] | add)}' "$work/facts.json")
  # shellcheck disable=SC2016 # a go-template, not a shell expansion
  if ! try "ConfigMap $ns/ztd-guard-config" k -n "$ns" get configmap ztd-guard-config --ignore-not-found -o go-template='{{index .data "config.json"}}'; then
    not "the guard's configuration: $unread"
  elif [ -z "$answer" ]; then
    not "the guard's configuration: ConfigMap $ns/ztd-guard-config does not exist"
  elif ! got=$(jq -cS --arg p "$participant_id" --argjson want "$want" '{issuer, inbound_audience, upstream_audience, published_base_url, peer_zone,
      participant: (if (.allowed_callers // []) | index($p) then $p else "not among allowed_callers" end),
      tenants: ((.scope_tenants // {}) | with_entries(select(.key as $k | $want.tenants | has($k))))}' <<<"$answer" 2>"$work/read.err"); then
    not "the guard's configuration: could not read config.json of ConfigMap $ns/ztd-guard-config as JSON: $(tail -1 "$work/read.err" | cut -c1-200)"
  elif [ "$got" = "$want" ]; then
    ready "the guard's configuration (ConfigMap ztd-guard-config) names this slice: issuer, audiences, published address, peer zone, the Participant's identity and the routes' tenants"
  else
    not "the guard's configuration differs from the values: it has $got, the values say $want"
  fi
  if [ -n "$second" ] && [ -n "$answer" ]; then
    if ! got=$(jq -r --arg p "$second_id" '(.allowed_callers // []) | index($p) != null' <<<"$answer" 2>"$work/read.err"); then
      not "the guard's configuration: could not read its allowed_callers: $(tail -1 "$work/read.err" | cut -c1-200)"
    elif [ "$got" = true ]; then ready "the guard's configuration admits the second Participant $second_id (allowed_callers)"
    else not "the guard's configuration does not admit the second Participant $second_id: the zone file's guard.values lacks additionalParticipantServiceAccounts: [$(fact .second.account)]"; fi
  fi
  # A guard that requires the caller binding refuses every token of an unbound client: the slice's
  # Participants must then be registered with their SPIFFE IDs (caller_binding).
  if [ -n "$answer" ]; then
    if ! got=$(jq -r '.require_caller_binding // false' <<<"$answer" 2>"$work/read.err"); then
      not "the guard's configuration: could not read its require_caller_binding: $(tail -1 "$work/read.err" | cut -c1-200)"
    elif [ "$got" = true ] && [ "$caller_binding" != true ]; then
      not "the guard requires the caller binding (require_caller_binding) and slice.json's caller_binding is off: the guard would refuse every Participant's token TOK-CALLER-MISMATCH. Set caller_binding, or turn the guard's requireCallerBinding off"
    else
      ready "the guard's caller binding (require_caller_binding: $got) fits slice.json's caller_binding ($caller_binding)"
    fi
  fi
  if ! try "ConfigMap istio-system/istio" k -n istio-system get configmap istio --ignore-not-found -o jsonpath='{.data.mesh}'; then
    not "the mesh's trust domain: $unread"
  else
    got=$(sed -n 's/^trustDomain: *//p' <<<"$answer" | tr -d '"')
    if [ "$got" = "$td" ]; then ready "the mesh's trust domain is the values': $td"
    else not "the mesh's trust domain is '${got:-not in ConfigMap istio-system/istio}', the values name $td"; fi
  fi
  name=$(fact .storage_class)
  if [ -z "$name" ]; then ready "storage class: the cluster's default (the values name none)"
  elif ! try "storage class $name" k get storageclass "$name" --ignore-not-found -o name; then not "storage class $name: $unread"
  elif [ -n "$answer" ]; then ready "storage class $name exists"
  else not "storage class $name does not exist"; fi

  # The five releases and what the install creates.
  for name in "${releases[@]}"; do
    status=$(release_status "$name")
    if [ -n "$second" ] && [ "$name" = "$second" ] && [ -n "$status" ] && [ "$status" != unreadable ] && ! second_ours; then
      not "release $name exists and is not this install's second Participant: $why. Name another release in slice.json's second_participant"; continue
    fi
    if [ -z "$status" ]; then ready "release $name is not installed yet (helm status: release: not found)"
    elif [ "$status" = unreadable ]; then not "release $name: could not read it with helm status, so it is not known to be absent: $(helm_said)"
    elif [ "$resume" = true ] && [ "$status" = deployed ]; then ready "release $name is deployed: kept (--resume)"
    elif [ "$resume" = true ] && [ "$status" = failed ]; then ready "release $name is in status failed: installed again (--resume)"
    elif [ "$status" = deployed ] || [ "$status" = failed ]; then not "release $name exists (status $status): --resume goes on from an earlier run, uninstall --yes starts over"
    else not "release $name is in status $status: look at it with helm before anything else"; fi
  done
  # group_line STEP "KIND NAME"...: the objects one step creates together.
  group_line() {
    local step=$1 foreign=""
    shift
    group_state "$@"
    for pair in "$@"; do
      # shellcheck disable=SC2086 # two words
      if exists $pair && ! ours $pair; then foreign="$foreign ${pair/ //}"; fi
    done
    if [ -n "$foreign" ]; then not "objects of the $step step exist and were not created by this script:$foreign"
    elif [ "$group" = none ]; then ready "the objects of the $step step do not exist yet ($*)"
    elif [ "$group" = all ] && [ "$resume" = true ]; then ready "the objects of the $step step exist, created by this script: kept (--resume)"
    elif [ "$group" = all ]; then not "the objects of the $step step exist ($*): --resume goes on from an earlier run, uninstall --yes starts over"
    else not "the objects of the $step step exist only in part ($*): what is missing cannot be made again to match; uninstall --yes, then install"; fi
  }
  group_line database "${database_group[@]}"
  group_line connector "${connector_group[@]}"
  group_line "token store" "${store_group[@]}"
  group_line Participant "${participant_group[@]}"
  if [ -n "$second" ]; then
    group_line "second Participant" ${second_group[@]+"${second_group[@]}"}
    # What earlier steps keep with --resume must already carry the second Participant: the
    # connector's release (its caller, its delegable scope), the connector's scope map (its role)
    # and the store's acquisition (the route of its scope). A slice installed without it is not
    # changed by --resume: uninstall --yes, then install.
    status=$(release_status ztd-connector)
    if [ "$status" = deployed ] || [ "$status" = failed ]; then
      if ! try "the values of release ztd-connector" h get values ztd-connector -n "$ns" -o json; then not "the second Participant: $unread"
      elif [ "$(jq -r --arg b "$(fact .second.account)" --arg s "$(fact .second.scope)" '((.callers.oauth // []) | map(.name) | index($b) != null) and ((.oauth.registrarDelegableScopes // []) | index($s) != null)' <<<"$answer")" = true ]; then
        ready "release ztd-connector, as deployed, admits the second Participant and delegates its scope $(fact .second.scope)"
      else not "release ztd-connector was deployed without the second Participant (callers.oauth $(fact .second.account), delegable scope $(fact .second.scope)): --resume keeps it; uninstall --yes, then install"; fi
    fi
    if ! try "ConfigMap $ns/$n_verification" k -n "$ns" get configmap "$n_verification" --ignore-not-found -o name; then not "the second Participant: $unread"
    elif [ -n "$answer" ]; then
      # shellcheck disable=SC2016 # a go-template, not a shell expansion
      if ! try "ConfigMap $ns/$n_verification" k -n "$ns" get configmap "$n_verification" -o go-template="{{index .data \"$(fact .connector.scope_map_key)\"}}"; then not "the second Participant: $unread"
      elif [ "$(jq -r --arg r "$(fact .second.role)" '[.[]? | select(.role == $r)] | length > 0' <<<"$answer" 2>/dev/null)" = true ]; then ready "the connector's scope map (ConfigMap $n_verification) has the second Participant's role $(fact .second.role)"
      else not "the connector's scope map (ConfigMap $n_verification) has no role $(fact .second.role): it was written without the second Participant and --resume keeps it; uninstall --yes, then install"; fi
    fi
    if ! try "ConfigMap $ns/$n_acquisition" k -n "$ns" get configmap "$n_acquisition" --ignore-not-found -o name; then not "the second Participant: $unread"
    elif [ -n "$answer" ]; then
      name=$(jq -r --arg s "$(fact .second.scope)" '[.slice.routes[] | select(.scope == $s) | .name] | first // empty' "$work/facts.json")
      # shellcheck disable=SC2016 # a go-template, not a shell expansion
      if ! try "ConfigMap $ns/$n_acquisition" k -n "$ns" get configmap "$n_acquisition" -o go-template='{{index .data "acquisition.json"}}'; then not "the second Participant: $unread"
      elif [ "$(jq -r --arg n "$name" '[.routes[]? | select(.name == $n)] | length > 0' <<<"$answer" 2>/dev/null)" = true ]; then ready "the store's acquisition (ConfigMap $n_acquisition) has the route $name of the second Participant's scope"
      else not "the store's acquisition (ConfigMap $n_acquisition) has no route $name: it was written without the second Participant and --resume keeps it; uninstall --yes, then install"; fi
    fi
  fi
  if exists persistentvolumeclaim ztd-postgres; then
    group_state "${database_group[@]}"
    if [ "$resume" = true ] && [ "$group" = all ]; then ready "the claim ztd-postgres exists, and so do the Secrets of the database step: kept (--resume)"
    else not "the claim $ns/ztd-postgres exists: its database keeps the passwords of the install that made it, which a new install cannot know. Delete it by hand first (kubectl -n $ns delete persistentvolumeclaim ztd-postgres) when its data may go"; fi
  else
    ready "no claim ztd-postgres of an earlier install (read: absent)"
  fi
  # The run's own helper objects and its lock: a run creates them and removes them, by its run
  # label. One that is there now is another run's, or not this script's: nothing is created over it
  # and nothing here removes it.
  missing=0
  for pair in "configmap $lock" "serviceaccount operator" "pod operator" "pod participant-probe" "pod second-probe"; do
    # shellcheck disable=SC2086 # two words
    helper_look $pair
    case "$helper" in absent | own) ;; *) missing=$((missing + 1)); not "$helper_text" ;; esac
  done
  [ "$missing" != 0 ] || ready "no lock $lock, no ServiceAccount or Pod operator, no Pod participant-probe or second-probe: no other run is active and none left anything (read: absent)"

  # What a values file names and the install does not create.
  while read -r line; do
    [ -n "$line" ] || continue
    name=$(jq -r .secret <<<"$line"); want=$(jq -r '.keys | join(" ")' <<<"$line")
    keys_of secret "$name"; got=$keys; missing=""
    for key in $want; do [[ " $got " == *" $key "* ]] || missing="$missing $key"; done
    if ! exists secret "$name"; then not "Secret $name does not exist: $(jq -r .release <<<"$line") mounts it, with the key(s) $want; whoever owns it creates it before the install"
    elif [ -z "$missing" ]; then ready "Secret $name exists with the key(s) $want ($(jq -r .release <<<"$line") mounts it; not created or changed here; its value is never printed or stored: reading its key names fetches the object)"
    else not "Secret $name lacks the key(s):$missing ($(jq -r .release <<<"$line") reads them)"; fi
  done < <(fact '.external[] | @json')

  # The charts of this tree take the values (rendered here, nothing sent to the cluster).
  for name in "${releases[@]}"; do
    if helm template "$name" "$(chart_of "$name")" -n "$ns" -f "$values_dir/$name.yaml" >/dev/null 2>"$work/template.err"; then ready "chart $(chart_of "$name") renders $name.yaml"
    else not "chart $(chart_of "$name") refuses $name.yaml: $(tail -1 "$work/template.err" | cut -c1-300)"; fi
  done
  # Not a check: what cannot be read without reading a secret's value.
  while read -r line; do
    [ -n "$line" ] || continue
    say "note       Secret $(jq -r .secret <<<"$line") ($(jq -r .release <<<"$line")): whether its value is valid cannot be read without the value, and is not checked here. For the resource's cloud token: a token the API refuses, or one that has expired (a GitHub App installation token lives one hour), keeps the resource from starting, and the install stops at ztd-resource after $STEP_TIMEOUT; whoever owns it confirms it is current before the install"
  done < <(fact '.external[] | @json')
  say ""
  if [ "$not_ready" = 0 ]; then say "preflight: ready"; else say "preflight: $not_ready line(s) not ready"; fi
  [ "$not_ready" = 0 ]
}

# ---------------------------------------------------------------- helpers of the install
# The helpers below are copied from scripts/verify-token-path-zone/verify.sh (ES256, DPoP proofs,
# curl from a meshed pod with its secrets on standard input, the receivers' counters), which cannot
# be sourced without running it.
hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
b64url() { base64 | tr -d '\n=' | tr '+/' '-_'; }
ec_key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1" 2>"$work/openssl.err" || die "openssl could not generate a P-256 key: $(tail -1 "$work/openssl.err")"; }
ec_xy() {
  openssl pkey -in "$1" -pubout -outform DER 2>"$work/openssl.err" | tail -c 64 > "$work/point"
  [ "$(wc -c < "$work/point" | tr -d ' ')" = 64 ] || { echo "install-token-path: openssl could not read the public point of $1" >&2; return 1; }
  printf '%s %s\n' "$(head -c 32 "$work/point" | b64url)" "$(tail -c 32 "$work/point" | b64url)"
}
es256() {
  local ints r s
  openssl dgst -sha256 -sign "$1" -out "$work/sig.der"
  ints=$(openssl asn1parse -inform DER -in "$work/sig.der" | sed -n 's/.*INTEGER *:\([0-9A-F]*\).*/\1/p')
  r=$(printf '%064s' "$(sed -n 1p <<<"$ints" | sed 's/^00//')" | tr ' ' 0)
  s=$(printf '%064s' "$(sed -n 2p <<<"$ints" | sed 's/^00//')" | tr ' ' 0)
  # shellcheck disable=SC2001 # as in the proof
  printf '%b' "$(sed 's/../\\x&/g' <<<"$r$s")" | b64url
}
jws() {
  local input
  input="$(printf '%s' "$2" | b64url).$(printf '%s' "$3" | b64url)"
  printf '%s.%s' "$input" "$(printf '%s' "$input" | es256 "$1")"
}
dpop_proof() { # PEM HTM HTU ATH NONCE
  local xy
  xy=$(ec_xy "$1")
  jws "$1" "$(jq -nc --arg x "${xy% *}" --arg y "${xy#* }" '{alg: "ES256", typ: "dpop+jwt", jwk: {kty: "EC", crv: "P-256", x: $x, y: $y}}')" \
    "$(jq -nc --arg j "$(hex 16)" --arg m "$2" --arg u "$3" --argjson i "$(date +%s)" --arg a "$4" --arg n "$5" \
      '{jti: $j, htm: $m, htu: $u, iat: $i} + (if $a != "" then {ath: $a} else {} end) + (if $n != "" then {nonce: $n} else {} end)')"
}
ath_of() { openssl dgst -sha256 -binary < "$1" | b64url; }   # of a file holding the token
# ccurl POD OUT ARGS...: curl from POD's curl container, headers and body to OUT; prints the status.
# With curl_config set to a file, that file is curl's configuration on its standard input: what
# carries a secret goes there, never on a command line.
# A call that left no status line prints nothing: every caller compares the status with the one
# it wants, so "no answer" is a refusal or a failed case, never a pass; why is in $work/curl.err.
# ccurl POD OUT ARGS...: one request from the pod; prints the status, or nothing without an answer.
# Sent again only when it was not sent: the exec failed before curl ran (no "curl: (N)" line), or
# curl could not resolve or connect (6, 7). A request curl sent and got no answer to (a timeout, a
# broken stream) is not sent again: a POST may have been served, and the caller decides.
ccurl() {
  local pod=$1 out_file=$2 curl_code
  shift 2
  for _ in 1 2 3; do
    if [ -n "${curl_config:-}" ]; then
      k -n "$ns" exec -i "$pod" -c curl -- curl -sS -m 20 -i -K - "$@" < "$curl_config" > "$out_file" 2>"$work/curl.err" || true
    else
      k -n "$ns" exec "$pod" -c curl -- curl -sS -m 20 -i "$@" > "$out_file" 2>"$work/curl.err" || true
    fi
    [ -s "$out_file" ] && break
    curl_code=$(sed -n 's/^curl: (\([0-9]*\)).*/\1/p' "$work/curl.err" | tail -1)
    case "$curl_code" in ''|6|7) ;; *) break ;; esac
    sleep 3
  done
  sed -n '1s/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' "$out_file" | tr -d '\r'
}
body_of() { sed -e '1,/^\r\{0,1\}$/d' "$1"; }
header_of() { { grep -i "^$2:" "$1" 2>/dev/null || true; } | head -1 | sed 's/^[^:]*: *//' | tr -d '\r'; }
dpop_call() { # PEM METHOD URL ATH OUT ARGS...: from the pod operator (or dpop_pod), once more with the server's nonce
  local pem=$1 method=$2 url=$3 ath=$4 out_file=$5 nonce="" code try
  shift 5
  for try in 1 2; do
    code=$(ccurl "${dpop_pod:-operator}" "$out_file" -X "$method" -H "DPoP: $(dpop_proof "$pem" "$method" "$url" "$ath" "$nonce")" "$@" "$url")
    nonce=$(header_of "$out_file" DPoP-Nonce)
    if [ "$code" -lt 300 ] 2>/dev/null || [ -z "$nonce" ] || [ "$try" = 2 ]; then break; fi
  done
  echo "$code"
}
wait_until() {
  local deadline=$(( $(date +%s) + $1 ))
  shift
  until "$@"; do
    if [ "$(date +%s)" -ge "$deadline" ]; then return 1; fi
    sleep 2
  done
}
# readyz POD CONTAINER FILE: the service's own /readyz body into FILE, read where the kubelet reads
# it (the sidecar's status port, through the API server's pod proxy); false when it is not 200 or
# the proxy does not reach the pod. The case that uses it says so when it could not be read.
readyz() { fetch "$3" "/readyz of $1 through the API server's pod proxy" k get --raw "/api/v1/namespaces/$ns/pods/$1:15020/proxy/app-health/$2/readyz"; }
# one_pod DEPLOYMENT: the Deployment's one pod, in $pod. What prove reads of a Deployment (its
# log, its sidecar's counters) it reads from that pod by name: with any other number of pods the
# read would be of one of several, and the run stops. $selector is the Deployment's own.
one_pod() {
  ask "deployment $ns/$1" k -n "$ns" get deployment "$1" -o json
  selector=$(jq -er '.spec.selector.matchLabels | to_entries | map(.key + "=" + .value) | join(",") | select(. != "")' <<<"$answer") || die "could not read the pod selector of deployment $ns/$1"
  ask "the pods of deployment $ns/$1" k -n "$ns" get pods -l "$selector" -o json
  pod=$(jq -er '[.items[].metadata.name] | if length == 1 then .[0] else empty end' <<<"$answer") \
    || die "deployment $ns/$1 has $(jq -r '.items | length' <<<"$answer") pods ($(jq -r '[.items[].metadata.name] | join(" ")' <<<"$answer")), not exactly one: prove reads one pod's log per Deployment and does not guess which"
}
# pod_mark POD CONTAINER: what identifies one run of a container, in $answer: the pod's UID, the
# container's restart count and its start. A log read before and after the same mark is one log.
pod_mark() {
  try "pod $ns/$1" k -n "$ns" get pod "$1" -o json || return 1
  answer=$(jq -er --arg c "$2" '.metadata.uid as $u | [(.status.containerStatuses // []) + (.status.initContainerStatuses // []) | .[] | select(.name == $c)] | first
    | select(.state.running != null) | [$u, (.restartCount | tostring), .state.running.startedAt] | join(" ")' <<<"$answer" 2>"$work/read.err") \
    || { unread="could not read a running container $2 in pod $ns/$1"; answer=""; return 1; }
}
# hops_snapshot FILE: the requests each receiver's sidecar has served, by the caller's and its own
# certificate identity, the connection security and the response code; fails when a sidecar could
# not be asked, and the cases that use it then fail as unread.
hops_snapshot() {
  local receiver not_read=""
  : > "$work/stats"
  for receiver in "$p_guard" "$p_store" "$p_resource"; do
    k -n "$ns" exec "$receiver" -c istio-proxy -- pilot-agent request GET stats/prometheus >> "$work/stats" 2>"$work/read.err" || not_read="$not_read $receiver"
  done
  { grep '^istio_requests_total{.*reporter="destination"' "$work/stats" || true; } \
    | jq -cR '. as $line | ([scan("([a-z_]+)=\"([^\"]*)\"") | {(.[0]): .[1]}] | add) as $l
      | {source: $l.source_principal, destination: $l.destination_principal, security: $l.connection_security_policy,
         response_code: $l.response_code, requests: ($line | split(" ") | last | tonumber)}' > "$1"
  [ -z "$not_read" ]
}
hop() { # FILE FROM-ACCOUNT TO-ACCOUNT: requests answered 200 over mutual TLS between them
  jq -s --arg s "spiffe://$td/ns/$ns/sa/$2" --arg d "spiffe://$td/ns/$ns/sa/$3" \
    '[.[] | select(.source == $s and .destination == $d and .security == "mutual_tls" and .response_code == "200") | .requests] | add // 0' "$1"
}

# meshed_pod NAME ACCOUNT LABEL: a curl pod under that account, registered by SPIRE as every
# workload of the plane, with the pod annotations of the slice's releases, labelled as this
# script's and this run's. It can write nowhere.
meshed_pod() {
  jq -n --arg name "$1" --arg account "$2" --arg label "$3" --arg image "$(fact .curl_image)" --arg by "$created_by" --arg run "$run_id" --arg bl "$by_label" --arg rl "$run_label" \
    --argjson annotations "$(fact '.pod_annotations | @json')" '{apiVersion: "v1", kind: "Pod",
    metadata: {name: $name, labels: {"app.kubernetes.io/name": $label, "spiffe.io/spire-managed-identity": "true", ($bl): $by, ($rl): $run}, annotations: $annotations},
    spec: {serviceAccountName: $account, automountServiceAccountToken: false, restartPolicy: "Never",
      securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, seccompProfile: {type: "RuntimeDefault"}},
      containers: [{name: "curl", image: $image, command: ["sh", "-c", "while true; do sleep 3600; done"],
        resources: {requests: {cpu: "10m", memory: "16Mi"}, limits: {memory: "64Mi"}},
        securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}}]}}'
}
# operator_up: the ServiceAccount and the Pod operator, the one identity the connector's and the
# Participant's callers rules admit beside the services, with this run's label. Nothing of those
# names may be there (helper_free): the run creates both, and from each creation on its trap
# removes that object, by this run's label. Removed by operator_down when the step is done.
operator_up() {
  [ "$operator_made" = true ] && return 0
  jq -n --arg by "$created_by" --arg run "$run_id" --arg bl "$by_label" --arg rl "$run_label" \
    '{apiVersion: "v1", kind: "ServiceAccount", metadata: {name: "operator", labels: {($bl): $by, ($rl): $run}}, automountServiceAccountToken: false}' > "$work/operator-account.json"
  meshed_pod operator operator operator > "$work/operator.json"
  if [ "$dry_run" = true ]; then
    say "would: create ServiceAccount $ns/operator and Pod $ns/operator ($(fact .curl_image)), labelled $run_label=<this run>, removed when the step is done"
    return 0
  fi
  helper_free serviceaccount operator
  helper_free pod operator
  # The flag before the creation: a creation whose answer is lost is still removed by the trap,
  # which deletes by this run's label only, so it can remove nothing that is not this run's.
  account_made=true
  write "create ServiceAccount $ns/operator" -- k -n "$ns" create -f "$work/operator-account.json"
  operator_made=true
  write "create Pod $ns/operator ($(fact .curl_image)), removed when the step is done" -- k -n "$ns" create -f "$work/operator.json" \
    || die "the Pod $ns/operator was not created (kubectl's reason is above); the ServiceAccount this run created is removed now, by its run label"
  k -n "$ns" wait --for=condition=Ready pod/operator --timeout=300s >/dev/null || die "the pod operator did not become Ready: $(k -n "$ns" get pod operator -o jsonpath='{.status.containerStatuses[*].state}' 2>&1 | cut -c1-300)"
}
operator_down() {
  [ "$operator_made" = true ] || [ "$account_made" = true ] || return 0
  confirmed "delete Pod $ns/operator and ServiceAccount $ns/operator (this run's, by its run label)"
  drop pod operator true >/dev/null 2>"$work/drop.err" || die "could not remove this run's Pod $ns/operator: $(tail -1 "$work/drop.err" | cut -c1-200); by hand: $(removal "$run_id")"
  drop serviceaccount operator true >/dev/null 2>"$work/drop.err" || die "could not remove this run's ServiceAccount $ns/operator: $(tail -1 "$work/drop.err" | cut -c1-200); by hand: $(removal "$run_id")"
  operator_made=false; account_made=false
}

# An object's manifest, built in the private directory: its values come from files, never arguments.
# secret_doc FILE NAME KEY=PATH...   configmap_doc FILE NAME KEY=PATH...
object_doc() {
  local kind=$1 file=$2 name=$3 pair
  shift 3
  jq -n --arg kind "$kind" --arg n "$name" --arg by "$created_by" --arg bl "$by_label" '{apiVersion: "v1", kind: $kind, metadata: {name: $n, labels: {($bl): $by}}, data: {}}
    + (if $kind == "Secret" then {type: "Opaque"} else {} end)' > "$file"
  for pair in "$@"; do
    jq --arg key "${pair%%=*}" --rawfile value "${pair#*=}" 'if .kind == "Secret" then .data[$key] = ($value | @base64) else .data[$key] = $value end' "$file" > "$file.next"
    mv "$file.next" "$file"
  done
}
secret_doc() { object_doc Secret "$@"; }
configmap_doc() { object_doc ConfigMap "$@"; }
# create_group WHAT FILE...: the objects of one step, in one call: created, never replaced.
create_group() {
  local what=$1
  shift
  if [ "$dry_run" = true ]; then say "would: create $what"; return 0; fi
  jq -s '{apiVersion: "v1", kind: "List", items: .}' "$@" > "$secret/group.json"
  write "create $what" -- k -n "$ns" create -f "$secret/group.json" || die "could not create: $what"
  say "created    $what"
}
# read_back SECRET KEY FILE: a value of a Secret this script created, into the private directory.
read_back() {
  ours secret "$1" || die "Secret $1 is absent or was not created by this script: its key $2 is not read"
  fetch "$secret/read-back.b64" "the key $2 of Secret $ns/$1" k -n "$ns" get secret "$1" -o go-template="{{index .data \"$2\"}}" || die "$unread"
  base64 -d < "$secret/read-back.b64" > "$3" 2>"$work/read.err" || die "Secret $1 has no key $2 that decodes"
  rm -f "$secret/read-back.b64"
  [ -s "$3" ] || die "Secret $1 has no key $2"
}
# install_release NAME: installed when it is not there, skipped when deployed, and with --resume
# installed again over a release left in status failed. Stops with the log's and the pods' last lines.
install_release() {
  local name=$1 status verb chart
  chart=$(chart_of "$name")
  status=$(release_status "$name")
  case "$status" in
    deployed) say "kept       release $name is deployed"; return 0 ;;
    "") verb="install" ;;
    failed) [ "$resume" = true ] || die "release $name is in status failed: --resume installs it again"; verb="upgrade --install" ;;
    unreadable) die "could not read release $name with helm status, so it is not known to be absent: $(helm_said)" ;;
    *) die "release $name is in status $status: look at it with helm before anything else" ;;
  esac
  cp "$values_dir/$name.yaml" "$out/values/$name.yaml"
  if [ "$dry_run" = true ]; then
    say "would: helm --kube-context $ctx $verb $name $chart -n $ns -f $values_dir/$name.yaml --wait --wait-for-jobs --timeout $STEP_TIMEOUT"
    return 0
  fi
  confirmed "helm $verb $name"
  say "installing release $name ($chart) ... (log: $out/install-$name-$stamp.log)"
  # shellcheck disable=SC2086 # the verb is one or two words
  if h $verb "$name" "$chart" -n "$ns" -f "$values_dir/$name.yaml" --wait --wait-for-jobs --timeout "$STEP_TIMEOUT" > "$out/install-$name-$stamp.log" 2>&1; then
    say "installed  release $name"
  else
    # What follows only shows why, after the failure: the run stops whatever these reads answer,
    # and one that fails shows its own error.
    say "FAILED     release $name:"
    tail -6 "$out/install-$name-$stamp.log" | cut -c1-300 | sed 's/^/           /' || true
    k -n "$ns" get pods -l "app.kubernetes.io/instance=$name" 2>&1 | sed 's/^/           /' || true
    # The pods' last lines, without any that names a password or a database URL.
    k -n "$ns" logs -l "app.kubernetes.io/instance=$name" --all-containers --prefix --tail=4 2>&1 | grep -viE 'password|postgres://' | cut -c1-260 | sed 's/^/           /' || true
    die "stopped at release $name; after the cause is removed: install --resume"
  fi
}

# registrar_session: the registrar's DPoP key and token, from the pod operator (operator_up first);
# then register NAME SCOPE AUDIENCE registers one client. Used by install and revocation-route.
registrar_session() {
  ec_key "$secret/registrar.pem"
  printf 'user = "%s:%s"\n' "$registrar" "$(cat "$secret/registrar-secret")" > "$secret/registrar.curl"
  registrar_token() {
    local code
    confirmed "the registrar's token request at $token_url"
    code=$(curl_config="$secret/registrar.curl" dpop_call "$secret/registrar.pem" POST "$token_url" "" "$secret/registrar.http" \
      --data-urlencode grant_type=client_credentials --data-urlencode scope=connector:client_registration \
      --data-urlencode "audience=$(fact '.connector.registrar_audiences | join(" ")')")
    [ "$code" = 200 ]
  }
  # The operator's sidecar can learn of the connector a moment after its rollout.
  if ! wait_until 90 registrar_token; then
    # Both clocks: the proof carries this machine's time and the connector judges it by its own.
    local here there="not read"
    here=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    if try "the clock of the pod operator" k -n "$ns" exec operator -c curl -- date -u +%Y-%m-%dT%H:%M:%SZ; then there=$answer; else there="not read ($unread)"; fi
    die "the registrar obtained no token at $token_url; the connector's last answer: '$(if [ -s "$secret/registrar.http" ]; then sed -n 1p "$secret/registrar.http" | tr -d '\r'; else echo "none: $(tail -1 "$work/curl.err" | cut -c1-160)"; fi)', its error: '$(if [ -s "$secret/registrar.http" ]; then body_of "$secret/registrar.http" | jq -r '[.error, .error_description] | map(select(. != null)) | join(": ")' 2>&1 | cut -c1-200; fi)'. Causes to look at: the connector or the mesh rule for the account operator is not ready yet; the registrar's secret in Secret $n_connector is not the one the connector started with; or clock skew: the DPoP proof carries this machine's time (iat) and the connector judges it by the cluster's. This machine: $here; the cluster (pod operator): $there. Nothing was registered; after the cause is removed: install --resume"
  fi
  # Without a final newline: the proof's ath is the hash of the token itself.
  body_of "$secret/registrar.http" | jq -j '.access_token // empty' > "$secret/registration-token"
  [ -s "$secret/registration-token" ] || die "the connector's answer holds no registration token"
  printf 'header = "Authorization: DPoP %s"\n' "$(cat "$secret/registration-token")" > "$secret/register.curl"
  # register NAME SCOPE AUDIENCE: one client; its id to $work/client-NAME.id, its secret to the private directory.
  register() {
    local code
    confirmed "the registration of the client $1 at $register_url"
    code=$(curl_config="$secret/register.curl" dpop_call "$secret/registrar.pem" POST "$register_url" "$(ath_of "$secret/registration-token")" "$secret/register-$1.http" \
      -H 'Content-Type: application/json' --data-binary \
      "$(jq -nc --arg n "$1" --arg s "$2" --arg a "$3" --arg w "${4:-}" '{client_name: $n, grant_types: ["urn:facis:params:oauth:grant-type:verified-presentation"],
        token_endpoint_auth_method: "client_secret_basic", scope: $s, dpop_bound_access_tokens: true, audience: [$a]}
        + if $w == "" then {} else {spiffe_id: $w} end')")
    [ -n "$code" ] || die "registration of $1: no answer ($(tail -1 "$work/curl.err" | cut -c1-160)). The request may have reached the connector and created a client named $1, whose secret is then lost: look for it at the connector before install --resume, which registers it again"
    [ "$code" = 201 ] || die "registration of $1 refused: HTTP $code"
    body_of "$secret/register-$1.http" | jq -r '.client_id // empty' > "$work/client-$1.id"
    body_of "$secret/register-$1.http" | jq -j '.client_secret // empty' > "$secret/client-$1.secret"
    [ -s "$work/client-$1.id" ] && [ -s "$secret/client-$1.secret" ] || die "registration of $1: the answer holds no client id or secret"
    say "registered client $1: $(cat "$work/client-$1.id") (scope $2, audience $3${4:+, bound to $4})"
    printf '%s %s %s %s%s\n' "$1" "$(cat "$work/client-$1.id")" "$2" "$3" "${4:+ $4}" >> "$out/registrations.txt"
  }
}

# ---------------------------------------------------------------- install
install() {
  local state route name scope key id pair
  mkdir -p "$out/values"
  cp "$values_dir/slice.json" "$out/values/slice.json"
  say "== preflight"
  preflight || die "the zone is not ready: nothing was written"
  # The first thing the install writes: its lock. What preflight read is read again by each step
  # under the lock (the releases' status, the objects of the step) before that step writes.
  take_lock
  [ "$dry_run" = false ] || say "== the plan (--dry-run: nothing is written)"

  say "== 1 database"
  group_state "${database_group[@]}"; state=$group
  [ "$state" != partly ] || die "the objects of the database step exist only in part: uninstall --yes, then install"
  if [ "$state" = none ]; then
    if [ "$dry_run" = false ]; then
      hex 24 > "$secret/pg-password"; hex 24 > "$secret/pg-issuer"; hex 24 > "$secret/pg-requester"
      { printf "CREATE ROLE issuer LOGIN PASSWORD '%s';\nCREATE DATABASE issuer OWNER issuer;\n" "$(cat "$secret/pg-issuer")"
        printf "CREATE ROLE requester LOGIN PASSWORD '%s';\nCREATE DATABASE requester OWNER requester;\n" "$(cat "$secret/pg-requester")"; } > "$secret/init.sql"
      printf 'postgres://issuer:%s@ztd-postgres:5432/issuer?sslmode=disable' "$(cat "$secret/pg-issuer")" > "$secret/issuer-url"
      printf 'postgres://requester:%s@ztd-postgres:5432/requester?sslmode=disable' "$(cat "$secret/pg-requester")" > "$secret/requester-url"
      secret_doc "$secret/a.json" "$n_pg_init" "password=$secret/pg-password" "init.sql=$secret/init.sql"
      secret_doc "$secret/b.json" "$n_issuer_db" "$(fact .connector.db_key)=$secret/issuer-url"
      secret_doc "$secret/c.json" "$n_requester_db" "$(fact .store.db_key)=$secret/requester-url"
    fi
    create_group "Secret $n_pg_init (keys password, init.sql), Secret $n_issuer_db (key $(fact .connector.db_key)), Secret $n_requester_db (key $(fact .store.db_key))" "$secret/a.json" "$secret/b.json" "$secret/c.json"
  else
    say "kept       the database's Secrets exist ($n_pg_init, $n_issuer_db, $n_requester_db)"
  fi
  install_release ztd-postgres

  say "== 2 connector"
  group_state "${connector_group[@]}"; state=$group
  [ "$state" != partly ] || die "the objects of the connector step exist only in part: uninstall --yes, then install"
  if [ "$state" = none ]; then
    if [ "$dry_run" = false ]; then
      ec_key "$secret/fixture.pem"
      hex 32 > "$secret/token-hmac"; hex 32 > "$secret/registration-hmac"; hex 32 > "$secret/registrar-secret"
      pair=$(ec_xy "$secret/fixture.pem")
      jq -n --arg iss "$(fact .participant.outcome_issuer)" --arg kid "$(fact .participant.outcome_kid)" --arg x "${pair% *}" --arg y "${pair#* }" \
        '{($iss): {keys: [{kty: "EC", crv: "P-256", x: $x, y: $y, kid: $kid}]}}' > "$work/trusted-issuers.json"
      fact .slice.scope_map > "$work/scope-map.json"
      secret_doc "$secret/a.json" "$n_connector" "$(fact .connector.token_hmac)=$secret/token-hmac" "$(fact .connector.registration_hmac)=$secret/registration-hmac" "$(fact .connector.registrar_secret)=$secret/registrar-secret"
      configmap_doc "$secret/b.json" "$n_verification" "$(fact .connector.issuers_key)=$work/trusted-issuers.json" "$(fact .connector.scope_map_key)=$work/scope-map.json"
      secret_doc "$secret/c.json" "$n_fixture" "issuer-private.pem=$secret/fixture.pem"
    fi
    create_group "Secret $n_connector (keys $(fact .connector.token_hmac), $(fact .connector.registration_hmac), $(fact .connector.registrar_secret)), ConfigMap $n_verification (keys $(fact .connector.issuers_key), $(fact .connector.scope_map_key)), Secret $n_fixture (key issuer-private.pem: the fixture verifier's key)" "$secret/a.json" "$secret/b.json" "$secret/c.json"
  else
    say "kept       the connector's objects exist ($n_connector, $n_verification, $n_fixture)"
  fi
  install_release ztd-connector

  say "== 3 registrations"
  local need_store=false need_participant=false need_second=false
  group_state "${store_group[@]}"
  [ "$group" != partly ] || die "the token store's objects exist only in part: uninstall --yes, then install"
  [ "$group" = all ] || need_store=true
  group_state "${participant_group[@]}"
  [ "$group" != partly ] || die "the Participant's objects exist only in part: uninstall --yes, then install"
  [ "$group" = all ] || need_participant=true
  if [ -n "$second" ]; then
    group_state ${second_group[@]+"${second_group[@]}"}
    [ "$group" != partly ] || die "the second Participant's objects exist only in part: uninstall --yes, then install"
    [ "$group" = all ] || need_second=true
  fi
  if [ "$need_store" = false ] && [ "$need_participant" = false ] && [ "$need_second" = false ]; then
    say "kept       the clients are registered: their objects exist ($n_store, $n_acquisition, $n_participant, $n_clients${second:+, $n_second, $n_second_clients})"
  elif [ "$dry_run" = true ]; then
    operator_up
    say "would: obtain the registrar's token at $token_url (client $registrar, DPoP) from the pod operator"
    if [ "$need_store" = true ]; then
      while read -r route; do say "would: register the client $(jq -r .client_name <<<"$route") (scope $(jq -r .scope <<<"$route"), audience $upstream) at $register_url"; done < <(fact '.slice.routes[] | @json')
      say "would: create ConfigMap $n_acquisition (keys acquisition.json, issuer.pem), Secret $n_store (keys $(fact '.store.credential_keys | join(", ")'))"
    fi
    if [ "$need_participant" = true ]; then
      say "would: register the client $(fact .slice.participant.client_name) (scope $(fact .slice.participant.scope), audience $inbound$([ "$caller_binding" != true ] || echo ", bound to $participant_id")) at $register_url"
      say "would: create Secret $n_participant (keys $(fact .participant.credentials_key), $(fact .participant.outcome_key)), ConfigMap $n_clients (key participant-client-id: the id of that client, no secret)"
    fi
    if [ "$need_second" = true ]; then
      say "would: register the client $(fact .second.client_name) (scope $(fact .second.scope), audience $inbound$([ "$caller_binding" != true ] || echo ", bound to $second_id")) at $register_url"
      say "would: create Secret $n_second (keys $(fact .second.credentials_key), $(fact .second.outcome_key)), ConfigMap $n_second_clients (key participant-client-id: the id of that client, no secret)"
    fi
    say "would: delete Pod $ns/operator and ServiceAccount $ns/operator (this run's own, by name and by the label $run_label=<this run>)"
  else
    # What the earlier steps left in the cluster, when this run did not make it.
    [ -s "$secret/registrar-secret" ] || read_back "$n_connector" "$(fact .connector.registrar_secret)" "$secret/registrar-secret"
    [ -s "$secret/fixture.pem" ] || read_back "$n_fixture" issuer-private.pem "$secret/fixture.pem"
    openssl ec -in "$secret/fixture.pem" -pubout -out "$work/issuer.pem" 2>"$work/openssl.err" || die "openssl could not read the fixture key: $(tail -1 "$work/openssl.err")"
    operator_up
    registrar_session
    if [ "$need_store" = true ]; then
      # The outcome key under the name the values mount it by; the routes on a descriptor of their
      # own, as the calls in the loop have their standard input.
      local docs=("$(fact .slice.store.outcome_key)=$secret/fixture.pem") ids="{}"
      while read -r route <&3; do
        name=$(jq -r .client_name <<<"$route"); scope=$(jq -r .scope <<<"$route"); key=$(jq -r .client_secret_key <<<"$route")
        register "$name" "$scope" "$upstream"
        docs+=("$key=$secret/client-$name.secret")
        ids=$(jq -c --arg r "$(jq -r .name <<<"$route")" --arg id "$(cat "$work/client-$name.id")" '.[$r] = $id' <<<"$ids")
      done 3< <(fact '.slice.routes[] | @json')
      jq --argjson ids "$ids" '. as $f | {signing_key: $f.slice.store.signing_key, kv_prefix: $f.slice.store.kv_prefix,
        trusted_issuers: [{issuer: $f.participant.outcome_issuer, kid: $f.participant.outcome_kid, public_key_file: "/etc/token-store/issuer.pem"}],
        routes: [$f.slice.routes[] | {name, peer_zone: $f.slice.peer_zone, audience: $f.resource.audience, tenant, connector_url: $f.connector.url,
          client_id: $ids[.name], client_secret_file: ("/var/run/token-store/credentials/" + .client_secret_key), callers: [$f.store.guard_id], methods: ["POST"],
          target_prefix: ($f.participant.published + "/demo"),
          fixture_outcomes: {issuer: $f.participant.outcome_issuer, kid: $f.participant.outcome_kid,
            private_key_file: ("/var/run/token-store/credentials/" + $f.slice.store.outcome_key), role, validity_seconds: ($f.slice.store.validity_seconds // 90)}}]}' \
        "$work/facts.json" > "$work/acquisition.json"
      cp "$work/acquisition.json" "$out/acquisition.json"
      configmap_doc "$secret/a.json" "$n_acquisition" "acquisition.json=$work/acquisition.json" "issuer.pem=$work/issuer.pem"
      secret_doc "$secret/b.json" "$n_store" "${docs[@]}"
      create_group "ConfigMap $n_acquisition (keys acquisition.json, issuer.pem), Secret $n_store (keys $(fact '.store.credential_keys | join(", ")'))" "$secret/a.json" "$secret/b.json"
    fi
    if [ "$need_participant" = true ]; then
      name=$(fact .slice.participant.client_name)
      register "$name" "$(fact .slice.participant.scope)" "$inbound" "$([ "$caller_binding" != true ] || echo "$participant_id")"
      jq -n --rawfile id "$work/client-$name.id" --rawfile s "$secret/client-$name.secret" '{client_id: ($id | rtrimstr("\n")), client_secret: $s}' > "$secret/credentials.json"
      secret_doc "$secret/a.json" "$n_participant" "$(fact .participant.credentials_key)=$secret/credentials.json" "$(fact .participant.outcome_key)=$secret/fixture.pem"
      # The client's id alone, which is no secret, where prove reads it without reading a Secret.
      printf '%s' "$(cat "$work/client-$name.id")" > "$work/participant-client-id"
      configmap_doc "$secret/b.json" "$n_clients" "participant-client-id=$work/participant-client-id"
      create_group "Secret $n_participant (keys $(fact .participant.credentials_key), $(fact .participant.outcome_key)), ConfigMap $n_clients (key participant-client-id: the id of that client, no secret)" "$secret/a.json" "$secret/b.json"
    fi
    if [ "$need_second" = true ]; then
      # The second Participant's own client, for the guard's audience, with the slice's outcome signer.
      name=$(fact .second.client_name)
      register "$name" "$(fact .second.scope)" "$inbound" "$([ "$caller_binding" != true ] || echo "$second_id")"
      jq -n --rawfile id "$work/client-$name.id" --rawfile s "$secret/client-$name.secret" '{client_id: ($id | rtrimstr("\n")), client_secret: $s}' > "$secret/credentials.json"
      secret_doc "$secret/a.json" "$n_second" "$(fact .second.credentials_key)=$secret/credentials.json" "$(fact .second.outcome_key)=$secret/fixture.pem"
      printf '%s' "$(cat "$work/client-$name.id")" > "$work/second-client-id"
      configmap_doc "$secret/b.json" "$n_second_clients" "participant-client-id=$work/second-client-id"
      create_group "Secret $n_second (keys $(fact .second.credentials_key), $(fact .second.outcome_key)), ConfigMap $n_second_clients (key participant-client-id: the id of that client, no secret)" "$secret/a.json" "$secret/b.json"
    fi
    operator_down
    say "removed    Pod $ns/operator and ServiceAccount $ns/operator (this run's, by its run label)"
  fi

  say "== 4 token store"
  install_release ztd-token-store
  say "== 5 protected resource"
  install_release ztd-resource

  say "== 6 guard (release ztd-guard of the zone: waited for, not installed)"
  # guard_read: the Deployment as the cluster has it, in $g_*; a read that fails stops the run.
  # guard_rolled_out: every replica updated and ready, none unavailable, the status of this generation.
  local g_replicas g_ready g_unavailable g_updated g_generation g_observed
  guard_read() {
    ask "deployment $ns/ztd-guard" k -n "$ns" get deployment ztd-guard -o json
    answer=$(jq -er '[.spec.replicas, (.status.readyReplicas // 0), (.status.unavailableReplicas // 0), (.status.updatedReplicas // 0), .metadata.generation, (.status.observedGeneration // 0)]
      | if all(.[]; type == "number") then map(tostring) | join(" ") else empty end' <<<"$answer") || die "could not read the replicas of deployment $ns/ztd-guard from its status"
    read -r g_replicas g_ready g_unavailable g_updated g_generation g_observed <<<"$answer"
  }
  guard_rolled_out() { [ "$g_replicas" -ge 1 ] && [ "$g_ready" = "$g_replicas" ] && [ "$g_updated" = "$g_replicas" ] && [ "$g_unavailable" = 0 ] && [ "$g_observed" -ge "$g_generation" ]; }
  if [ "$dry_run" = true ]; then
    say "would: wait $GUARD_WAIT for deployment/ztd-guard and deployment/ztd-policy-evaluator to be rolled out"
    say "would: only if deployment/ztd-guard, read after the wait, reports unavailable replicas: kubectl --context $ctx -n $ns rollout restart deployment/ztd-guard, once, then wait again. A read that fails stops the run without a restart"
  else
    # The wait only waits: what decides is the Deployment as read after it, never this command's exit.
    k -n "$ns" rollout status deploy/ztd-guard --timeout="$GUARD_WAIT" > "$work/rollout.out" 2>&1 || true
    guard_read
    if guard_rolled_out; then
      say "ready      deployment/ztd-guard is rolled out ($g_ready of $g_replicas replicas ready, none unavailable); it was not restarted"
      echo "$(date -u +%FT%TZ) ready after the wait ($g_ready of $g_replicas replicas ready, none unavailable): not restarted" >> "$out/guard.txt"
    elif [ "$g_unavailable" -ge 1 ]; then
      say "the guard is not ready after $GUARD_WAIT: its Deployment, as read, reports $g_unavailable unavailable replica(s) of $g_replicas ($g_ready ready): restarting it once"
      write "kubectl rollout restart deployment/ztd-guard" -- k -n "$ns" rollout restart deploy/ztd-guard
      say "restarted  deployment/ztd-guard, once, at $(date -u +%FT%TZ)"
      echo "$(date -u +%FT%TZ) not ready after $GUARD_WAIT ($g_unavailable unavailable of $g_replicas, as read): restarted once" >> "$out/guard.txt"
      k -n "$ns" rollout status deploy/ztd-guard --timeout=300s > "$work/rollout.out" 2>&1 || true
      guard_read
      if guard_rolled_out; then
        say "ready      deployment/ztd-guard is rolled out after one restart ($g_ready of $g_replicas replicas ready, none unavailable)"
      else
        # Shown after the failure only: the run stops whatever these reads answer.
        tail -2 "$work/rollout.out" | cut -c1-260 | sed 's/^/           /' || true
        k -n "$ns" get pods -l app.kubernetes.io/name=ztd-guard 2>&1 | sed 's/^/           /' || true
        k -n "$ns" logs deploy/ztd-guard -c guard --tail=5 2>&1 | cut -c1-260 | sed 's/^/           /' || true
        die "the guard is not ready after one restart ($g_ready of $g_replicas ready, $g_unavailable unavailable); it is not restarted again. After the cause is removed: install --resume"
      fi
    else
      die "deployment/ztd-guard is not rolled out and reports no unavailable replica (replicas $g_replicas, ready $g_ready, updated $g_updated, generation $g_generation, observed $g_observed): it is not restarted on that; rollout status said: $(tail -1 "$work/rollout.out" | cut -c1-200)"
    fi
    k -n "$ns" rollout status deploy/ztd-policy-evaluator --timeout=120s >/dev/null 2>"$work/read.err" || die "deployment/ztd-policy-evaluator is not rolled out, or could not be read: $(tail -1 "$work/read.err" | cut -c1-200)"
  fi

  say "== 7 Participant"
  install_release ztd-participant
  if [ -n "$second" ]; then
    say "== 8 second Participant"
    install_release "$second"
  fi
  if [ "$dry_run" = true ]; then say "the plan ends here: nothing was written"
  else say "installed: ${releases[*]}; next: prove"; fi
}

# ---------------------------------------------------------------- prove
prove() {
  local failed=0 passed=0 name status code t0 t1 line got want route_clients served_id checks ready probe id container
  local p_connector p_store p_guard p_resource resource_selector selector pod participant_client mark_before mark_after count_before count_after deploy_json facts_unread
  note() { printf '%s\n' "$*" | tee -a "$out/cases.md"; }
  pass() { note "PASS  $*"; passed=$((passed + 1)); }
  fail() { note "FAIL  $*"; failed=$((failed + 1)); }
  for name in "${releases[@]}" ztd-guard; do
    status=$(release_status "$name")
    [ "$status" != unreadable ] || die "could not read release $name with helm status: $(helm_said)"
    [ "$status" = deployed ] || die "release $name is not deployed (${status:-not installed}): install first"
  done
  take_lock
  # Under the lock, before the first case: an earlier run's results are gone, so none of them is
  # read as this run's; from here a run that stops leaves a FAIL verdict (the trap).
  local result
  for result in cases.md verdict.txt environment.json hops-before.jsonl hops.jsonl guard-decision.jsonl token-store-substitute.jsonl \
      tokenless-guard-record.jsonl direct-receiver-log.jsonl resource-app-log-during-refusals.jsonl resource.log served.http tokenless.http \
      direct.http participant-state.json ztd-connector-readyz.json ztd-token-store-readyz.json ztd-guard-readyz.json \
      second-participant-state.json second-served.http second-resource.log second-guard-decision.jsonl unregistered-challenge.http \
      binding-other-key.http binding-own-key.http binding-guard-decision.jsonl; do
    rm -f "${out:?}/$result"
  done
  : > "$out/cases.md"
  proving=true
  note "# Authorized upstreaming (ZT-73) on the installed token path: $(date -u +%FT%TZ), context $ctx, kube-system UID $found_uid"
  # The one pod of each Deployment whose log or sidecar a case reads: by name from here on.
  one_pod ztd-connector; p_connector=$pod
  one_pod ztd-token-store; p_store=$pod
  one_pod ztd-guard; p_guard=$pod
  one_pod "$resource"; p_resource=$pod; resource_selector=$selector
  note "# each Deployment read has exactly one pod, and the cases read that pod by name: ztd-connector $p_connector, ztd-token-store $p_store, ztd-guard $p_guard, $resource $p_resource"
  # The callers of the three calls: the operator (the one caller the Participant admits) and a
  # second pod under the Participant's own account, for the two calls that must be refused. It
  # carries the Participant's name label and no instance label: no Service selects it.
  operator_up
  meshed_pod participant-probe "$(fact .participant.account)" "$participant" > "$work/probe.json"
  helper_free pod participant-probe
  probe_made=true
  write "create Pod $ns/participant-probe" -- k -n "$ns" create -f "$work/probe.json" || die "the Pod $ns/participant-probe was not created (kubectl's reason is above)"
  k -n "$ns" wait --for=condition=Ready pod/participant-probe --timeout=300s >/dev/null || die "the pod participant-probe did not become Ready"
  cluster_now() { k -n "$ns" exec operator -c curl -- date -u +%Y-%m-%dT%H:%M:%SZ; }
  # shellcheck disable=SC2016 # a go-template, not a shell expansion
  ask "ConfigMap $ns/$n_acquisition" k -n "$ns" get configmap "$n_acquisition" -o go-template='{{index .data "acquisition.json"}}'
  route_clients=$(jq -ec '[.routes[] | {name, client_id}] | select(length > 0)' <<<"$answer") || die "could not read the routes' clients from acquisition.json of ConfigMap $ns/$n_acquisition"

  note "== readiness of the three services"
  for line in "R1 ztd-connector connector $p_connector" "R2 ztd-token-store server $p_store" "R3 ztd-guard guard $p_guard"; do
    read -r id name container pod <<<"$line"
    checks=""
    if readyz "$pod" "$container" "$out/$name-readyz.json"; then
      checks=$(jq -c 'if has("checks") then [.ready, .checks] else [.ready, {down: (.down // [])}] end' "$out/$name-readyz.json" 2>"$work/read.err") || checks=""
    fi
    if ! try "deployment $ns/$name" k -n "$ns" get deployment "$name" -o json; then
      fail "$id $name readiness: $unread"
      continue
    fi
    deploy_json=$answer
    ready=$(jq -er '[(.status.readyReplicas // 0), .spec.replicas] | if all(.[]; type == "number") then map(tostring) | join("/") else empty end' <<<"$deploy_json") || ready=""
    probe=$(jq -r --arg c "$container" '[.spec.template.spec.containers[] | select(.name == $c) | .readinessProbe.httpGet.path // "none"] | join(",")' <<<"$deploy_json") || probe=""
    if [ -z "$ready" ]; then
      fail "$id $name readiness: could not read the replicas of deployment $ns/$name from its status"
    elif [ -n "$checks" ] && [ "$(jq -r '.[0]' <<<"$checks")" = true ] && [ "$(jq -r '.[1] | [.[]] | map(select((type == "string" and . != "ok") or (type == "array" and length > 0))) | length' <<<"$checks")" = 0 ] && [ "${ready%/*}" = "${ready#*/}" ] && [ "${ready%/*}" -ge 1 ]; then
      pass "$id $name: the /readyz of its pod $pod answers ready: $(jq -c '.[1]' <<<"$checks"), and its Deployment has $ready replicas ready"
    elif [ -z "$checks" ] && [ "${ready%/*}" = "${ready#*/}" ] && [ "${ready%/*}" -ge 1 ] && [ "$probe" = /readyz ]; then
      pass "$id $name: $ready replicas ready and the container's readiness probe is GET /readyz; the body could not be read through the API server's pod proxy (pod $pod), so its checks are not shown"
    elif [ -z "$checks" ] && [ "${ready%/*}" = "${ready#*/}" ] && [ "${ready%/*}" -ge 1 ] && [ -n "$probe" ] && [ "$probe" != none ]; then
      # A Deployment whose readiness probe is another path, as the chart revision that rendered the
      # release made it (an earlier guard chart probed /healthz): it is ready, and the sentence says
      # that this readiness does not ask the container's dependencies, which the path's cases show.
      pass "$id $name: $ready replicas ready; the Deployment as deployed probes GET $probe for readiness, not /readyz (the release's chart revision rendered it), so this readiness does not ask the container's dependencies, and the body could not be read through the API server's pod proxy (pod $pod): that its dependencies answer is shown by cases A2 to A5 only"
    else
      fail "$id $name readiness: /readyz of pod $pod '${checks:-not read}', replicas ready '$ready', readiness probe '${probe:-not read}'"
    fi
  done

  note "== authorized: the Participant's call through the guard"
  # The Participant bootstraps by itself after its rollout: waited for, as the proof does.
  state_ready() { fetch "$out/participant-state.json" "the Participant's /state from the pod operator" k -n "$ns" exec operator -c curl -- curl -sS -m 10 "$participant_url/state" && [ "$(jq -r .state "$out/participant-state.json" 2>"$work/read.err")" = ready ]; }
  if wait_until 120 state_ready; then
    got=$(jq -r '[.mode, .state, ([.history[].state] | join(" "))] | join("|")' "$out/participant-state.json" 2>"$work/read.err") || got=""
  else
    got=""; [ -z "$unread" ] || note "      $unread"
  fi
  if [[ $got == "token|ready|"*"presenting acquiring_token ready"* ]]; then
    pass "A1 the Participant is a token-mode backend that presented, acquired its token and is ready: $(jq -r '[.history[].state] | join(" > ")' "$out/participant-state.json")"
  else
    fail "A1 the Participant's state after 120s: '${got:-not ready, or not read}' (wanted mode token, state ready, a history through presenting, acquiring_token, ready)"
  fi
  local before=complete after=complete
  hops_snapshot "$out/hops-before.jsonl" || before=incomplete
  t0=$(cluster_now) || die "could not read the cluster's clock from the pod operator: the cases from A3 on read the logs since it"
  served_id=$(hex 16)
  confirmed "the authorized request to the Participant ($participant_url/demo)"
  code=$(ccurl operator "$out/served.http" -X POST -H 'Content-Type: application/json' \
    --data "$(jq -nc --arg id "$served_id" '{requestId: $id, correlationId: $id, resource: "sample-report", action: "read"}')" "$participant_url/demo")
  got=$(body_of "$out/served.http" | jq -r '[.mode, .outcome, .correlationId, (.safeData.report.id // .safeData.summary.id // "")] | join("|")' 2>"$work/read.err") || got=""
  if [ "$code" = 200 ] && [[ $got == "token|success|$served_id|"?* ]]; then
    pass "A2 the authorized call is answered 200, outcome success, with the resource's data ($(body_of "$out/served.http" | jq -r .reasonCode), ${got##*|}) under request $served_id"
  else
    fail "A2 the authorized call: HTTP ${code:-none (no answer: $(tail -1 "$work/curl.err" | cut -c1-160))} $(body_of "$out/served.http" | head -c 300)"
  fi
  sleep 2
  # The Participant's own client, from the ConfigMap the install wrote for this (its id, no secret).
  participant_client=""
  local clients_unread=""
  # shellcheck disable=SC2016 # a go-template, not a shell expansion
  if try "ConfigMap $ns/$n_clients" k -n "$ns" get configmap "$n_clients" --ignore-not-found -o go-template='{{index .data "participant-client-id"}}'; then
    [ "$answer" = "<no value>" ] || participant_client=$answer
  else
    clients_unread=$unread
  fi
  if ! fetch "$out/resource.log" "the log of pod $ns/$p_resource since $t0" k -n "$ns" logs "$p_resource" -c "$resource" --since-time="$t0"; then
    fail "A3 the resource's record of $served_id: $unread"
  elif [ -n "$clients_unread" ]; then
    fail "A3 the Participant's client id: $clients_unread"
  elif [ -z "$participant_client" ]; then
    fail "A3 the Participant's client id: ConfigMap $ns/$n_clients was read and does not exist or has no key participant-client-id (a slice installed before this ConfigMap was written: uninstall --yes, then install); without it the client the resource saw cannot be told from the Participant's own"
  else
    got=$(jq -rR --arg id "$served_id" 'fromjson? | select((.correlationId == $id or .requestId == $id) and .outcome == "success") | .client_id // empty' "$out/resource.log" | tail -1)
    want=$(jq -r --arg c "$got" '[.[] | select(.client_id == $c) | .name] | first // empty' <<<"$route_clients")
    if [ -n "$got" ] && [ -n "$want" ] && [ "$got" != "$participant_client" ]; then
      pass "A3 the record of $served_id in the log of pod $p_resource names the client of the token the resource verified: $got, the token store's client of the route $want (ConfigMap $n_acquisition) and not the Participant's own client $participant_client (ConfigMap $n_clients): the call arrived with the store's substituted token"
    else
      fail "A3 the record of $served_id in the log of pod $p_resource names the client '${got:-none}'; the store's route clients are $route_clients, the Participant's own is $participant_client"
    fi
  fi
  if ! fetch "$work/guard.log" "the log of pod $ns/$p_guard since $t0" k -n "$ns" logs "$p_guard" -c guard --since-time="$t0"; then
    fail "A4 the guard's decision events since $t0: $unread"
  else
    jq -cR 'fromjson? | select(.kind == "decision")' "$work/guard.log" > "$out/guard-decision.jsonl"
    got=$(jq -sc --arg p "$participant_id" '[length, ([.[] | select(.payload.state == "allowed" and (.payload.rule_id // "") != "" and ((.payload.caller_spiffe_id // $p) == $p))]
      | [length, (first // {} | .payload.rule_id), (first // {} | .correlation_id)])] | flatten' "$out/guard-decision.jsonl")
    if [ "$(jq -r '.[0]' <<<"$got")" = 1 ] && [ "$(jq -r '.[1]' <<<"$got")" = 1 ]; then
      pass "A4 the log of the guard's pod $p_guard holds one decision event since the call was sent ($t0): allowed, under the rule $(jq -r '.[2]' <<<"$got"), event $(jq -r '.[3]' <<<"$got") (the guard names its decision by its own correlation id: the event is matched by time, and by the caller where the event names it)"
    else
      fail "A4 the decision events in the log of pod $p_guard since $t0: $(jq -sc 'map({state: .payload.state, rule_id: .payload.rule_id, reason_code: .payload.reason_code})' "$out/guard-decision.jsonl"); wanted one, allowed under a rule"
    fi
  fi
  if ! fetch "$work/store.log" "the log of pod $ns/$p_store since $t0" k -n "$ns" logs "$p_store" -c server --since-time="$t0"; then
    fail "A5 the token store's request records for /internal/substitute since $t0: $unread"
  else
    jq -cR 'fromjson? | select(.msg == "request" and .path == "/internal/substitute") | {time, method, path, status, correlation_id}' "$work/store.log" > "$out/token-store-substitute.jsonl"
    got=$(jq -sc '[length, ([.[] | select(.method == "POST" and .status == 200)] | length)]' "$out/token-store-substitute.jsonl")
    if [ "$(jq -r '.[0]' <<<"$got")" -ge 1 ] && [ "$(jq -r '.[0]' <<<"$got")" = "$(jq -r '.[1]' <<<"$got")" ]; then
      pass "A5 the log of the token store's pod $p_store holds $(jq -r '.[0]' <<<"$got") request record(s) for /internal/substitute since the call was sent, each a POST answered 200 (matched by time and path: the guard passes the store no request id)"
    else
      fail "A5 the request records for /internal/substitute in the log of pod $p_store since $t0 [records, POST answered 200]: $got"
    fi
  fi
  hops_snapshot "$out/hops.jsonl" || after=incomplete
  # The receivers' accounts as their Deployments run them, not as their names suggest.
  local sa_guard="" sa_resource=""
  if try "the ServiceAccount of deployment $ns/ztd-guard" k -n "$ns" get deployment ztd-guard -o jsonpath='{.spec.template.spec.serviceAccountName}'; then sa_guard=$answer; fi
  if try "the ServiceAccount of deployment $ns/$resource" k -n "$ns" get deployment "$resource" -o jsonpath='{.spec.template.spec.serviceAccountName}'; then sa_resource=$answer; fi
  for line in "A6 $(fact .participant.account) ${sa_guard:-unread} $p_guard" "A7 ${sa_guard:-unread} ${sa_resource:-unread} $p_resource"; do
    read -r id name want pod <<<"$line"
    if [ "$name" = unread ] || [ "$want" = unread ]; then
      fail "$id: could not read the ServiceAccount of the guard or of the resource from its Deployment, so the hop's identities are not known"
      continue
    fi
    count_before=$(hop "$out/hops-before.jsonl" "$name" "$want") || count_before=""
    count_after=$(hop "$out/hops.jsonl" "$name" "$want") || count_after=""
    if [ "$before" != complete ] || [ "$after" != complete ] || [ -z "$count_before" ] || [ -z "$count_after" ]; then
      fail "$id $name -> $want: could not read the counters of a receiver's sidecar (snapshot before the call: $before, after: $after)"
    elif [ $((count_after - count_before)) -ge 1 ]; then
      pass "$id $name -> $want: $((count_after - count_before)) request(s) answered 200 over mutual_tls between the two SPIFFE identities, counted by the sidecar of the receiver's pod $pod between the snapshots before and after the call"
    else
      fail "$id $name -> $want: $((count_after - count_before)) request(s) answered 200 over mutual TLS between the snapshots, counted by the sidecar of pod $pod"
    fi
  done

  note "== unauthorized: no token at the guard, and the guard skipped"
  # The resource's container as it runs before the two calls: case N1 reads the same one after them.
  if pod_mark "$p_resource" "$resource"; then mark_before=$answer; else mark_before=""; note "      $unread"; fi
  t1=$(cluster_now) || die "could not read the cluster's clock from the pod operator: the cases T1 to N1 read the logs since it"
  confirmed "the tokenless request to the guard ($published/demo)"
  code=$(ccurl participant-probe "$out/tokenless.http" -X POST -H 'Content-Type: application/json' --data '{"resource":"sample-report","action":"read"}' "$published/demo")
  got=$(body_of "$out/tokenless.http" | jq -r '.reason_code // empty' 2>"$work/read.err") || got=""
  want=$(header_of "$out/tokenless.http" x-request-id)
  sleep 2
  if ! fetch "$work/guard.log" "the log of pod $ns/$p_guard since $t1" k -n "$ns" logs "$p_guard" -c guard --since-time="$t1"; then
    fail "T1 the tokenless call: HTTP ${code:-none}; the guard's event: $unread"
  else
    jq -cR 'fromjson? | select(.kind == "decision")' "$work/guard.log" > "$out/tokenless-guard-record.jsonl"
    line=$(jq -sr --arg id "$want" '[.[] | select(.correlation_id == $id)] | last // {} | [.payload.state, .payload.reason_code] | join(" ")' "$out/tokenless-guard-record.jsonl")
    if [ "$code" = 401 ] && { [ "$got" = TOK-MISSING ] || [ "$got" = token_absent ]; } && [ -n "$want" ] && [ "$line" = "denied $got" ] && ! grep -q safeData "$out/tokenless.http"; then
      pass "T1 the tokenless call, sent from the pod participant-probe, is refused by the guard: 401 $got, no resource data in the answer, and the log of the guard's pod $p_guard holds the denied event with that code under the correlation id the caller received ($want). The pod runs under the ServiceAccount $(fact .participant.account); the identity the guard saw is not read here"
    else
      fail "T1 the tokenless call: HTTP ${code:-none}, reason '${got:-none}', correlation id '${want:-none}', the event under it in the log of pod $p_guard: '${line:-none}'"
    fi
  fi
  confirmed "the direct request to the resource (http://$resource:8080/demo)"
  code=$(ccurl participant-probe "$out/direct.http" -X POST -H 'Content-Type: application/json' --data '{"resource":"sample-report","action":"read"}' "http://$resource:8080/demo")
  sleep 4
  if ! fetch "$work/sidecar.log" "the sidecar's log of pod $ns/$p_resource since $t1" k -n "$ns" logs "$p_resource" -c istio-proxy --since-time="$t1"; then
    fail "D1 the direct call: HTTP ${code:-none}; the resource's sidecar denial: $unread"
  else
    { grep 'rbac_access_denied' "$work/sidecar.log" || true; } | jq -cR 'fromjson?' > "$out/direct-receiver-log.jsonl"
    got=$(jq -sr --arg p "$participant_id" '[.[] | select(.source == $p)] | last // {} | [.source, (.destination // "")] | join(" -> ")' "$out/direct-receiver-log.jsonl")
    if [ "$code" = 403 ] && grep -q 'RBAC: access denied' "$out/direct.http" && [[ $got == "$participant_id -> "* ]] && ! grep -q safeData "$out/direct.http"; then
      pass "D1 the direct call, from the same pod past the guard, is refused by the resource's sidecar: 403 RBAC: access denied, no resource data in the answer, and the sidecar of pod $p_resource logged the denial for $got"
    else
      fail "D1 the direct call: HTTP ${code:-none}, the denial for the Participant's identity in the sidecar's log of pod $p_resource: '${got:-none}'"
    fi
  fi
  # N1: nothing in the resource application's log since t1. The log is read with its exit status
  # checked, from the pod and the container run that were there before t1 (same pod UID, restart
  # count and start), with that pod still the Deployment's only one: otherwise it is not read.
  if ! fetch "$work/resource-after.log" "the log of pod $ns/$p_resource since $t1" k -n "$ns" logs "$p_resource" -c "$resource" --since-time="$t1"; then
    fail "N1 the resource application's log since $t1: $unread"
  elif ! pod_mark "$p_resource" "$resource"; then
    fail "N1 the resource application's log since $t1 was read, but not whether it is the log of the container that ran at $t1: $unread"
  else
    mark_after=$answer
    try "the pods of deployment $ns/$resource" k -n "$ns" get pods -l "$resource_selector" -o jsonpath='{.items[*].metadata.name}' || answer="not read"
    if [ -z "$mark_before" ] || [ "$mark_before" != "$mark_after" ] || [ "$answer" != "$p_resource" ]; then
      fail "N1 could not read the log of the resource that ran when the refused calls were sent: pod $p_resource was '${mark_before:-not read}' (UID, restarts, start) before them and '$mark_after' at the read; the pods of the Deployment's selector ($resource_selector) now: '${answer:-none}'${unread:+ ($unread)}"
    else
      jq -cR 'fromjson? | select(.requestId != null)' "$work/resource-after.log" > "$out/resource-app-log-during-refusals.jsonl"
      got=$(jq -s 'length' "$out/resource-app-log-during-refusals.jsonl")
      if [ "$got" = 0 ]; then pass "N1 the resource application's log, read from pod $p_resource (the Deployment's only pod, the same container run as before the two refused calls: UID, restarts, start $mark_after), holds no request record since they were sent ($t1): neither reached it"
      else fail "N1 the resource application recorded ${got:-an unread number of} request(s) since $t1 in pod $p_resource"; fi
    fi
  fi

  # The second Participant, only when slice.json names one: its own client and identity at the
  # guard, the store's route of its other scope at the resource, the other answer; and a client the
  # connector never registered refused at the challenge, with the connector ready around it.
  local second_client="" second_served="" second_route=""
  if [ -n "$second" ]; then
    note "== a second Participant: its own client and identity, the route of its scope, the other answer"
    second_route=$(jq -r --arg s "$(fact .second.scope)" '[.slice.routes[] | select(.scope == $s) | .name] | first // empty' "$work/facts.json")
    second_ready() { fetch "$out/second-participant-state.json" "the second Participant's /state from the pod operator" k -n "$ns" exec operator -c curl -- curl -sS -m 10 "$second_url/state" && [ "$(jq -r .state "$out/second-participant-state.json" 2>"$work/read.err")" = ready ]; }
    if wait_until 120 second_ready; then
      got=$(jq -r '[.mode, .state, ([.history[].state] | join(" "))] | join("|")' "$out/second-participant-state.json" 2>"$work/read.err") || got=""
    else
      got=""; [ -z "$unread" ] || note "      $unread"
    fi
    if [[ $got == "token|ready|"*"presenting acquiring_token ready"* ]]; then
      pass "S1 the second Participant $second is a token-mode backend that presented, acquired its own token and is ready: $(jq -r '[.history[].state] | join(" > ")' "$out/second-participant-state.json")"
    else
      fail "S1 the second Participant's state after 120s: '${got:-not ready, or not read}' (wanted mode token, state ready, a history through presenting, acquiring_token, ready)"
    fi
    # shellcheck disable=SC2016 # a go-template, not a shell expansion
    if try "ConfigMap $ns/$n_second_clients" k -n "$ns" get configmap "$n_second_clients" --ignore-not-found -o go-template='{{index .data "participant-client-id"}}'; then
      [ "$answer" = "<no value>" ] || second_client=$answer
    else
      note "      $unread"
    fi
    t1=$(cluster_now) || die "could not read the cluster's clock from the pod operator: the cases S2 to S4 read the logs since it"
    second_served=$(hex 16)
    confirmed "the authorized request to the second Participant ($second_url/demo)"
    code=$(ccurl operator "$out/second-served.http" -X POST -H 'Content-Type: application/json' \
      --data "$(jq -nc --arg id "$second_served" '{requestId: $id, correlationId: $id, resource: "sample-report", action: "read"}')" "$second_url/demo")
    # What each answer carries: the full report or its summary (services/protectedresource, scopedResult).
    answer_kind() { body_of "$1" | jq -r 'if .safeData.report.id then "report" elif .safeData.summary.id then "summary" else "" end' 2>/dev/null; }
    got=$(body_of "$out/second-served.http" | jq -r '[.mode, .outcome, .correlationId] | join("|")' 2>"$work/read.err") || got=""
    want=$(answer_kind "$out/served.http") || want=""; line=$(answer_kind "$out/second-served.http") || line=""
    if [ "$code" = 200 ] && [ "$got" = "token|success|$second_served" ] && [ -n "$line" ] && [ -n "$want" ] && [ "$line" != "$want" ]; then
      pass "S2 the second Participant's call is answered 200, outcome success, under request $second_served, with the $line ($(body_of "$out/second-served.http" | jq -r .reasonCode)), where the first Participant's call (A2) was answered with the $want: the other scope, the other answer"
    else
      fail "S2 the second Participant's call: HTTP ${code:-none (no answer: $(tail -1 "$work/curl.err" | cut -c1-160))}, '${got:-not read}', answer '${line:-none}' (the first Participant's: '${want:-none}') $(body_of "$out/second-served.http" | head -c 300)"
    fi
    sleep 2
    if ! fetch "$out/second-resource.log" "the log of pod $ns/$p_resource since $t1" k -n "$ns" logs "$p_resource" -c "$resource" --since-time="$t1"; then
      fail "S3 the resource's record of $second_served: $unread"
    elif [ -z "$second_client" ]; then
      fail "S3 the second Participant's client id: ConfigMap $ns/$n_second_clients was read and does not exist or has no key participant-client-id"
    else
      got=$(jq -rR --arg id "$second_served" 'fromjson? | select((.correlationId == $id or .requestId == $id) and .outcome == "success") | .client_id // empty' "$out/second-resource.log" | tail -1)
      want=$(jq -r --arg c "$got" '[.[] | select(.client_id == $c) | .name] | first // empty' <<<"$route_clients")
      if [ -n "$got" ] && [ -n "$second_route" ] && [ "$want" = "$second_route" ] && [ "$got" != "$second_client" ] && [ "$got" != "$participant_client" ]; then
        pass "S3 the record of $second_served in the log of pod $p_resource names the client $got, the token store's client of the route $second_route (scope $(fact .second.scope)), not the second Participant's own client $second_client (ConfigMap $n_second_clients) nor the first's $participant_client: the call arrived with the store's token of the second Participant's route"
      else
        fail "S3 the record of $second_served in the log of pod $p_resource names the client '${got:-none}' (route '${want:-none}'); wanted the client of the route '${second_route:-none}' of the store's routes $route_clients, other than the Participants' own $second_client and $participant_client"
      fi
    fi
    if ! fetch "$work/guard.log" "the log of pod $ns/$p_guard since $t1" k -n "$ns" logs "$p_guard" -c guard --since-time="$t1"; then
      fail "S4 the guard's decision events since $t1: $unread"
    else
      jq -cR 'fromjson? | select(.kind == "decision")' "$work/guard.log" > "$out/second-guard-decision.jsonl"
      got=$(jq -sc --arg p "$second_id" '[length, ([.[] | select(.payload.state == "allowed" and (.payload.rule_id // "") != "" and .payload.caller_spiffe_id == $p)]
        | [length, (first // {} | .payload.rule_id), (first // {} | .payload.token_subject // "")])] | flatten' "$out/second-guard-decision.jsonl")
      if [ "$(jq -r '.[0]' <<<"$got")" = 1 ] && [ "$(jq -r '.[1]' <<<"$got")" = 1 ] && [ -n "$second_client" ] && [ "$(jq -r '.[3]' <<<"$got")" = "$second_client" ]; then
        pass "S4 the log of the guard's pod $p_guard holds one decision event since the second Participant's call was sent ($t1): allowed, under the rule $(jq -r '.[2]' <<<"$got"), for the caller $second_id, with the token's subject its own client $second_client (ConfigMap $n_second_clients): the guard saw the second Participant's own token"
      else
        fail "S4 the decision events in the log of pod $p_guard since $t1: $(jq -sc 'map({state: .payload.state, rule_id: .payload.rule_id, caller: .payload.caller_spiffe_id, reason_code: .payload.reason_code})' "$out/second-guard-decision.jsonl"); wanted one, allowed under a rule, for $second_id, with the token's subject its own client '${second_client:-not read}'"
      fi
    fi
    # A backend the connector never registered: an id and a secret made here, from the pod operator
    # (an identity the connector's mesh rule admits), at the challenge the Participants start with.
    # The connector's /readyz just before and after: the refusal is not the database being away.
    local before_ready="" after_ready=""
    if readyz "$p_connector" connector "$work/connector-readyz-before.json"; then before_ready=$(jq -c '[.ready, .checks]' "$work/connector-readyz-before.json" 2>/dev/null) || before_ready=""; fi
    id="unregistered-$(hex 8)"
    printf 'user = "%s:%s"\n' "$id" "$(hex 16)" > "$work/unregistered.curl"
    confirmed "the challenge of a client the connector never registered ($(fact .connector.url)/oauth2/challenge)"
    code=$(curl_config="$work/unregistered.curl" ccurl operator "$out/unregistered-challenge.http" -X POST --data-urlencode "audience=$inbound" "$(fact .connector.url)/oauth2/challenge")
    if readyz "$p_connector" connector "$work/connector-readyz-after.json"; then after_ready=$(jq -c '[.ready, .checks]' "$work/connector-readyz-after.json" 2>/dev/null) || after_ready=""; fi
    got=$(body_of "$out/unregistered-challenge.http" | jq -r '[.error // "", .reason // ""] | join(" ")' 2>"$work/read.err") || got=""
    if [ "$code" = 401 ] && [ "$got" = "invalid_client invalid_client" ] && ! grep -q 'challenge' <(body_of "$out/unregistered-challenge.http" | jq -r 'keys[]' 2>/dev/null) \
       && [ "$(jq -r '.[0]' <<<"${before_ready:-[]}")" = true ] && [ "$(jq -r '.[0]' <<<"${after_ready:-[]}")" = true ]; then
      pass "S5 a client the connector never registered ($id), sent from the pod operator, is refused at the challenge: 401 invalid_client (reason invalid_client), no challenge in the answer, so it gets no token to call the guard with; the connector's /readyz answered ready just before and just after ($after_ready)"
    else
      fail "S5 the unregistered client's challenge: HTTP ${code:-none (no answer: $(tail -1 "$work/curl.err" | cut -c1-160))}, '${got:-not read}'; the connector's /readyz before '${before_ready:-not read}', after '${after_ready:-not read}'"
    fi

    # The caller binding (caller_binding): what the second Participant could do holding the first's
    # client Secret, the one thing that keeps the two apart without it. A pod under the second
    # Participant's account and name label (no instance label: no Service selects it) obtains a
    # token of the first Participant's client with the client's Secret and fixture key, read from
    # the Secret this script made into its private directory, under a DPoP key of its own, and
    # presents it to the guard: with the proof of another key (S6), the proof check refuses it
    # before the binding is looked at; with its own key's proof (S7), which the proof check
    # accepts, the binding refuses it. Neither the Secret, the key nor the token is written under --out.
    if [ "$caller_binding" = true ]; then
      note "== the caller binding: the first Participant's client, used from the second Participant's identity"
      meshed_pod second-probe "$(fact .second.account)" "$(fact .second.name)" > "$work/second-probe.json"
      helper_free pod second-probe
      second_probe_made=true
      write "create Pod $ns/second-probe" -- k -n "$ns" create -f "$work/second-probe.json" || die "the Pod $ns/second-probe was not created (kubectl's reason is above)"
      k -n "$ns" wait --for=condition=Ready pod/second-probe --timeout=300s >/dev/null || die "the pod second-probe did not become Ready"
      read_back "$n_participant" "$(fact .participant.credentials_key)" "$secret/a-credentials.json"
      read_back "$n_participant" "$(fact .participant.outcome_key)" "$secret/a-fixture.pem"
      local a_client binding_token="" challenge="" outcome="" now t_binding s6_id="" s7_id="" grant_code="" grant_why=""
      a_client=$(jq -er '.client_id | strings' "$secret/a-credentials.json") || die "Secret $ns/$n_participant holds no client id"
      jq -er '.client_secret | strings | select(. != "")' "$secret/a-credentials.json" >/dev/null || die "Secret $ns/$n_participant holds no client secret"
      jq -r '"user = \"" + .client_id + ":" + .client_secret + "\""' "$secret/a-credentials.json" > "$secret/a-client.curl"
      confirmed "a challenge for the first Participant's client $a_client, from the pod second-probe"
      code=$(curl_config="$secret/a-client.curl" ccurl second-probe "$secret/binding-challenge.http" -X POST --data-urlencode "audience=$inbound" "$(fact .connector.url)/oauth2/challenge")
      challenge=$(body_of "$secret/binding-challenge.http" | jq -r '.challenge // empty' 2>/dev/null) || challenge=""
      if [ "$code" = 200 ] && [ -n "$challenge" ]; then
        now=$(date -u +%s)
        outcome=$(jws "$secret/a-fixture.pem" "$(jq -nc --arg k "$(fact .participant.outcome_kid)" '{alg: "ES256", typ: "facis-verification-outcome+jws", kid: $k}')" \
          "$(jq -nc --arg iss "$(fact .participant.outcome_issuer)" --arg id "$(hex 16)" --arg c "$a_client" --arg ch "$challenge" --arg a "$inbound" --arg r "$(fact .participant.role)" \
            --arg at "$(date -u -r "$now" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d "@$now" +%Y-%m-%dT%H:%M:%SZ)" \
            --arg exp "$(date -u -r "$((now + 90))" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d "@$((now + 90))" +%Y-%m-%dT%H:%M:%SZ)" \
            '{iss: $iss, outcome_id: ($id[0:8] + "-" + $id[8:12] + "-4" + $id[13:16] + "-8" + $id[17:20] + "-" + $id[20:32]), client_id: $c,
              challenge: $ch, audience: $a, claims: {role: $r}, status: "verified", verified_at: $at, expires_at: $exp}')")
        { cat "$secret/a-client.curl"
          printf 'data-urlencode = "grant_type=urn:facis:params:oauth:grant-type:verified-presentation"\n'
          printf 'data-urlencode = "outcome=%s"\n' "$outcome"
          printf 'data-urlencode = "challenge=%s"\n' "$challenge"
          printf 'data-urlencode = "audience=%s"\n' "$inbound"; } > "$secret/binding-grant.curl"
        ec_key "$secret/second-own.pem"; ec_key "$secret/second-other.pem"
        confirmed "a token of the first Participant's client $a_client, from the pod second-probe"
        grant_code=$(dpop_pod=second-probe curl_config="$secret/binding-grant.curl" dpop_call "$secret/second-own.pem" POST "$token_url" "" "$secret/binding-grant.http")
        if [ "$grant_code" = 200 ]; then binding_token=$(body_of "$secret/binding-grant.http" | jq -r '.access_token // empty' 2>/dev/null) || binding_token=""; fi
        # Only the OAuth error members of a refusal: never the token.
        grant_why=$(body_of "$secret/binding-grant.http" 2>/dev/null | jq -c '{error, reason, error_description}' 2>/dev/null) || grant_why=""
      fi
      if [ -z "$binding_token" ]; then
        fail "S6 S7 no token of the first Participant's client $a_client from the pod second-probe: challenge HTTP ${code:-none} $(body_of "$secret/binding-challenge.http" 2>/dev/null | jq -c '{error, reason}' 2>/dev/null), token request HTTP ${grant_code:-not sent} ${grant_why}"
      else
        printf '%s' "$binding_token" > "$secret/binding-token"
        t_binding=$(cluster_now) || die "could not read the cluster's clock from the pod operator: the cases S6 and S7 read the guard's log since it"
        # binding_call NAME PEM: the token at the guard from the pod second-probe, with PEM's proof.
        binding_call() {
          { printf 'header = "Authorization: DPoP %s"\n' "$binding_token"
            printf 'header = "DPoP: %s"\n' "$(dpop_proof "$2" POST "$published/demo" "$(ath_of "$secret/binding-token")" "")"; } > "$secret/$1.curl"
          curl_config="$secret/$1.curl" ccurl second-probe "$out/$1.http" -X POST -H 'Content-Type: application/json' --data '{"resource":"sample-report","action":"read"}' "$published/demo"
        }
        local s6_code s7_code
        confirmed "the first Participant's token at the guard from the pod second-probe, twice"
        s6_code=$(binding_call binding-other-key "$secret/second-other.pem"); s6_id=$(header_of "$out/binding-other-key.http" x-request-id)
        s7_code=$(binding_call binding-own-key "$secret/second-own.pem"); s7_id=$(header_of "$out/binding-own-key.http" x-request-id)
        sleep 2
        if ! fetch "$work/guard.log" "the log of pod $ns/$p_guard since $t_binding" k -n "$ns" logs "$p_guard" -c guard --since-time="$t_binding"; then
          fail "S6 S7 the guard's events: $unread"
        else
          jq -cR 'fromjson? | select(.kind == "decision")' "$work/guard.log" > "$out/binding-guard-decision.jsonl"
          # event ID: state, reason code, caller, token subject and detail of the decision event under ID.
          event() { jq -sc --arg id "$1" '[.[] | select(.correlation_id == $id)] | last // {} | .payload | [.state, .reason_code, .caller_spiffe_id, .token_subject, .detail]' "$out/binding-guard-decision.jsonl"; }
          got=$(body_of "$out/binding-other-key.http" | jq -r '.reason_code // empty' 2>/dev/null) || got=""
          line=$(event "$s6_id")
          if [ "$s6_code" = 401 ] && [ "$got" = TOK-JKT-MISMATCH ] && [ -n "$s6_id" ] && [ "$(jq -c '.[0:3]' <<<"$line")" = "$(jq -nc --arg c "$second_id" '["denied", "TOK-JKT-MISMATCH", $c]')" ] && ! grep -q safeData "$out/binding-other-key.http"; then
            pass "S6 a token of the first Participant's client $a_client, obtained from the pod second-probe (account $(fact .second.account)) with that client's Secret, presented with the proof of another key, is refused by the guard 401 TOK-JKT-MISMATCH: its decision event under $s6_id names the caller $second_id; the proof check refuses it before the binding is looked at"
          else
            fail "S6 the token with another key's proof: HTTP ${s6_code:-none}, reason '${got:-none}', request '${s6_id:-none}', the guard's event $line"
          fi
          got=$(body_of "$out/binding-own-key.http" | jq -r '.reason_code // empty' 2>/dev/null) || got=""
          line=$(event "$s7_id")
          if [ "$s7_code" = 403 ] && [ "$got" = TOK-CALLER-MISMATCH ] && [ -n "$s7_id" ] && [ "$line" = "$(jq -nc --arg c "$second_id" --arg t "$a_client" --arg d "caller_mismatch token_spiffe_id=$participant_id" '["denied", "TOK-CALLER-MISMATCH", $c, $t, $d]')" ] && ! grep -q safeData "$out/binding-own-key.http"; then
            pass "S7 the same token with the proof of the key it is bound to, which the proof check accepts, is refused by the guard 403 TOK-CALLER-MISMATCH: its decision event under $s7_id names the caller $second_id, the token's subject $a_client and the workload the client is bound to, $participant_id"
          else
            fail "S7 the token with its own key's proof: HTTP ${s7_code:-none}, reason '${got:-none}', request '${s7_id:-none}', the guard's event $line"
          fi
        fi
      fi
      rm -f "$secret"/a-credentials.json "$secret"/a-fixture.pem "$secret"/a-client.curl "$secret"/binding-* "$secret"/second-own.pem "$secret"/second-other.pem
    fi
  fi

  # This run's pods and account, removed now and waited for (by its run label).
  operator_down
  drop pod participant-probe true >/dev/null 2>"$work/drop.err" || die "could not remove this run's Pod $ns/participant-probe: $(tail -1 "$work/drop.err" | cut -c1-200); by hand: $(removal "$run_id")"
  probe_made=false
  if [ "$second_probe_made" = true ]; then
    drop pod second-probe true >/dev/null 2>"$work/drop.err" || die "could not remove this run's Pod $ns/second-probe: $(tail -1 "$work/drop.err" | cut -c1-200); by hand: $(removal "$run_id")"
    second_probe_made=false
  fi

  # The record's facts: where, and what is deployed. One that could not be read fails the run:
  # the record names no fact as null.
  facts_unread=""
  local kubernetes="" commit="" tree="" listed="" deployments=""
  if try "the server's version" k version -o json; then kubernetes=$(jq -er '.serverVersion.gitVersion | strings' <<<"$answer") || facts_unread="$facts_unread; the server's version is not in kubectl's answer"; else facts_unread="$facts_unread; $unread"; fi
  if try "the commit of this tree" git rev-parse HEAD; then commit=$answer; else facts_unread="$facts_unread; $unread"; fi
  if try "the state of this tree" git status --porcelain; then tree=$([ -n "$answer" ] && echo dirty || echo clean); else facts_unread="$facts_unread; $unread"; fi
  if try "the releases of $ns" h list -n "$ns" -o json; then listed=$answer; else facts_unread="$facts_unread; $unread"; fi
  if try "the deployments of $ns" k -n "$ns" get deployments -o json; then deployments=$answer; else facts_unread="$facts_unread; $unread"; fi
  if [ -z "$facts_unread" ]; then
    jq -n --arg uid "$found_uid" --arg context "$ctx" --arg td "$td" --arg kubernetes "$kubernetes" --arg commit "$commit" --arg tree "$tree" \
      --arg served "$served_id" --argjson routes "$route_clients" --arg participant_client "$participant_client" --argjson listed "$listed" --argjson deployments "$deployments" \
      --arg second "$second" --arg second_client "$second_client" --arg second_served "$second_served" \
      --arg names "${releases[*]} ztd-guard" --arg pc "$p_connector" --arg ps "$p_store" --arg pg "$p_guard" --arg pr "$p_resource" \
      '($names | split(" ")) as $want
      | [$want[] as $n | ($listed[] | select(.name == $n)) | {name, chart, revision, updated,
          deployments: [$deployments.items[] | select((.metadata.annotations["meta.helm.sh/release-name"] // "") == $n) | {deployment: .metadata.name, images: [.spec.template.spec.containers[].image]}]}] as $releases
      | {cluster_uid: $uid, context: $context, trustDomain: $td, kubernetes: $kubernetes, commit: $commit, tree: $tree, served_id: $served,
         route_clients: $routes, participant_client: $participant_client, pods_read: {"ztd-connector": $pc, "ztd-token-store": $ps, "ztd-guard": $pg, resource: $pr},
         releases: $releases, releases_missing: ($want - [$releases[].name])}
      + (if $second == "" then {} else {second_participant: {release: $second, client: $second_client, served_id: $second_served}} end)' > "$out/environment.json" || facts_unread="; the record could not be written from what was read"
  fi
  if [ -z "$facts_unread" ] && [ "$(jq -r '.releases_missing | length' "$out/environment.json")" != 0 ]; then
    facts_unread="; helm list -n $ns does not name: $(jq -r '.releases_missing | join(" ")' "$out/environment.json")"
  fi
  if [ -z "$facts_unread" ]; then
    pass "E1 the record's facts were all read (environment.json): the cluster, the server's version $kubernetes, this tree's commit, and the chart, revision and images of each of the $([ -z "$second" ] && echo six || echo seven) releases"
  else
    rm -f "$out/environment.json"
    fail "E1 the record's facts: could not read all of them, so environment.json is not written${facts_unread}"
  fi
  { echo "token path on $ctx ($found_uid): $([ "$failed" = 0 ] && echo PASS || echo FAIL) ($passed case(s) passed, $failed failed) at $(date -u +%FT%TZ)"; grep -E '^(PASS|FAIL) ' "$out/cases.md"; } > "$out/verdict.txt"
  proving=false
  if [ "$failed" = 0 ]; then
    note "# ZT-73 authorized upstreaming: decided PASS: the authorized call 200 with the guard's allowed event and the store's substituted token (A2-A5); the tokenless call refused by the guard (T1); the direct call refused by the resource's sidecar (D1)"
    [ -z "$second" ] || note "# the second Participant $second: its own client and identity at the guard, the store's route of its scope at the resource, the other answer (S1-S4); a client the connector never registered refused at the challenge (S5)$([ "$caller_binding" != true ] || echo "; the first Participant's client used from the second's identity, refused by the proof check (S6) and by the caller binding (S7)")"
  else
    note "# ZT-73 authorized upstreaming: NOT decided: $failed case(s) failed"
    exit 1
  fi
}

# ---------------------------------------------------------------- revocation-route
# revocation-route [--dry-run]: after the revocation scenario's provisioning on the zone (the four
# releases of scripts/install-zone/provision-revocation.sh), the store's route participant-reader:
# slice.json's revocation_route and the overlay values in --overlay DIR (default <values>/revocation-route).
# The route presents the seed Job's credential through the verification service, and the runner is
# the store's retire and acquire caller and the Participant's and resource's reset caller. In order:
# the pre-switch state kept once (the two ConfigMaps' data, in ConfigMaps <name>-base, with the three
# releases' Helm revisions as an annotation); the route's client registered, only when its secret is
# not in the store's Secret yet (secret and id in one patch); the store's acquisition and the
# connector's trusted issuers and scope map written from the copies, the connector restarted; the
# three releases upgraded with -f <values> -f <overlay>, the store rolled on its configuration's
# checksum. Run again, it rewrites the same objects from the same copies.
# revocation-route --rollback [--dry-run]: the two ConfigMaps back from their copies, the connector
# restarted, each of the three releases rolled back to its recorded pre-switch revision (helm
# rollback: the manifests as they were, whatever the charts in this tree now render), the copies
# removed. Also after a switch that stopped half-way, a release left failed included. The route's
# client stays registered at the connector and its secret in the store's Secret; a later
# revocation-route reuses them.
rev() { jq -r "$1" "$work/revocation.json"; }
revocation_facts() {
  python3 - "$values_dir" "$overlay_dir" "$work/facts.json" "$work/revocation.json" "$rollback" <<'PY' || exit 1
import json, os, sys
import yaml
vdir, odir, facts_path, out, rollback = sys.argv[1:6]
def stop(msg): sys.exit(f"install-token-path: revocation-route: {msg}")
facts = json.load(open(facts_path))
r = facts["slice"].get("revocation_route")
if not r: stop("slice.json has no revocation_route")
for k in ("name", "tenant", "scope", "client_name", "client_secret_key", "scope_map", "verification", "outcome_keys", "holder_secret", "runner"):
    if not r.get(k): stop(f"slice.json: revocation_route.{k} is not set")
if r["name"] in [x["name"] for x in facts["slice"]["routes"]]: stop(f"route {r['name']} is already one of slice.json's routes")
if r["client_secret_key"] in facts["store"]["credential_keys"]: stop(f"{r['client_secret_key']} is already one of the store's keys")
if r["scope"] not in r["scope_map"].get("scopes", []): stop("revocation_route.scope_map does not give the route's scope")
co = yaml.safe_load(open(os.path.join(vdir, "ztd-connector.yaml")))
if r["scope"] not in ((co.get("oauth") or {}).get("registrarDelegableScopes") or []):
    stop(f"ztd-connector: oauth.registrarDelegableScopes lacks the route's scope {r['scope']}")
if any(e.get("role") == r["scope_map"].get("role") and e.get("entitlement", "") == r["scope_map"].get("entitlement", "") for e in facts["slice"]["scope_map"]):
    stop("revocation_route.scope_map's role and entitlement are already mapped in slice.json's scope_map")
runner = [{"namespace": r["runner"]["namespace"], "name": r["runner"]["name"]}]
if rollback != "true":
    def load(n):
        p = os.path.join(odir, n + ".yaml")
        if not os.path.isfile(p): stop(f"{p} is missing")
        return yaml.safe_load(open(p)) or {}
    ts, re_, pa = load("ztd-token-store"), load("ztd-resource"), load("ztd-participant")
    rt = ts.get("runtime") or {}
    want_keys = sorted(facts["store"]["credential_keys"] + [r["client_secret_key"]])
    if sorted(rt.get("credentialKeys") or []) != want_keys: stop(f"overlay ztd-token-store: runtime.credentialKeys must be {want_keys}")
    if rt.get("holderSecret") != r["holder_secret"]: stop(f"overlay ztd-token-store: runtime.holderSecret must be {r['holder_secret']}")
    for k in ("retireCallers", "acquireCallers"):
        if rt.get(k) != runner: stop(f"overlay ztd-token-store: runtime.{k} must be {runner}")
    for n, doc in (("ztd-resource", re_), ("ztd-participant", pa)):
        if doc.get("resetCallers") != runner: stop(f"overlay {n}: resetCallers must be {runner}")
    want = (yaml.safe_load(open(os.path.join(vdir, "ztd-participant.yaml"))).get("callers") or []) + runner
    if pa.get("callers") != want: stop(f"overlay ztd-participant: callers must be the base's and the runner: {want}")
    if "callers" in re_: stop("overlay ztd-resource: callers must not be set; the runner reads the report through the Participant")
json.dump({"route": r}, open(out, "w"), indent=1)
PY
}
# jwk_pem JWK-FILE OUT: an EC P-256 JWK's public key as PEM (SubjectPublicKeyInfo).
jwk_pem() {
  { printf '3059301306072a8648ce3d020106082a8648ce3d030107034200'; printf '04'
    for c in x y; do jq -r ".$c" "$1" | tr '_-' '/+' | awk '{l=length($0)%4; if(l==2)$0=$0"=="; else if(l==3)$0=$0"="; print}' | base64 -d | od -An -tx1 | tr -d ' \n'; done
  } | xxd -r -p | openssl pkey -pubin -inform DER -out "$2" 2>"$work/openssl.err" || die "the verifier's outcome key is not an EC P-256 public key: $(tail -1 "$work/openssl.err")"
}
revocation_route() {
  local name status pair have_base base_acq="$n_acquisition-base" base_ver="$n_verification-base" revs_key=ztd.facis.io/pre-switch-revisions
  local rname rscope rkey rclient vissuer outcome_cm outcome_key holder missing=0
  revocation_facts
  rname=$(rev .route.name); rscope=$(rev .route.scope); rkey=$(rev .route.client_secret_key)
  rclient=$(rev .route.client_name); vissuer=$(rev .route.verification.issuer)
  outcome_cm=$(rev .route.outcome_keys.configmap); outcome_key=$(rev .route.outcome_keys.key); holder=$(rev .route.holder_secret)
  mkdir -p "$out/values/revocation-route"
  say "== preflight ($([ "$rollback" = true ] && echo rollback || echo switch))"
  bad() { say "NOT READY  $*"; missing=$((missing + 1)); }
  ok() { say "ready      $*"; }
  for name in "${releases[@]}" ztd-guard; do
    status=$(release_status "$name")
    case "$status:$name:$rollback" in
      deployed:*) ok "release $name is deployed" ;;
      failed:ztd-token-store:true | failed:ztd-resource:true | failed:ztd-participant:true) ok "release $name is in status failed: rolled back to its recorded revision" ;;
      *) bad "release $name: ${status:-not installed}$([ "$status" = unreadable ] && echo ": $(helm_said)")" ;;
    esac
  done
  for pair in "${connector_group[@]}" "${store_group[@]}" "configmap $n_clients"; do
    # shellcheck disable=SC2086 # two words
    if exists $pair && ours $pair; then ok "${pair/ //} exists, created by this script"; else bad "${pair/ //} is absent or was not created by this script"; fi
  done
  group_state "configmap $base_acq" "configmap $base_ver"; have_base=$group
  if [ "$have_base" = partly ]; then bad "only one of $base_acq and $base_ver exists: the pre-switch state is incomplete; restore the other by hand or remove it"
  elif [ "$have_base" = all ] && ! { ours configmap "$base_acq" && ours configmap "$base_ver"; }; then bad "$base_acq or $base_ver exists and is not this script's"; fi
  if [ "$rollback" = true ]; then
    if [ "$have_base" = all ]; then ok "the pre-switch copies $base_acq and $base_ver exist"; else bad "the pre-switch copies are not there ($have_base): nothing to roll back to"; fi
  else
    [ "$have_base" != all ] || ok "the pre-switch copies exist: the switch is written from them"
    [ "$have_base" != none ] || ok "no pre-switch copies yet: they are made from the current ConfigMaps and releases"
    for pair in "ztd-status-list $mgmt" "ztd-verification-service $mgmt" "ztd-seed-credential $mgmt" "ztd-scenario-hooks $ns"; do
      status=$(release_status "${pair% *}" "${pair#* }")
      if [ "$status" = deployed ]; then ok "release ${pair% *} is deployed in ${pair#* }"; else bad "release ${pair% *} in ${pair#* }: ${status:-not installed} (the provisioning installs it)"; fi
    done
    keys_of secret "$holder"
    if [[ " $keys " == *" credential.sdjwt "* ]] && [[ " $keys " == *" holder-key.pem "* ]]; then ok "Secret $holder holds credential.sdjwt and holder-key.pem (the seed Job's; values not read)"
    else bad "Secret $holder does not hold credential.sdjwt and holder-key.pem (keys read: '${keys:-none}'): the seed Job has not written the credential"; fi
    # The verifier's one outcome key, and only it: an exact issuer, one P-256 key, a kid no fixture issuer uses.
    if try "ConfigMap $ns/$outcome_cm" k -n "$ns" get configmap "$outcome_cm" --ignore-not-found -o json && [ -n "$answer" ] \
      && jq -r --arg k "$outcome_key" '.data[$k] // empty' <<<"$answer" > "$work/outcome-all.json" \
      && jq -e --arg iss "$vissuer" '.[$iss].keys | length == 1 and (.[0] | .kty == "EC" and .crv == "P-256" and (.kid | type == "string" and length > 0) and (.x | length == 43) and (.y | length == 43) and (has("d") | not))' "$work/outcome-all.json" >/dev/null 2>&1; then
      jq --arg iss "$vissuer" '{($iss): .[$iss]}' "$work/outcome-all.json" > "$work/outcome-keys.json"
      ok "ConfigMap $outcome_cm names one public P-256 outcome key of $vissuer, kid $(jq -r --arg iss "$vissuer" '.[$iss].keys[0].kid' "$work/outcome-keys.json") (only that issuer is taken)"
    else bad "ConfigMap $ns/$outcome_cm has no $outcome_key with exactly one public P-256 key of $vissuer${unread:+ ($unread)}"; fi
    local lkind lns lname
    for pair in "authorizationpolicy.security.istio.io $mgmt allow-token-store-to-verification-service" "networkpolicy.networking.k8s.io $mgmt allow-token-store-to-verification-service-ingress" "networkpolicy.networking.k8s.io $ns allow-token-store-to-verification-service-egress"; do
      read -r lkind lns lname <<<"$pair"
      if try "${lkind%%.*} $lns/$lname" k -n "$lns" get "$lkind" "$lname" --ignore-not-found -o name && [ -n "$answer" ]; then ok "the lane ${lkind%%.*} $lns/$lname exists"
      else bad "the lane ${lkind%%.*} $lns/$lname does not exist${unread:+: $unread} (the zone's releases ztd and zone-policy render it)"; fi
    done
    for name in ztd-token-store ztd-resource ztd-participant; do
      if helm template "$name" "$(chart_of "$name")" -n "$ns" -f "$values_dir/$name.yaml" -f "$overlay_dir/$name.yaml" >/dev/null 2>"$work/template.err"; then ok "chart $(chart_of "$name") renders $name with the overlay"
      else bad "chart $(chart_of "$name") refuses $name with the overlay: $(tail -1 "$work/template.err" | cut -c1-300)"; fi
    done
  fi
  [ "$missing" = 0 ] || die "revocation-route: $missing line(s) not ready: nothing was written"
  take_lock
  [ "$dry_run" = false ] || say "== the plan (--dry-run: nothing is written)"

  # mine KIND NAME: read again under the lock, just before a write: still there and this script's.
  mine() { if ! { exists "$1" "$2" && ours "$1" "$2"; }; then die "$1 $ns/$2 is gone or no longer this script's: stopped before writing it"; fi; }
  # restore_cm NAME FROM: the ConfigMap NAME's data replaced by the copy FROM's (both this script's).
  restore_cm() {
    mine configmap "$1"; mine configmap "$2"
    ask "ConfigMap $ns/$2" k -n "$ns" get configmap "$2" -o json
    jq --arg n "$1" --arg by "$created_by" --arg bl "$by_label" '{apiVersion: "v1", kind: "ConfigMap", metadata: {name: $n, labels: {($bl): $by}}, data: .data}' <<<"$answer" > "$work/cm-$1.json"
    write "replace ConfigMap $ns/$1 with the data of $ns/$2" -- k -n "$ns" replace -f "$work/cm-$1.json"
  }
  restart_connector() {
    write "kubectl rollout restart deployment/ztd-connector (it reads its trusted issuers and scope map at start)" -- k -n "$ns" rollout restart deploy/ztd-connector
    [ "$dry_run" = true ] || k -n "$ns" rollout status deploy/ztd-connector --timeout="$STEP_TIMEOUT" >/dev/null 2>"$work/read.err" || die "the connector did not roll out after its restart: $(tail -1 "$work/read.err" | cut -c1-200); after the cause is removed: revocation-route --rollback"
  }

  # settle RELEASE: its Deployments' pods are exactly their replicas (an old pod terminating after
  # Helm's wait is not counted as gone): what prove reads next is one pod per Deployment.
  settle() {
    settled() {
      ask "the Deployments and pods of release $1" k -n "$ns" get deploy,pods -l "app.kubernetes.io/instance=$1" -o json
      jq -e '([.items[] | select(.kind == "Deployment") | .spec.replicas] | add) as $want
        | [.items[] | select(.kind == "Pod" and (.metadata.ownerReferences // [] | any(.kind == "ReplicaSet")))] as $pods
        | ($pods | length) == $want and all($pods[]; .metadata.deletionTimestamp == null and .status.phase == "Running")' <<<"$answer" >/dev/null
    }
    wait_until 180 settled "$1" || die "release $1: its pods did not settle to its replicas within 180s"
  }
  if [ "$rollback" = true ]; then
    ask "ConfigMap $ns/$base_acq" k -n "$ns" get configmap "$base_acq" -o json
    local revs revs2
    revs=$(jq -r --arg a "$revs_key" '.metadata.annotations[$a] // empty' <<<"$answer")
    ask "ConfigMap $ns/$base_ver" k -n "$ns" get configmap "$base_ver" -o json
    revs2=$(jq -r --arg a "$revs_key" '.metadata.annotations[$a] // empty' <<<"$answer")
    [[ $revs =~ ^ztd-token-store=[1-9][0-9]*,ztd-resource=[1-9][0-9]*,ztd-participant=[1-9][0-9]*$ ]] && [ "$revs" = "$revs2" ] \
      || die "the copies $base_acq and $base_ver do not record the same positive pre-switch revisions ('$revs', '$revs2'): nothing is rolled back"
    for pair in ${revs//,/ }; do
      if ! { try "revision ${pair#*=} of release ${pair%=*}" h history "${pair%=*}" -n "$ns" -o json && jq -e --argjson r "${pair#*=}" 'any(.[]; .revision == $r)' <<<"$answer" >/dev/null; }; then
        die "release ${pair%=*} no longer keeps its revision ${pair#*=} (helm history): nothing is rolled back"
      fi
    done
    say "== 1 the two ConfigMaps from their pre-switch copies"
    restore_cm "$n_acquisition" "$base_acq"
    restore_cm "$n_verification" "$base_ver"
    restart_connector
    say "== 2 the three releases back to their pre-switch revisions ($revs)"
    for pair in ${revs//,/ }; do
      name=${pair%=*}
      if [ "$dry_run" = true ]; then say "would: helm --kube-context $ctx rollback $name ${pair#*=} -n $ns --wait --timeout $STEP_TIMEOUT"; continue; fi
      confirmed "helm rollback $name ${pair#*=}"
      h rollback "$name" "${pair#*=}" -n "$ns" --wait --timeout "$STEP_TIMEOUT" > "$out/revocation-rollback-$name-$stamp.log" 2>&1 \
        || die "release $name was not rolled back to revision ${pair#*=}: $(tail -1 "$out/revocation-rollback-$name-$stamp.log" | cut -c1-200); the copies are kept, run --rollback again"
      settle "$name"
      say "rolled back release $name to revision ${pair#*=}"
    done
    say "== 3 the copies removed"
    write "delete ConfigMaps $ns/$base_acq and $ns/$base_ver (this script's, by name and label)" -- \
      k -n "$ns" delete configmap -l "$by_label=$created_by,ztd.facis.io/pre-switch=true" --ignore-not-found
    if [ "$dry_run" = true ]; then say "the plan ends here: nothing was written"
    else say "rolled back: the store's acquisition and the connector's trust as before the switch, the three releases at their pre-switch revisions; the route's client $rclient stays registered and its secret stays in Secret $n_store under $rkey"; fi
    return 0
  fi

  # The planned configuration, built and checked before the first write (and in a dry run): from the
  # copies when they exist, from the current ConfigMaps otherwise; the client id is filled in later.
  local src_acq=$n_acquisition src_ver=$n_verification kid
  [ "$have_base" != all ] || { src_acq=$base_acq; src_ver=$base_ver; }
  kid=$(jq -r --arg iss "$vissuer" '.[$iss].keys[0].kid' "$work/outcome-keys.json")
  jq -r --arg iss "$vissuer" '.[$iss].keys[0]' "$work/outcome-keys.json" > "$work/outcome-jwk.json"
  jwk_pem "$work/outcome-jwk.json" "$work/outcome.pem"
  ask "ConfigMap $ns/$src_acq" k -n "$ns" get configmap "$src_acq" -o json
  jq -r '.data["acquisition.json"]' <<<"$answer" > "$work/acq-base.json"
  jq -r '.data["issuer.pem"]' <<<"$answer" > "$work/issuer.pem"
  jq -e --arg iss "$vissuer" --arg kid "$kid" --arg r "$rname" '([.trusted_issuers[] | select(.issuer == $iss or .kid == $kid)] | length == 0) and ([.routes[] | select(.name == $r)] | length == 0)' "$work/acq-base.json" >/dev/null \
    || die "the pre-switch acquisition ($src_acq) already trusts $vissuer or the kid $kid, or has a route $rname: nothing was written"
  ask "ConfigMap $ns/$src_ver" k -n "$ns" get configmap "$src_ver" -o json
  jq -r --arg k "$(fact .connector.issuers_key)" '.data[$k]' <<<"$answer" > "$work/ti-base.json"
  jq -r --arg k "$(fact .connector.scope_map_key)" '.data[$k]' <<<"$answer" > "$work/sm-base.json"
  jq -e --arg iss "$vissuer" --arg kid "$kid" '(has($iss) | not) and ([.[].keys[]?.kid] | index($kid) | not)' "$work/ti-base.json" >/dev/null \
    || die "the connector's pre-switch trusted issuers ($src_ver) already name $vissuer or the kid $kid: nothing was written"
  jq -e --argjson e "$(rev '.route.scope_map | @json')" 'map(select(.role == $e.role and (.entitlement // "") == ($e.entitlement // ""))) | length == 0' "$work/sm-base.json" >/dev/null \
    || die "the connector's pre-switch scope map ($src_ver) already maps role $(rev .route.scope_map.role) with entitlement $(rev .route.scope_map.entitlement): nothing was written"
  jq --slurpfile o "$work/outcome-keys.json" '. + $o[0]' "$work/ti-base.json" > "$work/trusted-issuers.json"
  jq --argjson e "$(rev '.route.scope_map | @json')" '. + [$e]' "$work/sm-base.json" > "$work/scope-map.json"
  say "planned    the store trusts $vissuer (kid $kid) and gains the route $rname; the connector trusts it and maps $(rev '.route.scope_map | @json')"

  say "== 1 the pre-switch state"
  if [ "$have_base" = none ]; then
    local revs="" r
    for name in ztd-token-store ztd-resource ztd-participant; do
      ask "the revision of release $name" h status "$name" -n "$ns" -o json
      r=$(jq -er '.version' <<<"$answer") || die "could not read the revision of release $name"
      revs="$revs${revs:+,}$name=$r"
    done
    : > "$work/copies.list"
    for pair in "$n_acquisition $base_acq" "$n_verification $base_ver"; do
      mine configmap "${pair% *}"
      ask "ConfigMap $ns/${pair% *}" k -n "$ns" get configmap "${pair% *}" -o json
      jq --arg n "${pair#* }" --arg by "$created_by" --arg bl "$by_label" --arg ak "$revs_key" --arg revs "$revs" \
        '{apiVersion: "v1", kind: "ConfigMap", metadata: {name: $n, labels: {($bl): $by, "ztd.facis.io/pre-switch": "true"}, annotations: {($ak): $revs}}, data: .data}' <<<"$answer" >> "$work/copies.list"
    done
    jq -s '{apiVersion: "v1", kind: "List", items: .}' "$work/copies.list" > "$work/copies.json"
    write "create ConfigMaps $ns/$base_acq and $ns/$base_ver in one call (the data before the switch, and the revisions $revs; no secret)" -- k -n "$ns" create -f "$work/copies.json"
  else
    say "kept       $base_acq and $base_ver (the switch is written from them)"
  fi

  say "== 2 the route's client"
  local client_id=""
  keys_of secret "$n_store"
  if [[ " $keys " == *" $rkey "* ]]; then
    [[ " $keys " == *" $rkey-client-id "* ]] || die "Secret $n_store holds $rkey without $rkey-client-id: the client's id is lost; remove the key $rkey from the Secret by hand, then run again (a new client is registered)"
    if [ "$dry_run" = false ]; then read_back "$n_store" "$rkey-client-id" "$work/client-id"; client_id=$(cat "$work/client-id"); fi
    say "kept       client $rclient${client_id:+: $client_id} (its secret and id are in Secret $n_store)"
  elif [ "$dry_run" = true ]; then
    operator_up
    say "would: obtain the registrar's token at $token_url and register the client $rclient (scope $rscope, audience $upstream) at $register_url"
    say "would: add the keys $rkey and $rkey-client-id to Secret $n_store in one patch, and $rname-client-id to ConfigMap $n_clients; delete this run's Pod and ServiceAccount operator"
  else
    [ -s "$secret/registrar-secret" ] || read_back "$n_connector" "$(fact .connector.registrar_secret)" "$secret/registrar-secret"
    operator_up
    registrar_session
    register "$rclient" "$rscope" "$upstream"
    client_id=$(cat "$work/client-$rclient.id")
    jq -n --arg k "$rkey" --rawfile v "$secret/client-$rclient.secret" --arg id "$client_id" '{data: {($k): ($v | @base64), ($k + "-client-id"): ($id | @base64)}}' > "$secret/patch.json"
    mine secret "$n_store"
    write "add the keys $rkey and $rkey-client-id to Secret $ns/$n_store (this script's), in one patch" -- k -n "$ns" patch secret "$n_store" --type merge --patch-file "$secret/patch.json"
    operator_down
  fi
  if [ "$dry_run" = false ]; then
    jq -n --arg k "$rname-client-id" --arg v "$client_id" '{data: {($k): $v}}' > "$work/patch-clients.json"
    mine configmap "$n_clients"
    write "set the key $rname-client-id of ConfigMap $ns/$n_clients (no secret)" -- k -n "$ns" patch configmap "$n_clients" --type merge --patch-file "$work/patch-clients.json"
  fi

  say "== 3 the store's acquisition and the connector's trust"
  local sum=""
  if [ "$dry_run" = true ]; then
    say "would: replace ConfigMap $ns/$n_acquisition: the copy's acquisition.json plus the trusted issuer $vissuer (/etc/token-store/outcome.pem) and the route $rname (verification_outcomes, holder kind file in /var/run/token-store/holder), and the key outcome.pem"
    say "would: replace ConfigMap $ns/$n_verification: the copy's trusted issuers plus $vissuer's outcome key, the copy's scope map plus $(rev '.route.scope_map | @json')"
  else
    jq --argjson r "$(rev .route)" --arg kid "$kid" --arg cid "$client_id" --arg aud "$upstream" --arg url "$(fact .connector.url)" --arg pz "$(fact .slice.peer_zone)" \
      '.trusted_issuers += [{issuer: $r.verification.issuer, kid: $kid, public_key_file: "/etc/token-store/outcome.pem"}]
       | .routes += [{name: $r.name, peer_zone: $pz, audience: $aud, tenant: $r.tenant, connector_url: $url, client_id: $cid,
           client_secret_file: ("/var/run/token-store/credentials/" + $r.client_secret_key),
           verification_outcomes: {url: $r.verification.url, timeout_seconds: ($r.verification.timeout_seconds // 8),
             holder: {kind: "file", credential_file: "/var/run/token-store/holder/credential.sdjwt", key_file: "/var/run/token-store/holder/holder-key.pem"}}}]' \
      "$work/acq-base.json" > "$work/acquisition.json"
    cp "$work/acquisition.json" "$out/values/revocation-route/acquisition.json"
    sum=$(cat "$work/acquisition.json" "$work/issuer.pem" "$work/outcome.pem" | openssl dgst -sha256 -r | cut -c1-16)
    configmap_doc "$work/cm-acq.json" "$n_acquisition" "acquisition.json=$work/acquisition.json" "issuer.pem=$work/issuer.pem" "outcome.pem=$work/outcome.pem"
    mine configmap "$n_acquisition"
    write "replace ConfigMap $ns/$n_acquisition (route $rname added)" -- k -n "$ns" replace -f "$work/cm-acq.json"
    cp "$work/trusted-issuers.json" "$work/scope-map.json" "$out/values/revocation-route/"
    configmap_doc "$work/cm-ver.json" "$n_verification" "$(fact .connector.issuers_key)=$work/trusted-issuers.json" "$(fact .connector.scope_map_key)=$work/scope-map.json"
    mine configmap "$n_verification"
    write "replace ConfigMap $ns/$n_verification ($vissuer trusted, scope map entry added)" -- k -n "$ns" replace -f "$work/cm-ver.json"
  fi
  restart_connector

  say "== 4 the three releases with the overlay"
  for name in ztd-token-store ztd-resource ztd-participant; do
    cp "$overlay_dir/$name.yaml" "$out/values/revocation-route/$name.yaml"
    set -- -f "$values_dir/$name.yaml" -f "$overlay_dir/$name.yaml"
    # The store loads its routes and keys at start: a new checksum rolls it whenever they change.
    [ "$name" != ztd-token-store ] || [ -z "$sum" ] || set -- "$@" --set-string "podAnnotations.ztd\.facis\.io/acquisition-sha256=$sum"
    if [ "$dry_run" = true ]; then say "would: helm --kube-context $ctx upgrade $name $(chart_of "$name") -n $ns $* --wait --timeout $STEP_TIMEOUT"; continue; fi
    confirmed "helm upgrade $name"
    say "upgrading release $name ... (log: $out/revocation-route-$name-$stamp.log)"
    h upgrade "$name" "$(chart_of "$name")" -n "$ns" "$@" --wait --wait-for-jobs --timeout "$STEP_TIMEOUT" > "$out/revocation-route-$name-$stamp.log" 2>&1 \
      || { tail -6 "$out/revocation-route-$name-$stamp.log" | cut -c1-300 | sed 's/^/           /'; die "release $name was not upgraded (it may be left failed); undo the whole switch with: revocation-route --rollback"; }
    settle "$name"
    say "upgraded   release $name"
  done
  if [ "$dry_run" = true ]; then say "the plan ends here: nothing was written"
  else say "switched: route $rname presents through $(rev .route.verification.url); next: prove (the fixture routes), then the runner's revoke and reset"; fi
}

# ---------------------------------------------------------------- uninstall
uninstall() {
  local name pair leftover status statuses="" kind
  [ "$yes" = true ] || die "uninstall removes the $([ -z "$second" ] && echo five || echo six) releases and the objects the install created: say --yes"
  done_line() { [ "$dry_run" = true ] || say "$*"; }
  # Before anything is removed: every one of the five releases is read. One that could not be read
  # is not "absent": the run stops, with nothing removed.
  for name in $second ztd-participant ztd-resource ztd-token-store ztd-connector ztd-postgres; do
    status=$(release_status "$name")
    [ "$status" != unreadable ] || die "could not read release $name with helm status, so it is not known to be absent: $(helm_said). Nothing was removed"
    statuses="$statuses $name=${status:-absent}"
    if [ -n "$second" ] && [ "$name" = "$second" ] && [ -n "$status" ] && ! second_ours; then
      die "release $name is not this install's second Participant: $why. Nothing was removed"
    fi
  done
  # A run's own helper objects are not this command's to remove: one that is there is of a run
  # that is active, or that died, and its removal is by hand, by that run's label.
  for pair in "serviceaccount operator" "pod operator" "pod participant-probe" "pod second-probe"; do
    # shellcheck disable=SC2086 # two words
    helper_look $pair
    [ "$helper" = absent ] || die "$helper_text. Nothing was removed"
  done
  take_lock
  # sweep RELEASE: what the release's hooks leave once it is gone (the schema Job, its account and
  # network policy): only objects that carry the release's instance label AND Helm's hook
  # annotation, and only for a release this run has just uninstalled. An object under that label
  # without the annotation, or around a release read as absent (possibly applied without Helm and
  # running), is reported and left.
  sweep() {
    if [ "$dry_run" = true ]; then say "would: delete the Jobs, ServiceAccounts and NetworkPolicies the hooks of $1 left (label app.kubernetes.io/instance=$1 and annotation helm.sh/hook), once the release is gone"; return 0; fi
    ask "the objects under the label of $1 in $ns" k -n "$ns" get job,serviceaccount,networkpolicy -l "app.kubernetes.io/instance=$1" -o json
    local hooks others
    hooks=$(jq -r '.items[] | select(.metadata.annotations["helm.sh/hook"] != null) | (.kind | ascii_downcase) + "/" + .metadata.name' <<<"$answer") || die "could not read the objects under the label of $1"
    others=$(jq -r '.items[] | select(.metadata.annotations["helm.sh/hook"] == null) | (.kind | ascii_downcase) + "/" + .metadata.name' <<<"$answer") || die "could not read the objects under the label of $1"
    for leftover in $hooks; do
      kind=${leftover%%/*}
      write "delete $leftover (left by a hook of $1)" -- k -n "$ns" delete "$kind" -l "app.kubernetes.io/instance=$1" --field-selector "metadata.name=${leftover#*/}" --ignore-not-found
      say "removed    $leftover (left by a hook of $1)"
    done
    for leftover in $others; do say "left       $leftover: under the label of $1 but not a Helm hook's"; done
  }
  for name in $second ztd-participant ztd-resource ztd-token-store ztd-connector ztd-postgres; do
    case " $statuses " in
      *" $name=absent "*) say "absent     release $name (helm status: release: not found); nothing under its label is removed" ;;
      *)
        write "helm --kube-context $ctx uninstall $name -n $ns --wait --timeout 5m" -- h uninstall "$name" -n "$ns" --wait --timeout 5m || die "release $name was not uninstalled: nothing of it, or after it, was removed"
        done_line "removed    release $name"
        case "$name" in ztd-connector | ztd-token-store) sweep "$name" ;; esac ;;
    esac
  done
  # What the install created: each only when it carries this script's label, by its name and by
  # that label. All of them are read before the first is removed: one that could not be read stops
  # the run (exists, ours) with none of them removed.
  local present="" foreign=""
  # The pre-switch copies of revocation-route, when it ran: with the slice they copy.
  for pair in ${second_group[@]+"${second_group[@]}"} "${participant_group[@]}" "${store_group[@]}" "configmap $n_acquisition-base" "configmap $n_verification-base" "${connector_group[@]}" "${database_group[@]}"; do
    # shellcheck disable=SC2086 # two words
    if ! exists $pair; then say "absent     ${pair/ //}"; continue; fi
    # shellcheck disable=SC2086 # two words
    if ours $pair; then present="$present ${pair/ //}"; else foreign="$foreign ${pair/ //}"; fi
  done
  for pair in $present; do
    write "delete $pair" -- k -n "$ns" delete "${pair%%/*}" -l "$by_label=$created_by" --field-selector "metadata.name=${pair#*/}" --ignore-not-found
    done_line "removed    $pair"
  done
  for pair in $foreign; do say "left       $pair: not created by this script"; done
  say "left       the claim $ns/ztd-postgres, when there is one: its database keeps the passwords of this install. Before a new install: kubectl -n $ns delete persistentvolumeclaim ztd-postgres"
  say "left       ztd-openbao (the two roles, the signing keys, the store's tokens under its key-value prefix) and ztd-guard: not this script's"
}

case "$command" in
  preflight) if preflight; then exit 0; else exit 1; fi ;;
  install) install ;;
  prove) prove ;;
  uninstall) uninstall ;;
  revocation-route) revocation_route ;;
esac
