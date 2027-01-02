#!/usr/bin/env bash
# The revocation slice of the scenario hooks as the zone installer renders it (docs/scenario-hooks.md):
# zone A's file with the four blocks on (stand-in digests, a test source range) renders the status
# list, the verification service, the seeded credential and the runner, and the three that name the
# demonstrator issuer, its key and its list name the same ones, from the one demonstrator block:
# status list and credential the same issuer and key, the credential's status URI the list's
# canonical URI, the verifier's status prefix that URI's directory, the runner the same list; the jwk
# header (demonstrator.headerJWK) off in the list and the credential alike by default, and on in both
# when the block sets it. The credential's default role and entitlement run the seed Job with args
# ["issue"] alone, and another pair (one with a role only too) goes as --role and --entitlement,
# never as variables. With the blocks off the plan lists none of the four; on without
# demonstrator.issuer the run stops. Zone B's file (the W-Stack check, no runner) with its three blocks
# on renders the jwk header in the list and the credential, the credential bound to the wallet's key
# and written for the token store of ztd-m3-b, the verifier calling the wallet's signer and naming
# that store as its one caller, and the list read by the verifier and the wallet's sd-jwt-service. The provisioning
# script's plan (stand-in kubectl and helm, nothing reaches a cluster) leaves the runner's objects out
# on zone B, keeps them on zone A, and refuses zone B's trust-outcome.
#
#   scripts/install-zone/revocation_test.sh
#
# Needs helm, bash 4+ and python3 with PyYAML. Exit status: the number of failed cases.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0
releases="ztd-status-list ztd-verification-service ztd-seed-credential ztd-scenario-hooks"

zone() { # zone <out> <on: 1|0> <issuer> [headerJWK: true|false]
  python3 - "$root/deployment/helm/ztd/zones/zone-a.yaml" "$1" "$2" "$3" "${4:-}" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
for b in ("statusList", "verificationService", "seedCredential", "scenarioHooks"):
    d[b]["install"] = sys.argv[3] == "1"
    d[b]["values"]["image"]["digest"] = "sha256:" + "0" * 64
d["scenarioHooks"]["values"]["service"]["sourceRanges"] = ["198.51.100.7/32"]
d["demonstrator"]["issuer"] = sys.argv[4]
if sys.argv[5]:
    d["demonstrator"]["headerJWK"] = sys.argv[5] == "true"
yaml.safe_dump(d, open(sys.argv[2], "w"), sort_keys=False)
PY
}

zone "$work/on.yaml" 1 https://issuer.zone-a.trust.facis.cloud
# shellcheck disable=SC2086 # one word per release
if ! ZONE_VALUES="$work/on.yaml" RENDER_DIR="$work/on" KUBE_CONTEXT=none "$root/scripts/install-zone/install.sh" render $releases >"$work/on.log" 2>&1; then
  echo "FAIL  the four releases do not render: $(tail -3 "$work/on.log")"; failures=$((failures + 1))
else
  python3 - "$work/on" <<'PY' || failures=$((failures + 1))
import re, sys
d = sys.argv[1]
def env(release, name):
    m = re.search(r'name: %s, value: "([^"]*)"' % name, open(f"{d}/{release}.yaml").read())
    return m.group(1) if m else None
uri = "http://status-list.ztd-mgmt.svc.cluster.local:8080/lists/participant.jwt"
checks = [
    (env("ztd-status-list", "STATUS_LIST_ISSUER"), env("ztd-seed-credential", "SEED_CREDENTIAL_ISSUER"), "issuer: status list vs credential"),
    (env("ztd-status-list", "STATUS_LIST_ISSUER"), env("ztd-scenario-hooks", "SCENARIO_HOOKS_ISSUER"), "issuer: status list vs runner"),
    (env("ztd-status-list", "STATUS_LIST_KEY_VERSION"), env("ztd-seed-credential", "SEED_CREDENTIAL_KEY_VERSION"), "key version: status list vs credential"),
    (env("ztd-status-list", "STATUS_LIST_KEY_VERSION"), "1", "key version pinned by the zone file"),
    (env("ztd-status-list", "STATUS_LIST_HEADER_JWK"), "false", "no jwk header in the lists by default"),
    (env("ztd-seed-credential", "SEED_CREDENTIAL_HEADER_JWK"), "false", "no jwk header in the credential by default"),
    (env("ztd-seed-credential", "SEED_CREDENTIAL_STATUS_URI"), uri, "credential's status URI"),
    (env("ztd-verification-service", "VERIFICATION_SERVICE_STATUS_PREFIXES"), uri.rsplit("/", 1)[0] + "/", "verifier's status prefix"),
    (env("ztd-scenario-hooks", "SCENARIO_HOOKS_STATUS_LIST_URL") + "/lists/" + env("ztd-scenario-hooks", "SCENARIO_HOOKS_STATUS_LIST_NAME") + ".jwt", uri, "runner's list"),
    (env("ztd-seed-credential", "SEED_CREDENTIAL_CALLER"), "spiffe://zone-a.trust.facis.cloud/ns/ztd-data/sa/scenario-hooks", "rotation's one caller"),
    (env("ztd-scenario-hooks", "SCENARIO_HOOKS_ROTATION_URL"), "http://seed-credential.ztd-mgmt.svc.cluster.local:8080", "runner's rotation URL"),
]
bad = [f"{what}: {a!r} != {b!r}" for a, b, what in checks if a != b or a is None]
for b in bad:
    print("FAIL ", b)
if not bad:
    print("ok    the four releases share one issuer, one status list and the rotation endpoint's one caller")
sys.exit(1 if bad else 0)
PY
fi

zone "$work/jwk.yaml" 1 https://issuer.zone-a.trust.facis.cloud true
# shellcheck disable=SC2086 # one word per release
if ! ZONE_VALUES="$work/jwk.yaml" RENDER_DIR="$work/jwk" KUBE_CONTEXT=none "$root/scripts/install-zone/install.sh" render $releases >"$work/jwk.log" 2>&1; then
  echo "FAIL  the four releases do not render with demonstrator.headerJWK: $(tail -3 "$work/jwk.log")"; failures=$((failures + 1))
elif [ "$(grep -c 'name: STATUS_LIST_HEADER_JWK, value: "true"' "$work/jwk/ztd-status-list.yaml")" -lt 1 ] ||
     ! grep -q 'name: SEED_CREDENTIAL_HEADER_JWK, value: "true"' "$work/jwk/ztd-seed-credential.yaml" ||
     grep -q 'HEADER_JWK, value: "false"' "$work/jwk/ztd-status-list.yaml" "$work/jwk/ztd-seed-credential.yaml"; then
  echo "FAIL  demonstrator.headerJWK does not reach the status list and the credential alike"; failures=$((failures + 1))
else
  echo "ok    demonstrator.headerJWK puts the jwk in the lists and the credential alike"
fi

# The rotation's caller is the runner's own account, and the endpoint stays in the management plane.
for case in renamed elsewhere by-hand; do
  python3 - "$work/on.yaml" "$work/$case.yaml" "$case" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
if sys.argv[3] == "renamed":
    d["scenarioHooks"]["values"]["serviceAccount"] = {"name": "runner.v2"}
else:
    d["seedCredential"]["namespace"] = "elsewhere"
    if sys.argv[3] == "by-hand":  # no runner in the zone file, the endpoint asked for in the release's values
        d["scenarioHooks"]["install"] = False
        d["seedCredential"]["values"]["rotation"] = {"enabled": True, "caller": "spiffe://zone-a.trust.facis.cloud/ns/ztd-data/sa/scenario-hooks"}
yaml.safe_dump(d, open(sys.argv[2], "w"), sort_keys=False)
PY
  rc=0
  ZONE_VALUES="$work/$case.yaml" RENDER_DIR="$work/$case" KUBE_CONTEXT=none "$root/scripts/install-zone/install.sh" render ztd-seed-credential >"$work/$case.log" 2>&1 || rc=$?
  if [ "$case" = renamed ] && [ "$rc" = 0 ] && grep -q 'SEED_CREDENTIAL_CALLER, value: "spiffe://[^"]*/sa/runner[.]v2"' "$work/renamed/ztd-seed-credential.yaml"; then
    echo "ok    the rotation admits a renamed runner's account"
  elif [ "$case" != renamed ] && [ "$rc" != 0 ] && grep -q "seedCredential.namespace must be" "$work/$case.log"; then
    echo "ok    the rotation endpoint outside the management plane is refused ($case)"
  else
    echo "FAIL  the rotation's caller, $case: exit $rc, $(tail -2 "$work/$case.log")"; failures=$((failures + 1))
  fi
done

# The credential's role and entitlement: the default pair runs the Job as before (no flag, which zone
# A's pinned image would refuse), and any other pair goes as the two flags, never as variables, so an
# image without them fails instead of issuing the default pair.
seed_args() { # seed_args <dir>: the seed Job's args line
  grep -E '^ +args: \["issue"' "$1/ztd-seed-credential.yaml" | sed -E 's/^ +args: //'
}
if [ "$(seed_args "$work/on")" != '["issue"]' ] || grep -qE 'SEED_CREDENTIAL_(ROLE|ENTITLEMENT)' "$work/on/ztd-seed-credential.yaml"; then
  echo "FAIL  the default pair does not run the seed Job with args [\"issue\"] alone: $(seed_args "$work/on")"; failures=$((failures + 1))
else
  echo "ok    the default pair runs the seed Job with args [\"issue\"] alone"
fi
for pair in "auditor|audit|[\"issue\", \"--role=auditor\", \"--entitlement=audit\"]" "viewer||[\"issue\", \"--role=viewer\", \"--entitlement=\"]"; do
  role=${pair%%|*}; rest=${pair#*|}; entitlement=${rest%%|*}; want=${rest#*|}
  python3 - "$work/on.yaml" "$work/pair-$role.yaml" "$role" "$entitlement" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
d["seedCredential"]["values"].setdefault("credential", {}).update(role=sys.argv[3], entitlement=sys.argv[4])
yaml.safe_dump(d, open(sys.argv[2], "w"), sort_keys=False)
PY
  if ! ZONE_VALUES="$work/pair-$role.yaml" RENDER_DIR="$work/pair-$role" KUBE_CONTEXT=none "$root/scripts/install-zone/install.sh" render ztd-seed-credential >"$work/pair-$role.log" 2>&1; then
    echo "FAIL  the credential with role $role does not render: $(tail -3 "$work/pair-$role.log")"; failures=$((failures + 1))
  elif [ "$(seed_args "$work/pair-$role")" != "$want" ] || grep -qE 'SEED_CREDENTIAL_(ROLE|ENTITLEMENT)' "$work/pair-$role/ztd-seed-credential.yaml"; then
    echo "FAIL  role $role, entitlement '$entitlement' does not go as the two flags alone: $(seed_args "$work/pair-$role")"; failures=$((failures + 1))
  else
    echo "ok    role $role, entitlement '$entitlement' goes to the seed Job as the two flags alone"
  fi
done

zone "$work/off.yaml" 0 https://issuer.zone-a.trust.facis.cloud
ZONE_VALUES="$work/off.yaml" KUBE_CONTEXT=none "$root/scripts/install-zone/install.sh" plan >"$work/off.log" 2>&1 || true
if grep -qE 'ztd-(status-list|verification-service|seed-credential|scenario-hooks)' "$work/off.log"; then
  echo "FAIL  with install false the plan still lists a revocation release"; failures=$((failures + 1))
else
  echo "ok    with install false the plan lists none of the four"
fi

zone "$work/noissuer.yaml" 1 ""
if ZONE_VALUES="$work/noissuer.yaml" KUBE_CONTEXT=none "$root/scripts/install-zone/install.sh" plan >"$work/noissuer.log" 2>&1 \
   || ! grep -q 'without demonstrator.issuer' "$work/noissuer.log"; then
  echo "FAIL  a zone without demonstrator.issuer was not refused: $(tail -2 "$work/noissuer.log")"; failures=$((failures + 1))
else
  echo "ok    without demonstrator.issuer the installer stops"
fi

python3 - "$root/deployment/helm/ztd/zones/zone-b.yaml" "$work/b.yaml" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
for b in ("statusList", "verificationService", "seedCredential"):
    d[b]["install"] = True
yaml.safe_dump(d, open(sys.argv[2], "w"), sort_keys=False)
PY
b_releases="ztd-status-list ztd-verification-service ztd-seed-credential"
# shellcheck disable=SC2086 # one word per release
if ! ZONE_VALUES="$work/b.yaml" RENDER_DIR="$work/b" KUBE_CONTEXT=none "$root/scripts/install-zone/install.sh" render $b_releases >"$work/b.log" 2>&1; then
  echo "FAIL  zone B's three releases do not render: $(tail -3 "$work/b.log")"; failures=$((failures + 1))
else
  python3 - "$work/b" <<'PY' || failures=$((failures + 1))
import re, sys
d = sys.argv[1]
def text(release):
    return open(f"{d}/{release}.yaml").read()
def env(release, name):
    m = re.search(r'name: %s, value: "([^"]*)"' % name, text(release))
    return m.group(1) if m else None
td = "zone-b.trust.facis.cloud"
checks = [
    (env("ztd-status-list", "STATUS_LIST_HEADER_JWK"), "true", "jwk header in the lists"),
    (env("ztd-seed-credential", "SEED_CREDENTIAL_HEADER_JWK"), "true", "jwk header in the credential"),
    (env("ztd-seed-credential", "SEED_CREDENTIAL_HOLDER_TRANSIT_MOUNT"), "ocm/zone-b", "credential bound in the wallet's engine"),
    (env("ztd-seed-credential", "SEED_CREDENTIAL_HOLDER_TRANSIT_KEY"), "wallet-zone-b", "credential bound to the wallet's key"),
    (env("ztd-seed-credential", "SEED_CREDENTIAL_ISSUER"), env("ztd-status-list", "STATUS_LIST_ISSUER"), "issuer: status list vs credential"),
    (env("ztd-verification-service", "VERIFICATION_SERVICE_WSTACK_URL"), "http://ocm-wallet-signer.ztd-mgmt.svc:8080", "verifier calls the wallet's signer"),
    (env("ztd-verification-service", "VERIFICATION_SERVICE_CALLERS"), f"spiffe://{td}/ns/ztd-m3-b/sa/ztd-token-store", "verifier's one caller"),
    (bool(re.search(r"kind: Role\n(?:.*\n){0,4}  namespace: ztd-m3-b", text("ztd-seed-credential"))), True, "credential's Secret in ztd-m3-b"),
    (f'"{td}/ns/ztd-mgmt/sa/ocm-wallet-sdjwt"' in text("ztd-status-list"), True, "list read by the wallet's sd-jwt-service"),
    (f'"{td}/ns/ztd-mgmt/sa/verification-service"' in text("ztd-status-list"), True, "list read by the verifier"),
]
bad = [f"{what}: {a!r} != {b!r}" for a, b, what in checks if a != b or a is None]
for b in bad:
    print("FAIL  zone B", b)
if not bad:
    print("ok    zone B: the jwk header, the wallet-bound credential for ztd-m3-b's store, the verifier calling the signer")
sys.exit(1 if bad else 0)
PY
fi

# The provisioning plan with stand-in tools: kubectl finds no object, no role hooks and no OpenBao;
# helm has no release and dry-runs to an empty manifest. Each call is logged.
mkdir -p "$work/bin"
cat > "$work/bin/kubectl" <<'SH'
#!/usr/bin/env bash
echo "kubectl $*" >> "$STUB_LOG"
# A Secret named in STUB_SECRETS exists; every other read finds nothing. A read with
# --ignore-not-found answers empty for a missing one, and STUB_SECRET_KEYS for one that exists (the
# names of its keys, one per line, as the go-template prints them).
# A read with -o name answers the object's name; the claims named in STUB_PVCS exist; a read of
# the url of verification-service-database answers STUB_URL; STUB_FAIL_READS makes every read fail.
[ -z "${STUB_FAIL_READS:-}" ] || [[ " $* " != *" get "* ]] || exit 1
# exec: its stdin is added to STUB_STDIN. A login (sh -c, the role its last argument) fails with
# STUB_FAIL_LOGIN (1: every role; else the role named); a wrong password (not-...) is refused with
# PostgreSQL's message, let in with STUB_TRUST (1 or the role), or fails as a transport error with
# STUB_TRANSPORT. psql fails with STUB_FAIL_EXEC, and once it ran the Secret named in STUB_APPEARS
# exists. The lock ConfigMap's create fails with STUB_LOCKED (another run's lock, its owner someone
# else's); a created one answers the owner it was created with, uid uid-1, resourceVersion 7. Its
# delete keeps the body in STUB_LOG.delete and fails with STUB_DELETE_CONFLICT. The URL Secret is read
# at resourceVersion 5; at the write it is at STUB_URL_LATER, or gone with STUB_URL_GONE; with
# STUB_URL_VANISHES it goes away just after that check.
# A service printing its public key prints STUB_KEYS.
case " $* " in *" /status-list issuer-key "*|*" /verification-service trust-set "*) printf '%s\n' "${STUB_KEYS:-}"; exit 0 ;; esac
[ -e "$STUB_LOG.appeared" ] && STUB_SECRETS="${STUB_SECRETS:-} $STUB_APPEARS"
[ -e "$STUB_LOG.vanished" ] && STUB_SECRETS=${STUB_SECRETS//verification-service-database/}
if [[ " $* " == *" exec "* ]]; then
  in=$(cat); printf '%s\n' "$in" >> "${STUB_STDIN:-/dev/null}"
  if [[ " $* " == *" sh -c "* ]]; then
    role=${*: -1}
    if [ "${STUB_FAIL_LOGIN:-}" = 1 ] || [ "${STUB_FAIL_LOGIN:-}" = "$role" ]; then exit 1; fi
    if [[ $in == not-* ]]; then
      if [ "${STUB_TRUST:-}" = 1 ] || [ "${STUB_TRUST:-}" = "$role" ]; then exit 0; fi
      if [ -n "${STUB_TRANSPORT:-}" ]; then echo "error: unable to upgrade connection: container not found"; exit 1; fi
      echo "psql: error: connection to server at \"10.0.0.9\", port 5432 failed: FATAL:  password authentication failed for user \"$role\""; exit 2
    fi
    exit 0
  fi
  [ -z "${STUB_FAIL_EXEC:-}" ] || exit 1
  [ -z "${STUB_APPEARS:-}" ] || : > "$STUB_LOG.appeared"
  exit 0
fi
if [[ " $* " == *" create configmap "* ]]; then
  [ -z "${STUB_LOCKED:-}" ] || exit 1
  for a in "$@"; do [[ $a == --from-literal=owner=* ]] && printf '%s' "${a#--from-literal=owner=}" > "$STUB_LOG.owner"; done
  exit 0
fi
if [[ " $* " == *" get configmap "*"{.data.owner}"* ]]; then
  if [ -n "${STUB_LOCKED:-}" ]; then printf 'another-run uid-9 9'; else printf '%s uid-1 7' "$(cat "$STUB_LOG.owner" 2>/dev/null)"; fi; exit 0
fi
if [[ " $* " == *" delete --raw "* ]]; then cat > "$STUB_LOG.delete"; [ -z "${STUB_DELETE_CONFLICT:-}" ] || exit 1; exit 0; fi
if [[ " $* " == *" get pvc "*" --ignore-not-found "* ]]; then
  for n in ${STUB_PVCS:-}; do [[ " $* " == *" $n "* ]] && echo "persistentvolumeclaim/$n"; done
  exit 0
fi
if [[ " $* " == *" get secret verification-service-database "*"{.data.url}"* ]]; then printf '5 %s' "$(printf '%s' "${STUB_URL:-}" | base64 | tr -d '\n')"; exit 0; fi
if [[ " $* " == *" get secret verification-service-database "*"{.metadata.resourceVersion}"* ]]; then
  [ -n "${STUB_URL_GONE:-}" ] || printf '%s' "${STUB_URL_LATER:-5}"
  [ -z "${STUB_URL_VANISHES:-}" ] || : > "$STUB_LOG.vanished"; exit 0
fi
if [[ " $* " == *" get secret "*" --ignore-not-found "* ]]; then
  for n in ${STUB_SECRETS:-}; do
    [[ " $* " == *" $n "* ]] || continue
    if [[ " $* " == *" -o name "* ]]; then echo "secret/$n"; else printf '%s\n' ${STUB_SECRET_KEYS:-}; fi
    exit 0
  done
  exit 0
fi
case " $* " in *" get secret "*) for n in ${STUB_SECRETS:-}; do [[ " $* " == *" $n "* ]] && exit 0; done; exit 1 ;; *" get "*) exit 1 ;; esac
exit 0
SH
cat > "$work/bin/helm" <<'SH'
#!/usr/bin/env bash
echo "helm $*" >> "$STUB_LOG"
case " $* " in *" get manifest "*) exit 1 ;; *" --dry-run=server"*) printf 'MANIFEST:\n---\nNOTES:\n' ;; esac
exit 0
SH
chmod +x "$work/bin/kubectl" "$work/bin/helm"
echo stand-in > "$work/seed-token"
provision() { # provision <zone file> <values dir> <phase> <log>
  STUB_LOG="$4.calls" PATH="$work/bin:$PATH" PROVISION_ZONE_FILE="$1" PROVISION_VALUES_DIR="$2" \
    "$root/scripts/install-zone/provision-revocation.sh" "$3" > "$4" 2>&1
}
values_b="$root/deployment/helm/values/token-path/zone-b"
values_a="$root/deployment/helm/values/token-path/zone-a"
zone_b="$root/deployment/helm/ztd/zones/zone-b.yaml"
zone_a="$root/deployment/helm/ztd/zones/zone-a.yaml"
if provision "$zone_b" "$values_b" databases "$work/pb-db" && provision "$zone_b" "$values_b" secrets "$work/pb-sec" \
   && grep -q '^PLAN helm   verification-postgres in ztd-mgmt' "$work/pb-db" \
   && grep -q '^PLAN skip   role and database hooks' "$work/pb-db" && grep -q '^PLAN skip   secrets scenario-hooks-bearer' "$work/pb-sec" \
   && [ "$(grep -c '^PLAN skip   secret ztd-mgmt/.*-openbao (.* logs in with Kubernetes auth)' "$work/pb-sec")" = 3 ] \
   && ! grep -q 'ztd-data' "$work/pb-db.calls" "$work/pb-sec.calls"; then
  echo "ok    zone B's provisioning plan leaves the runner's objects and ztd-data alone, and asks for no OpenBao token"
else
  echo "FAIL  zone B's provisioning plan: $(cat "$work/pb-db" "$work/pb-sec" | tail -4 | tr '\n' ' ')"; failures=$((failures + 1))
fi
if ! provision "$zone_b" "$values_b" trust-outcome "$work/pb-out" && grep -q 'declares no runner' "$work/pb-out"; then
  echo "ok    zone B's trust-outcome is refused: no runner"
else
  echo "FAIL  zone B's trust-outcome was not refused: $(tail -2 "$work/pb-out")"; failures=$((failures + 1))
fi
# A zone whose seed Job logs in with a token: its Secret is created from the file, kept when it exists
# (the file's variable unset then), and the run stops when it is missing and no file is named.
python3 - "$zone_b" "$work/zone-token.yaml" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
d["seedCredential"]["values"]["openbao"] = {"existingSecret": "seed-credential-openbao"}
yaml.safe_dump(d, open(sys.argv[2], "w"), sort_keys=False)
PY
if SEED_TOKEN_FILE="$work/seed-token" provision "$work/zone-token.yaml" "$values_b" secrets "$work/pb-tok" \
   && grep -q '^PLAN create secret ztd-mgmt/seed-credential-openbao' "$work/pb-tok" \
   && STUB_SECRETS="seed-credential-openbao" provision "$work/zone-token.yaml" "$values_b" secrets "$work/pb-keep" \
   && grep -q '^PLAN keep   secret ztd-mgmt/seed-credential-openbao (exists)' "$work/pb-keep" \
   && ! provision "$work/zone-token.yaml" "$values_b" secrets "$work/pb-none" && grep -q 'SEED_TOKEN_FILE must name' "$work/pb-none"; then
  echo "ok    a token login's Secret is created from its file, kept when it exists, and refused without either"
else
  echo "FAIL  a token login's Secret: $(tail -2 "$work/pb-tok" "$work/pb-keep" "$work/pb-none" | tr '\n' ' ')"; failures=$((failures + 1))
fi
# The verifier's trust takes the issuer's key from the running status list, and only a public key of that issuer.
c=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
jwk='"kty":"EC","crv":"P-256","x":"'$c'","y":"'$c'","kid":"demonstrator-issuer-v1"'
iss=https://issuer.zone-b.trust.facis.cloud
if STUB_KEYS="{\"$iss\":{\"keys\":[{$jwk}]}}" provision "$zone_b" "$values_b" trust-issuer "$work/pb-trust" \
   && grep -q '^PLAN apply  configmap ztd-mgmt/verification-service-trust' "$work/pb-trust"; then
  echo "ok    trust-issuer writes the key the status list prints"
else
  echo "FAIL  trust-issuer: $(tail -2 "$work/pb-trust" | tr '\n' ' ')"; failures=$((failures + 1))
fi
n=0
for keys in "" "{\"https://another.invalid\":{\"keys\":[{$jwk}]}}" "{\"$iss\":{\"keys\":[]}}" "{\"$iss\":{\"keys\":[{$jwk,\"d\":\"d\"}]}}" \
  "{\"d\":\"private\"}{\"$iss\":{\"keys\":[{$jwk}]}}" "{\"$iss\":{\"keys\":[{${jwk/issuer-v1/issuer-v2}}]}}" \
  "{\"$iss\":{\"keys\":[{${jwk/P-256/P-384}}]}}" "{\"$iss\":{\"keys\":[{${jwk/$c/x}}]}}"; do
  n=$((n + 1))
  if ! STUB_KEYS=$keys provision "$zone_b" "$values_b" trust-issuer "$work/pb-trust-$n" && ! grep -q 'configmap' "$work/pb-trust-$n"; then
    echo "ok    trust-issuer refuses an answer that is not one public key of the issuer ($n)"
  else
    echo "FAIL  trust-issuer took: $keys"; failures=$((failures + 1))
  fi
done
# The seeded credential's Secret holding a generated holder key: every phase stops before it writes.
if ! STUB_SECRETS="seeded-credential" STUB_SECRET_KEYS="credential.sdjwt holder-key.pem" provision "$zone_b" "$values_b" databases "$work/pb-seed" \
   && grep -q 'ztd-m3-b/seeded-credential holds holder-key.pem' "$work/pb-seed" && ! grep -qE '^PLAN (create|helm|apply)' "$work/pb-seed"; then
  echo "ok    zone B stops before it writes when seeded-credential holds a generated holder key"
else
  echo "FAIL  zone B went on over a seeded-credential with a generated holder key: $(tail -2 "$work/pb-seed" | tr '\n' ' ')"; failures=$((failures + 1))
fi
if STUB_SECRETS="seeded-credential" STUB_SECRET_KEYS="credential.sdjwt" provision "$zone_b" "$values_b" databases "$work/pb-seed-wallet" \
   && grep -q '^PLAN helm   verification-postgres in ztd-mgmt' "$work/pb-seed-wallet"; then
  echo "ok    a seeded-credential with the credential alone (bound to the wallet) does not stop zone B"
else
  echo "FAIL  a wallet-bound seeded-credential stopped zone B: $(tail -2 "$work/pb-seed-wallet" | tr '\n' ' ')"; failures=$((failures + 1))
fi
# One database Secret without the other: the run stops, and says to keep the claim and put the missing one back.
# (Without the claim, the URL's Secret alone: no database yet, so the init Secret is put back with the URL's password.)
for pair in "verification-postgres-init:verification-service-database:keep the claim ztd-postgres in ztd-mgmt" \
            "verification-service-database:verification-postgres-init:there is no claim ztd-postgres"; do
  IFS=: read -r there missing says <<<"$pair"
  if ! STUB_SECRETS="$there" provision "$zone_b" "$values_b" databases "$work/pb-$there" \
     && grep -q "$says" "$work/pb-$there" && grep -q "put back $missing" "$work/pb-$there" \
     && ! grep -qiE 'remove|delete' "$work/pb-$there"; then
    echo "ok    $there without $missing: $says, put back $missing, nothing to delete"
  else
    echo "FAIL  $there without $missing: $(tail -2 "$work/pb-$there" | tr '\n' ' ')"; failures=$((failures + 1))
  fi
done
# A password lost with its Secret while the claim holds the database: the run stops before it writes,
# unless a rotation is asked for, which sets the new passwords first; a rotation with nothing lost,
# and a read that fails, stop the run too.
url="postgres://verification:$(printf '%048d' 7 | tr 0 a)@ztd-postgres.ztd-mgmt.svc:5432/verification?sslmode=disable"
check_db() { # check_db <name> <expect: stop|go> <pattern> [VAR=value...]
  local name=$1 want=$2 pattern=$3 log="$work/db-$1"; shift 3
  if env STUB_LOG="$log.calls" PATH="$work/bin:$PATH" PROVISION_ZONE_FILE="$zone_b" PROVISION_VALUES_DIR="$values_b" "$@" \
       "$root/scripts/install-zone/provision-revocation.sh" databases > "$log" 2>&1; then got=go; else got=stop; fi
  if [ "$got" = "$want" ] && grep -qE "$pattern" "$log" && { [ "$want" = go ] || ! grep -qE '^PLAN (create|helm|rotate)' "$log"; } \
     && ! grep -qiE 'remove|delete' "$log"; then
    echo "ok    $name"
  else
    echo "FAIL  $name: $got: $(tail -2 "$log" | tr '\n' ' ')"; failures=$((failures + 1))
  fi
}
check_db "both database Secrets lost under the claim: stop, restore or rotate" stop 'restore both Secrets from a backup.*PROVISION_ROTATE_VERIFIER_DATABASE=yes' \
  STUB_PVCS=ztd-postgres
check_db "both lost under the claim, rotation asked: both roles rotated, then both Secrets" go \
  'PLAN rotate passwords of the roles verification postgres' STUB_PVCS=ztd-postgres PROVISION_ROTATE_VERIFIER_DATABASE=yes
if ! grep -q '^PLAN create secret ztd-mgmt/verification-postgres-init' "$work/db-both lost under the claim, rotation asked: both roles rotated, then both Secrets" \
   || ! grep -q '^PLAN create secret ztd-mgmt/verification-service-database' "$work/db-both lost under the claim, rotation asked: both roles rotated, then both Secrets"; then
  echo "FAIL  the rotation does not write both Secrets"; failures=$((failures + 1))
fi
check_db "only the URL under the claim: stop, the superuser's password is lost" stop 'superuser password was in the lost Secret.*PROVISION_ROTATE_VERIFIER_DATABASE=yes' \
  STUB_PVCS=ztd-postgres STUB_SECRETS=verification-service-database
check_db "only the URL under the claim, rotation asked: the superuser rotated, the init Secret from the URL's password" go \
  'PLAN rotate passwords of the roles postgres in' STUB_PVCS=ztd-postgres STUB_SECRETS=verification-service-database STUB_URL="$url" PROVISION_ROTATE_VERIFIER_DATABASE=yes
check_db "only the URL under the claim, a URL of another shape: stop" stop 'is not postgres://verification:<password>@' \
  STUB_PVCS=ztd-postgres STUB_SECRETS=verification-service-database STUB_URL=postgres://other@host PROVISION_ROTATE_VERIFIER_DATABASE=yes
check_db "the init Secret alone under the claim, rotation asked: stop, put the URL back (nothing is lost)" stop 'put back verification-service-database' \
  STUB_PVCS=ztd-postgres STUB_SECRETS=verification-postgres-init PROVISION_ROTATE_VERIFIER_DATABASE=yes
# The rotation applied: under the lock, taken before the first read of the database Secrets and
# released after the last write, the new passwords reach psql on stdin, never a command line, and each
# logs in (a wrong one does not) before any Secret is written. A psql that fails, a login that fails,
# a wrong password let in, a lock held by another run and a Secret that appears meanwhile stop the run.
rot() { # rot <log> [VAR=value...]
  local log=$1; shift
  : > "$log.stdin"; : > "$log.calls"
  env STUB_LOG="$log.calls" STUB_STDIN="$log.stdin" PATH="$work/bin:$PATH" PROVISION_ZONE_FILE="$zone_b" PROVISION_VALUES_DIR="$values_b" \
    STUB_PVCS=ztd-postgres PROVISION_ROTATE_VERIFIER_DATABASE=yes "$@" \
    "$root/scripts/install-zone/provision-revocation.sh" --apply databases > "$log" 2>&1
}
if rot "$work/rot-apply"; then
  pws=$(sed -n "s/^ALTER ROLE [a-z]* PASSWORD '\([0-9a-f]*\)';\$/\1/p" "$work/rot-apply.stdin")
  exec_at=$(grep -n ' exec -i deploy/ztd-postgres ' "$work/rot-apply.calls" | head -1 | cut -d: -f1 || true)
  create_at=$(grep -n ' create secret generic ' "$work/rot-apply.calls" | head -1 | cut -d: -f1 || true)
  last_create=$(grep -n ' create secret generic ' "$work/rot-apply.calls" | tail -1 | cut -d: -f1 || true)
  lock_at=$(grep -n ' create configmap verifier-database-rotation ' "$work/rot-apply.calls" | head -1 | cut -d: -f1 || true)
  read_at=$(grep -n ' get secret verification-postgres-init ' "$work/rot-apply.calls" | head -1 | cut -d: -f1 || true)
  unlock_at=$(grep -n ' delete --raw /api/v1/namespaces/ztd-mgmt/configmaps/verifier-database-rotation ' "$work/rot-apply.calls" | tail -1 | cut -d: -f1 || true)
  refusals=$(grep -c 'password authentication failed' "$work/rot-apply" || true)
  logins=$(grep -c ' exec -i deploy/ztd-postgres -c postgres -- sh -c ' "$work/rot-apply.calls" || true)
  leaked=no; for p in $pws; do grep -qF "$p" "$work/rot-apply.calls" "$work/rot-apply" && leaked=yes; done
  if [ "$(wc -w <<<"$pws")" -eq 2 ] && grep -q '^SET log_statement = none;$' "$work/rot-apply.stdin" && [ "$leaked" = no ] \
     && [ -n "$exec_at" ] && [ -n "$create_at" ] && [ "$exec_at" -lt "$create_at" ] \
     && [ "$(grep -c ' create secret generic verification-' "$work/rot-apply.calls" || true)" -eq 2 ] \
     && [ "$logins" -eq 4 ] && [ "$refusals" -eq 0 ] && [ -n "$lock_at" ] && [ -n "$read_at" ] && [ "$lock_at" -lt "$read_at" ] \
     && [ -n "$unlock_at" ] && [ "$unlock_at" -gt "$last_create" ] \
     && grep -qF '"preconditions":{"uid":"uid-1","resourceVersion":"7"}' "$work/rot-apply.calls.delete"; then
    echo "ok    the rotation applied: under the lock, two passwords on psql's stdin, in no argument or output, each logged in and a wrong one refused by PostgreSQL per role, before both Secrets are written, the lock deleted by uid and resourceVersion"
  else
    echo "FAIL  the rotation applied: $(wc -w <<<"$pws") passwords, leaked $leaked, exec at ${exec_at:-none}, first create at ${create_at:-none}, $logins logins, lock at ${lock_at:-none} (first read ${read_at:-none}), unlock at ${unlock_at:-none} (last create ${last_create:-none})"; failures=$((failures + 1))
  fi
else
  echo "FAIL  the rotation applied did not run: $(tail -2 "$work/rot-apply" | tr '\n' ' ')"; failures=$((failures + 1))
fi
# Only the init Secret lost: the URL Secret is there and kept, only the superuser rotated, the init
# Secret written with the URL's password, and the run goes on to the release.
if rot "$work/rot-url" STUB_SECRETS=verification-service-database STUB_URL="$url" \
   && grep -q ' create secret generic verification-postgres-init ' "$work/rot-url.calls" \
   && ! grep -q ' create secret generic verification-service-database ' "$work/rot-url.calls" \
   && grep -q '^APPLY keep   secret ztd-mgmt/verification-service-database' "$work/rot-url" \
   && [ "$(grep -c "^ALTER ROLE postgres PASSWORD" "$work/rot-url.stdin" || true)" -eq 1 ] && ! grep -q '^ALTER ROLE verification' "$work/rot-url.stdin" \
   && grep -q ' delete --raw /api/v1/namespaces/ztd-mgmt/configmaps/verifier-database-rotation ' "$work/rot-url.calls"; then
  echo "ok    the rotation applied with the URL Secret there: kept, the superuser rotated, the init Secret written, the lock released"
else
  echo "FAIL  the rotation with the URL Secret there: $(tail -2 "$work/rot-url" | tr '\n' ' ')"; failures=$((failures + 1))
fi
rot_stops() { # rot_stops <name> <pattern> <the lock released: yes|no> <secret not written> VAR=value...
  local name=$1 pattern=$2 released=$3 unwritten=$4 log="$work/rot-$1"; shift 4
  if ! rot "$log" "$@" && grep -qE "$pattern" "$log" && ! grep -q " create secret generic $unwritten" "$log.calls" \
     && { [ "$released" = yes ] && grep -q ' delete --raw /api/v1/namespaces/ztd-mgmt/configmaps/verifier-database-rotation ' "$log.calls" \
          || { [ "$released" = no ] && ! grep -q ' delete ' "$log.calls" && ! grep -q ' exec ' "$log.calls"; }; }; then
    echo "ok    the rotation stops: $name"
  else
    echo "FAIL  the rotation went on or kept the lock: $name: $(tail -2 "$log" | tr '\n' ' ')"; failures=$((failures + 1))
  fi
}
rot_stops "psql refuses the new passwords, no Secret written, the lock released" 'no Secret was written' yes '' STUB_FAIL_EXEC=1
rot_stops "a new password does not log in, no Secret written, the lock released" 'does not log in.*no Secret was written' yes '' STUB_FAIL_LOGIN=1
rot_stops "a wrong password is let in, no Secret written, the lock released" 'did not refuse a wrong password.*no Secret was written' yes '' STUB_TRUST=1
rot_stops "the verifier's role lets in a wrong password, postgres refuses it: no Secret written" 'did not refuse a wrong password of verification' yes '' STUB_TRUST=verification
rot_stops "a transport error on the wrong password is no refusal: no Secret written" 'did not refuse a wrong password.*no Secret was written' yes '' STUB_TRANSPORT=1
rot_stops "the URL Secret changed before the write: no Secret written, it is not replaced" 'changed or went away since it was read .resourceVersion 5, now 6' yes '' \
  STUB_SECRETS=verification-service-database STUB_URL="$url" STUB_URL_LATER=6
rot_stops "the URL Secret went away before the write: no Secret written, it is not recreated" 'changed or went away since it was read .resourceVersion 5, now none' yes '' \
  STUB_SECRETS=verification-service-database STUB_URL="$url" STUB_URL_GONE=1
rot_stops "the URL's password does not log in as verification: nothing rotated" 'does not log in as verification.*nothing was changed' yes '' \
  STUB_SECRETS=verification-service-database STUB_URL="$url" STUB_FAIL_LOGIN=verification
rot_stops "the URL kept, the verifier's role lets in a wrong password: nothing rotated" 'so the URL.s login proves nothing: nothing was changed' yes '' \
  STUB_SECRETS=verification-service-database STUB_URL="$url" STUB_TRUST=verification
if grep -q -- ' -- psql ' "$work/rot-the URL's password does not log in as verification: nothing rotated.calls"; then
  echo "FAIL  the URL's password did not log in, and the superuser was rotated all the same"; failures=$((failures + 1))
fi
if grep -q -- ' -- psql ' "$work/rot-the URL kept, the verifier's role lets in a wrong password: nothing rotated.calls"; then
  echo "FAIL  the verifier's role let a wrong password in, and the superuser was rotated all the same"; failures=$((failures + 1))
fi
rot "$work/rot-vanish" STUB_SECRETS=verification-service-database STUB_URL="$url" STUB_URL_VANISHES=1 || true
if [ -e "$work/rot-vanish.calls.vanished" ] && ! grep -q ' create secret generic verification-service-database ' "$work/rot-vanish.calls"; then
  echo "ok    a URL Secret gone after its last check is not recreated with a password the role never got"
else
  echo "FAIL  a URL Secret gone after its last check was recreated: $(tail -2 "$work/rot-vanish" | tr '\n' ' ')"; failures=$((failures + 1))
fi
if rot "$work/rot-conflict" STUB_DELETE_CONFLICT=1 && grep -q 'could not release the lock ztd-mgmt/verifier-database-rotation (or it changed since it was read)' "$work/rot-conflict"; then
  echo "ok    a lock that changed between the owner read and the delete is not deleted, and the run says so"
else
  echo "FAIL  a refused lock delete: $(tail -2 "$work/rot-conflict" | tr '\n' ' ')"; failures=$((failures + 1))
fi
rot_stops "another run holds the lock, nothing done, that lock left alone" 'another rotation holds it' no '' STUB_LOCKED=1
rot_stops "the URL Secret appears meanwhile, it is not written over, the lock released" 'verification-service-database appeared while this run' yes verification-service-database \
  STUB_APPEARS=verification-service-database
check_db "a rotation asked with nothing lost: stop" stop 'nothing to rotate' \
  STUB_PVCS=ztd-postgres STUB_SECRETS="verification-postgres-init verification-service-database" PROVISION_ROTATE_VERIFIER_DATABASE=yes
check_db "no claim, no Secret: a new database, nothing rotated" go '^PLAN create secret ztd-mgmt/verification-postgres-init'
# On zone A's file: zone B's would stop earlier, on the seeded credential's Secret.
check_db "a read that fails is not taken for an absent claim or Secret: stop" stop 'could not read the claim ztd-mgmt/ztd-postgres' \
  STUB_FAIL_READS=1 PROVISION_ZONE_FILE="$zone_a" PROVISION_VALUES_DIR="$values_a"
provision "$zone_a" "$values_a" databases "$work/pa-db" || true
if grep -q '^PLAN create role and database hooks in ztd-data' "$work/pa-db" && grep -q '^PLAN helm   ztd-postgres in ztd-data' "$work/pa-db"; then
  echo "ok    zone A's provisioning plan still provisions the runner's database"
else
  echo "FAIL  zone A's provisioning plan lost the runner's database: $(tail -3 "$work/pa-db" | tr '\n' ' ')"; failures=$((failures + 1))
fi
exit "$failures"
