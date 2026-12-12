#!/usr/bin/env bash
# The revocation slice of the scenario hooks as the zone installer renders it (docs/scenario-hooks.md):
# zone A's file with the four blocks on (stand-in digests, a test source range) renders the status
# list, the verification service, the seeded credential and the runner, and the three that name the
# demonstrator issuer, its key and its list name the same ones, from the one demonstrator block:
# status list and credential the same issuer and key, the credential's status URI the list's
# canonical URI, the verifier's status prefix that URI's directory, the runner the same list. With the
# blocks off the plan lists none of the four; on without demonstrator.issuer the run stops.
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

zone() { # zone <out> <on: 1|0> <issuer>
  python3 - "$root/deployment/helm/ztd/zones/zone-a.yaml" "$1" "$2" "$3" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
for b in ("statusList", "verificationService", "seedCredential", "scenarioHooks"):
    d[b]["install"] = sys.argv[3] == "1"
    d[b]["values"]["image"]["digest"] = "sha256:" + "0" * 64
d["scenarioHooks"]["values"]["service"]["sourceRanges"] = ["198.51.100.7/32"]
d["demonstrator"]["issuer"] = sys.argv[4]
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
    (env("ztd-seed-credential", "SEED_CREDENTIAL_STATUS_URI"), uri, "credential's status URI"),
    (env("ztd-verification-service", "VERIFICATION_SERVICE_STATUS_PREFIXES"), uri.rsplit("/", 1)[0] + "/", "verifier's status prefix"),
    (env("ztd-scenario-hooks", "SCENARIO_HOOKS_STATUS_LIST_URL") + "/lists/" + env("ztd-scenario-hooks", "SCENARIO_HOOKS_STATUS_LIST_NAME") + ".jwt", uri, "runner's list"),
]
bad = [f"{what}: {a!r} != {b!r}" for a, b, what in checks if a != b or a is None]
for b in bad:
    print("FAIL ", b)
if not bad:
    print("ok    the four releases share one issuer and one status list")
sys.exit(1 if bad else 0)
PY
fi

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
exit "$failures"
