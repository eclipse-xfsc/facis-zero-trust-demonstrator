#!/usr/bin/env bash
# The zone A switch to live revocation, rehearsed on one meshed kind zone, with the scripts the zone's
# owner runs: scripts/install-token-path/install.sh (install, prove, revocation-route and its
# --rollback) and scripts/install-zone/provision-revocation.sh (all four phases), on kind copies of
# zone A's values. What is kind's own: the zone itself (scripts/verify-token-path-zone/verify.sh with
# TOKEN_PATH_STOP_AFTER_ZONE, plus this directory's zone-extra.yaml: the verifier's role and outcome
# key, as zone A's file has them, with the status list's and the seed Job's); the images, built from the
# working tree; zone B's hand-started list writer (deployment/zone-b/status-list-writer), admitted here
# beside the runner to prove its Job; a self-signed certificate for the runner; the runner reached by port-forward; the route's scope report:summary, which the kind
# connector delegates (zone A's is report:read, delegated there).
#
# Groups; a FAIL fails the script:
#   1 zone        the zone laid out (or reused with ZONE_OUT)
#   2 slice       install-token-path install on the kind values with zone A's rc.2 images (connector,
#                 token store, resource, Participant), then prove before the switch
#   3 provision   provision-revocation.sh databases, secrets, trust-issuer, trust-outcome and the four
#                 releases installed between them, as on the zone
#   4 switch      revocation-route --dry-run, then revocation-route
#   5 revoke      the runner's revoke: read-status 0, publish-status 1, read-status 1, the cache wait,
#                 retire-fixture-token, verify-revocation "revoked", acquire-route refused
#                 CRED-OUTCOME-NOT-VERIFIED; no request at the resource
#   6 reset       publish-status 0, read-status 0, the wait, reset-resource, reset-participant,
#                 observe-bootstrap "ready", acquire-route activated, read-report; then other roles by the seed
#                 release's values only, the store restarted on each: viewer without an entitlement
#                 (kind's scope map gives it report:summary) activated; auditor/audit (in no entry)
#                 refused ACQ-PEER-REFUSED, no request at the resource; the first role back, activated
#                 again
#   7 prove       install-token-path prove on the switched slice (the fixture routes)
#   8 rollback    revocation-route --rollback: the store's acquisition and the connector's
#                 ConfigMap equal to their pre-switch data, the store's image back; prove again
#
#   scripts/verify-revocation-route/verify.sh [--out DIR]   default .dev/revocation-route
#   ZONE_OUT=<dir>   a zone already laid out by verify-token-path-zone with this directory's
#                    zone-extra.yaml (its --out), the cluster and registry kept: reused, not removed
#   KEEP=1           leave the cluster and the registry behind
#   REVOCATION_ROUTE_KIND_CLUSTER (default ztd-revocation-route), REVOCATION_ROUTE_REGISTRY_NAME
#   (default kind-registry-revocation-route), REVOCATION_ROUTE_HOST_REGISTRY (default 127.0.0.1:5011)
# Needs what verify-token-path-zone needs, and OpenSSL 3 as the first openssl. Never run by CI.
# shellcheck disable=SC2015 # pass and fail never fail: "A && pass || fail" is if-then-else here
set -euo pipefail
[ "${BASH_VERSINFO[0]}" -ge 4 ] || { echo "needs bash 4 or later (associative arrays): $BASH_VERSION" >&2; exit 2; }
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
out=.dev/revocation-route
while [ $# -gt 0 ]; do
  case "$1" in --out) out=$2; shift 2 ;; *) echo "usage: $0 [--out DIR]" >&2; exit 2 ;; esac
done
for tool in docker helm kind kubectl curl openssl python3 jq; do command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 2; }; done
case "$(openssl version)" in OpenSSL\ [3-9]*) ;; *) echo "needs OpenSSL 3 or newer: $(openssl version)" >&2; exit 2 ;; esac
cluster=${REVOCATION_ROUTE_KIND_CLUSTER:-ztd-revocation-route}
reg_name=${REVOCATION_ROUTE_REGISTRY_NAME:-kind-registry-revocation-route}
host_reg=${REVOCATION_ROUTE_HOST_REGISTRY:-127.0.0.1:5011}
reg="$reg_name:5000"
keep=false; case "${KEEP:-}" in '' | 0 | false | no) ;; *) keep=true ;; esac
if [ -e "$out" ] && [ ! -d "$out" ]; then echo "--out $out is not a directory" >&2; exit 1; fi
if [ -d "$out" ] && [ -n "$(ls -A "$out")" ]; then echo "--out $out is not empty: give a new or empty directory" >&2; exit 1; fi
if [ -z "${ZONE_OUT:-}" ] && { grep -Fxq "$cluster" <<<"$(kind get clusters 2>/dev/null)" || docker inspect "$reg_name" >/dev/null 2>&1; }; then
  echo "refusing to replace an existing local cluster ($cluster) or registry ($reg_name)" >&2; exit 1
fi
umask 077
mkdir -p "$out"; out="$(cd "$out" && pwd)"
mkdir -p "$out/values"; : > "$out/cases.md"; : > "$out/calls.txt"
ns=ztd-data mgmt=ztd-mgmt
work=$(mktemp -d); secret="$work/secret"; mkdir -p "$secret" "$work/kind-values/revocation-route"
export KUBECONFIG="$work/kubeconfig"
failed=0 passed=0 completed=false owned=false pf_pid=""
say()  { printf '%s\n' "$*" | tee -a "$out/cases.md"; }
pass() { say "PASS  $*"; passed=$((passed + 1)); }
fail() { say "FAIL  $*"; failed=1; }
step() { say "== $*"; }
k() { kubectl --context "kind-$cluster" "$@"; }
h() { helm --kube-context "kind-$cluster" "$@"; }
finish() {
  rc=$?
  trap '' HUP INT TERM
  [ -z "$pf_pid" ] || kill "$pf_pid" 2>/dev/null || true
  if [ "$rc" != 0 ] || [ "$completed" != true ]; then say "FAIL  stopped before its end (exit $rc) during: $(grep '^== ' "$out/cases.md" | tail -1 | sed 's/^== //')"; failed=1; fi
  # No secret of the run in any record: the private directory's values and the runner's bearer.
  local leak=""
  if [ -d "$secret" ]; then
    for f in "$secret"/*; do
      [ -f "$f" ] && [ "$(wc -c < "$f")" -ge 16 ] || continue
      # shellcheck disable=SC2094 # $f is only read; basename names it
      while IFS= read -r line; do [ ${#line} -ge 16 ] && grep -rqF -- "$line" "$out" && leak="$leak $(basename "$f")"; done < "$f"
    done
  fi
  if grep -rlE 'BEGIN (EC )?PRIVATE KEY|(hvs|s)\.[A-Za-z0-9]{24,}' "$out" >/dev/null 2>&1; then leak="$leak shape:$(grep -rlE 'BEGIN (EC )?PRIVATE KEY|(hvs|s)\.[A-Za-z0-9]{24,}' "$out" | sed "s|$out/||" | tr '\n' ' ')"; fi
  if [ -z "$leak" ]; then say "PASS  9 no record under --out holds a value of the run's private directory (tokens, bearer, keys), a private key or an OpenBao token"; passed=$((passed + 1))
  else say "FAIL  9 a record holds a secret:$leak"; failed=1; fi
  { echo "revocation route on a zone: $([ "$failed" = 0 ] && echo PASS || echo FAIL) ($passed case(s) passed) at $(date -u +%FT%TZ)"; grep -E '^(PASS|FAIL) ' "$out/cases.md"; } > "$out/verdict.txt"
  rm -rf "$secret"
  if [ "$keep" = false ] && [ "$owned" = true ]; then kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; docker rm -f "$reg_name" >/dev/null 2>&1 || true; fi
  [ "$keep" = true ] || rm -rf "$work"
  [ "$rc" != 0 ] || [ "$failed" = 0 ] || rc=1
  exit "$rc"
}
trap finish EXIT
trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
wait_until() { local deadline=$(( $(date +%s) + $1 )); shift; until "$@"; do [ "$(date +%s)" -lt "$deadline" ] || return 1; sleep 3; done; }

# ---------------------------------------------------------------- 1 zone
step "1 zone"
if [ -n "${ZONE_OUT:-}" ]; then
  zone=$(cd "$ZONE_OUT" && pwd)
  [ -s "$zone/cluster-uid.txt" ] || { fail "1 ZONE_OUT $zone holds no cluster-uid.txt"; exit 1; }
  kind export kubeconfig --name "$cluster" --kubeconfig "$KUBECONFIG" >/dev/null
  pass "1 the zone laid out by verify-token-path-zone is reused ($zone)"
else
  zone="$out/zone"
  owned=true   # refused above when either name existed: what is there after this is the run's
  TOKEN_PATH_STOP_AFTER_ZONE=1 TOKEN_PATH_ZONE_EXTRA="$root/scripts/verify-revocation-route/zone-extra.yaml" TOKEN_PATH_KIND_CLUSTER="$cluster" \
    TOKEN_PATH_REGISTRY_NAME="$reg_name" TOKEN_PATH_HOST_REGISTRY="$host_reg" scripts/verify-token-path-zone/verify.sh --out "$zone" > "$out/zone.log" 2>&1 \
    || { fail "1 the zone was not laid out: $(tail -3 "$out/zone.log" | tr '\n' ' ')"; exit 1; }
  kind export kubeconfig --name "$cluster" --kubeconfig "$KUBECONFIG" >/dev/null
  pass "1 the zone is laid out by scripts/verify-token-path-zone/verify.sh (TOKEN_PATH_STOP_AFTER_ZONE, this directory's zone-extra.yaml)"
fi
uid=$(cat "$zone/cluster-uid.txt")
export EXPECTED_CLUSTER_UID="$uid" KUBE_CONTEXT="kind-$cluster"
td=$(python3 -c 'import sys, yaml; print(yaml.safe_load(open(sys.argv[1]))["trustDomain"])' "$zone/values/ztd-token-store.yaml")
storage=$(python3 -c 'import sys, yaml; print((yaml.safe_load(open(sys.argv[1])).get("storage") or {}).get("storageClass") or "")' "$zone/values/ztd-postgres.yaml")
pg_image=$(python3 -c 'import sys, yaml; v = yaml.safe_load(open(sys.argv[1]))["image"]; print(v["repository"] + "|" + v["digest"])' "$zone/values/ztd-postgres.yaml")
# pin NAME REF TAG: a release image, pulled by digest and pushed to the kind registry; its digest there.
pin() {
  local tag="$host_reg/$1:$3-$run"
  docker pull -q "$2" >/dev/null || return 1
  docker tag "$2" "$tag" || return 1
  docker push "$tag" 2>/dev/null | sed -n 's/.*digest: \(sha256:[0-9a-f]\{64\}\).*/\1/p' | tail -1
}
run=$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')
ghcr=ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator
declare -A rel
for pair in connector:ef6ee90cdb82f4db855d5fce8327d4c9cb1e0ec1e163af7fc50bd8ff0e03c711:rc2 token-store:037c6361ee3e5564556449a6fa5dbd92bd2bda9ce096266b1034d1dbb399085c:rc2 \
  protected-resource:71f274f0d978df1668e460e829eaa18be16674fa1bc4d439e1ebabaa9dab9dca:rc2 participant:7480fc44520072e2c8f24a1254e4469e5efd84a9938b91b68099e7d16e3b4b62:rc2; do
  IFS=: read -r name dg tag <<<"$pair"
  rel[$name-$tag]=$(pin "$name" "$ghcr/$name@sha256:$dg" "$tag")
  [[ ${rel[$name-$tag]} =~ ^sha256:[0-9a-f]{64}$ ]] || { fail "1 the release image $name ($tag) could not be pinned into the kind registry"; exit 1; }
done
declare -A digest
for name in status-list verification-service seed-credential scenario-hooks token-store; do
  docker build -q -f "deployment/docker/$name/Dockerfile" -t "$host_reg/$name:verify-$run" . >/dev/null
  digest[$name]=$(docker push "$host_reg/$name:verify-$run" 2>/dev/null | sed -n 's/.*digest: \(sha256:[0-9a-f]\{64\}\).*/\1/p' | tail -1)
  [[ ${digest[$name]} =~ ^sha256:[0-9a-f]{64}$ ]] || { fail "1 no digest for $name"; exit 1; }
done

# ---------------------------------------------------------------- 2 slice
step "2 slice"
# The kind values with zone A's release images: rc.2 connector (and its schema Job's token store),
# token store, resource and Participant; and the route's slice entry, with kind's delegated scope.
mkdir -p "$work/kind-slice/revocation-route"; cp -R "$zone/values/." "$work/kind-slice/"
python3 - "$work/kind-slice" "$reg" "${rel[connector-rc2]}" "${rel[token-store-rc2]}" "${rel[protected-resource-rc2]}" "${rel[participant-rc2]}" deployment/helm/values/token-path/zone-a <<'PY'
import json, sys, yaml
d, reg, co, ts, pr, pa, src = sys.argv[1:8]
def setimg(f, repo, dg, extra=None):
    v = yaml.safe_load(open(f"{d}/{f}.yaml"))
    v["image"] = {"repository": f"{reg}/{repo}", "digest": dg}
    if extra: extra(v)
    yaml.safe_dump(v, open(f"{d}/{f}.yaml", "w"), sort_keys=False)
setimg("ztd-connector", "connector", co, lambda v: v.get("schema") and v["schema"].update(image={"repository": f"{reg}/token-store", "digest": ts}))
setimg("ztd-token-store", "token-store", ts)
setimg("ztd-resource", "protected-resource", pr)
setimg("ztd-participant", "participant", pa)
s = json.load(open(f"{d}/slice.json"))
r = json.load(open(f"{src}/slice.json"))["revocation_route"]
co_v = yaml.safe_load(open(f"{d}/ztd-connector.yaml"))
delegable = (co_v.get("oauth") or {}).get("registrarDelegableScopes") or []
if r["scope"] not in delegable:
    r["scope"] = delegable[0]; r["scope_map"]["scopes"] = [delegable[0]]
s["revocation_route"] = r
json.dump(s, open(f"{d}/slice.json", "w"), indent=1)
PY
cp "$work/kind-slice/slice.json" "$out/values/slice.json"
if scripts/install-token-path/install.sh install --values "$work/kind-slice" --out "$out/install" > "$out/install.log" 2>&1; then
  pass "2a install-token-path install exits 0 on the kind values"
else fail "2a install: $(tail -3 "$out/install.log" | tr '\n' ' ')"; exit 1; fi
if scripts/install-token-path/install.sh prove --values "$work/kind-slice" --out "$out/prove-before" > "$out/prove-before.log" 2>&1; then
  pass "2b prove before the switch: $(head -1 "$out/prove-before/verdict.txt")"
else fail "2b prove before the switch: $(head -1 "$out/prove-before/verdict.txt" 2>/dev/null)"; exit 1; fi

# ---------------------------------------------------------------- 3 provision
step "3 provision (provision-revocation.sh, the four releases between its phases)"
# Kind copies of zone A's file and values: this cluster's trust domain, storage class and images.
python3 - deployment/helm/ztd/zones/zone-a.yaml "$work/zone-a-kind.yaml" "$td" "$reg" \
  "${digest[status-list]}" "${digest[verification-service]}" "${digest[seed-credential]}" "${digest[scenario-hooks]}" <<'PY'
import sys, yaml
src, dst, td, reg = sys.argv[1:5]
dig = dict(zip(["status-list", "verification-service", "seed-credential", "scenario-hooks"], sys.argv[5:9]))
d = yaml.safe_load(open(src))
d["zone"]["trustDomain"] = td
for b, c in (("statusList", "status-list"), ("verificationService", "verification-service"), ("seedCredential", "seed-credential"), ("scenarioHooks", "scenario-hooks")):
    d[b]["install"] = True
    d[b]["values"]["image"] = {"repository": f"{reg}/{c}", "digest": dig[c]}
d["scenarioHooks"]["values"]["service"]["sourceRanges"] = ["203.0.113.10/32"]
d["statusList"]["values"]["writers"].append(f"spiffe://{td}/ns/ztd-mgmt/sa/status-list-writer")   # zone B's writer, step 3j
text = yaml.safe_dump(d, sort_keys=False).replace("spiffe://zone-a.trust.facis.cloud/", f"spiffe://{td}/")
open(dst, "w").write(text)
PY
python3 - "$zone/values/ztd-postgres.yaml" deployment/helm/values/token-path/zone-a/verification-postgres.yaml "$work/kind-values" "$td" "$storage" "$pg_image" <<'PY'
import sys, yaml
data_pg, vpg, outdir, td, storage, image = sys.argv[1:7]
d = yaml.safe_load(open(data_pg))
d.setdefault("networkPolicy", {}).setdefault("ingressFrom", []).append({"podSelector": {"matchLabels": {"app.kubernetes.io/name": "scenario-hooks"}}})
d.setdefault("callers", []).append({"namespace": "ztd-data", "name": "scenario-hooks"})
yaml.safe_dump(d, open(f"{outdir}/ztd-postgres.yaml", "w"), sort_keys=False)
v = yaml.safe_load(open(vpg))
v["trustDomain"] = td
repo, dg = image.split("|")
v["image"] = {"repository": repo, "digest": dg}
if storage: v["storage"]["storageClass"] = storage
else: v["storage"].pop("storageClass", None)
yaml.safe_dump(v, open(f"{outdir}/verification-postgres.yaml", "w"), sort_keys=False)
PY
cp "$work/zone-a-kind.yaml" "$out/values/zone-a-kind.yaml"
prov() { PROVISION_ZONE_FILE="$work/zone-a-kind.yaml" PROVISION_VALUES_DIR="$work/kind-values" KUBE_CONTEXT="kind-$cluster" \
  HOOKS_TLS_CERT="$work/tls.crt" HOOKS_TLS_KEY="$secret/tls.key" scripts/install-zone/provision-revocation.sh --apply "$1" > "$out/provision-$1.log" 2>&1; }
openssl ecparam -name prime256v1 -genkey -noout -out "$secret/tls.key"
openssl req -x509 -new -key "$secret/tls.key" -nodes -days 1 -subj /CN=localhost -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -out "$work/tls.crt" 2>/dev/null
if ZONE_VALUES="$work/zone-a-kind.yaml" RENDER_DIR="$work/render" KUBE_CONTEXT=none scripts/install-zone/install.sh render \
  ztd-status-list ztd-verification-service ztd-seed-credential ztd-scenario-hooks > "$out/render.log" 2>&1; then
  pass "3b install-zone render wrote the four releases' values from the kind copy of zone A's file"
else fail "3b render: $(tail -3 "$out/render.log" | tr '\n' ' ')"; exit 1; fi
rel() { # NAME NS CHART [WAIT-ARGS]
  local name=$1 n=$2 chart=$3; shift 3
  cp "$work/render/$name.values.yaml" "$out/values/$name.values.yaml"
  h upgrade --install "$name" "deployment/helm/$chart" -n "$n" -f "$work/render/$name.values.yaml" "$@" --timeout 6m > "$out/$name-install.log" 2>&1
}
for phase in databases secrets; do
  if prov "$phase"; then pass "3c provision-revocation.sh --apply $phase"; else fail "3c $phase: $(tail -3 "$out/provision-$phase.log" | tr '\n' ' ')"; exit 1; fi
done
rel ztd-status-list "$mgmt" status-list --wait --wait-for-jobs && pass "3d ztd-status-list installed (its init Job: the issuer key and the list)" || { fail "3d status list: $(tail -3 "$out/ztd-status-list-install.log" | tr '\n' ' ')"; exit 1; }
prov trust-issuer && pass "3e provision-revocation.sh --apply trust-issuer" || { fail "3e trust-issuer: $(tail -3 "$out/provision-trust-issuer.log" | tr '\n' ' ')"; exit 1; }
rel ztd-verification-service "$mgmt" verification-service --wait && pass "3f ztd-verification-service installed (Kubernetes auth, FIXTURE trust)" || { fail "3f verifier: $(tail -3 "$out/ztd-verification-service-install.log" | tr '\n' ' ')"; exit 1; }
prov trust-outcome && pass "3g provision-revocation.sh --apply trust-outcome" || { fail "3g trust-outcome: $(tail -3 "$out/provision-trust-outcome.log" | tr '\n' ' ')"; exit 1; }
rel ztd-seed-credential "$mgmt" seed-credential --wait --wait-for-jobs && pass "3h ztd-seed-credential installed: the Job wrote $ns/seeded-credential" || { fail "3h seed: $(tail -3 "$out/ztd-seed-credential-install.log" | tr '\n' ' ')"; exit 1; }
rel ztd-scenario-hooks "$ns" scenario-hooks && k -n "$ns" rollout status deploy/scenario-hooks --timeout=240s >/dev/null \
  && pass "3i ztd-scenario-hooks installed and rolled out" || { fail "3i runner: $(tail -3 "$out/ztd-scenario-hooks-install.log" | tr '\n' ' ')"; exit 1; }
# Zone B's writer Job, as its page starts it, on an entry no credential names; then the same Job under
# another account of the namespace, which the mesh refuses.
k apply -f deployment/zone-b/status-list-writer/serviceaccount.yaml >/dev/null
k -n "$mgmt" create serviceaccount status-list-other >/dev/null
writer_job() { # INDEX VALUE [ACCOUNT]: the Job's end (Complete or Failed) and its log
  local name end=""
  name=$(kubectl set env --local -f deployment/zone-b/status-list-writer/job.yaml INDEX="$1" VALUE="$2" -o yaml \
    | sed "s/serviceAccountName: status-list-writer/serviceAccountName: ${3:-status-list-writer}/" | k create -f - -o name) || return 1
  for _ in $(seq 1 75); do
    end=$(k -n "$mgmt" get "$name" -o jsonpath='{.status.conditions[?(@.status=="True")].type}'); case "$end" in *Complete*|*Failed*) break ;; esac; sleep 2
  done
  printf '%s %s\n' "$end" "$(k -n "$mgmt" logs "$name" -c set 2>&1 | tr '\n' ' ')"
}
set1=$(writer_job 1 1) set0=$(writer_job 1 0) other=$(writer_job 1 1 status-list-other)
printf 'writer: %s\nwriter: %s\nother account: %s\n' "$set1" "$set0" "$other" > "$out/writer-job.txt"
[[ $set1 == *Complete*'"value":1'* && $set0 == *Complete*'"value":0'* && $other == *Failed*403* ]] \
  && pass "3j zone B's writer Job sets an entry and clears it; the same Job under another account is refused (403)" || fail "3j the writer Job: $(tr '\n' ' ' < "$out/writer-job.txt")"

# ---------------------------------------------------------------- 4 switch
step "4 switch (install.sh revocation-route)"
# The overlay's kind copies: this cluster's trust domain, the store built here (the published rc.5
# does not pass the runner's request id on to the Connector), and the
# credential keys, ingress and egress of the kind base plus the route's.
python3 - deployment/helm/values/token-path/zone-a "$work/kind-slice" "$td" "$reg" "${digest[token-store]}" <<'PY'
import json, sys, yaml
src, dst, td, reg, ts5 = sys.argv[1:6]
s = json.load(open(f"{dst}/slice.json"))
base = yaml.safe_load(open(f"{dst}/ztd-token-store.yaml"))
for n in ("ztd-token-store", "ztd-resource", "ztd-participant"):
    d = yaml.safe_load(open(f"{src}/revocation-route/{n}.yaml").read().replace("zone-a.trust.facis.cloud", td))
    if n == "ztd-token-store":
        d["image"] = {"repository": f"{reg}/token-store", "digest": ts5}
        d["runtime"]["credentialKeys"] = (base["runtime"].get("credentialKeys") or []) + [s["revocation_route"]["client_secret_key"]]
        bnp = base.get("networkPolicy") or {}
        d["networkPolicy"]["ingressFrom"] = (bnp.get("ingressFrom") or []) + [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "scenario-hooks"}}}]
        d["networkPolicy"]["egress"] = (bnp.get("egress") or []) + [{"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ztd-mgmt"}}, "podSelector": {"matchLabels": {"app.kubernetes.io/name": "verification-service"}}}], "ports": [{"port": 8080, "protocol": "TCP"}]}]
    yaml.safe_dump(d, open(f"{dst}/revocation-route/{n}.yaml", "w"), sort_keys=False)
PY
cp -R "$work/kind-slice/revocation-route" "$out/values/revocation-route"
k -n "$ns" get configmap ztd-token-store-acquisition -o json | jq -S .data > "$work/acq-before.json"
k -n "$ns" get configmap ztd-connector-verification -o json | jq -S .data > "$work/ver-before.json"
if scripts/install-token-path/install.sh revocation-route --dry-run --values "$work/kind-slice" --out "$out/route-plan" > "$out/route-plan.log" 2>&1 \
  && grep -q 'the plan ends here: nothing was written' "$out/route-plan.log" && [ "$(k -n "$ns" get configmap ztd-token-store-acquisition -o json | jq -S .data)" = "$(cat "$work/acq-before.json")" ]; then
  pass "4a revocation-route --dry-run: its preflight ready, the plan printed, nothing written (the store's acquisition unchanged)"
else fail "4a dry run: $(tail -3 "$out/route-plan.log" | tr '\n' ' ')"; fi
if scripts/install-token-path/install.sh revocation-route --values "$work/kind-slice" --out "$out/route" > "$out/route.log" 2>&1; then
  pass "4b revocation-route: $(grep '^switched' "$out/route.log")"
else fail "4b revocation-route: $(tail -4 "$out/route.log" | tr '\n' ' ')"; exit 1; fi
acq=$(k -n "$ns" get configmap ztd-token-store-acquisition -o jsonpath='{.data.acquisition\.json}')
if jq -e '[.routes[] | select(.name == "participant-reader" and .verification_outcomes.holder.kind == "file")] | length == 1' <<<"$acq" >/dev/null \
  && [ "$(k -n "$ns" get deploy ztd-token-store -o jsonpath='{.spec.template.spec.containers[0].image}')" = "$reg/token-store@${digest[token-store]}" ] \
  && [ "$(k -n "$ns" get deploy ztd-token-store -o jsonpath='{.spec.template.spec.volumes[?(@.name=="holder")].secret.secretName}')" = seeded-credential ]; then
  pass "4c the store's acquisition has the route participant-reader (verification_outcomes, holder kind file), its pod mounts Secret seeded-credential and runs $(k -n "$ns" get deploy ztd-token-store -o jsonpath='{.spec.template.spec.containers[0].image}' | sed 's/.*@//' | cut -c1-19) (the store built from the working tree)"
else fail "4c the route or the holder mount is missing"; fi
if scripts/install-token-path/install.sh revocation-route --values "$work/kind-slice" --out "$out/route-again" > "$out/route-again.log" 2>&1 && grep -q '^kept       client' "$out/route-again.log"; then
  pass "4d run again: the client is kept (not registered twice) and the switch rewritten from the pre-switch copies"
else fail "4d second run: $(tail -3 "$out/route-again.log" | tr '\n' ' ')"; fi

# ---------------------------------------------------------------- 5 revoke, 6 reset
k -n "$ns" get secret scenario-hooks-bearer -o jsonpath='{.data.token}' | base64 -d > "$secret/bearer"
k -n "$ns" port-forward deploy/scenario-hooks 18443:8443 > "$work/pf.log" 2>&1 &
pf_pid=$!
wait_until 30 curl -sk -o /dev/null https://127.0.0.1:18443/ || true
hook() { # STEP ID GENERATION [VALUE]: the answer in $work/answer.json, the status printed
  local body code
  body=$(jq -nc --arg id "$2" --arg run "$run" --argjson g "$3" --arg v "${4-}" \
    '{requestId: ($id + "-" + $run), scenarioId: "kind-route", generation: $g, operator: {preferredUsername: "kind-operator", subject: "kind-operator-sub"}} + (if $v == "" then {} else {value: ($v | fromjson)} end)')
  printf 'header = "Authorization: Bearer %s"\n' "$(cat "$secret/bearer")" > "$secret/curl.cfg"
  code=$(curl -sS -m 250 -K "$secret/curl.cfg" --cacert "$work/tls.crt" -o "$work/answer.json" -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' --data "$body" "https://localhost:18443/steps/$1" 2>/dev/null || echo 000)
  printf '%s %s gen=%s value=%s -> %s %s\n' "$1" "$2" "$3" "${4-}" "$code" "$(tr -d '\n' < "$work/answer.json" 2>/dev/null)" >> "$out/calls.txt"
  echo "$code"
}
value() { jq -c .value "$work/answer.json" 2>/dev/null; }
expect() { local label=$1 ws=$2 wv=$3 code; shift 3; code=$(hook "$@"); if [ "$code" = "$ws" ] && [ "$(value)" = "$wv" ]; then pass "$label: $code $(value)"; else fail "$label: $code $(head -c 300 "$work/answer.json" 2>/dev/null)"; fi; }
requests() { # the resource's request records, with its pod's UID and restarts: ERR when unread
  local log id
  id=$(k -n "$ns" get pods -l app.kubernetes.io/name=ztd-protected-resource -o jsonpath='{.items[0].metadata.uid}/{.items[0].status.containerStatuses[?(@.name=="ztd-protected-resource")].restartCount}') || { echo ERR; return; }
  log=$(k -n "$ns" logs deploy/ztd-protected-resource -c ztd-protected-resource 2>/dev/null) || { echo ERR; return; }
  echo "$id:$(printf '%s\n' "$log" | grep -c -E 'protected resource request (completed|refused)' || true)"
}
step "5 revoke"
code=$(hook acquire-route r0 1)
[ "$code" = 200 ] && [ "$(jq -r .value.outcome "$work/answer.json")" = activated ] && pass "5- acquire-route activated before the revoke: the route has a live token to retire" || fail "5- acquire-route before the revoke: $code $(head -c 300 "$work/answer.json")"
before=$(requests)
expect "5a read-status before the revoke" 200 0 read-status r1 1
expect "5b publish-status 1" 200 1 publish-status r2 1 1
expect "5c read-status after the revoke" 200 1 read-status r3 1
start=$(date +%s)
expect "5d cache-expiry" 200 true cache-expiry r4 1 '{"statusListSeconds":60}'
[ $(( $(date +%s) - start )) -ge 60 ] && pass "5e the wait was real: $(( $(date +%s) - start ))s" || fail "5e the wait was under 60 s"
expect "5f retire-fixture-token" 200 true retire-fixture-token r5 1 '"participant-reader"'
expect "5g verify-revocation" 200 '"revoked"' verify-revocation r6 1
expect "5h acquire-route refused" 200 '{"cause":"CRED-REVOKED","code":"CRED-OUTCOME-NOT-VERIFIED","message":"The credential is revoked in the status list.","outcome":"refused"}' acquire-route r7 1
[ "$before" != ERR ] && [ "$(requests)" = "$before" ] && pass "5i no request reached the protected resource during the revoke ($before records before and after)" || fail "5i the resource saw requests: $before -> $(requests)"
step "6 reset"
expect "6a publish-status 0" 200 0 publish-status s1 2 0
expect "6b read-status 0" 200 0 read-status s2 2
expect "6c cache-expiry" 200 true cache-expiry s3 2 '{"statusListSeconds":60}'
expect "6d reset-resource" 200 '{"seedVersion":"v1","status":"reset"}' reset-resource s4 2
code=$(hook reset-participant s5 2)
[ "$code" = 200 ] && [ "$(jq -r '.value.state + " " + (.value.history | length | tostring)' "$work/answer.json")" = "idle 1" ] && pass "6e reset-participant: idle with one reset entry" || fail "6e reset-participant: $code $(head -c 300 "$work/answer.json")"
expect "6f observe-bootstrap" 200 '"ready"' observe-bootstrap s6 2
t0=$(date -u +%FT%TZ)
code=$(hook acquire-route s7 2)
[ "$code" = 200 ] && [ "$(jq -r .value.outcome "$work/answer.json")" = activated ] && pass "6g acquire-route activated after the reset" || fail "6g acquire-route: $code $(head -c 300 "$work/answer.json")"
sleep 2
k -n "$ns" logs deploy/ztd-connector -c connector --since-time="$t0" > "$out/acquire-connector.log" 2>&1 || true
jq -neR --arg id "s7-$run" 'any(inputs | fromjson? | objects; .correlation_id == $id and .path == "/oauth2/token" and .status == 200)' "$out/acquire-connector.log" >/dev/null \
  && pass "6g1 the Connector's record of the token it issued names the request id s7-$run" || fail "6g1 no record of the Connector's issued token names the request id s7-$run"
# read-report: the report over the whole path, and its one request id in the records of the services that
# keep it (the Participant holds a valid token by then, so the Connector has no part in the call: 6g1 is its
# record). The guard names its decision by an id of its own (install-token-path's A4), so its event is
# matched by time.
t0=$(date -u +%FT%TZ)
code=$(hook read-report s8 2)
[ "$code" = 200 ] && jq -e '.value | .outcome == "success" and (.reportId | length > 0)' "$work/answer.json" >/dev/null \
  && pass "6g2 read-report: $(value)" || fail "6g2 read-report: $code $(head -c 300 "$work/answer.json")"
sleep 2
missing=""
for pair in ztd-participant:ztd-participant ztd-protected-resource:ztd-protected-resource; do
  k -n "$ns" logs "deploy/${pair%%:*}" -c "${pair#*:}" --since-time="$t0" > "$out/read-report-${pair%%:*}.log" 2>&1 || true
  grep -qF "\"s8-$run\"" "$out/read-report-${pair%%:*}.log" || missing="$missing ${pair%%:*}"
done
k -n "$ns" logs deploy/ztd-guard -c guard --since-time="$t0" 2>/dev/null | jq -cR 'fromjson? | select(.kind == "decision")' > "$out/read-report-guard.jsonl" || true
[ -z "$missing" ] && jq -se --arg p "spiffe://$td/ns/$ns/sa/ztd-participant" 'length == 1 and (.[0].payload | .state == "allowed" and (.rule_id // "") != "" and (.caller_spiffe_id // $p) == $p)' "$out/read-report-guard.jsonl" >/dev/null \
  && pass "6g3 the request id s8-$run is in the records of the Participant and the resource, and the guard's log holds one decision since it was sent: allowed, under a rule (matched by time, and by the caller where the event names it)" \
  || fail "6g3 the request id s8-$run is missing in:${missing:- none}; the guard's decisions: $(jq -sc 'map(.payload.state)' "$out/read-report-guard.jsonl")"
# retire ID: the route's live token retired first, as the runner does before an acquisition: the
# store keeps one live token a route, and one acquired in 6g would still be live.
retire() { local code; code=$(hook retire-fixture-token "$1" 2 '"participant-reader"'); [ "$code" = 200 ] || fail "retire $1 before the acquisition: $code $(head -c 300 "$work/answer.json")"; }
# reseed LABEL ROLE ENTITLEMENT: the seed release upgraded with that role and entitlement only (its Job
# must reissue: the credential it keeps carries another pair), then the store restarted, so its pod
# reads the new Secret now and not after the kubelet's next sync.
reseed() {
  local log
  if ! h upgrade ztd-seed-credential deployment/helm/seed-credential -n "$mgmt" -f "$work/render/ztd-seed-credential.values.yaml" \
      --set-string credential.role="$2" --set-string credential.entitlement="$3" --wait --wait-for-jobs --timeout 6m > "$out/seed-$2.log" 2>&1; then
    fail "$1 the seed release with role $2: $(tail -3 "$out/seed-$2.log" | tr '\n' ' ')"; return 1
  fi
  log=$(k -n "$mgmt" logs job/ztd-seed-credential-seed 2>/dev/null | grep -F '"msg":"seeded credential"' | tail -1)
  if [ "$(jq -r '[.action, .role, .entitlement] | join("|")' <<<"$log" 2>/dev/null)" = "issued|$2|$3" ] \
    && k -n "$ns" rollout restart deploy/ztd-token-store >/dev/null && k -n "$ns" rollout status deploy/ztd-token-store --timeout=240s >/dev/null; then
    pass "$1 the seed release's values alone (credential.role $2, credential.entitlement '${3}'): its Job issued a new credential with that pair, and the store restarted on it"
  else fail "$1 the seed Job's record '${log:-none}' (wanted action issued, role $2, entitlement '${3}'), or the store's restart"; return 1; fi
}
if reseed "6h" viewer ""; then
  retire u1
  code=$(hook acquire-route t1 2)
  [ "$code" = 200 ] && [ "$(jq -r .value.outcome "$work/answer.json")" = activated ] \
    && pass "6i acquire-route activated with the second role: the connector maps the role viewer, without an entitlement, to report:summary" \
    || fail "6i acquire-route with the second role: $code $(head -c 300 "$work/answer.json")"
fi
if reseed "6j" auditor audit; then
  retire u2
  before=$(requests)
  code=$(hook acquire-route t2 2)
  [ "$code" = 200 ] && [ "$(jq -r '[.value.outcome, .value.code] | join(" ")' "$work/answer.json")" = "refused ACQ-PEER-REFUSED" ] \
    && pass "6k acquire-route with a role the connector's scope map does not hold (auditor, audit) refused ACQ-PEER-REFUSED: $(value)" \
    || fail "6k acquire-route with an unmapped role: $code $(head -c 300 "$work/answer.json")"
  [ "$before" != ERR ] && [ "$(requests)" = "$before" ] && pass "6l no request reached the protected resource with the unmapped role ($before records before and after)" || fail "6l the resource saw requests: $before -> $(requests)"
fi
if reseed "6m" participant read; then
  retire u3
  code=$(hook acquire-route t3 2)
  [ "$code" = 200 ] && [ "$(jq -r .value.outcome "$work/answer.json")" = activated ] && pass "6n acquire-route activated with the first role back" || fail "6n acquire-route with the first role back: $code $(head -c 300 "$work/answer.json")"
fi
kill "$pf_pid" 2>/dev/null || true; pf_pid=""

# ---------------------------------------------------------------- 7 prove
step "7 prove on the switched slice"
# prove reads one pod's log per Deployment: the pod the last restart replaced must be gone, not only replaced.
one_store_pod() { [ "$(k -n "$ns" get pods -l app.kubernetes.io/name=ztd-token-store,app.kubernetes.io/component=server -o name | wc -l | tr -d ' ')" = 1 ]; }
wait_until 120 one_store_pod || fail "7 the store's old pod is still there after 120 s"
if scripts/install-token-path/install.sh prove --values "$work/kind-slice" --out "$out/prove-switched" > "$out/prove-switched.log" 2>&1; then
  pass "7 prove on the switched slice: $(head -1 "$out/prove-switched/verdict.txt")"
else fail "7 prove on the switched slice: $(head -1 "$out/prove-switched/verdict.txt" 2>/dev/null)"; fi

# ---------------------------------------------------------------- 8 rollback
step "8 rollback (install.sh revocation-route --rollback)"
if scripts/install-token-path/install.sh revocation-route --rollback --values "$work/kind-slice" --out "$out/rollback" > "$out/rollback.log" 2>&1; then
  pass "8a revocation-route --rollback exits 0"
else fail "8a rollback: $(tail -4 "$out/rollback.log" | tr '\n' ' ')"; fi
[ "$(k -n "$ns" get configmap ztd-token-store-acquisition -o json | jq -S .data)" = "$(cat "$work/acq-before.json")" ] \
  && [ "$(k -n "$ns" get configmap ztd-connector-verification -o json | jq -S .data)" = "$(cat "$work/ver-before.json")" ] \
  && pass "8b the store's acquisition and the connector's ConfigMap are byte for byte their pre-switch data" || fail "8b a ConfigMap differs from its pre-switch data"
want_image="$reg/token-store@${rel[token-store-rc2]}"
got_image=$(k -n "$ns" get deploy ztd-token-store -o jsonpath='{.spec.template.spec.containers[0].image}')
[ "$got_image" = "$want_image" ] && [ -z "$(k -n "$ns" get deploy ztd-token-store -o jsonpath='{.spec.template.spec.volumes[?(@.name=="holder")].name}')" ] \
  && [ -z "$(k -n "$ns" get configmap -l ztd.facis.io/created-by=install-token-path -o name | grep -- '-base$' || true)" ] \
  && pass "8c the store runs its base image again without the holder mount, and the pre-switch copies are removed" || fail "8c store image $got_image (want $want_image) or holder mount or copies left"
gone() { ! k -n "$ns" get authorizationpolicy "$1" >/dev/null 2>"$work/ap.err" && grep -q NotFound "$work/ap.err"; }
store_env=$(k -n "$ns" get deploy ztd-token-store -o json | jq -r '[.spec.template.spec.containers[0].env[].name] | join(" ")') || store_env=ERR
if gone ztd-participant-reset && gone ztd-protected-resource-reset && [ "$store_env" != ERR ] \
  && [[ " $store_env " != *" TOKEN_STORE_RETIRE_CALLERS "* ]] && [[ " $store_env " != *" TOKEN_STORE_ACQUIRE_CALLERS "* ]]; then
  pass "8e the runner's grants are gone: no reset AuthorizationPolicy on the Participant or the resource (read: NotFound), no retire or acquire callers on the store"
else fail "8e a grant of the switch is still there"; fi
if scripts/install-token-path/install.sh prove --values "$work/kind-slice" --out "$out/prove-after" > "$out/prove-after.log" 2>&1; then
  pass "8d prove after the rollback: $(head -1 "$out/prove-after/verdict.txt")"
else fail "8d prove after the rollback: $(head -1 "$out/prove-after/verdict.txt" 2>/dev/null)"; fi

# ---------------------------------------------------------------- records
jq -n --arg commit "$(git rev-parse HEAD)" --arg tree "$([ -z "$(git status --porcelain)" ] && echo clean || echo dirty)" --arg uid "$uid" --arg td "$td" \
  --arg kubernetes "$(k version -o json | jq -r .serverVersion.gitVersion)" \
  --argjson images "$(for n in "${!digest[@]}"; do printf '{"%s":"%s"}' "$n" "${digest[$n]}"; done | jq -s add)" \
  --argjson release "$(for n in "${!rel[@]}"; do printf '{"%s":"%s"}' "$n" "${rel[$n]}"; done | jq -s add)" \
  '{commit: $commit, tree: $tree, cluster_uid: $uid, trustDomain: $td, kubernetes: $kubernetes, revocation_images_from_tree: $images, release_images_in_kind_registry: $release}' > "$out/environment.json"
completed=true
