#!/usr/bin/env bash
# The pipeline's own refusals, made to happen: the scripts CI and the IONOS deploy pipeline run
# (scripts/ci/scan-image.sh in "Image build and scan", scripts/supplychain/verify-image.sh in
# deploy-ionos.yml), each given what it must refuse and what it must let through. Nothing is pushed
# outside this machine and no secret is used: the images go to a throwaway registry:2 on the
# loopback, and the signed one is signed with a key made for this run.
#
# Wiring, read off the workflows:
#   wiring-scan               ci.yml's "Image build and scan" job runs scripts/ci/scan-image.sh, with
#                             nothing that lets a failure through
#   wiring-deploy             deploy-ionos.yml runs scripts/supplychain/verify-image.sh in its verify
#                             step, before the Deploy step, with nothing that lets a failure through
# Scan gate, on the fixture image scripts/verify-pipeline-gates/fixture (lodash 4.17.4 under
# /opt/vulnerable: one CRITICAL and four HIGH findings, fixed only in later releases):
#   scan-no-exception         no exception: refused by the scan, HIGH findings among those listed
#   scan-outside-exception    a valid exception for another path: refused the same way
#   scan-inside-exception     a valid exception for /opt/vulnerable: scanned and accepted (the control)
#   scan-expires-today        the same exception on its last day: scanned and accepted
#   scan-expired              the same, expired yesterday: refused before the scan
#   scan-no-expiry            the same without expires: refused before the scan
#   scan-malformed-expiry     the same with expires not YYYY-MM-DD: refused before the scan
#   scan-impossible-expiry    the same with expires a date that does not exist: refused before the scan
#   scan-no-reason            the same without a reason: refused before the scan
#   scan-entry-injection      an excluded path carrying Trivy arguments on new lines
#                             (--exit-code 0): refused before the scan
#   scan-entry-whole-image    an excluded path that is a wildcard ("**"): refused before the scan
#   scan-entry-comma          an excluded path with a comma, which Trivy would split in two: refused
#                             before the scan
#   scan-entry-top-level      an excluded file that is a top-level directory (/opt): refused before
#                             the scan
# Image signature check, on the fixture pushed to two repositories of the local registry:
#   sig-by-tag                a reference by tag: refused, cosign never run
#   sig-missing-key           a key file that does not exist: refused, cosign never run
#   sig-unsigned              an unsigned image, with the committed interim key: refused, cosign
#                             having found no signature
#   sig-other-key             an image signed with this run's key, checked with the interim key:
#                             refused, cosign having found no matching signature
#   sig-signed                the same image with this run's public key: accepted (the control)
#
# A refusal counts only when the gate exits non-zero and its output carries the gate's own reason
# (and, for the scan, a HIGH finding of the fixture), so a harness failure is never taken for a
# refusal; an acceptance counts only when the scan or cosign really ran.
#
#   ZTD_EVIDENCE_DIR=<empty or new directory outside the repository> scripts/verify-pipeline-gates/verify.sh
#
# COSIGN names the cosign binary (default: cosign on PATH), which must be the pinned version
# (COSIGN_VERSION in scripts/tools/pins.env; scripts/tools/install.sh installs it on Linux).
# TRIVY_DB_REPOSITORY, optional, names the repository of Trivy's database (such as
# ghcr.io/aquasecurity/trivy-db:2) when the default one is slow. Needs bash 4.4 or later, docker,
# git, jq, curl, python3 and cosign. Exit status: the number of failed checks, or 125 when the set-up
# is refused or fails.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
judging=false
die() { # set-up refused or failed: exit 125, the reason kept with this run's verdicts once they have begun
  echo "verify-pipeline-gates: $*" >&2
  [ "$judging" = false ] || echo "SET-UP FAILED  $*" >>"$EVID/verdict.txt"
  exit 125
}
[ -n "${ZTD_EVIDENCE_DIR:-}" ] || die "ZTD_EVIDENCE_DIR is required"
command -v python3 >/dev/null || die "python3 is required"
inside_repo() { # inside_repo <path>: the path, or its deepest existing ancestor, is the repository or under it
  python3 - "$1" "$root" <<'EOF'
import os, sys
p, root = os.path.abspath(sys.argv[1]), sys.argv[2]
while not os.path.exists(p):
    p = os.path.dirname(p)
p = os.path.realpath(p)
while True:
    if os.path.samefile(p, root):
        sys.exit(0)
    if os.path.dirname(p) == p:
        sys.exit(1)
    p = os.path.dirname(p)
EOF
}
# Resolved against the caller's directory, and refused inside the repository (by file identity, so
# no spelling of the path gets past) before it is created.
! inside_repo "$ZTD_EVIDENCE_DIR" || die "the run directory is inside the repository"
mkdir -p "$ZTD_EVIDENCE_DIR" || die "cannot create $ZTD_EVIDENCE_DIR"
EVID=$(cd "$ZTD_EVIDENCE_DIR" && pwd -P) || die "cannot enter $ZTD_EVIDENCE_DIR"
! inside_repo "$EVID" || die "the run directory is inside the repository"
[ -z "$(ls -A "$EVID")" ] || die "$EVID is not empty"
for tool in docker git jq curl python3 "${COSIGN:-cosign}"; do
  command -v "$tool" >/dev/null || die "$tool is required"
done
# Absolute, because the gates run in the work directory; the pinned version, because the cases read
# its messages. Where signatures are stored is left to cosign's default (one repository per image).
cosign=$(command -v "${COSIGN:-cosign}")
case $cosign in /*) ;; *) cosign="$(cd "$(dirname "$cosign")" && pwd)/$(basename "$cosign")";; esac
cosign_version=$("$cosign" version 2>/dev/null | sed -n 's/^GitVersion: *//p' || true)
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env || die "scripts/tools/pins.env"
# shellcheck disable=SC2153 # COSIGN_VERSION comes from pins.env
[ "$cosign_version" = "$COSIGN_VERSION" ] || die "cosign is ${cosign_version:-of unknown version}, the pinned version is $COSIGN_VERSION"
export COSIGN="$cosign"
unset COSIGN_REPOSITORY
# From here, any command that fails outside a check is a set-up failure (exit 125), never a verdict.
trap 'die "unexpected failure at line $LINENO"' ERR

run=$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')
reg_name=pipelinegates-registry-$run
cache=pipelinegates-trivy-$run
image=pipelinegates/fixture:$run
work=$(mktemp -d)
# shellcheck disable=SC2317,SC2329 # invoked by the EXIT trap
cleanup() {
  docker rm -f "$reg_name" >/dev/null 2>&1 || true
  docker volume rm "$cache" >/dev/null 2>&1 || true
  docker image ls --format '{{.Repository}}:{{.Tag}}' | grep -E "(^|/)pipelinegates/[a-z]+:$run\$" \
    | xargs docker image rm >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

failures=0
verdict() { # verdict <check> <PASS|FAIL> <detail>: one line each, whatever a tool printed
  judging=true
  echo "$2  $1  $(tr '\n' ' ' <<<"$3" | sed 's/ *$//')" | tee -a "$EVID/verdict.txt"
  [ "$2" = PASS ] || failures=$((failures + 1))
}
first_error() { # the gate's own reason, else the first error of a tool
  { grep -m1 '::error::' "$1" || grep -m1 -E '^Error:|FATAL' "$1"; } | cut -c1-240 || true
}

echo "== The wiring of the two gates into the workflows"
# The images job's block of ci.yml, and the steps of deploy-ionos.yml up to the Deploy step: each
# must call its gate on an uncommented line, and nothing in the block may let a failure through:
# continue-on-error, a shell of its own (shell:, defaults:), set +e or set +o, || true, a trap; in
# the images job no condition either, and neither workflow may set defaults for every job.
lets_through='continue-on-error|^ +shell:|^ +defaults:|set \+[eo]|\|\| *true|trap '
images_job=$(awk '/^  images:$/ {on=1; next} on && /^  [^ ]/ {exit} on' .github/workflows/ci.yml)
# shellcheck disable=SC2016 # the workflow's own shell text, matched literally
if grep -qE '^ +scripts/ci/scan-image\.sh "\$\(dirname "\$dockerfile"\)" "\$image"$' <<<"$images_job" \
  && ! grep -qE "$lets_through|^ +if:" <<<"$images_job" && ! grep -q '^defaults:' .github/workflows/ci.yml; then
  verdict wiring-scan PASS "ci.yml's images job runs scripts/ci/scan-image.sh on every built image, nothing lets a failure through"
else verdict wiring-scan FAIL "ci.yml's images job does not run scripts/ci/scan-image.sh, or lets a failure through"; fi
before_deploy=$(awk '/^      - name: Deploy$/ {exit} {print}' .github/workflows/deploy-ionos.yml)
verify_step=$(awk '/^      - name: Verify the release and the ORCE image$/ {on=1; print; next} on && /^      - name: / {exit} on' .github/workflows/deploy-ionos.yml)
deploy_job=$(awk '/^  deploy:$/ {on=1; next} on && /^  [^ ]/ {exit} on' .github/workflows/deploy-ionos.yml)
# shellcheck disable=SC2016 # the workflow's own shell text, matched literally
if grep -qE '^ +scripts/supplychain/verify-image\.sh "\$key" "\$repository@\$digest"$' <<<"$verify_step" \
  && grep -qx '      - name: Deploy' .github/workflows/deploy-ionos.yml \
  && grep -qE '^ +scripts/supplychain/verify-image\.sh ' <<<"$before_deploy" \
  && ! grep -qE "$lets_through" <<<"$verify_step" \
  && ! grep -qE '^    (defaults|shell):' <<<"$deploy_job" && ! grep -q '^defaults:' .github/workflows/deploy-ionos.yml; then
  verdict wiring-deploy PASS "deploy-ionos.yml runs scripts/supplychain/verify-image.sh in its verify step, before Deploy, nothing lets a failure through"
else verdict wiring-deploy FAIL "deploy-ionos.yml does not run scripts/supplychain/verify-image.sh before Deploy, or lets a failure through"; fi

echo
echo "== The fixture image, the registry and this run's signing key"
docker build -q --platform linux/amd64 -t "$image" scripts/verify-pipeline-gates/fixture >"$EVID/fixture-build.txt" 2>&1 \
  || die "building the fixture: $(tail -3 "$EVID/fixture-build.txt")"
trivy_image=$(sed -n 's/^trivy_image="\(.*\)"$/\1/p' scripts/ci/scan-image.sh)
[ -n "$trivy_image" ] || die "scripts/ci/scan-image.sh names no Trivy image"
docker volume create "$cache" >/dev/null || die "the Trivy cache volume"
# The vulnerability database, downloaded once into this run's cache with time to spare: within a scan,
# Trivy gives the download 5 minutes, and a slow download would fail every scan case.
db_repository=()
[ -z "${TRIVY_DB_REPOSITORY:-}" ] || db_repository=(--db-repository "$TRIVY_DB_REPOSITORY")
docker run --rm -v "$cache:/root/.cache/trivy" "$trivy_image" image --quiet --download-db-only --timeout 30m \
  "${db_repository[@]}" >"$EVID/trivy-db.txt" 2>&1 || die "downloading the vulnerability database: $(tail -1 "$EVID/trivy-db.txt" | cut -c1-240)"
# The port is chosen here, as in the other proofs: with one Docker chose itself, Docker Desktop's
# daemon could not push to it. The registry listens on the IPv4 loopback only and is named localhost,
# so the references in the evidence carry no address.
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])') || die "choosing a port"
registry=localhost:$port
docker run -d --name "$reg_name" -p "127.0.0.1:$port:5000" "$REGISTRY_IMAGE" >/dev/null || die "starting the registry"
for _ in $(seq 30); do curl -fsS "http://$registry/v2/" >/dev/null 2>&1 && break; sleep 1; done
curl -fsS "http://$registry/v2/" >/dev/null || die "the registry does not answer"
push() { # push <repository name>: the fixture pushed there, its digest printed
  local ref=$registry/pipelinegates/$1:$run digest
  docker tag "$image" "$ref" && docker push "$ref" >"$work/push-$1.txt" 2>&1 || return 1
  digest=$(sed -n 's/.*digest: \(sha256:[0-9a-f]\{64\}\).*/\1/p' "$work/push-$1.txt" | head -1)
  [ -n "$digest" ] && echo "$digest"
}
unsigned_digest=$(push unsigned) || die "pushing the unsigned image"
signed_digest=$(push signed) || die "pushing the image to sign"
(cd "$work" && COSIGN_PASSWORD='' "$cosign" generate-key-pair --output-key-prefix run >/dev/null 2>&1) || die "this run's key pair"
COSIGN_PASSWORD='' "$cosign" sign --yes --key "$work/run.key" --tlog-upload=false \
  "$registry/pipelinegates/signed@$signed_digest" >"$EVID/sign.txt" 2>&1 || die "signing: $(tail -3 "$EVID/sign.txt")"
cp "$work/run.pub" "$EVID/run-key.pub" || die "keeping this run's public key"
# The gates run in the work directory and are given relative paths, so that no path of this machine
# reaches the evidence; the committed interim key is checked through a copy there.
[ -s docs/contracts/keys/interim-cosign.pub ] || die "docs/contracts/keys/interim-cosign.pub is missing"
cp docs/contracts/keys/interim-cosign.pub "$work/interim-cosign.pub"
# A stand-in for cosign that leaves a mark and accepts: given to the cases that must refuse before
# cosign runs, it shows they never called it.
printf '#!/bin/sh\ntouch "%s/cosign-ran"\nexit 0\n' "$work" >"$work/cosign-must-not-run"
chmod +x "$work/cosign-must-not-run"

{
  echo "run: $run"
  echo "commit: $(git rev-parse HEAD)$([ -z "$(git status --porcelain)" ] || echo ' (with uncommitted changes)')"
  echo "docker: $(docker version --format '{{.Server.Version}} {{.Server.Arch}}')"
  echo "cosign: $cosign_version"
  echo "interim key: docs/contracts/keys/interim-cosign.pub sha256:$({ sha256sum 2>/dev/null || shasum -a 256; } <"$work/interim-cosign.pub" | cut -d' ' -f1)"
  echo "registry image: $REGISTRY_IMAGE"
  echo "trivy image: $trivy_image ($(docker image inspect --format '{{index .RepoDigests 0}}' "$trivy_image" 2>/dev/null || echo 'digest unknown')), database from ${TRIVY_DB_REPOSITORY:-the default repository}"
  echo "fixture image: $(docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' "$image")"
  echo "unsigned: $registry/pipelinegates/unsigned@$unsigned_digest"
  echo "signed: $registry/pipelinegates/signed@$signed_digest"
} >"$EVID/run.txt"

echo
echo "== The scan gate (scripts/ci/scan-image.sh)"
export SCAN_IMAGE_TRIVY_CACHE=$cache
scan() { # scan <case> [exception JSON]: the gate on the fixture with that exception; output in the evidence
  mkdir -p "$work/$1"
  [ $# -lt 2 ] || printf '%s\n' "$2" >"$work/$1/scan-exception.json"
  [ $# -lt 2 ] || cp "$work/$1/scan-exception.json" "$EVID/$1.exception.json"
  rc=0
  (cd "$work" && GITHUB_STEP_SUMMARY="$EVID/$1.summary.md" "$root/scripts/ci/scan-image.sh" "$1" "$image") >"$EVID/$1.txt" 2>&1 || rc=$?
}
exception() { # exception <skipDirs JSON array> [expires, or - for none]
  jq -n --argjson dirs "$1" --arg expires "${2-}" '{reason: "the scan gate proof", tracking: "none"}
    + (if $expires == "-" then {} else {expires: $expires} end) + {skipDirs: $dirs, skipFiles: []}'
}
critical=CVE-2019-10744 high=CVE-2021-23337
refused_by_scan() { # refused_by_scan <case>: refused by Trivy, a HIGH finding of the fixture listed
  local total
  total=$(grep -m1 -E '^Total:' "$EVID/$1.txt" || true)
  if [ "$rc" -ne 0 ] && grep -qE 'HIGH: [1-9]' <<<"$total" && grep -q "$high" "$EVID/$1.txt"; then
    verdict "$1" PASS "refused (exit $rc): $total, $high (HIGH) listed"
  else verdict "$1" FAIL "exit $rc; ${total:-no scan total}; $(first_error "$EVID/$1.txt")"; fi
}
refused_before_scan() { # refused_before_scan <case> <reason>: refused with that reason, Trivy never run
  if [ "$rc" -ne 0 ] && grep -qF -- "$2" "$EVID/$1.txt" \
    && ! grep -qE '^Total:|Report Summary|\[vuln\]|\[secret\]|Downloading' "$EVID/$1.txt"; then
    verdict "$1" PASS "refused before the scan (exit $rc): $(first_error "$EVID/$1.txt")"
  else verdict "$1" FAIL "exit $rc; $(first_error "$EVID/$1.txt")"; fi
}
accepted_by_scan() { # accepted_by_scan <case>: Trivy ran and found nothing outside the exception
  if [ "$rc" -eq 0 ] && grep -q '^Report Summary' "$EVID/$1.txt" \
    && ! grep -qE "$critical|$high" "$EVID/$1.txt"; then
    verdict "$1" PASS "accepted (exit 0): scanned, no finding outside the exception"
  else verdict "$1" FAIL "exit $rc; $(first_error "$EVID/$1.txt")"; fi
}
not_a_path='which is not a plain absolute path at least two levels deep'

scan scan-no-exception
refused_by_scan scan-no-exception
scan scan-outside-exception "$(exception '["/opt/other"]' 2099-12-31)"
refused_by_scan scan-outside-exception
scan scan-inside-exception "$(exception '["/opt/vulnerable"]' 2099-12-31)"
accepted_by_scan scan-inside-exception
# The two cases that read the clock: the gate reads it again, so a run across midnight (UTC) is
# stopped rather than judged.
today=$(date -u +%F)
yesterday=$(python3 -c 'import datetime, sys; print(datetime.date.fromisoformat(sys.argv[1]) - datetime.timedelta(days=1))' "$today") \
  || die "the date before $today"
scan scan-expires-today "$(exception '["/opt/vulnerable"]' "$today")"
accepted_by_scan scan-expires-today
scan scan-expired "$(exception '["/opt/vulnerable"]' "$yesterday")"
refused_before_scan scan-expired "expired on $yesterday"
[ "$(date -u +%F)" = "$today" ] || die "the date (UTC) changed during the run; run it again"
scan scan-no-expiry "$(exception '["/opt/vulnerable"]' -)"
refused_before_scan scan-no-expiry "has no valid expiry date (expires: null"
scan scan-malformed-expiry "$(exception '["/opt/vulnerable"]' 31-12-2099)"
refused_before_scan scan-malformed-expiry 'has no valid expiry date (expires: "31-12-2099"'
scan scan-impossible-expiry "$(exception '["/opt/vulnerable"]' 2099-02-30)"
refused_before_scan scan-impossible-expiry 'has no valid expiry date (expires: "2099-02-30"'
scan scan-no-reason "$(exception '["/opt/vulnerable"]' 2099-12-31 | jq 'del(.reason)')"
refused_before_scan scan-no-reason "gives no reason"
scan scan-entry-injection "$(exception '["/opt/other\n--exit-code\n0"]' 2099-12-31)"
refused_before_scan scan-entry-injection "excludes \"/opt/other\\n--exit-code\\n0\", $not_a_path"
scan scan-entry-whole-image "$(exception '["**"]' 2099-12-31)"
refused_before_scan scan-entry-whole-image "excludes \"**\", $not_a_path"
scan scan-entry-comma "$(exception '["/opt/other,opt"]' 2099-12-31)"
refused_before_scan scan-entry-comma "excludes \"/opt/other,opt\", $not_a_path"
scan scan-entry-top-level "$(exception '[]' 2099-12-31 | jq '.skipFiles = ["/opt"]')"
refused_before_scan scan-entry-top-level "excludes \"/opt\", $not_a_path"

echo
echo "== The image signature check (scripts/supplychain/verify-image.sh)"
check() { # check <case> <key> <reference> [cosign]
  rc=0
  (cd "$work" && COSIGN="${4:-$cosign}" "$root/scripts/supplychain/verify-image.sh" "$2" "$3") >"$EVID/$1.txt" 2>&1 || rc=$?
}
refused_with() { # refused_with <case> <the gate's reason> [what cosign must have said]
  if [ "$rc" -ne 0 ] && grep -qF -- "$2" "$EVID/$1.txt" && { [ -z "${3:-}" ] || grep -qF -- "$3" "$EVID/$1.txt"; }; then
    verdict "$1" PASS "refused (exit $rc): $(first_error "$EVID/$1.txt")${3:+; cosign: $(grep -m1 -F -- "$3" "$EVID/$1.txt" | cut -c1-120)}"
  else verdict "$1" FAIL "exit $rc; $(head -c 300 "$EVID/$1.txt")"; fi
}
refused_without_cosign() { # refused_without_cosign <case> <the gate's reason>
  if [ -e "$work/cosign-ran" ]; then
    rm -f "$work/cosign-ran"
    verdict "$1" FAIL "exit $rc; cosign was called"
  else refused_with "$1" "$2"; fi
}

check sig-by-tag interim-cosign.pub "$registry/pipelinegates/signed:$run" "$work/cosign-must-not-run"
refused_without_cosign sig-by-tag "is not named by digest"
check sig-missing-key no-such.pub "$registry/pipelinegates/signed@$signed_digest" "$work/cosign-must-not-run"
refused_without_cosign sig-missing-key "the public key no-such.pub is missing or empty"
check sig-unsigned interim-cosign.pub "$registry/pipelinegates/unsigned@$unsigned_digest"
refused_with sig-unsigned "cosign did not verify $registry/pipelinegates/unsigned@$unsigned_digest with interim-cosign.pub" "no signatures found"
check sig-other-key interim-cosign.pub "$registry/pipelinegates/signed@$signed_digest"
refused_with sig-other-key "cosign did not verify $registry/pipelinegates/signed@$signed_digest with interim-cosign.pub" "no matching signatures"
check sig-signed run.pub "$registry/pipelinegates/signed@$signed_digest"
if [ "$rc" -eq 0 ] && grep -q "^cosign verified $registry/pipelinegates/signed@$signed_digest\$" "$EVID/sig-signed.txt"; then
  verdict sig-signed PASS "accepted (exit 0) with this run's public key"
else verdict sig-signed FAIL "exit $rc; $(head -c 300 "$EVID/sig-signed.txt")"; fi

docker run --rm -v "$cache:/root/.cache/trivy" "$trivy_image" version >"$EVID/trivy-version.txt" 2>&1 || true
# Every case must have reached its verdict: one that went missing is a failure, not a pass.
expected=20
judged=$(wc -l <"$EVID/verdict.txt" | tr -d ' ')
if [ "$judged" -ne "$expected" ]; then
  echo "verify-pipeline-gates: $judged verdicts, $expected expected" | tee -a "$EVID/verdict.txt"
  failures=$((failures + 1))
fi
echo
echo "$failures failed check(s); evidence in $EVID"
exit "$failures"
