#!/usr/bin/env bash
# ZT-71: read every image the release lists back from the client's registry, with the read-only robot
# account's Docker config (DOCKER_CONFIG), and verify each one apart from the release job: the
# provider's own code (cmd/imageverify), then cosign for the signature and both attestations, the
# mock attestation's subject bound to the image digest and its predicate identical to the profile sample
# the release attached. Writes the TEE profile samples as well.
#
#   DOCKER_CONFIG=<read config> IMAGEVERIFY_PASSWORD=... IMAGEVERIFY_FLAGS="-registry-username <user>" \
#     docs/evidences/zt-71-2026-12-18/harbor-read-verify.sh <images.txt> <out-dir>
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 <images.txt> <out-dir>" >&2; exit 2; }
mapfile -t images < "$1"
out="$2"; mkdir -p "$out/predicates" "$out/samples"
key=docs/contracts/keys/interim-cosign.pub
mock_type=https://facis.eu/ztd/mock-attestation/v1
sbom_type=https://cyclonedx.org/bom
first="${images[0]%@*}"; prefix="${first%/*}"
log() { echo "$*" | tee -a "$out/verify.txt"; }
failures=0
# The defined set: one image per deployment/docker/<name>/Dockerfile, each exactly once, nothing else.
expected=$(for d in deployment/docker/*/Dockerfile; do basename "$(dirname "$d")"; done | LC_ALL=C sort)
listed=$(for i in "${images[@]}"; do n="${i%@*}"; echo "${n##*/}"; done | LC_ALL=C sort)
[ "$expected" = "$listed" ] || { echo "the image list is not the defined set:"; diff <(echo "$expected") <(echo "$listed"); exit 1; }
log "defined set: $(wc -w <<<"$expected") images, all listed"

log "== provider code (cmd/imageverify), key $key, repository $prefix"
# shellcheck disable=SC2086 # the flags are a word list on purpose
go run ./cmd/imageverify -key "$key" -repository "$prefix" ${IMAGEVERIFY_FLAGS:-} "${images[@]}" 2>&1 | tee -a "$out/verify.txt" || failures=$((failures + 1))

log "== cosign, per image"
for image in "${images[@]}"; do
  name="${image%@*}"; name="${name##*/}"; digest="${image#*@}"
  cosign tree "$image" > "$out/predicates/$name.tree.txt" 2>&1 || true
  if ! cosign verify --key "$key" --insecure-ignore-tlog=true "$image" > "$out/predicates/$name.signature.json" 2>/dev/null; then
    log "FAIL  $name: signature"; failures=$((failures + 1)); continue
  fi
  for type in "$sbom_type" "$mock_type"; do
    if ! cosign verify-attestation --key "$key" --insecure-ignore-tlog=true --type "$type" "$image" >/dev/null 2>&1; then
      log "FAIL  $name: attestation $type"; failures=$((failures + 1)); continue 2
    fi
  done
  cosign verify-attestation --key "$key" --insecure-ignore-tlog=true --type "$mock_type" "$image" 2>/dev/null |
    head -n1 | jq -r .payload | base64 -d > "$out/predicates/$name.mock.statement.json"
  subject=$(jq -r '.subject[0].digest.sha256' "$out/predicates/$name.mock.statement.json")
  ptype=$(jq -r .predicateType "$out/predicates/$name.mock.statement.json")
  jq -S .predicate "$out/predicates/$name.mock.statement.json" > "$out/predicates/$name.mock.predicate.json"
  if [ "sha256:$subject" != "$digest" ] || [ "$ptype" != "$mock_type" ]; then
    log "FAIL  $name: mock statement subject sha256:$subject, type $ptype"; failures=$((failures + 1)); continue
  fi
  # The release attaches the sw profile (sign-verify.sh); any other predicate is a failure.
  if ! cmp -s "$out/predicates/$name.mock.predicate.json" <(jq -S . docs/contracts/samples/sw.mock.json); then
    log "FAIL  $name: mock predicate is not the sw profile sample"; failures=$((failures + 1)); continue
  fi
  log "PASS  $image: signature, SBOM and mock attestations verify; mock subject = digest; profile sw"
done

log "== TEE profile samples (cmd/mockattest validates each against the schema admission enforces)"
for p in sw tpm snp sgx tdx azure-tpm azure-snp azure-tdx; do
  if go run ./cmd/mockattest -profile "$p" > "$out/samples/$p.mock.json"; then log "PASS  sample $p"; else log "FAIL  sample $p"; failures=$((failures + 1)); fi
done
log "failures: $failures"
[ "$failures" -eq 0 ]
