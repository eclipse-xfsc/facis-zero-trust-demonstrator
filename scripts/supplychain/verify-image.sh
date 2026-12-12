#!/usr/bin/env bash
# The image signature check of the IONOS deploy pipeline (deploy-ionos.yml, before Helm runs): the
# image, named by digest, must carry a cosign signature that verifies with the given public key. A
# reference by tag, a missing key, and an image cosign does not verify with that key are each refused;
# cosign's own error, printed above the refusal, says why (no signature, another key, the registry).
# scripts/verify-pipeline-gates/verify.sh makes it refuse.
#
#   scripts/supplychain/verify-image.sh <public key> <repository>@sha256:<digest>
#
# Which keys may be given is the caller's decision (deploy-ionos.yml takes the release manifest's key
# from an allow-list of committed keys). COSIGN names the cosign binary (default: cosign on PATH).
# Exit status: 0 verified, 1 refused, 2 usage error (cosign not found included).
set -euo pipefail

[ $# -eq 2 ] || { echo "usage: $0 <public key> <repository>@sha256:<digest>" >&2; exit 2; }
key="$1" ref="$2"
# Arguments as shown in annotations: a line break in them never starts a workflow command.
shown() { local v=${1//$'\r'/\\r}; printf '%s' "${v//$'\n'/\\n}"; }
cosign="${COSIGN:-cosign}"
command -v "$cosign" >/dev/null || { echo "verify-image: cosign ($cosign) is not found" >&2; exit 2; }
[[ "$ref" =~ ^[^-@[:space:]][^@[:space:]]*@sha256:[0-9a-f]{64}$ ]] \
  || { echo "::error::$(shown "$ref") is not named by digest - only a digest says which image was verified"; exit 1; }
[ -f "$key" ] && [ -s "$key" ] || { echo "::error::the public key $(shown "$key") is missing or empty"; exit 1; }
if ! "$cosign" verify --key "$key" --insecure-ignore-tlog=true "$ref" >/dev/null; then
  echo "::error::cosign did not verify $ref with $(shown "$key") - its error above says why"
  exit 1
fi
echo "cosign verified $ref"
