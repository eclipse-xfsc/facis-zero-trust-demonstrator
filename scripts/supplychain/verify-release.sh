#!/usr/bin/env bash
# The last gate before a release is published: every signature the release carries must verify against
# the committed public key of the selected source, or nothing is published. Checks, in <release dir>
# as release-set.sh wrote it and the release job signed it:
#
#   - release-manifest.json names that public key, and release-manifest.json.sig verifies;
#   - the upload set is exactly the signed list: every asset of the manifest is in assets/ with the
#     SHA-256 the manifest gives, and assets/ holds nothing the manifest does not list;
#   - assets/sbom.json.sig verifies for assets/sbom.json;
#   - every image of the manifest, by digest: the cosign signature and both attestations (the SBOM and
#     the mock attestation), read with VERIFY_DOCKER_CONFIG's credentials when it is set;
#   - the attestation material: none, when no metadata key source is selected (the manifest then says
#     null, and nothing else); otherwise the manifest names the metadata CA of the selected source
#     (METADATA_CA_CERT) and lists exactly one archive for every zone file of this commit, each archive
#     an asset of the signed list holding that zone's four files and nothing else, signed under that
#     CA, valid now and exactly what the zone's configuration renders (attestation-provision verify),
#     with the aggregate the manifest publishes for it.
#
#   SIGNING_PUBLIC_KEY=docs/contracts/keys/<source>-cosign.pub [VERIFY_DOCKER_CONFIG=...] [COSIGN=cosign] \
#     [METADATA_CA_CERT=docs/contracts/keys/<source>-metadata-ca.crt] \
#     [ATTESTATION_PROVISION=<built attestation-provision>] [ATTESTATION_CONFIG_DIR=deployment/attestation] \
#     scripts/supplychain/verify-release.sh <release dir>
# Needs cosign, jq, sha256sum and, with attestation material, tar and go: without ATTESTATION_PROVISION
# the verifier is built from this repository's cmd/attestation-provision.
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 <release dir>" >&2; exit 2; }
dir="$1"
public="${SIGNING_PUBLIC_KEY:-docs/contracts/keys/interim-cosign.pub}"
cosign="${COSIGN:-cosign}"
refuse() { echo "::error::verify-release: $* - the release is not published" >&2; exit 1; }
verify=()
[ -z "${VERIFY_DOCKER_CONFIG:-}" ] || verify=(env "DOCKER_CONFIG=$VERIFY_DOCKER_CONFIG")

manifest="$dir/release-manifest.json"
[ -s "$public" ] || refuse "no public key $public"
[ -s "$manifest" ] && [ -s "$manifest.sig" ] || refuse "the manifest or its signature is missing"
[ "$(jq -r '.publicKey // empty' "$manifest")" = "$public" ] || refuse "the manifest names another key than $public"
"$cosign" verify-blob --key "$public" --insecure-ignore-tlog=true --signature "$manifest.sig" "$manifest" >/dev/null 2>&1 \
  || refuse "release-manifest.json.sig does not verify"
# The upload set is the signed list, byte for byte, and nothing else.
while read -r name sha; do
  [ -f "$dir/assets/$name" ] || refuse "the manifest lists $name, which is not in the upload set"
  [ "$(sha256sum "$dir/assets/$name" | cut -d' ' -f1)" = "$sha" ] || refuse "$name does not match its signed SHA-256"
done < <(jq -r '.assets[] | .name + " " + .sha256' "$manifest")
while read -r name; do
  jq -e --arg name "$name" 'any(.assets[]; .name == $name)' "$manifest" >/dev/null || refuse "$name is in the upload set but not in the signed manifest"
done < <(cd "$dir/assets" && find . -mindepth 1 -maxdepth 1 | sed 's|^\./||')
[ -s "$dir/assets/sbom.json" ] && [ -s "$dir/assets/sbom.json.sig" ] || refuse "the repository SBOM or its signature is missing"
"$cosign" verify-blob --key "$public" --insecure-ignore-tlog=true --signature "$dir/assets/sbom.json.sig" "$dir/assets/sbom.json" >/dev/null 2>&1 \
  || refuse "sbom.json.sig does not verify"

mapfile -t images < <(jq -r '.images[] | .repository + "@" + .digest' "$manifest")
[ ${#images[@]} -gt 0 ] || refuse "the manifest lists no image"
for image in "${images[@]}"; do
  "${verify[@]}" "$cosign" verify --key "$public" --insecure-ignore-tlog=true "$image" >/dev/null 2>&1 \
    || refuse "$image is not signed by $public"
  for type in https://cyclonedx.org/bom https://facis.eu/ztd/mock-attestation/v1; do
    "${verify[@]}" "$cosign" verify-attestation --key "$public" --insecure-ignore-tlog=true --type "$type" "$image" >/dev/null 2>&1 \
      || refuse "$image has no $type attestation signed by $public"
  done
done

# The attestation material: none without a metadata key source, and with one, every zone of this
# commit, signed under that source's CA.
metadata_ca="${METADATA_CA_CERT:-}"
config_dir="${ATTESTATION_CONFIG_DIR:-deployment/attestation}"
zones=0 verified=" "
case "$(jq -r '.attestation | type' "$manifest")" in
  null)
    [ -z "$metadata_ca" ] || refuse "a metadata key source is selected ($metadata_ca), but the manifest lists no attestation material"
    if jq -e 'any(.assets[]; .name | startswith("attestation-"))' "$manifest" >/dev/null; then
      refuse "the manifest lists attestation archives as assets, but no attestation material"
    fi ;;
  object)
    [ -n "$metadata_ca" ] && [ -s "$metadata_ca" ] || refuse "the manifest lists attestation material, but no metadata CA is selected (METADATA_CA_CERT)"
    [ "$(jq -r '.attestation.metadataCa // empty' "$manifest")" = "$metadata_ca" ] || refuse "the manifest names another metadata CA than $metadata_ca"
    jq -e '.attestation.zones | type == "array" and length > 0
           and all(.[]; type == "object" and ([.zone, .asset, .sha256, .aggregate] | all(type == "string")))' "$manifest" >/dev/null \
      || refuse "the manifest's attestation material is not a list of zones, each with its archive, digest and aggregate"
    # Every attestation archive of the signed list belongs to a listed zone: none rides along unverified.
    jq -e '[.attestation.zones[].asset] as $listed
           | all(.assets[] | select(.name | startswith("attestation-")); .name as $name | $listed | index($name) != null)' "$manifest" >/dev/null \
      || refuse "the signed list holds an attestation archive that the manifest's attestation material does not name"
    unpacked="$(mktemp -d)"
    trap 'rm -rf "$unpacked"' EXIT
    # The verifier: the command given, or the one built from this repository. Built, not `go run`,
    # whose own exit status hides the verifier's.
    verifier=()
    if [ -n "${ATTESTATION_PROVISION:-}" ]; then
      read -r -a verifier <<<"$ATTESTATION_PROVISION"
    else
      go build -o "$unpacked/attestation-provision" ./cmd/attestation-provision 2>"$unpacked/err" \
        || refuse "the verifier could not be built from cmd/attestation-provision: $(tail -1 "$unpacked/err")"
      verifier=("$unpacked/attestation-provision")
    fi
    count="$(jq '.attestation.zones | length' "$manifest")"
    for ((i = 0; i < count; i++)); do
      zone="$(jq -r ".attestation.zones[$i].zone" "$manifest")"
      asset="$(jq -r ".attestation.zones[$i].asset" "$manifest")"
      aggregate="$(jq -r ".attestation.zones[$i].aggregate" "$manifest")"
      [[ "$zone" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || refuse "the manifest lists attestation material of '$zone', which is not a zone name"
      [[ "$verified" != *" $zone "* ]] || refuse "the manifest lists attestation material of zone $zone twice"
      [ "$asset" = "attestation-$zone.tar.gz" ] || refuse "the attestation archive of zone $zone is named '$asset', not attestation-$zone.tar.gz"
      # The archive is one of the signed assets, with the digest this entry gives: its bytes were checked above.
      jq -e --arg name "$asset" --arg sha "$(jq -r ".attestation.zones[$i].sha256" "$manifest")" \
        'any(.assets[]; .name == $name and .sha256 == $sha)' "$manifest" >/dev/null \
        || refuse "$asset is not an asset of the signed list with the digest the attestation entry gives"
      [ -f "$config_dir/$zone.json" ] || refuse "$asset is of zone $zone, which $config_dir does not configure"
      # Exactly the zone's four files, as regular files, in a directory of its own.
      members="$(tar -tzf "$dir/assets/$asset" 2>/dev/null | LC_ALL=C sort | tr '\n' ' ')" || refuse "$asset is not an archive"
      [ "$members" = "$zone/expected.json $zone/image-description.json $zone/manifest.json $zone/measurements.json " ] \
        || refuse "$asset does not hold exactly the four files of zone $zone"
      mkdir "$unpacked/$i"
      tar -xzf "$dir/assets/$asset" -C "$unpacked/$i" 2>/dev/null || refuse "$asset is not an archive"
      for file in expected.json image-description.json manifest.json measurements.json; do
        [ -f "$unpacked/$i/$zone/$file" ] && [ ! -L "$unpacked/$i/$zone/$file" ] || refuse "$asset: $zone/$file is not a regular file"
      done
      # Exit status 2 is the verifier's refusal; anything else is a verifier that did not run to its end.
      status=0
      answer="$("${verifier[@]}" verify --zone "$config_dir/$zone.json" \
        --dir "$unpacked/$i/$zone" --ca "$metadata_ca" 2>"$unpacked/err" </dev/null)" || status=$?
      reason="$(sed '/^time=/d' "$unpacked/err" | tail -1)"
      case "$status" in
        0) ;;
        2) refuse "$asset was refused against $metadata_ca and the configuration of $zone: ${reason:-no reason given}" ;;
        *) refuse "$asset could not be verified (the verifier ended with status $status): ${reason:-no reason given}" ;;
      esac
      [ "$(jq -er .zone <<<"$answer" 2>/dev/null)" = "$zone" ] || refuse "the verifier did not answer for zone $zone"
      [ "$(jq -er .aggregate <<<"$answer" 2>/dev/null)" = "$aggregate" ] \
        || refuse "the manifest publishes an aggregate for zone $zone that its configuration does not give"
      verified="$verified$zone "
      zones=$((zones + 1))
    done
    # Every zone this commit configures has its material in the release.
    shopt -s nullglob
    for config in "$config_dir"/*.json; do
      zone="$(basename "$config" .json)"
      [[ "$verified" == *" $zone "* ]] || refuse "the release carries no attestation material for zone $zone, which $config_dir configures"
    done
    shopt -u nullglob ;;
  *) refuse "the manifest's attestation entry is neither null nor a list of zones" ;;
esac
echo "verify-release: the manifest, the repository SBOM and ${#images[@]} image(s) verify against $public"
if [ "$zones" -gt 0 ]; then
  names="${verified# }"
  echo "verify-release: the attestation material of $zones zone(s) (${names% }) verifies against $metadata_ca and the zones' configuration"
else
  echo "verify-release: the release carries no attestation material (no metadata key source is selected)"
fi
