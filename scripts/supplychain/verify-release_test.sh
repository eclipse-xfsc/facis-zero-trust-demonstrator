#!/usr/bin/env bash
# Cases for verify-release.sh: a release whose every signature verifies passes; an unsigned image, an
# image without an attestation, an SBOM or manifest whose signature fails, a manifest naming another
# key, an asset the manifest does not list, an asset changed after signing and a listed asset missing
# from the upload set are each refused; attestation material passes when it verifies and is refused
# in every way the gate checks it (see the cases). cosign is a stub that fails for anything named in
# $STUB_UNSIGNED; attestation-provision is a stub that behaves as the command does where the gate
# depends on it ($STUB_CA, $STUB_REFUSED, $STUB_BROKEN); one case runs the real command, built by the
# gate itself.
#
#   scripts/supplychain/verify-release_test.sh
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
run() { (cd "$work/repo" && env COSIGN="$work/cosign" SIGNING_PUBLIC_KEY=keys/k.pub "$@" "$here/verify-release.sh" rel); }
check() { local name=$1; shift; if run "$@" >"$work/log" 2>&1; then echo "ok    $name"; else echo "FAIL  $name"; sed 's/^/        /' "$work/log"; failures=$((failures + 1)); fi; }
said() { # name pattern   -> the run before this case printed a line matching the pattern
  if grep -q -- "$2" "$work/log"; then echo "ok    $1"; else echo "FAIL  $1 (not said)"; sed 's/^/        /' "$work/log"; failures=$((failures + 1)); fi
}
refused() { # name reason env...
  local name=$1 reason=$2; shift 2
  if run "$@" >"$work/log" 2>&1; then echo "FAIL  $name (accepted)"; failures=$((failures + 1))
  elif grep -q -- "$reason" "$work/log"; then echo "ok    $name"
  else echo "FAIL  $name (refused, not with '$reason')"; sed 's/^/        /' "$work/log"; failures=$((failures + 1)); fi
}

cat > "$work/cosign" <<'STUB'
#!/usr/bin/env bash
# Fails when any argument, or the --type value, is listed in $STUB_UNSIGNED (space separated).
for arg in "$@"; do for bad in ${STUB_UNSIGNED:-}; do [ "$arg" = "$bad" ] && exit 1; [ "$arg" = "$(basename "$bad")" ] && exit 1; done; done
exit 0
STUB
chmod +x "$work/cosign"
mkdir -p "$work/repo/keys" "$work/repo/rel/assets"
echo key > "$work/repo/keys/k.pub"
echo other > "$work/repo/keys/other.pub"
a="ghcr.io/example/ztd/a@sha256:$(printf 'a%.0s' {1..64})"
for f in release-manifest.json.sig assets/sbom.json assets/sbom.json.sig; do echo "$f" > "$work/repo/rel/$f"; done
sha() { sha256sum "$1" | cut -d' ' -f1; }
jq -n --arg key keys/k.pub --arg digest "${a#*@}" \
  --arg s1 "$(sha "$work/repo/rel/assets/sbom.json")" --arg s2 "$(sha "$work/repo/rel/assets/sbom.json.sig")" \
  '{publicKey: $key, images: [{repository: "ghcr.io/example/ztd/a", digest: $digest}],
    assets: [{name: "sbom.json", sha256: $s1}, {name: "sbom.json.sig", sha256: $s2}]}' > "$work/repo/rel/release-manifest.json"

check "a release whose every signature verifies passes"
refused "an unsigned image is refused" "is not signed by" STUB_UNSIGNED="$a"
refused "an image without its SBOM attestation is refused" "https://cyclonedx.org/bom attestation" STUB_UNSIGNED=https://cyclonedx.org/bom
refused "an SBOM whose signature fails is refused" "sbom.json.sig does not verify" STUB_UNSIGNED=rel/assets/sbom.json.sig
refused "a manifest whose signature fails is refused" "release-manifest.json.sig does not verify" STUB_UNSIGNED=rel/release-manifest.json.sig
refused "a manifest naming another key is refused" "names another key" SIGNING_PUBLIC_KEY=keys/other.pub
echo extra > "$work/repo/rel/assets/unlisted.tgz"
refused "an asset the signed manifest does not list is refused" "unlisted.tgz is in the upload set but not in the signed manifest"
rm "$work/repo/rel/assets/unlisted.tgz"
cp "$work/repo/rel/assets/sbom.json" "$work/sbom.json"
echo changed >> "$work/repo/rel/assets/sbom.json"
refused "an asset changed after signing is refused" "sbom.json does not match its signed SHA-256"
cp "$work/sbom.json" "$work/repo/rel/assets/sbom.json"
rm "$work/repo/rel/assets/sbom.json.sig"
refused "a listed asset missing from the upload set is refused" "lists sbom.json.sig, which is not in the upload set"

# The attestation material. attestation-provision is a stub that behaves as the command does where the
# gate depends on it: it needs the zone file and the four files of the directory, accepts only the CA
# it is told to expect ($STUB_CA), answers with the zone and the aggregate of expected.json, refuses
# (status 2, with a reason) a zone named in $STUB_REFUSED and breaks (status 1) with $STUB_BROKEN.
cat > "$work/provision" <<'STUB'
#!/usr/bin/env bash
[ "$1" = verify ] && [ "$2" = --zone ] && [ "$4" = --dir ] && [ "$6" = --ca ] || { echo "usage" >&2; exit 1; }
[ -n "${STUB_BROKEN:-}" ] && { echo "attestation-provision: cannot start" >&2; exit 1; }
[ -f "$3" ] || { echo "attestation-provision: $3: no such file" >&2; exit 1; }
zone="$(jq -r .zone "$3")"
for f in manifest.json image-description.json measurements.json expected.json; do
  [ -f "$5/$f" ] || { echo "attestation-provision: the material cannot be read: $5/$f" >&2; exit 1; }
done
[ "$7" = "$STUB_CA" ] || { echo "attestation-provision: manifest.json: the signature does not verify against the metadata CA" >&2; exit 2; }
for bad in ${STUB_REFUSED:-}; do [ "$zone" = "$bad" ] && { echo "attestation-provision: manifest.json: it is not what the configuration of zone $zone renders" >&2; exit 2; }; done
jq -c --arg zone "$zone" '{zone: $zone, signed_at: "2026-01-01T00:00:00Z", not_after: "2026-01-31T00:00:00Z", aggregate: .aggregate}' "$5/expected.json"
STUB
chmod +x "$work/provision"
echo ca > "$work/repo/keys/metadata-ca.crt"
echo other > "$work/repo/keys/other-ca.crt"
cp "$work/sbom.json" "$work/repo/rel/assets/sbom.json"
echo "assets/sbom.json.sig" > "$work/repo/rel/assets/sbom.json.sig"
cp "$work/repo/rel/release-manifest.json" "$work/base-manifest.json"
aggregate="$(printf 'c%.0s' {1..64})"
mkdir -p "$work/repo/zones"
echo '{"zone":"zone-a"}' > "$work/repo/zones/zone-a.json"
archive() { # zone [extra member]   -> the zone's archive as release-set.sh packs it, in the upload set
  local zone=$1 dir="$work/material"
  rm -rf "$dir"; mkdir -p "$dir/$zone"
  for f in manifest.json image-description.json measurements.json; do echo "$f of $zone" > "$dir/$zone/$f"; done
  printf '{"zone":"%s","aggregate":"%s"}\n' "$zone" "$aggregate" > "$dir/$zone/expected.json"
  [ -z "${2:-}" ] || { mkdir -p "$dir/$(dirname "$2")"; echo extra > "$dir/$2"; }
  tar -czf "$work/repo/rel/assets/attestation-$zone.tar.gz" -C "$dir" "$zone/manifest.json" "$zone/image-description.json" \
    "$zone/measurements.json" "$zone/expected.json" ${2:+"$2"}
}
listed() { # zone...   -> the manifest listing those zones' archives as assets and as attestation material
  local zone entries=()
  for zone in "$@"; do
    entries+=("$(jq -cn --arg zone "$zone" --arg sha "$(sha "$work/repo/rel/assets/attestation-$zone.tar.gz")" --arg aggregate "$aggregate" \
      '{zone: $zone, asset: ("attestation-" + $zone + ".tar.gz"), sha256: $sha, aggregate: $aggregate}')")
  done
  jq --argjson zones "$(printf '%s\n' "${entries[@]}" | jq -s .)" \
    '.attestation = {metadataCa: "keys/metadata-ca.crt", zones: $zones} | .assets += ($zones | map({name: .asset, sha256: .sha256}))' \
    "$work/base-manifest.json" > "$work/repo/rel/release-manifest.json"
}
edit() { jq "$@" "$work/repo/rel/release-manifest.json" > "$work/edited.json" && cp "$work/edited.json" "$work/repo/rel/release-manifest.json"; }
with_ca() { echo METADATA_CA_CERT=keys/metadata-ca.crt STUB_CA=keys/metadata-ca.crt ATTESTATION_PROVISION="$work/provision" ATTESTATION_CONFIG_DIR=zones; }
archive zone-a; listed zone-a
# shellcheck disable=SC2046 # the settings are words
check "attestation material that verifies under the selected metadata CA passes" $(with_ca)
said "the gate names the zones it verified and the CA it verified them against" \
  'attestation material of 1 zone(s) (zone-a) verifies against keys/metadata-ca.crt'
refused "attestation material without a selected metadata CA is refused" "no metadata CA is selected" ATTESTATION_PROVISION="$work/provision" ATTESTATION_CONFIG_DIR=zones
refused "attestation material under another metadata CA is refused" "names another metadata CA" \
  METADATA_CA_CERT=keys/other-ca.crt STUB_CA=keys/other-ca.crt ATTESTATION_PROVISION="$work/provision" ATTESTATION_CONFIG_DIR=zones
# shellcheck disable=SC2046
refused "the verifier is given the selected metadata CA, and nothing else" "was refused against keys/metadata-ca.crt" $(with_ca) STUB_CA=keys/k.pub
# shellcheck disable=SC2046
refused "a zone's material the verifier refuses is refused, with the verifier's reason" \
  "attestation-zone-a.tar.gz was refused .* it is not what the configuration of zone zone-a renders" $(with_ca) STUB_REFUSED=zone-a
# shellcheck disable=SC2046
refused "a verifier that cannot run is not a refusal of the material" "could not be verified (the verifier ended with status 1): attestation-provision: cannot start" $(with_ca) STUB_BROKEN=1
edit '.attestation.zones[0].aggregate = ("d" * 64)'
# shellcheck disable=SC2046
refused "an aggregate the configuration does not give is refused" "publishes an aggregate for zone zone-a" $(with_ca)
listed zone-a; edit '.attestation.zones[0].sha256 = ("0" * 64)'
# shellcheck disable=SC2046
refused "an archive whose entry gives another digest than the signed list is refused" "not an asset of the signed list" $(with_ca)
listed zone-a; edit '.attestation.zones += [.attestation.zones[0]]'
# shellcheck disable=SC2046
refused "a zone listed twice is refused" "of zone zone-a twice" $(with_ca)
for shape in '"yes"' '[]' '42' 'true'; do
  listed zone-a; edit ".attestation = $shape"
  # shellcheck disable=SC2046
  refused "an attestation entry of $shape is refused" "neither null nor a list of zones" $(with_ca)
done
listed zone-a; edit '.attestation.zones += ["junk"]'
# shellcheck disable=SC2046
refused "a zone list with an entry that is no zone is refused whole" "not a list of zones" $(with_ca)
listed zone-a; edit '.attestation.zones = []'
# shellcheck disable=SC2046
refused "an empty zone list is refused" "not a list of zones" $(with_ca)
listed zone-a; edit '.attestation = null'
refused "archives listed as assets without attestation material are refused" "lists attestation archives as assets, but no attestation material"
rm "$work/repo/rel/assets/attestation-zone-a.tar.gz"
cp "$work/base-manifest.json" "$work/repo/rel/release-manifest.json"
check "a release without attestation material passes when no metadata key source is selected"
said "and the gate says that it carries none" 'carries no attestation material'
refused "a release without attestation material is refused when a metadata key source is selected" "but the manifest lists no attestation material" \
  METADATA_CA_CERT=keys/metadata-ca.crt
archive zone-a; listed zone-a
echo junk > "$work/repo/rel/assets/attestation-zone-x.tar.gz"
edit --arg sha "$(sha "$work/repo/rel/assets/attestation-zone-x.tar.gz")" '.assets += [{name: "attestation-zone-x.tar.gz", sha256: $sha}]'
# shellcheck disable=SC2046
refused "an attestation archive in the signed list that no zone entry names is refused" "holds an attestation archive that the manifest's attestation material does not name" $(with_ca)
rm "$work/repo/rel/assets/attestation-zone-x.tar.gz"
archive zone-a zone-b/manifest.json; listed zone-a
# shellcheck disable=SC2046
refused "an archive carrying another zone's file is refused" "does not hold exactly the four files of zone zone-a" $(with_ca)
archive zone-a; listed zone-a
echo '{"zone":"zone-b"}' > "$work/repo/zones/zone-b.json"
# shellcheck disable=SC2046
refused "a configured zone without material in the release is refused" "no attestation material for zone zone-b" $(with_ca)
archive zone-b; listed zone-a zone-b
# shellcheck disable=SC2046
check "the material of every configured zone passes" $(with_ca)
said "and both zones are named" '2 zone(s) (zone-a zone-b)'
rm "$work/repo/zones/zone-b.json"
# shellcheck disable=SC2046
refused "material of a zone this commit does not configure is refused" "which zones does not configure" $(with_ca)
rm -f "$work/repo/rel/assets/attestation-zone-b.tar.gz"
archive zone-a; listed zone-a
echo '{"zone":"zone-z"}' > "$work/repo/zones/zone-a.json"
# shellcheck disable=SC2046
refused "a verifier answering for another zone is refused" "did not answer for zone zone-a" $(with_ca)
echo '{"zone":"zone-a"}' > "$work/repo/zones/zone-a.json"
listed zone-a; edit '.attestation.zones[0].zone = "Zone_A"'
# shellcheck disable=SC2046
refused "an entry whose zone is not a zone name is refused" "which is not a zone name" $(with_ca)
listed zone-a
mv "$work/repo/rel/assets/attestation-zone-a.tar.gz" "$work/repo/rel/assets/material.tar.gz"
edit '.attestation.zones[0].asset = "material.tar.gz" | (.assets[] | select(.name == "attestation-zone-a.tar.gz") | .name) = "material.tar.gz"'
# shellcheck disable=SC2046
refused "an archive not named after its zone is refused" "is named 'material.tar.gz', not attestation-zone-a.tar.gz" $(with_ca)
rm "$work/repo/rel/assets/material.tar.gz"
mkdir -p "$work/linked/zone-a"
for f in manifest.json image-description.json measurements.json; do echo "$f" > "$work/linked/zone-a/$f"; done
ln -s manifest.json "$work/linked/zone-a/expected.json"
tar -czf "$work/repo/rel/assets/attestation-zone-a.tar.gz" -C "$work/linked" zone-a/manifest.json zone-a/image-description.json zone-a/measurements.json zone-a/expected.json
listed zone-a
# shellcheck disable=SC2046
refused "an archive member that is a link is refused" "is not a regular file" $(with_ca)
archive zone-a; listed zone-a
: > "$work/repo/keys/empty-ca.crt"
refused "an empty metadata CA file is refused" "no metadata CA is selected" \
  METADATA_CA_CERT=keys/empty-ca.crt STUB_CA=keys/empty-ca.crt ATTESTATION_PROVISION="$work/provision" ATTESTATION_CONFIG_DIR=zones
# Without ATTESTATION_PROVISION the gate builds the repository's command; refused material is then
# told apart from a verifier that did not run, as with a built one.
here_root="$(cd "$here/../.." && pwd)"
ln -s "$here_root/go.mod" "$work/repo/go.mod"; ln -s "$here_root/go.sum" "$work/repo/go.sum"
ln -s "$here_root/cmd" "$work/repo/cmd"; ln -s "$here_root/internal" "$work/repo/internal"
# A real zone file and a real CA: the material in the archive is not signed, so the command refuses it.
cp "$here_root/deployment/attestation/zone-a.json" "$work/repo/zones/zone-a.json"
openssl req -new -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout "$work/real-ca.key" \
  -subj "/CN=test CA" -days 2 -out "$work/repo/keys/real-ca.crt" 2>/dev/null
listed zone-a; edit '.attestation.metadataCa = "keys/real-ca.crt"'
refused "with the command it builds itself, the gate tells refused material apart" "was refused against keys/real-ca.crt" \
  METADATA_CA_CERT=keys/real-ca.crt ATTESTATION_CONFIG_DIR=zones
echo '{"zone":"zone-a"}' > "$work/repo/zones/zone-a.json"
[ "$failures" -eq 0 ] || { echo "$failures case(s) failed"; exit 1; }
