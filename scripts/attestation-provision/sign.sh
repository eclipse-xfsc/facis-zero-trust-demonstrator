#!/usr/bin/env bash
# The signing step of attestation provisioning (docs/attestation-provisioning.md): from each zone's
# configuration in Git to the zone's signed material, with one key. The release pipeline runs it
# with the pipeline's metadata signing key; the proofs run it with a key they create, so what a
# proof exercises is what the pipeline does.
#
# For every zone file it
#   1. renders the reference values, the measurement log and the expected values
#      (attestation-provision render);
#   2. signs the manifest and the image description with CMC's metatool, the signer's certificate
#      and the metadata CA in the signature's chain;
#   3. verifies the result as delivery will (attestation-provision verify): signed under the
#      metadata CA, valid now, and exactly what the zone file renders.
# and leaves, under OUT/<zone>/: manifest.json and image-description.json (signed), measurements.json
# and expected.json. The directories under OUT of every zone to be signed are removed first, so a run
# that stops leaves there only what it signed and verified itself, never an earlier run's material.
#
# Usage: sign.sh --key FILE|env://VAR --cert FILE --ca FILE --out DIR
#                [--zone FILE]... [--zones-dir DIR] [--signed-at RFC3339] [--bin DIR]
#        sign.sh --build-tools DIR
#   --key        the signer's private key: ECDSA P-256, PEM, unencrypted (what metatool signs with
#                and CMC verifies). A file, or env://VAR for a key held in the environment variable
#                VAR. The key reaches metatool on its standard input and is never written anywhere.
#   --cert       the signer's certificate (PEM)
#   --ca         the metadata CA certificate the signer chains to (PEM). Neither path may hold a
#                comma or a colon, which metatool reads as separators
#   --zone       a zone file; repeatable. Without it, every *.json of --zones-dir, each of which
#                must be named after its zone (<zone>.json), as delivery looks it up
#   --zones-dir  default deployment/attestation
#   --signed-at  the signing time, the metadata's version (default now)
#   --bin        a directory holding metatool and attestation-provision already built
#                (--build-tools); without it both are built first
#   --build-tools DIR  build the two tools into DIR and stop: attestation-provision from this tree,
#                metatool at the CMC version go.mod pins, with every module it shares with this
#                repository at the version this repository pins. The pipeline builds them in a
#                step of their own, before the key is in any step's environment.
# Paths are taken from where the script is called. Needs jq and openssl, and go unless --bin is
# given. Exit status: 0 when every zone is signed and verifies; 1 otherwise.
set -euo pipefail

caller=$PWD
root=$(cd "$(dirname "$0")/../.." && pwd)
usage() {
	echo "usage: $0 --key FILE|env://VAR --cert FILE --ca FILE --out DIR [--zone FILE]... [--zones-dir DIR] [--signed-at RFC3339] [--bin DIR]" >&2
	echo "       $0 --build-tools DIR" >&2
	exit 1
}
die() { echo "sign: $*" >&2; exit 1; }
# abs PATH: PATH as an absolute path, taken from the caller's directory.
abs() { case $1 in /*) printf '%s\n' "$1" ;; *) printf '%s\n' "$caller/$1" ;; esac; }

key="" cert="" ca="" out="" zones_dir="" signed_at="" bin="" build_dir=""
zones=()
while [ $# -gt 0 ]; do
	[ $# -ge 2 ] && [ -n "$2" ] || { echo "sign: $1 needs a value" >&2; usage; }
	case $1 in
	--key) key=$2 ;;
	--cert) cert=$(abs "$2") ;;
	--ca) ca=$(abs "$2") ;;
	--out) out=$(abs "$2") ;;
	--zone) zones+=("$(abs "$2")") ;;
	--zones-dir) zones_dir=$(abs "$2") ;;
	--signed-at) signed_at=$2 ;;
	--bin) bin=$(abs "$2") ;;
	--build-tools) build_dir=$(abs "$2") ;;
	*) echo "sign: unknown argument $1" >&2; usage ;;
	esac
	shift 2
done
cd "$root"

# build_tools DIR: attestation-provision from this tree, and metatool at the pinned CMC version.
# metatool is built in a module of its own (this repository's go.sum does not carry its
# command-line dependencies), in which every module it shares with this repository is then set to
# the version this repository pins, as the images built against CMC are (deployment/docker/cmcd).
build_tools() {
	local dir=$1 cmc=github.com/Fraunhofer-AISEC/cmc version scratch pins
	command -v go >/dev/null || die "go is required to build the tools (or pass --bin)"
	mkdir -p "$dir"
	version=$(go list -m -f '{{.Version}}' "$cmc")
	scratch=$(mktemp -d "${TMPDIR:-/tmp}/attestation-sign-tools.XXXXXX")
	# A subshell on the left of || runs without errexit, so every step ends it on its own failure.
	(
		go list -m -f '{{if not .Main}}{{.Path}} {{.Version}}{{end}}' all >"$scratch/repository-modules" 2>"$scratch/log" || exit 1
		cd "$scratch" || exit 1
		go mod init attestation-sign-tools >"$scratch/log" 2>&1 || exit 1
		go get "$cmc/tools/metatool@$version" >"$scratch/log" 2>&1 || exit 1
		# The modules metatool is built from that this repository pins too, at this repository's version.
		go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}{{end}}{{end}}' "$cmc/tools/metatool" 2>"$scratch/log" |
			sort -u >"$scratch/used-modules" || exit 1
		pins=$(awk 'NR == FNR { used[$1] = 1; next } ($1 in used) { print $1 "@" $2 }' used-modules repository-modules) || exit 1
		if [ -n "$pins" ]; then
			# shellcheck disable=SC2086 # one word per module
			go get $pins >"$scratch/log" 2>&1 || exit 1
		fi
		CGO_ENABLED=0 go build -trimpath -o "$dir/metatool" "$cmc/tools/metatool" >"$scratch/log" 2>&1 || exit 1
	) || { cat "$scratch/log" >&2; rm -rf "$scratch"; die "metatool $version could not be built with this repository's module versions"; }
	rm -rf "$scratch"
	go build -trimpath -o "$dir/attestation-provision" ./cmd/attestation-provision
}

if [ -n "$build_dir" ]; then
	[ -z "$key$cert$ca$out$bin$signed_at$zones_dir" ] && [ ${#zones[@]} -eq 0 ] || { echo "sign: --build-tools takes no other argument" >&2; usage; }
	build_tools "$build_dir"
	echo "built metatool and attestation-provision in $build_dir"
	exit 0
fi

[ -n "$key" ] && [ -n "$cert" ] && [ -n "$ca" ] && [ -n "$out" ] || usage
for tool in jq openssl; do command -v "$tool" >/dev/null || die "$tool is required"; done
for f in "$cert" "$ca"; do
	case $f in *[,:]*) die "$f: a certificate path with a comma or a colon cannot be given to metatool" ;; esac
	[ -f "$f" ] && [ -s "$f" ] || die "$f: no certificate"
done

# The zone files: those named, or every one of the directory, each named after its zone there.
from_dir=false
if [ ${#zones[@]} -eq 0 ]; then
	from_dir=true
	zones_dir=${zones_dir:-$root/deployment/attestation}
	[ -d "$zones_dir" ] || die "$zones_dir: no directory of zone files"
	for f in "$zones_dir"/*.json; do [ -f "$f" ] && zones+=("$f"); done
	[ ${#zones[@]} -gt 0 ] || die "no zone file in $zones_dir"
elif [ -n "$zones_dir" ]; then
	die "--zone and --zones-dir are alternatives"
fi
seen=" "
for config in "${zones[@]}"; do
	[ -f "$config" ] || die "$config: no zone file"
	zone=$(jq -er '.zone | strings | select(test("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"))' "$config" 2>/dev/null) ||
		die "$config: no zone name (.zone, a DNS label)"
	case $seen in *" $zone "*) die "$config: zone $zone is given twice" ;; esac
	seen="$seen$zone "
	if $from_dir && [ "$(basename "$config")" != "$zone.json" ]; then
		die "$config names zone $zone: in a directory of zone files it must be $zone.json, where delivery looks for it"
	fi
done
[ -n "$signed_at" ] || signed_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# key_pem: the signer's key, PEM, on standard output. A key in the environment stays there.
case $key in
env://*)
	key_var=${key#env://}
	[[ $key_var =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || die "--key env://: not the name of an environment variable"
	[ -n "$(printenv "$key_var" || true)" ] || die "the environment variable $key_var holds no key"
	key_pem() { printenv "$key_var"; }
	;;
*)
	key=$(abs "$key")
	[ -f "$key" ] && [ -s "$key" ] || die "$key: no key"
	key_pem() { cat "$key"; }
	;;
esac
# Only an unencrypted ECDSA P-256 key in one PEM block is signed with: it is what metatool reads
# and CMC verifies, and metatool's own error for another key prints the key.
first=$(key_pem | tr -d '\r' | awk 'NF && !seen { sub(/[[:space:]]+$/, ""); print; seen = 1 }')
case $first in
"-----BEGIN PRIVATE KEY-----" | "-----BEGIN EC PRIVATE KEY-----") ;;
*) die "--key: not an unencrypted PEM private key (it must start with its BEGIN PRIVATE KEY line)" ;;
esac
[ "$(key_pem | grep -c '^-----BEGIN ')" -eq 1 ] || die "--key: more than one PEM block; the key alone is expected"
# An empty passphrase is given, so an encrypted key is refused instead of asked about.
public=$(key_pem | openssl pkey -passin pass: -pubout 2>/dev/null) || die "--key: not an unencrypted private key openssl can read"
printf '%s\n' "$public" | openssl pkey -pubin -noout -text 2>/dev/null | grep 'prime256v1' >/dev/null ||
	die "--key: not an ECDSA P-256 key"
[ "$public" = "$(openssl x509 -in "$cert" -noout -pubkey 2>/dev/null)" ] || die "--key is not the key of $cert"

work=$(mktemp -d "${TMPDIR:-/tmp}/attestation-sign.XXXXXX")
trap 'rm -rf "$work"' EXIT
if [ -z "$bin" ]; then
	bin=$work/bin
	build_tools "$bin"
fi
for tool in metatool attestation-provision; do
	[ -x "$bin/$tool" ] || die "$bin/$tool is missing"
done

mkdir -p "$out"
for config in "${zones[@]}"; do rm -rf "${out:?}/$(jq -er .zone "$config")"; done
signed=0
for config in "${zones[@]}"; do
	zone=$(jq -er .zone "$config")
	stage=$work/$zone
	"$bin/attestation-provision" render --zone "$config" --out "$stage/render" --signed-at "$signed_at"
	mkdir -p "$stage/signed"
	for f in manifest.json image-description.json; do
		# metatool's output is kept from the log: an error of its key handling can print the key.
		key_pem | "$bin/metatool" sign --in "$stage/render/unsigned/$f" --out "$stage/signed/$f" \
			--keys /dev/stdin --x5cs "$cert,$ca" >/dev/null 2>&1 ||
			die "$zone: metatool could not sign $f (its output is not shown: it can carry the key)"
	done
	cp "$stage/render/measurements.json" "$stage/render/expected.json" "$stage/signed/"
	status=0
	"$bin/attestation-provision" verify --zone "$config" --dir "$stage/signed" --ca "$ca" >"$stage/verified.json" || status=$?
	case $status in
	0) ;;
	2) die "$zone: the signed material was refused by the check delivery makes, against $ca and $config (the reason is on the line above)" ;;
	*) die "$zone: the signed material could not be verified (attestation-provision verify ended with status $status)" ;;
	esac
	mkdir -p "$out/$zone"
	cp "$stage/signed/"* "$out/$zone/"
	printf 'signed %s: %s\n' "$zone" "$(jq -c '{signed_at, not_after, aggregate}' "$stage/verified.json")"
	signed=$((signed + 1))
done
echo "signed $signed zone(s) into $out"
