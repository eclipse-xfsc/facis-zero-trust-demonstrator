#!/usr/bin/env bash
# Check — the rootfs digest each zone publishes for its atls-gateway belongs to the image the zone
# pins (docs/attestation-provisioning.md, "The rootfs digest and the pinned image").
#
# For each zone in deployment/attestation, it reads three files:
#   - deployment/helm/ztd/zones/<zone>.yaml: the gateway image the zone pins by digest
#     (atlsGateway.values.image);
#   - deployment/attestation/<zone>.json: rootfs_sha256 of the component atls-gateway;
#   - deployment/train/measurements/trust.facis.cloud/<zone>/atls-gateway.json: the TRAIN record.
# The record must name the pinned image (repository@digest), the zone and the component, carry the
# zone file's rootfs digest, and carry the template hash and configuration hash that
# attestation-provision computes from the zone file (render and record). These checks need no image
# and always run.
#
# Then the rootfs digest itself. The declared mock value, sha256("facis-ztd <zone> atls-gateway
# rootfs 1"), passes only when the pinned digest is one listed below as pinned before the image was
# measured, and prints "MOCK: <zone> ..."; the list is empty, so the mock fails with every digest. A
# value that is not the mock is measured: the image is copied from the registry by its digest with
# oras (`oras copy --to-oci-layout`, which keeps the registry's manifest and blobs as they are, so the
# layout's index.json names the pinned digest), tarred, and given to `attestation-provision rootfs`,
# run as root (sudo -n when the caller is not root), which checks every link from the digest to the
# layers; the value must be what that prints, and the check fails when the image cannot be measured,
# oras included when it is missing. The image does not go through docker: `docker save` from a
# Docker 28.0.4 daemon with its default (classic) image store writes an index.json naming a manifest it
# generates for uncompressed layers, not the registry's, and the command rightly refuses it; GitHub's
# runner image lists Docker 28.0.4, and which store the runner's daemon uses is what the facts line
# below shows. This ties the published value to the image; nothing measures the running container
# (ADR-0011).
#
# Not checked: deployment/helm/atls-gateway/ci/values.yaml, which renders the chart alone with a
# placeholder image (sha256:000...) and is never installed.
#
# Each stage of a measurement (copy, archive, rootfs) keeps its own output: its standard error is
# printed, each line prefixed with the zone and the stage, whether it succeeds or not, and its
# standard output too when it fails. Before the first measurement the check prints the oras version
# and, when docker answers within a few seconds (docker_budget; otherwise it says docker did not
# answer), the docker client and server versions and the daemon's storage driver and driver status
# (the containerd image store shows there as io.containerd.snapshotter.v1), so a run says which store
# a `docker save` would have come from; after each copy, the archive's size, the manifests its
# index.json names with their media types, and whether it names the pinned digest. Nothing else from the environment is printed.
#
# Usage: check-measurement.sh [--root DIR] [--provision BIN] [--out DIR]
#   --root DIR       read the three files of each zone under DIR (default: this repository)
#   --provision BIN  an attestation-provision binary (default: built from this repository with go)
#   --out DIR        write the run's record to DIR: check-measurement.log, every line the check
#                    prints, and <zone>/<stage>.stdout and <zone>/<stage>.stderr of each stage run
# Environment: ORAS, the oras command (default "oras"; the pinned one: scripts/tools/install.sh DIR
# oras); DOCKER, the docker command (default "docker"), read only for the facts printed about the
# local daemon, which the measurement does not use. Needs python3 with PyYAML, and oras, tar and root (or sudo -n) when
# a value is not the mock. Prints each check; exits 1 when one fails.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
root=$repo
provision=""
out=""
while [ $# -gt 0 ]; do
	case $1 in
	--root) root=$(cd "$2" && pwd); shift 2 ;;
	--provision) provision=$2; shift 2 ;;
	--out) out=$2; shift 2 ;;
	*) echo "usage: $0 [--root DIR] [--provision BIN] [--out DIR]" >&2; exit 1 ;;
	esac
done
oras=${ORAS:-oras}
docker=${DOCKER:-docker}
component=atls-gateway

# The gateway image digests the zones pinned before the image was measured: with them, and only with
# them, a zone may still publish the declared mock value. The list is empty: the two digests it held
# lost the allowance when the zones pinned the first measured gateway image, so the mock value fails
# in every zone and with every digest. No digest is ever added here: an image is measured. The list
# is kept so that the check's cases (check-measurement_test.sh) can give it a digest of their own.
pinned_before_measurement=()

work=$(mktemp -d "${TMPDIR:-/tmp}/check-measurement.XXXXXX")
trap 'rm -rf "$work"' EXIT
log=/dev/null
if [ -n "$out" ]; then
	mkdir -p "$out"
	out=$(cd "$out" && pwd)
	log=$out/check-measurement.log
	: >"$log"
fi
failures=0
# say LINE: a line on standard output and in the record. note LINE: the same on standard error,
# which keeps it out of the $(...) that reads a measurement.
say() { printf '%s\n' "$1" | tee -a "$log"; }
note() { printf '%s\n' "$1" | tee -a "$log" >&2; }
pass() { say "PASS  $1"; }
fail() { say "FAIL  $1"; failures=$((failures + 1)); }

if [ -z "$provision" ]; then
	(cd "$repo" && go build -o "$work/attestation-provision" ./cmd/attestation-provision)
	provision=$work/attestation-provision
fi

# field FILE KEY...: the value at KEY... of a JSON or YAML file, empty when it is not there.
field() {
	python3 -P - "$@" <<'PY'
import json, sys, yaml
path, keys = sys.argv[1], sys.argv[2:]
with open(path) as f:
    v = json.load(f) if path.endswith(".json") else yaml.safe_load(f)
for k in keys:
    if isinstance(v, list):
        v = next((c for c in v if isinstance(c, dict) and c.get("name") == k), None)
    else:
        v = v.get(k) if isinstance(v, dict) else None
print("" if v is None or isinstance(v, (dict, list)) else v)
PY
}

# same ZONE FIELD GOT WANT: one comparison, named by zone and field. An empty side fails: a key that
# is missing, or a file field could not read (its error is not seen inside $(...)), is never a match.
same() {
	if [ -z "$3" ] || [ -z "$4" ]; then
		fail "$1: $2 is ${3:-<none>}, want ${4:-<none>} (an empty value never matches)"
	elif [ "$3" = "$4" ]; then pass "$1: $2"; else fail "$1: $2 is $3, want $4"; fi
}

# stage ZONE NAME CMD...: runs CMD with its standard output and error in $work/ZONE/NAME.stdout and
# .stderr (copied to the record under ZONE/), prints its standard error with each line prefixed
# "ZONE NAME:", and when it fails its exit status and its standard output the same way; returns
# CMD's exit status.
stage() {
	local zone=$1 name=$2 status=0
	shift 2
	mkdir -p "$work/$zone"
	"$@" >"$work/$zone/$name.stdout" 2>"$work/$zone/$name.stderr" || status=$?
	if [ -n "$out" ]; then
		mkdir -p "$out/$zone"
		cp "$work/$zone/$name.stdout" "$work/$zone/$name.stderr" "$out/$zone/"
	fi
	prefixed "$zone $name" <"$work/$zone/$name.stderr"
	if [ "$status" != 0 ]; then
		note "$zone $name: exit status $status"
		prefixed "$zone $name (stdout)" <"$work/$zone/$name.stdout"
	fi
	return "$status"
}
# prefixed LABEL: each line of standard input as a note, prefixed "LABEL: ".
prefixed() { local line; while IFS= read -r line || [ -n "$line" ]; do note "$1: $line"; done; }

# tool_facts: the oras version and the local docker's, once per run (called outside the $(...) of a
# measurement, so that the flag holds). A missing oras is said here; the copy then fails. docker is
# only described: a docker that is missing or does not answer changes nothing. Its two probes share
# one budget of docker_budget seconds, each run under timeout (which also kills what the probe
# started); without timeout on the path docker is not probed at all, so a daemon that does not answer
# never holds up the check.
docker_budget=5
tool_facts_done=false
tool_facts() {
	local version info status=0 start left
	$tool_facts_done && return 0
	tool_facts_done=true
	if ! command -v "${oras%% *}" >/dev/null 2>&1; then
		note "oras: '${oras%% *}' not found: the image is copied from the registry with oras; install the pinned one (scripts/tools/install.sh DIR oras) or set ORAS"
	else
		note "oras: $($oras version 2>&1 | head -n 1 || true)"
	fi
	if ! command -v "${docker%% *}" >/dev/null 2>&1; then
		note "docker (not used for the measurement): no daemon answers"
		return 0
	elif ! command -v timeout >/dev/null 2>&1; then
		note "docker (not used for the measurement): not probed, no timeout command to bound the probe"
		return 0
	fi
	start=$SECONDS
	# shellcheck disable=SC2086 # DOCKER may hold arguments (docker -H ...)
	version=$(timeout -k 1 "$docker_budget" $docker version --format 'client {{.Client.Version}}, server {{.Server.Version}}' 2>/dev/null) || status=$?
	left=$((docker_budget - (SECONDS - start)))
	if [ "$status" = 0 ] && [ "$left" -le 0 ]; then
		status=124
	elif [ "$status" = 0 ]; then
		# shellcheck disable=SC2086
		info=$(timeout -k 1 "$left" $docker info --format 'storage driver {{.Driver}}, driver status {{json .DriverStatus}}' 2>/dev/null) || status=$?
	fi
	case $status in
	0) note "docker (not used for the measurement): $version; $info" ;;
	124 | 137) note "docker (not used for the measurement): docker did not answer within ${docker_budget}s" ;;
	*) note "docker (not used for the measurement): no daemon answers" ;;
	esac
}

# archive_facts ZONE ARCHIVE DIGEST: the archive's size, the manifests its index.json names, and
# whether one of them is DIGEST.
archive_facts() {
	local facts
	facts=$(python3 -P -c '
import json, os, sys, tarfile
path = sys.argv[1]
print("%d bytes" % os.path.getsize(path))
with tarfile.open(path) as t:
    members = {os.path.normpath(m.name): m for m in t.getmembers()}
    if "index.json" not in members:
        print("no index.json")
    named = json.load(t.extractfile(members["index.json"])).get("manifests", []) if "index.json" in members else []
    for m in named:
        print("index.json names %s (%s)" % (m.get("digest"), m.get("mediaType")))
    if any(m.get("digest") == sys.argv[2] for m in named):
        print("index.json names the pinned digest")
    else:
        print("index.json does not name the pinned digest %s: this is not a copy of the pinned image" % sys.argv[2])
' "$2" "$3" 2>&1 || true)
	prefixed "$1 archive" <<<"$facts"
}

# measure ZONE IMAGE DIGEST: the rootfs digest of the image, copied from the registry by its digest.
# ORAS may hold arguments, so it is split.
# shellcheck disable=SC2086
measure() {
	local run=() layout=$work/$1/layout archive=$work/$1/image.tar
	[ "$(id -u)" = 0 ] || run=(sudo -n)
	rm -rf "$layout"
	stage "$1" copy $oras copy --to-oci-layout "$2@$3" "$layout" || return 1
	stage "$1" archive tar -C "$layout" -cf "$archive" oci-layout index.json blobs || return 1
	archive_facts "$1" "$archive" "$3"
	stage "$1" rootfs ${run[@]+"${run[@]}"} "$provision" rootfs --image-archive "$archive" --digest "$3" || return 1
	cat "$work/$1/rootfs.stdout"
}

zones=0
for config in "$root"/deployment/attestation/*.json; do
	zone=$(basename "$config" .json)
	values=$root/deployment/helm/ztd/zones/$zone.yaml
	record=$root/deployment/train/measurements/trust.facis.cloud/$zone/$component.json
	zones=$((zones + 1))
	if [ ! -f "$values" ] || [ ! -f "$record" ]; then
		fail "$zone: missing ${values#"$root"/} or ${record#"$root"/}"
		continue
	fi
	repository=$(field "$values" atlsGateway values image repository)
	digest=$(field "$values" atlsGateway values image digest)
	rootfs=$(field "$config" components "$component" rootfs_sha256)
	if [ -z "$repository" ] || [ -z "$digest" ] || [ -z "$rootfs" ]; then
		fail "$zone: no pinned $component image in ${values#"$root"/} or no rootfs_sha256 in ${config#"$root"/}"
		continue
	fi

	# The record against the zone files.
	"$provision" render --zone "$config" --out "$work/$zone" >/dev/null
	"$provision" record --zone "$config" --component "$component" --image "$repository@$digest" \
		--identity check --commit 0000000 >"$work/$zone/record.json"
	same "$zone" "record image" "$(field "$record" image)" "$repository@$digest"
	same "$zone" "record zone" "$(field "$record" zone)" "$zone"
	same "$zone" "record component" "$(field "$record" component)" "$component"
	same "$zone" "record rootfsSha256" "$(field "$record" measurement rootfsSha256)" "$rootfs"
	same "$zone" "record configSha256" "$(field "$record" measurement configSha256)" "$(field "$work/$zone/record.json" measurement configSha256)"
	same "$zone" "record value (template hash)" "$(field "$record" measurement value)" "$(field "$work/$zone/expected.json" template_hashes "$component")"

	# The rootfs digest against the pinned image.
	mock=$(printf 'facis-ztd %s %s rootfs 1' "$zone" "$component" | sha256sum | cut -d' ' -f1)
	if [ "$rootfs" = "$mock" ]; then
		listed=false
		for d in ${pinned_before_measurement[@]+"${pinned_before_measurement[@]}"}; do [ "$digest" = "$d" ] && listed=true; done
		if $listed; then
			say "MOCK: $zone rootfs_sha256 is the declared mock value; the pinned image $digest was pinned before the image was measured"
		else
			fail "$zone: rootfs_sha256 is the declared mock value, but the pinned image $digest is not one pinned before the image was measured: measure it (attestation-provision rootfs)"
		fi
	elif tool_facts && measured=$(measure "$zone" "$repository" "$digest"); then
		same "$zone" "rootfs_sha256 (the pinned image measures $measured)" "$rootfs" "$measured"
	else
		fail "$zone: the pinned image $repository@$digest could not be measured"
	fi
done
[ "$zones" -gt 0 ] || fail "no zone in ${root}/deployment/attestation"

if [ "$failures" -gt 0 ]; then
	say "$failures check(s) failed"
	exit 1
fi
say "all checks passed"
