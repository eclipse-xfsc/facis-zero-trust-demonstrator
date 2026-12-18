#!/usr/bin/env bash
# Cases for check-measurement.sh on zones' files the test writes itself (--root), with a stand-in for
# attestation-provision (--provision) whose `record` prints the zone's record and whose `render`
# writes the record's template hash. The check runs as a copy whose list of digests pinned before
# measurement holds only the test's own digest, so the cases depend neither on the repository's
# zone files nor on that list (emptied when the first measured image is pinned). Two zones on the
# mock with that digest pass with two MOCK lines; a mock with another digest, a compared field
# missing on both sides (render's template_hashes renamed, the record without measurement.value),
# or a record that cannot be read, fails with exit 1. The values stay the mock and ORAS is `false`,
# so nothing is copied. Then a measured value (not the mock), each time failing with exit 1: with a
# stand-in oras whose copy fails, its standard error must reach the log and the record (--out),
# labelled by zone and stage; with no oras at all, the check says so; with a stand-in oras that
# copies another image, the check says the archive does not name the pinned digest, and the stand-in
# rootfs refuses it as attestation-provision does (the check's own index.json line only describes).
# Then the measured path through to the comparison, with a stand-in oras that writes an OCI layout
# naming the pinned digest and a stand-in rootfs whose output and exit status the case chooses (files
# rootfs.value and rootfs.exit; a stand-in sudo on the path runs it, so no case needs root): the
# zone's value with exit 0 passes in both zones; the same with a docker that does not answer passes
# too, within the check's bound; the zone's value with a non-zero exit, exit 0 with nothing printed,
# another value, and a copy that writes the right layout but fails, each fail.
#
#   scripts/attestation-provision/check-measurement_test.sh
# Needs python3 with PyYAML.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

sha() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }
listed=sha256:$(sha listed)
unlisted=sha256:$(sha unlisted)

# The check, with its list replaced by the test's digest.
check=$work/check-measurement.sh
python3 -P - "$here/check-measurement.sh" "$check" "$listed" <<'PY'
import re, sys
src, dst, digest = sys.argv[1:]
text, n = re.subn(r"^pinned_before_measurement=\([^)]*\)", "pinned_before_measurement=(%s)" % digest,
                  open(src).read(), flags=re.M)
if n != 1:
    sys.exit("check-measurement.sh: no pinned_before_measurement=(...) list to replace")
open(dst, "w").write(text)
PY
chmod +x "$check"

# The stand-in. STUB_HASHES_KEY names the key render writes the template hashes under.
cat >"$work/provision" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
cmd=$1; shift
zone="" out="" archive="" digest=""
while [ $# -gt 0 ]; do
	case $1 in
	--zone) zone=$2; shift 2 ;;
	--out) out=$2; shift 2 ;;
	--image-archive) archive=$2; shift 2 ;;
	--digest) digest=$2; shift 2 ;;
	*) shift 2 ;;
	esac
done
if [ "$cmd" = rootfs ]; then
	# Refuses an archive whose index.json does not name --digest, as attestation-provision does; then
	# prints rootfs.value and exits with rootfs.exit (both next to this stand-in, both optional).
	if ! python3 -P -c '
import json, sys, tarfile
with tarfile.open(sys.argv[1]) as t:
    named = json.load(t.extractfile("index.json")).get("manifests", [])
sys.exit(0 if any(m.get("digest") == sys.argv[2] for m in named) else 1)
' "$archive" "$digest"; then
		echo "stand-in rootfs: refused, index.json does not name $digest" >&2
		exit 2
	fi
	stub=$(dirname "$0")
	cat "$stub/rootfs.value" 2>/dev/null || true
	exit "$(cat "$stub/rootfs.exit" 2>/dev/null || echo 0)"
fi
base=$(cd "$(dirname "$zone")/../.." && pwd)
record=$base/deployment/train/measurements/trust.facis.cloud/$(basename "$zone" .json)/atls-gateway.json
case $cmd in
render)
	mkdir -p "$out"
	python3 -P - "$record" "${STUB_HASHES_KEY:-template_hashes}" >"$out/expected.json" <<'PY'
import json, sys
try:
    value = json.load(open(sys.argv[1]))["measurement"]["value"]
except (KeyError, ValueError):
    value = None
print(json.dumps({sys.argv[2]: {"atls-gateway": value} if value else {}}))
PY
	;;
record) cat "$record" ;;
esac
SH
chmod +x "$work/provision"

# zones NAME [DIGEST]: a --root with two zones on the mock value, pinning DIGEST (default: listed).
zones() {
	local d=$work/$1 digest=${2:-$listed} zone mock records
	for zone in zone-a zone-b; do
		mock=$(sha "facis-ztd $zone atls-gateway rootfs 1")
		records=$d/deployment/train/measurements/trust.facis.cloud/$zone
		mkdir -p "$d/deployment/attestation" "$d/deployment/helm/ztd/zones" "$records"
		printf '{"zone": "%s", "components": [{"name": "atls-gateway", "rootfs_sha256": "%s"}]}\n' \
			"$zone" "$mock" >"$d/deployment/attestation/$zone.json"
		printf 'atlsGateway:\n  values:\n    image:\n      repository: registry.invalid/atls-gateway\n      digest: "%s"\n' \
			"$digest" >"$d/deployment/helm/ztd/zones/$zone.yaml"
		printf '{"component": "atls-gateway", "zone": "%s", "image": "registry.invalid/atls-gateway@%s", "measurement": {"type": "TEEM-sha256", "value": "%s", "configSha256": "%s", "rootfsSha256": "%s"}}\n' \
			"$zone" "$digest" "$(sha "value $zone")" "$(sha "config $zone")" "$mock" >"$records/atls-gateway.json"
	done
	echo "$d"
}

# The rootfs stage runs through sudo -n when the check is not root: this stand-in runs it as the
# caller instead.
mkdir -p "$work/bin"
cat >"$work/bin/sudo" <<'SH'
#!/usr/bin/env bash
[ "$1" = -n ] && shift
exec "$@"
SH
chmod +x "$work/bin/sudo"
PATH=$work/bin:$PATH

failures=0
# expect NAME WANT-EXIT PATTERN [VAR=VALUE...] -- ROOT [ARG...]: run the check (with ARG...), compare
# its exit and output.
expect() {
	local name=$1 want=$2 pattern=$3 got
	shift 3
	local env=()
	while [ "$1" != -- ]; do env+=("$1"); shift; done
	shift
	if env ORAS=false DOCKER=false "${env[@]}" "$check" --root "$1" --provision "$work/provision" "${@:2}" >"$work/log" 2>&1; then got=0; else got=$?; fi
	if [ "$got" != "$want" ]; then
		echo "FAIL  $name (exit $got, want $want)"; sed 's/^/        /' "$work/log"; failures=$((failures + 1))
	elif ! grep -qE -- "$pattern" "$work/log"; then
		echo "FAIL  $name (the output does not match /$pattern/)"; sed 's/^/        /' "$work/log"; failures=$((failures + 1))
	else
		echo "ok    $name"
	fi
}

d=$(zones listed)
expect "two zones on the mock with a listed digest pass" 0 'all checks passed' -- "$d"
[ "$(grep -c '^MOCK: ' "$work/log")" = 2 ] || { echo "FAIL  two MOCK lines"; failures=$((failures + 1)); }

d=$(zones unlisted "$unlisted")
expect "the mock with a digest not listed fails" 1 'FAIL  zone-a: rootfs_sha256 is the declared mock value' -- "$d"

d=$(zones both-empty)
python3 -P - "$d/deployment/train/measurements/trust.facis.cloud/zone-a/atls-gateway.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
del r["measurement"]["value"]
json.dump(r, open(sys.argv[1], "w"))
PY
expect "a template hash missing on both sides fails" 1 'FAIL  zone-a: record value \(template hash\) is <none>, want <none>' \
	STUB_HASHES_KEY=template_hash -- "$d"

d=$(zones unreadable)
printf '{' >"$d/deployment/train/measurements/trust.facis.cloud/zone-b/atls-gateway.json"
expect "a record that cannot be read fails" 1 'FAIL  zone-b: record configSha256 is <none>, want <none>' -- "$d"

# A measured value (not the mock) with an oras whose copy fails: the copy's standard error reaches
# the log and the record, labelled with the zone and the stage, and the check fails.
d=$(zones measured)
python3 -P - "$d" "$(sha measured)" <<'PY'
import json, sys
root, value = sys.argv[1:]
for zone in ("zone-a", "zone-b"):
    for path, keys in ((f"{root}/deployment/attestation/{zone}.json", None),
                       (f"{root}/deployment/train/measurements/trust.facis.cloud/{zone}/atls-gateway.json", "measurement")):
        doc = json.load(open(path))
        if keys:
            doc[keys]["rootfsSha256"] = value
        else:
            doc["components"][0]["rootfs_sha256"] = value
        json.dump(doc, open(path, "w"))
PY
cat >"$work/oras" <<'SH'
#!/usr/bin/env bash
case $1 in
copy) echo "stand-in copy: denied for $3" >&2; echo "stand-in copy stdout"; exit 3 ;;
version) echo "Version: stand-in" ;;
*) exit 1 ;;
esac
SH
chmod +x "$work/oras"
expect "a failing copy's standard error reaches the log, labelled" 1 \
	"^zone-a copy: stand-in copy: denied for registry.invalid/atls-gateway@$listed\$" \
	ORAS="$work/oras" -- "$d" --out "$work/record"
if ! { grep -q '^oras: Version: stand-in$' "$work/log" &&
	grep -q '^zone-a copy: exit status 3$' "$work/log" &&
	grep -q '^zone-a copy (stdout): stand-in copy stdout$' "$work/log"; }; then
	echo "FAIL  the oras version, the failing copy's exit status and standard output are in the log"; failures=$((failures + 1))
fi
if ! { grep -q "^zone-b copy: stand-in copy: denied for" "$work/record/check-measurement.log" &&
	grep -q '^FAIL  zone-b: the pinned image' "$work/record/check-measurement.log" &&
	grep -q '^stand-in copy: denied for' "$work/record/zone-a/copy.stderr"; }; then
	echo "FAIL  the failing copy's standard error is in the record"; failures=$((failures + 1))
fi

expect "without oras the measured value fails, and says why" 1 \
	"^oras: '$work/no-oras' not found: the image is copied from the registry with oras" \
	ORAS="$work/no-oras" -- "$d"
[ "$(grep -c '^FAIL  zone-.: the pinned image .* could not be measured$' "$work/log")" = 2 ] ||
	{ echo "FAIL  without oras both zones fail"; failures=$((failures + 1)); }

# A copy that holds another image (as docker save from the classic image store gives): the check
# says the archive does not name the pinned digest, and the measurement fails. The refusal is the
# rootfs stand-in's, as in a real run it is attestation-provision's; it would otherwise print the
# zone's value.
sha measured >"$work/rootfs.value"
cat >"$work/oras" <<'SH'
#!/usr/bin/env bash
case $1 in
copy)
	layout=${*: -1}
	mkdir -p "$layout/blobs/sha256"
	printf '{"imageLayoutVersion":"1.0.0"}' >"$layout/oci-layout"
	printf '{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:%064d"}]}' 1 >"$layout/index.json"
	;;
version) echo "Version: stand-in" ;;
*) exit 1 ;;
esac
SH
expect "a copy of another image fails, and says the pin is not named" 1 \
	"^zone-a archive: index.json does not name the pinned digest $listed: this is not a copy of the pinned image\$" \
	ORAS="$work/oras" -- "$d"
if ! { grep -q "^zone-a archive: index.json names sha256:0\{63\}1 (application/vnd.oci.image.manifest.v1+json)$" "$work/log" &&
	grep -q "^zone-a rootfs: stand-in rootfs: refused, index.json does not name $listed\$" "$work/log" &&
	[ "$(grep -c '^FAIL  zone-.: the pinned image .* could not be measured$' "$work/log")" = 2 ]; }; then
	echo "FAIL  a copy of another image: what index.json names, the refusal, and both zones fail"; failures=$((failures + 1))
fi

# The measured path. layout_oras FILE EXIT: a stand-in oras whose copy writes an OCI layout naming
# the digest it is asked for, then exits with EXIT.
layout_oras() {
	cat >"$1" <<'SH'
#!/usr/bin/env bash
case $1 in
copy)
	layout=${*: -1}
	mkdir -p "$layout/blobs/sha256"
	printf '{"imageLayoutVersion":"1.0.0"}' >"$layout/oci-layout"
	printf '{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.docker.distribution.manifest.v2+json","digest":"%s"}]}' "${3##*@}" >"$layout/index.json"
	echo "stand-in copy: copied $3" >&2
	exit "$STUB_EXIT"
	;;
version) echo "Version: stand-in" ;;
*) exit 1 ;;
esac
SH
	sed -i "s/\"\$STUB_EXIT\"/$2/" "$1"
	chmod +x "$1"
}
layout_oras "$work/oras-ok" 0
layout_oras "$work/oras-fails-late" 3
measured=$(sha measured)
zone_fails='^FAIL  zone-.: the pinned image .* could not be measured$'
# measured_pass NAME [VAR=VALUE...]: the measured path passes in both zones, with no MOCK line.
measured_pass() {
	local name=$1
	shift
	expect "$name" 0 "^PASS  zone-a: rootfs_sha256 \\(the pinned image measures $measured\\)\$" \
		ORAS="$work/oras-ok" "$@" -- "$d" --out "$work/record-ok"
	if ! { grep -q "^PASS  zone-b: rootfs_sha256 (the pinned image measures $measured)\$" "$work/log" &&
		grep -q '^all checks passed$' "$work/log" && ! grep -q '^MOCK: ' "$work/log" &&
		grep -q '^zone-a archive: index.json names the pinned digest$' "$work/log" &&
		grep -q "^zone-a copy: stand-in copy: copied registry.invalid/atls-gateway@$listed\$" "$work/log" &&
		[ "$(cat "$work/record-ok/zone-a/rootfs.stdout")" = "$measured" ]; }; then
		echo "FAIL  $name: both zones measured, no MOCK line, the copy and the archive described, the record kept"
		failures=$((failures + 1))
	fi
}

sha measured >"$work/rootfs.value"
echo 0 >"$work/rootfs.exit"
measured_pass "a copy naming the pin, measured to the zone's value, passes"
grep -q '^docker (not used for the measurement): no daemon answers$' "$work/log" ||
	{ echo "FAIL  a docker that is not there is described as such"; failures=$((failures + 1)); }

# A docker that never answers: the result is the same, and the check returns within its bound (5 s
# for docker's probes; 30 s here is loose, the stand-in sleeps 60 s).
cat >"$work/docker-sleeps" <<'SH'
#!/usr/bin/env bash
sleep 60
echo late
SH
chmod +x "$work/docker-sleeps"
started=$SECONDS
measured_pass "with a docker that does not answer the measured path still passes" DOCKER="$work/docker-sleeps"
elapsed=$((SECONDS - started))
grep -q '^docker (not used for the measurement): docker did not answer within 5s$' "$work/log" ||
	{ echo "FAIL  a docker that does not answer is said not to"; failures=$((failures + 1)); }
[ "$elapsed" -lt 30 ] || { echo "FAIL  a docker that does not answer held the check for ${elapsed}s"; failures=$((failures + 1)); }

echo 1 >"$work/rootfs.exit"
expect "the zone's value from a rootfs that exits non-zero fails" 1 '^zone-a rootfs: exit status 1$' \
	ORAS="$work/oras-ok" -- "$d"
if [ "$(grep -c "$zone_fails" "$work/log")" != 2 ] || grep -q '^PASS  zone-.: rootfs_sha256' "$work/log"; then
	echo "FAIL  a rootfs that exits non-zero: both zones fail, none passes"; failures=$((failures + 1))
fi

: >"$work/rootfs.value"
echo 0 >"$work/rootfs.exit"
expect "a rootfs that exits 0 and prints nothing fails" 1 \
	"^FAIL  zone-a: rootfs_sha256 \\(the pinned image measures \\) is $measured, want <none> \\(an empty value never matches\\)\$" \
	ORAS="$work/oras-ok" -- "$d"

sha other >"$work/rootfs.value"
expect "a rootfs that prints another value fails" 1 \
	"^FAIL  zone-a: rootfs_sha256 \\(the pinned image measures $(sha other)\\) is $measured, want $(sha other)\$" \
	ORAS="$work/oras-ok" -- "$d"

sha measured >"$work/rootfs.value"
expect "a copy that fails fails, even with a layout naming the pin and a rootfs that would pass" 1 \
	'^zone-a copy: exit status 3$' ORAS="$work/oras-fails-late" -- "$d"
if [ "$(grep -c "$zone_fails" "$work/log")" != 2 ] || grep -q '^zone-. \(archive\|rootfs\)' "$work/log"; then
	echo "FAIL  a copy that fails: both zones fail, nothing archived or measured"; failures=$((failures + 1))
fi

if [ "$failures" -gt 0 ]; then
	echo "$failures case(s) failed"
	exit 1
fi
echo "all cases passed"
