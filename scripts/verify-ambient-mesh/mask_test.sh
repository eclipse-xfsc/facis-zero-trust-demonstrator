#!/usr/bin/env bash
# The masking of the ambient proof's record (mask.sh): every address of the cluster becomes a
# documentation address before the record is written, the same address always the same one, in every
# shape ztunnel and kubectl print it (address:port, a full stop before or after it, IPv4-mapped IPv6,
# leading zeros); the kept addresses stay; the guard refuses a record that still holds one, and
# accepts every record under docs/evidences/; and verify.sh loads the masking from any directory.
#
#   scripts/verify-ambient-mesh/mask_test.sh
#
# Needs bash 5, python3 and git. Exit status: the number of failed cases.
set -uo pipefail
[ "${BASH_VERSINFO[0]}" -ge 5 ] || { echo "needs bash 5 or later: an older one would skip the records" >&2; exit 2; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# shellcheck source=mask.sh
. "$here/mask.sh"
failures=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; failures=$((failures + 1)); }

masked() { # masked <case> <input> <want>: mask turns <input> into <want>
  local got
  got=$(printf '%s' "$2" | mask)
  if [ "$got" = "$3" ]; then pass "$1"; else fail "$1: got '$got', want '$3'"; fi
}
refused() { # refused <case> <text>: the guard refuses a record holding <text>
  printf '%s\n' "$2" >"$work/record"
  if unmasked "$work/record" >/dev/null; then fail "$1: the guard let it through"; else pass "$1"; fi
}
accepted() { # accepted <case> <text>: the guard accepts a record holding <text>
  printf '%s\n' "$2" >"$work/record"
  if unmasked "$work/record" >/dev/null; then pass "$1"; else fail "$1: refused"; fi
}

rm -f "$work/addresses"
masked "a ztunnel access line: each address with its port, numbered by first appearance" \
  'src.addr=10.9.8.5:43612 dst.addr=10.9.8.6:15008 dst.hbone_addr=10.9.8.6:8080' \
  'src.addr=203.0.113.1:43612 dst.addr=203.0.113.2:15008 dst.hbone_addr=203.0.113.2:8080'
masked "the same address later in the run keeps its replacement" 'again 10.9.8.5' 'again 203.0.113.1'
masked "an address before a full stop" 'the pod 10.9.8.7.' 'the pod 203.0.113.3.'
masked "an IPv4-mapped IPv6 address" '[::ffff:10.9.8.7]:80' '[::ffff:203.0.113.3]:80'
masked "an address with leading zeros" 'to 010.001.002.003' 'to 203.0.113.4'
masked "an address inside a name, after a full stop" 'pod.10.9.8.7.nip.io' 'pod.203.0.113.3.nip.io'
masked "an address inside a pod's DNS name" 'ip-10-9-8-7 10-9-8-7.ns.pod' 'ip-203-0-113-3 203-0-113-3.ns.pod'
masked "dates and identifiers are not addresses" '2026-11-23-10-00 5bdacb31-1234-4ae9-12-13' '2026-11-23-10-00 5bdacb31-1234-4ae9-12-13'
masked "a special-purpose block named whole, with its prefix length" \
  'multicast or 240.0.0.0/4, 10.0.0.0/8, 100.64.0.0/10' 'multicast or 240.0.0.0/4, 10.0.0.0/8, 100.64.0.0/10'
masked "an address or a smaller range inside such a block" '240.0.0.0 10.9.0.0/16' '203.0.113.5 203.0.113.6/16'
masked "the kept addresses: documentation ranges, 0.0.0.0, the loopback, 169.254.7.127" \
  '192.0.2.10 198.51.100.0/24 203.0.113.9:80 0.0.0.0/0 127.0.0.1 169.254.7.127/32' \
  '192.0.2.10 198.51.100.0/24 203.0.113.9:80 0.0.0.0/0 127.0.0.1 169.254.7.127/32'
masked "versions and timestamps are not addresses" 'v1.35.6 1.31.4 15:55:34.967341Z' 'v1.35.6 1.31.4 15:55:34.967341Z'
masked "the live ztunnel pod's name" 'pod/ztunnel-ab12c patched' 'pod/ztunnel-xxxxx patched'

refused "the guard: an address with its port" 'src.addr=10.9.8.5:43612'
refused "the guard: an address before a full stop" 'to 10.9.8.4.'
refused "the guard: an IPv4-mapped IPv6 address" '[::ffff:10.9.8.3]:80'
refused "the guard: leading zeros" 'to 010.1.2.3'
refused "the guard: an IPv6 address outside 2001:db8::/32" '[fd00::5]:8080'
refused "the guard: an IPv6 address before a full stop" 'to fd00:10::5.'
refused "the guard: an address inside a name, after a full stop" 'pod.10.9.8.7.nip.io'
refused "the guard: a dotted number of five parts" 'x 5.10.9.8.7.nip.io'
refused "the guard: an IPv6 address outside the kept ranges that ends in a kept IPv4 one" '[fd00::192.0.2.7]:443'
while IFS= read -r shape; do refused "the guard: an IPv6 address in '$shape'" "$shape"; done <<'SHAPES'
pod.fd00::5.example
db.fd00:10::5
10.fd00:10::5
dial tcp fd00:10::5: connect refused
::ffff:a09:807: refused
fd00:10::5_x
fd00:1:2:3:4:5:6:7:8080
"message":"lost\nfd00::5"
to ::10.9.8.7
addr:fd00::5
"ip:fd00::5"
:fd00::5
cafebabe:fd00:10::5 up
addr:fd00:1:2:3:4:5:6:7
fd00:1:2:3:4:5:10.9.8.7
fd00:1:2:3:4:5:192.0.2.7
fd00::5.fd00::6
fd00:1:2:3:4:5::7:8080
_cafe::abcd
ip:fe80::a1b2
peer:fd00:10::5: refused
dead1:fd00::5
fd00:10::5:43612
fd00:10::: refused
SHAPES
refused "the guard: an address inside a pod's DNS name" '10-9-8-7.ns.pod.cluster.local'
refused "the guard: an address after the start of an object identifier" '1.3.10.9.8.7.nip.io'
refused "the guard: an IPv4-mapped IPv6 address in hexadecimal" '[::ffff:a09:807]:80'
refused "the guard: an address inside a special-purpose block" 'to 240.0.0.1'
refused "the guard: a smaller range inside a special-purpose block" 'cidr 10.9.0.0/16'
refused "the guard: a smaller range that starts where the block does" 'cidr 10.0.0.0/80 10.0.0.0/16'
accepted "the guard: special-purpose blocks named whole" \
  'in 0.0.0.0/8, loopback, link-local 169.254.0.0/16, multicast or 240.0.0.0/4, 255.255.255.255/32, fc00::/7, fe80::/10'
accepted "the guard: a listener on every address" '"addr":"[::]:8080"'
accepted "the guard: a documentation address mapped into IPv6" '[::ffff:203.0.113.3]:80'
accepted "the guard: an object identifier, a fingerprint, a name with colons" \
  '1.3.6.1.5.5.7.3.1 AB:CD:EF:01:23:45:67:89:AB:CD ztunnel::proxy std::error h2::codec core::v1::Pod std::e2e 2026-11-23T15:55:34.967341Z'
accepted "the guard: a masked counter of Envoy's clusters" 'inbound|8080||::<cluster-address>:8080::cx_active::2'
accepted "the guard: a counter of Envoy's clusters with a documentation address" 'out|80||a.svc::203.0.113.1:8080::rq_total::15'
refused "the guard: an IPv4 address in a counter of Envoy's clusters" 'inbound|8080||::10.9.8.7:8080::cx_active::2'
refused "the guard: an IPv6 address in a counter of Envoy's clusters" 'inbound|8080||::[fd00::5]:8080::cx_active::2'
refused "the guard: an IPv6 address in the cluster name of such a counter" 'out|80||fd00::5::203.0.113.1:8080::cx_active::2'
refused "the guard: an IPv6 address with its last 32 bits dotted in such a counter" 'svc::fdab::192.0.2.1:8080::cx_active::1'
refused "the guard: the same, without a leading group" 'svc::::192.0.2.1:8080::cx_active::1'
refused "the guard: the same, after an escaped line break" 'a::b\nfdab::192.0.2.1:8080::cx_active::1'
refused "the guard: the same, with its IPv4 part masked" 'svc::fdab::<cluster-address>:8080::cx_active::1'
refused "the guard: an IPv6 address after such a counter" 'in|80||::<cluster-address>:8080::cx_active::2 fd00::5'
accepted "the guard: a masked record" \
  '[2001:db8:1:2:3:4:5:6]:80 2001:db8:1:2:3:4:5:6:80 src.addr=203.0.113.1:43612 192.0.2.10. 169.254.7.127/32 0.0.0.0/0 [2001:db8::1]:80 v1.35.6 15:55:34Z'
printf 'first\nto 10.9.8.7\n' >"$work/record"
if [ "$(unmasked "$work/record")" = "$work/record:2" ]; then pass "the guard names the file and the line, not the address"
else fail "the guard names the file and the line, not the address"; fi
if unmasked "$work/missing" >/dev/null 2>&1; then fail "the guard: a file it cannot read"; else pass "the guard: a file it cannot read"; fi

# Every record under docs/evidences/, tracked or new, not only this proof's. A screenshot is not text.
repo=$(git -C "$here" rev-parse --show-toplevel)
mapfile -d '' -t records < <(cd "$repo" && git ls-files -z --cached --others --exclude-standard -- docs/evidences | grep -zv '\.png$')
if [ "${#records[@]}" -eq 0 ]; then fail "no record found under docs/evidences/"
elif held=$(cd "$repo" && unmasked "${records[@]}" 2>&1); then pass "every record under docs/evidences/ (${#records[@]} files)"
else fail "records under docs/evidences/ hold an address of a cluster or a zone, at:"; printf '%s\n' "$held"; fi

# verify.sh goes to its own directory first: the masking loads when it is started by a relative path,
# as its README does, and the script stops when the masking does not load. Started without
# ZTD_CONFIRM_CLUSTER it refuses before it reaches a cluster; the stand-in tools are never asked for one.
tree=$work/tree; mkdir -p "$tree/scripts/verify-ambient-mesh" "$work/bin"
cp "$here/verify.sh" "$here/mask.sh" "$tree/scripts/verify-ambient-mesh/"
git -C "$tree" init -q
for tool in kubectl istioctl; do printf '#!/bin/sh\nexit 1\n' >"$work/bin/$tool"; chmod +x "$work/bin/$tool"; done
start() { # start: verify.sh's output when started from the root of the tree by its relative path
  (cd "$tree" && env -u CI -u ZTD_CONFIRM_CLUSTER -u ZONE_VALUES PATH="$work/bin:$PATH" KUBE_CONTEXT=none \
    bash scripts/verify-ambient-mesh/verify.sh 2>&1)
}
# The copy says when it is loaded, so that a script which refuses before it loads the masking fails here.
echo 'echo "masking loaded"' >>"$tree/scripts/verify-ambient-mesh/mask.sh"
out=$(start); rc=$?
if [ $rc -eq 125 ] && grep -q 'masking loaded' <<<"$out" && ! grep -q 'did not load' <<<"$out"; then
  pass "verify.sh started by its relative path loads the masking"
else fail "verify.sh started by its relative path (exit $rc): $out"; fi
for broken in missing empty; do
  rm -f "$tree/scripts/verify-ambient-mesh/mask.sh"
  [ $broken = empty ] && : >"$tree/scripts/verify-ambient-mesh/mask.sh"
  out=$(start); rc=$?
  if [ $rc -eq 125 ] && grep -q 'mask.sh did not load' <<<"$out"; then pass "verify.sh stops when mask.sh is $broken"
  else fail "verify.sh with mask.sh $broken (exit $rc): $out"; fi
done

# Every read of ztunnel's log in verify.sh goes through mask before its line is cut: a cut inside an
# address ("dst.addr=100.10") would leave part of it that neither mask nor the guard recognises.
line="$(printf 'x%.0s' $(seq 1 384)) dst.addr=10.9.8.7:15008"
cut=$(masked_cut "$line")
case "$cut" in *dst.addr=10.9*) fail "a line masked before its cut: got '${cut:380}'" ;;
  *) pass "a line masked before its cut keeps no part of the address" ;; esac
kept=$(masked_cut "$(printf 'x%.0s' $(seq 1 390)) fd00:10:0:1::5")
case "$kept" in *fd00:10:0:1::5) pass "a text that still holds an address is not cut, so the guard refuses it whole" ;;
  *) fail "a text that still holds an address: got '${kept:380}'" ;; esac
unread=$(python3 - "$here/verify.sh" <<'PY'
import re, sys
src = open(sys.argv[1]).read()
body = re.search(r"\nztunnel_line\(\) \{\n(.*?)\n\}\n", src, re.S)
for m in re.finditer(r"\$\(k -n \"\$MESH_NS\" logs -l app=ztunnel(.*?)\)\n", src, re.S):
    inside = body and body.start() <= m.start() < body.end()
    if inside and re.search(r"printf '%s' \"\$line\" \| mask", body.group(1)):
        continue
    if not m.group(1).rstrip().endswith("| mask"):
        print(src[:m.start()].count("\n") + 1)
PY
)
if [ -z "$unread" ]; then pass "verify.sh masks every read of ztunnel's log before cutting it"
else fail "verify.sh reads ztunnel's log without mask at line(s) $unread"; fi

if cuts=$(grep -nE '\$\{[a-z_]+:0:' "$here/verify.sh"); then fail "verify.sh cuts a text without masked_cut at line(s) $(cut -d: -f1 <<<"$cuts" | paste -sd' ')"
else pass "verify.sh cuts every text with masked_cut"; fi

if [ "$failures" -ne 0 ]; then echo "$failures case(s) failed"; else echo "every case passed"; fi
exit "$failures"
