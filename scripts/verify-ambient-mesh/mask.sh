# shellcheck shell=bash
# Sourced by verify.sh (and mask_test.sh): the cluster's addresses never reach the proof's record, and
# no record under docs/evidences/ holds one. Both functions need python3 and read addresses by the same
# rules (MASK_RULES):
# - IPv4: a number of four parts joined by full stops, or by hyphens as in a pod's DNS name, whatever
#   stands next to it (a port, a full stop, a name: pod.<address>.nip.io), also with leading zeros. A
#   dotted number of five parts or more is refused but not masked, since which four are the address is
#   unknown, unless it starts as a known ASN.1 object identifier does. Hyphens that join more than the
#   four parts, or a letter to them (pool-1-<address>), make a name, not an address. An address written as one
#   hexadecimal or decimal number, or percent-encoded, is not recognised.
# - IPv6: also with its last 32 bits dotted, with a port, or inside a name. It is refused, never masked;
#   an IPv4-mapped one is judged by its IPv4 address.
# - Kept: the documentation ranges, 0.0.0.0, ::, the loopback, 169.254.7.127 (Istio's fixed address for
#   the kubelet's probes, the same on every cluster), and a special-purpose block named whole, with its
#   prefix length (240.0.0.0/4): it names a range, not a cluster. An address or a smaller range inside
#   such a block is not kept.
MASK_RULES='
import ipaddress, json, os, re, sys
KEEP = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
        "0.0.0.0/32", "127.0.0.0/8", "169.254.7.127/32", "2001:db8::/32", "::/128", "::1/128")]
BLOCKS = {"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
          "192.0.0.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4",
          "240.0.0.0/4", "255.255.255.255/32", "64:ff9b::/96", "100::/64", "2001::/23", "2002::/16",
          "fc00::/7", "fd00::/8", "fe80::/10", "fe80::/64", "ff00::/8"}
DOTTED = re.compile(r"(?<!\d)\d+(?:\.\d+){3,}")
DASHED = re.compile(r"(?<![0-9A-Za-z])(?<!\d-)\d{1,3}(?:-\d{1,3}){3}(?![0-9A-Za-z])(?!-\d)")
OID = re.compile(r"(?:1\.2\.(?:156|840)|1\.3\.(?:6\.1|14|132)|2\.5\.(?:4|29)|2\.16\.840|2\.23\.1[34]\d)\.")
HEX, QUAD = "[0-9a-fA-F]{1,4}", r"\d+(?:\.\d+){3}(?!\d)"
SHORT = re.compile("(?:(?:%s:){1,8}|:):(?:(?:%s:){0,8}%s|%s(?::%s){0,8})?" % (HEX, HEX, QUAD, HEX, HEX))
LONG = re.compile(r"(?<![0-9a-fA-F])(?<![0-9a-fA-F]:)[0-9a-fA-F]+"
                  r"(?::[0-9a-fA-F]+(?![0-9a-fA-F]|(?:\.\d+){3}))+(?::%s)?" % QUAD)
def parse(token):
    try:
        return ipaddress.ip_address(token)
    except ValueError:
        return None  # for a dotted number: leading zeros or an octet over 255
def kept(token, rest):
    ip = parse(token)
    if ip is None:
        return False
    prefix = re.match(r"/\d+(?!\d)", rest)
    if prefix and token.lower() + prefix.group(0) in BLOCKS:
        return True
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return any(ip in n for n in KEEP if n.version == ip.version)
# A counter of Envoy /clusters, whose fields are joined by "::": <cluster>::<address>:<port>::<name>::<number>.
# Only the cluster name can hold an IPv6 address there; the IPv4 rules still read the whole line. A cluster
# name that ends in a group of hexadecimal digits, or in a colon, may itself be the start of an IPv6 address whose last 32
# bits are dotted, so such a line is read whole.
ENVOY = re.compile(r"(\S+?)::(?:<[a-z-]+>|%s):\d{1,5}::[a-z]+_[a-z_]+::\d+\s*$" % QUAD)
GROUP_END = re.compile(r"(?:^|[^0-9A-Za-z]|\\[nrt])%s$|:$" % HEX)
def is_v4(token):
    parts = token.split(".")
    return len(parts) == 4 and all(len(p) <= 3 or int(p) <= 255 for p in parts)
def rest(m):
    return m.string[m.end():m.end() + 5]
def v6(line):
    """Each IPv6 address in the line, with the text after it. What has the shape of one and does not
    parse is given too, and so refused."""
    counter = ENVOY.match(line)
    if counter and not GROUP_END.search(counter.group(1)):
        line = counter.group(1)
    for m in SHORT.finditer(line):
        # A name with colons (std::error, h2::codec) is no address: next to a letter or a digit, an address
        # needs two digits.
        before = re.sub(r"\\[nrt]$", "", line[max(0, m.start() - 2):m.start()])[-1:]
        named = before.isalnum() or line[m.end():m.end() + 1].isalnum()
        if m.group(0) != "::" and not (named and len(re.findall(r"\d", m.group(0))) < 2):
            yield m.group(0), rest(m)
    for m in LONG.finditer(line):
        groups = m.group(0).split(":")
        size = len(groups) + ("." in groups[-1])
        # Eight groups, or up to ten with a label before them and a port after. A longer row, or one of
        # more than eight pairs, is a fingerprint.
        if size > 8 and all(len(g) == 2 for g in groups):
            continue
        if 8 <= size <= 10 and sum(len(g) <= 4 or "." in g for g in groups) >= len(groups) - 1:
            yield m.group(0) if size == 8 else ":".join(groups[:8]), rest(m)
'
# mask: stdin to stdout with the cluster's IPv4 addresses and live ztunnel pod names replaced, one map
# per run (${MASK_MAP:-$work/addresses}), so the same address is always the same documentation address
# (RFC 5737, 203.0.113.N, numbered by first appearance). Run on a log line before it is cut, so that a
# cut never leaves part of an address behind.
mask() {
  python3 -c "$MASK_RULES"'
path = sys.argv[1]
seen = json.load(open(path)) if os.path.exists(path) else {}
def substitute(a):
    if a not in seen:
        seen[a] = "203.0.113.%d" % (len(seen) + 1)
    return seen[a]
def dotted(m):
    a = m.group(0)
    return a if not is_v4(a) or kept(a, rest(m)) else substitute(a)
def dashed(m):
    a = m.group(0).replace("-", ".")
    return m.group(0) if kept(a, "") else substitute(a).replace(".", "-")
text = DASHED.sub(dashed, DOTTED.sub(dotted, sys.stdin.read()))
text = re.sub(r"\bztunnel-[a-z0-9]{5}\b", "ztunnel-xxxxx", text)
json.dump(seen, open(path, "w"))
sys.stdout.write(text)
' "${MASK_MAP:-$work/addresses}"
}
# masked_cut <text>: the first 400 characters of the text, masked before the cut. A text that still holds
# an address is not cut: the guard then finds the address whole and refuses the record.
masked_cut() {
  local text
  text=$(mask <<<"$1") || text="(not recorded: the masking failed)"
  if unmasked <(printf '%s' "$text") >/dev/null; then text=${text:0:400}; fi
  printf '%s' "$text"
}
# unmasked <file>...: non-zero when a file holds an address that is not kept, or cannot be read. Prints
# <file>:<line> for each, never the address, so that the output can go into a log.
unmasked() {
  python3 -c "$MASK_RULES"'
bad = False
for path in sys.argv[1:]:
    with open(path, encoding="utf-8", errors="replace") as f:
        for number, line in enumerate(f, 1):
            held = any(not kept(m.group(0), rest(m)) for m in DOTTED.finditer(line)
                       if is_v4(m.group(0)) or (m.group(0).count(".") > 3 and not OID.match(m.group(0))))
            held = held or any(not kept(m.group(0).replace("-", "."), "") for m in DASHED.finditer(line))
            held = held or any(not kept(token, after) for token, after in v6(line))
            if held:
                bad = True
                print("%s:%d" % (path, number))
sys.exit(bad)
' "$@"
}
