#!/usr/bin/env bash
# verify-channel-certificates: the channel's two CAs as docs/channel-certificates.md describes them, on
# throwaway material. It creates, in a temporary folder deleted on exit, an entry CA, an attested-gateway CA
# and a third CA standing for the old one, each by the page's profile, and the leaves of the page's list;
# then it checks that
#
#   leaves-own-ca      each leaf verifies against its own CA for its name and its usage
#   leaves-within-ca   no leaf outlives its CA: each leaf's end is not after its CA's
#   leaves-other-ca    each leaf is refused by the other CA
#   old-ca-refused     a leaf of the third CA is refused by both
#   values-rendered    the connector-gateway chart (a zone gateway in the channel mode, an entry behind the
#                      channel with the allow list) and the atls-gateway chart, rendered with the throwaway
#                      CA certificates in the values the page names, carry each CA certificate only in the
#                      objects the page names, no rendered object holds both, and the reader's own CA value
#                      stays empty
#
# Usage: scripts/verify-channel-certificates/verify.sh [--swap-value | --outliving-leaf]
#   --swap-value      gives the zone gateway's egress.peer.caCert the attested-gateway CA instead of the
#                     entry CA, to show that values-rendered detects a value given the other CA (the run
#                     must fail).
#   --outliving-leaf  issues zone B's entry certificate to end 35 days after its CA does, to show that
#                     leaves-within-ca detects a leaf that outlives its CA (the run must fail).
# Exit status: the number of failed checks; 2 on a usage error. Nothing is written outside the temporary
# folder, and no key or certificate is printed.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
swap=false outliving=false
case "${1:-}" in
  "") ;;
  --swap-value) swap=true ;;
  --outliving-leaf) outliving=true ;;
  *) echo "usage: $0 [--swap-value | --outliving-leaf]" >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || { echo "usage: $0 [--swap-value | --outliving-leaf]" >&2; exit 2; }
for tool in openssl helm python3; do
  command -v "$tool" >/dev/null || { echo "needs openssl, helm and python3" >&2; exit 2; }
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
umask 077
failures=0
check() { # RC TEXT [DETAIL]
  if [ "$1" -eq 0 ]; then echo "PASS  $2"; else echo "FAIL  $2${3:+: $3}"; failures=$((failures + 1)); fi
}

# --- the CAs: a self-signed root, ECDSA P-384, SHA-384, CA with path length 0, certificate and CRL signing
# only, valid one year. The attested-gateway CA is constrained to the URI names of the zones' trust domains; the entry CA
# takes no name constraint (its client names are did:web URIs, which have no host to constrain).
ca() { # NAME CN [EXTRA-EXTENSION]
  {
    printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=%s\n[v3]\n' "$2"
    printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n'
    printf 'subjectKeyIdentifier=hash\n'
    [ -n "${3:-}" ] && printf '%s\n' "$3"
  } >"$tmp/$1.cnf"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes -days 365 \
    -config "$tmp/$1.cnf" -extensions v3 -keyout "$tmp/$1.key" -out "$tmp/$1.crt" 2>/dev/null
  # What the CA issues with (leaf, below): a leaf's extensions come from its own file, none from its request.
  : >"$tmp/$1.index"
  printf '[ca]\ndefault_ca=this\n[this]\ndatabase=%s\nserial=%s\nnew_certs_dir=%s\nunique_subject=no\npolicy=any\ncopy_extensions=none\n[any]\ncommonName=supplied\n' \
    "$tmp/$1.index" "$tmp/$1.serial" "$tmp/issued" >"$tmp/$1.issue.cnf"
}
mkdir "$tmp/issued"
ca entry-ca "throwaway entry CA"
ca gateway-ca "throwaway attested-gateway CA" 'nameConstraints=critical,permitted;URI:.trust.facis.cloud'
ca old-ca "throwaway old CA"

# ends CERT: the end of its validity in seconds since the epoch; nothing when it cannot be read.
ends() {
  local end
  end=$(openssl x509 -in "$tmp/$1.crt" -noout -enddate 2>/dev/null) || return 1
  date -u -d "${end#notAfter=}" +%s 2>/dev/null
}

# --- the leaves: ECDSA P-256, digital signature, the extended key usage of their role, valid until their
# CA's end: each is issued with its CA's own end as its end, to the second (no count of days, which the
# second a leaf is cut in could carry past the CA's end). DAYS-PAST moves the end that many days after it.
leaf() { # CA NAME SAN EKU [DAYS-PAST]
  local ca_end end
  ca_end=$(ends "$1") || return 1
  end=$(date -u -d "@$((ca_end + ${5:-0} * 86400))" +%Y%m%d%H%M%SZ) || return 1
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" \
    -keyout "$tmp/$2.key" -out "$tmp/$2.csr" 2>/dev/null
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=%s\n' \
    "$4" "$3" >"$tmp/$2.ext"
  rm -f "$tmp/$2.crt"
  openssl ca -batch -notext -create_serial -config "$tmp/$1.issue.cnf" -cert "$tmp/$1.crt" -keyfile "$tmp/$1.key" \
    -md sha384 -enddate "$end" -extfile "$tmp/$2.ext" -in "$tmp/$2.csr" -out "$tmp/$2.crt" 2>/dev/null
}
# NAME CA SAN EKU PURPOSE (the page's list)
leaves=(
  "entry-b entry-ca DNS:ztd-edge.ztd-m3-b.svc.cluster.local serverAuth sslserver"
  "entry-a entry-ca DNS:ztd-edge.ztd-data.svc.cluster.local serverAuth sslserver"
  "client-a entry-ca URI:did:web:connector-a.trust.facis.cloud clientAuth sslclient"
  "client-b entry-ca URI:did:web:connector-b.trust.facis.cloud clientAuth sslclient"
  "gateway-a gateway-ca URI:spiffe://zone-a.trust.facis.cloud/gateway serverAuth,clientAuth sslserver,sslclient"
  "gateway-b gateway-ca URI:spiffe://zone-b.trust.facis.cloud/gateway serverAuth,clientAuth sslserver,sslclient"
)
for l in "${leaves[@]}"; do read -r name issuer san eku _ <<<"$l"; leaf "$issuer" "$name" "$san" "$eku"; done
$outliving && leaf entry-ca entry-b DNS:ztd-edge.ztd-m3-b.svc.cluster.local serverAuth 35
leaf old-ca old-entry-b DNS:ztd-edge.ztd-m3-b.svc.cluster.local serverAuth
leaf old-ca old-gateway-a URI:spiffe://zone-a.trust.facis.cloud/gateway serverAuth,clientAuth

# verifies CA LEAF PURPOSE SAN: 0 when LEAF chains to CA alone for PURPOSE and carries SAN (a DNS name also
# checked by openssl's host verification).
verifies() {
  local host=() p
  [[ "$4" == DNS:* ]] && host=(-verify_hostname "${4#DNS:}")
  for p in ${3//,/ }; do
    openssl verify -x509_strict -partial_chain -CAfile "$tmp/$1.crt" -purpose "$p" "${host[@]}" "$tmp/$2.crt" >/dev/null 2>&1 || return 1
  done
  openssl x509 -in "$tmp/$2.crt" -noout -ext subjectAltName 2>/dev/null | tr -d ' ' | grep -qxF "$4"
}

own_rc=0 own_detail=""
other_rc=0 other_detail=""
for l in "${leaves[@]}"; do
  read -r name issuer san _ purpose <<<"$l"
  other=entry-ca; [ "$issuer" = entry-ca ] && other=gateway-ca
  verifies "$issuer" "$name" "$purpose" "$san" || { own_rc=1; own_detail+="$name "; }
  verifies "$other" "$name" "$purpose" "$san" && { other_rc=1; other_detail+="$name "; }
done
check $own_rc "leaves-own-ca: each leaf verifies against its own CA for its name and its usage (both entries, both zone gateways' client certificates, both zones' attested gateways)" "$own_detail"
# No leaf outlives its CA. A date that cannot be read fails the check.
within_rc=0 within_detail=""
for l in "${leaves[@]}"; do
  read -r name issuer _ <<<"$l"
  leaf_end=$(ends "$name") || leaf_end=""
  ca_end=$(ends "$issuer") || ca_end=""
  if [ -z "$leaf_end" ] || [ -z "$ca_end" ]; then
    within_rc=1; within_detail+="$name (an end date could not be read) "
  elif [ "$leaf_end" -gt "$ca_end" ]; then
    within_rc=1; within_detail+="$name ends $(((leaf_end - ca_end + 86399) / 86400)) day(s) after $issuer "
  fi
done
check $within_rc "leaves-within-ca: no leaf outlives its CA (each leaf's end is its CA's, the CAs valid one year)" "$within_detail"
check $other_rc "leaves-other-ca: each leaf is refused by the other CA" "$other_detail"
old_rc=0
for c in entry-ca gateway-ca; do
  verifies "$c" old-entry-b sslserver DNS:ztd-edge.ztd-m3-b.svc.cluster.local && old_rc=1
  verifies "$c" old-gateway-a sslserver,sslclient URI:spiffe://zone-a.trust.facis.cloud/gateway && old_rc=1
done
check $old_rc "old-ca-refused: a leaf of a third CA is refused by both CAs"

# --- the values: rendered with the throwaway CA certificates.
gw=deployment/helm/connector-gateway atls=deployment/helm/atls-gateway
peer_ca=$tmp/entry-ca.crt
$swap && peer_ca=$tmp/gateway-ca.crt
render_rc=0
helm template ztd-connector-gateway "$gw" -n ztd-data -f "$gw/ci/values.yaml" -f "$gw/ci/channel-values.yaml" \
  --set-file egress.peer.caCert="$peer_ca" >"$tmp/zone-gateway.yaml" 2>"$tmp/render.err" || render_rc=1
helm template ztd-edge "$gw" -n ztd-m3-b -f "$gw/ci/values.yaml" -f "$gw/ci/behind-channel-values.yaml" \
  --set-file ingress.peerAllowList.clientCaCert="$tmp/entry-ca.crt" >"$tmp/entry.yaml" 2>>"$tmp/render.err" || render_rc=1
helm template ztd-atls-gateway "$atls" -n ztd-data -f "$atls/ci/values.yaml" \
  --set-file trustCaCert="$tmp/gateway-ca.crt" >"$tmp/atls.yaml" 2>>"$tmp/render.err" || render_rc=1
values_detail=$(python3 - "$tmp" <<'PY' 2>&1
import sys, yaml
tmp = sys.argv[1]
body = lambda f: "".join(l for l in open(f"{tmp}/{f}") if not l.startswith("-----")).replace("\n", "")
cas = {"entry CA": body("entry-ca.crt"), "attested-gateway CA": body("gateway-ca.crt")}
# Where the page says each CA lands: (render, kind/name, key or argument) -> CA.
expected = {
    ("zone-gateway.yaml", "ConfigMap/ztd-connector-gateway", "peer-ca.crt"): "entry CA",
    ("entry.yaml", "ConfigMap/ztd-edge", "peers-ca.crt"): "entry CA",
    ("atls.yaml", "ConfigMap/ztd-atls-gateway-trust", "ca.pem"): "attested-gateway CA",
}
found, problems = {}, []
for render in ("zone-gateway.yaml", "entry.yaml", "atls.yaml"):
    for doc in yaml.safe_load_all(open(f"{tmp}/{render}")):
        if not doc:
            continue
        obj = f'{doc["kind"]}/{doc["metadata"]["name"]}'
        text = yaml.safe_dump(doc).replace("\n", "").replace(" ", "")
        held = [n for n, b in cas.items() if b.replace(" ", "") in text]
        if len(held) > 1:
            problems.append(f"{render} {obj} holds both CAs")
        for n in held:
            keys = [None]
            if doc["kind"] == "ConfigMap":
                keys = [k for k, v in (doc.get("data") or {}).items() if cas[n] in v.replace("\n", "")]
            for k in keys:
                found[(render, obj, k)] = n
        if doc["kind"] == "Deployment" and render == "entry.yaml":
            args = [a for c in doc["spec"]["template"]["spec"]["containers"] for a in c.get("args", [])]
            if any(a.startswith("--trust-ca-file") for a in args):
                problems.append("the entry's reader takes a CA file: its caCert is not empty")
        if doc["kind"] == "ConfigMap" and render == "entry.yaml" and (doc.get("data") or {}).get("trust-ca.crt", "").strip():
            problems.append("the entry's trust-ca.crt is not empty")
for where, ca in expected.items():
    if found.get(where) != ca:
        problems.append(f"{where[0]} {where[1]} {where[2] or ''}: expected the {ca}, found {found.get(where, 'none')}")
for where, ca in found.items():
    if where not in expected:
        problems.append(f"{where[0]} {where[1]}: the {ca} where the page names none")
print("; ".join(problems))
sys.exit(1 if problems else 0)
PY
)
values_rc=$?
[ "$render_rc" -eq 0 ] || { values_rc=1; values_detail="a render failed: $(head -3 "$tmp/render.err" | tr '\n' ' ')"; }
check $values_rc "values-rendered: the entry CA only in the zone gateway's peer-ca.crt (egress.peer.caCert) and the entry's peers-ca.crt (ingress.peerAllowList.clientCaCert), the attested-gateway CA only in the attested gateway's ca.pem of ztd-atls-gateway-trust (trustCaCert), no object holding both, the reader's own CA value empty" \
  "$values_detail"
$outliving && echo "(run with --outliving-leaf: zone B's entry certificate was issued to end 35 days after its CA; leaves-within-ca must fail)"
$swap && echo "(run with --swap-value: egress.peer.caCert was given the attested-gateway CA; values-rendered must fail)"
echo "verdict: $([ "$failures" -eq 0 ] && echo "all checks passed" || echo "$failures check(s) failed")"
exit "$failures"
