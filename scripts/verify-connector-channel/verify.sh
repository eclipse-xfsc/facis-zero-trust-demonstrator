#!/usr/bin/env bash
# The Connector's zone gateway inside the attested channel (ZT-26, ZT-28, ZT-18; docs/architecture.md,
# "Through the attested channel"): checks one direction of the composition on two zones set up by kind.sh
# beside this file (README.md). Installs nothing; the probe pods and the probe lanes it creates are
# removed on exit.
#
#   scripts/verify-connector-channel/verify.sh [--direction a-b|b-a]     (default a-b)
#
# a-b: the caller ztd-caller in zone A's ztd-data, the entry ztd-edge in zone B's ztd-m3-b. b-a: the caller
# ztd-backend in zone B's ztd-m3-b, the entry ztd-edge in zone A's ztd-data. Both entries run the TRAIN allow
# list, reading it from the stand-in of TRAIN's public entry: zone B's in its own cluster, by selector; zone
# A's through its zone gateway's tunnel port, the attested channel and zone B's entry, which ends the tunnel
# at the stand-in (docs/connector.md, "The proxy").
#
#   request-through-channel  a caller's request through ztd-connector-gateway (channel mode), the attested
#                            egress, the channel, the peer zone's attested ingress and ztd-edge (behind
#                            the channel) is answered by the Participant
#   records-per-hop          that request left the zone gateway's record (with `peer`, the entry's server
#                            name, the local attested egress as upstream, and TLS 1.3 to the entry), one
#                            channel at both attested gateways (same binding, mutual attestation, TLS 1.3),
#                            the allow list's allowed decision for the listed peer, and the entry's record
#                            (upstream the Participant's Service, TLS 1.3 from the zone gateway)
#   host-rewritten           the Participant's sidecar received the request with Host rewritten to the
#                            upstream Service name, from the entry's identity
#   allow-list-refuses       through ztd-unlisted-gateway, whose client certificate the trust list does not
#                            name, the entry answers 403 CHAN-ZONE-UNKNOWN, with the denied decision
#   public-entry-read-only   the stand-in of TRAIN's public entry, by its name on zone B's node, answers GET of
#                            the VC, the list and the DID document, and 404 to a write (POST, PUT, DELETE) and
#                            to the TSPA's API paths
#   entry-not-reachable      ztd-edge has no address outside the cluster, and a meshed workload of its own
#                            namespace other than the attested ingress, given a lane to it (both ends) and
#                            the listed gateway's client certificate (which the entry accepts through the
#                            channel), gets no answer and leaves no record at the entry: the mesh refuses it
#   no-lane-out              no policy of the zone gateways names an address, and a pod with the zone
#                            gateway's account and labels does not reach the peer zone's attested ingress
#   channel-recovers         with the attested egress pod replaced (its channels cut), the next request is
#                            answered, without a caller error, over a new channel (a binding other than the
#                            first, recorded at both attested gateways)
# b-a only, after the set-up of B -> A on the zones A -> B had run on:
#   other-role-unchanged     zone A's attested egress pods and zone B's attested ingress pods are the ones of
#                            the baseline kind.sh took before it added B -> A (same UIDs, same generation),
#                            and the A -> B channels open at the baseline still carry A -> B (no new channel
#                            but the reader's: a channel established at zone A's egress during one of zone
#                            A's trust-list reads, one per read, is the reader's own)
#   ingress-no-lane-out      a meshed pod with the shared account atls-gateway and zone B's attested ingress
#                            role's labels does not reach zone A's attested ingress; with the egress role's
#                            labels, the control, it does
#   direct-caller-refused    zone B's caller ztd-backend calling the attested egress directly gets no answer
#                            and leaves no record at zone A's entry: with its own lanes the network refuses it
#                            (a pod with the zone gateway's account and ztd-backend's labels is refused too);
#                            with a lane to the egress at both ends the egress's mesh rule does (that pod is
#                            then answered 200 and recorded)
#   role-isolation           both roles' pods of both zones run under the shared account atls-gateway; beside
#                            zone B's entry (default deny), a meshed pod with that account and the egress
#                            role's labels is dropped by the network (no answer, no record), and with the
#                            ingress role's labels it is answered; zone A's entry, which the plane's
#                            allow-intra-plane opens, is recorded as the limit, not counted
#   trust-list-through-channel  over a window longer than one refresh interval of zone A's reader: its
#                            verified refresh record, a tunnel record at zone A's zone gateway and one at zone
#                            B's entry (TLS 1.3 at both), an established channel at zone A's attested egress
#                            matched at zone B's attested ingress (same binding), reads at the stand-in from
#                            zone B's entry pod only, and an allowed B -> A call; then, with the tunnel route
#                            removed from zone B's entry, the same check fails (-detects)
#   entry-no-lane-out        a pod like zone A's entry (its account and labels) reaches the stand-in by its
#                            address on zone B's node with no answer (its nonce never in the stand-in's log),
#                            through the tunnel port it is answered (the control), the host reaches the same
#                            address (the host control), and no live ztd-edge* policy of zone A names an address
#   trust-list-refusals      another authority at zone A's tunnel port (404 there), another authority at zone
#                            B's entry with a listed certificate (404 there, the peer admitted), an http://
#                            list location and a stand-in capped at TLS 1.2 (both refused by a reader, its
#                            records giving the cause; the TLS 1.2 stand-in answers a TLS 1.2 client)
#   public-entry-limits      through the tunnel, with the listed certificate, another path and a POST are
#                            refused 404 by the stand-in and recorded there
#   tunnel-port-network-layer  a meshed pod with zone A's entry's account but not its labels (another value
#                            of the name label, then no name label at all) gets no answer at the zone
#                            gateway's tunnel port (curl ends on a closed connection) and leaves no record
#                            there and no denial of a connection at its sidecar: the mesh rule admits its
#                            identity and allow-intra-plane its pod, so the CNI's deny of the port
#                            (ztd-connector-gateway-tunnel-others) refused it. The same pod reaches the
#                            gateway's application port 8080 before and after that attempt (answered 403
#                            by the gateway's sidecar, which records the pod's identity and address), so
#                            the refusal is of that port and not of a pod the network does not know yet;
#                            a pod like the entry is answered at the tunnel port
#   tunnel-port-mesh-layer   a meshed pod with zone A's entry's labels but another account gets no answer and
#                            leaves no record there: the network admits its labels, and the zone gateway's
#                            sidecar records the denial of its connection, from its address; the same pod
#                            reaches the application port before and after, as above; a pod like the entry
#                            is answered
#   unlisted-connect-refused a CONNECT for the public entry's authority at zone B's entry, through the channel,
#                            with the unlisted gateway's client certificate is refused 403 CHAN-ZONE-UNKNOWN
#                            (the decision and the entry's record), and nothing reaches the stand-in; with the
#                            listed certificate the same CONNECT is answered
#   read-fails-channel-down  zone B's attested ingress scaled to zero: once the held list lapses zone A's
#                            reader records the failure with its cause, zone A's entry answers 503
#                            CHAN-TRUST-UNREACHABLE, and no tunnelled read reaches the stand-in; restored, the
#                            read recovers and both directions answer
#   a-b-again                after B -> A, a request A -> B is still answered through the channel
#   other-role-unchanged-detects  last: the comparison of other-role-unchanged reports the A -> B connections
#                            dropped (zone A's zone gateway pod replaced) and zone B's attested ingress pod replaced
#
# The records written to the run directory name cluster addresses by their Service (<ztd-atls-gateway-egress>,
# <ztd-participant>) or as <cluster-address>, and the peer's address as <peer>.
#
# Environment: ZONE_A_KUBECONFIG, ZONE_B_KUBECONFIG, ZTD_EVIDENCE_DIR (the run directory of this direction,
# outside the repository), PEER_ADDRESS and PEER_PORT (the peer zone's attested ingress as the caller zone
# reaches it), SERVER_NAME (the entry's name), IMAGES (recorded); a-b: LISTED and UNLISTED (the two zone
# gateways' certificate identities, of the caller zone's two zone gateways); PUBLIC_ENTRY (https://<name>:<port>
# of the public entry's stand-in), PUBLIC_ADDRESS (zone B's node, where the name leads from outside zone B),
# PUBLIC_CA (its certificate's CA) and FRAMEWORK; b-a: BASELINE (the baseline file kind.sh wrote before
# adding B -> A), LISTED_A (zone A's listed gateway), READ_REFRESH (zone A's refresh interval, seconds),
# ISSUER (the list's did:web) and TUNNEL_END_NAME (zone B's entry's name, where the tunnel ends).
# Exit status: the number of failed checks; 125 refused.
# Each check passes the status of the condition just before it (SC2319).
# shellcheck disable=SC2319
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root" || exit 125
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env
direction=a-b
while [ $# -gt 0 ]; do
  case $1 in
    --direction) direction=${2:-}; shift 2 || { echo "verify.sh: --direction needs a-b or b-a" >&2; exit 125; } ;;
    --direction=*) direction=${1#*=}; shift ;;
    *) echo "usage: $0 [--direction a-b|b-a]" >&2; exit 125 ;;
  esac
done
# cz cns: the caller's zone and namespace; ez ens: the entry's; peer: the egress route's peer name.
case $direction in
  a-b) cz=a cns=ztd-data ez=b ens=ztd-m3-b peer=zone-b caller=ztd-caller gateways=(ztd-connector-gateway ztd-unlisted-gateway)
       required=(LISTED UNLISTED) ;;
  b-a) cz=b cns=ztd-m3-b ez=a ens=ztd-data peer=zone-a caller=ztd-backend gateways=(ztd-connector-gateway ztd-unlisted-gateway)
       required=(LISTED UNLISTED BASELINE LISTED_A READ_REFRESH ISSUER TUNNEL_END_NAME) ;;
  *) echo "verify.sh: --direction must be a-b or b-a, not '$direction'" >&2; exit 125 ;;
esac
CZ=${cz^^} EZ=${ez^^}
for v in ZONE_A_KUBECONFIG ZONE_B_KUBECONFIG ZTD_EVIDENCE_DIR PEER_ADDRESS PEER_PORT SERVER_NAME PUBLIC_ENTRY PUBLIC_ADDRESS PUBLIC_CA FRAMEWORK \
  "${required[@]}"; do
  [ -n "${!v:-}" ] || { echo "verify.sh: $v is required" >&2; exit 125; }
done
EVID=$(cd "$ZTD_EVIDENCE_DIR" && pwd) || exit 125
case $EVID/ in "$root"/*) echo "verify.sh: the run directory is inside the repository" >&2; exit 125;; esac
for tool in kubectl jq curl; do command -v "$tool" >/dev/null || { echo "verify.sh: $tool is required" >&2; exit 125; }; done

a() { kubectl --kubeconfig "$ZONE_A_KUBECONFIG" "$@"; }
b() { kubectl --kubeconfig "$ZONE_B_KUBECONFIG" "$@"; }
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
failures=0
: >"$EVID/verdict.txt"
check() { # STATUS NAME DETAIL
  if [ "$1" -eq 0 ]; then echo "PASS  $2" | tee -a "$EVID/verdict.txt"
  else echo "FAIL  $2: $3" | tee -a "$EVID/verdict.txt"; failures=$((failures + 1)); fi
}
# shellcheck disable=SC2317,SC2329 # invoked by the EXIT trap
cleanup() {
  "$cz" -n "$cns" delete pod ztd-impostor --ignore-not-found --wait=false >/dev/null 2>&1
  "$ez" -n "$ens" delete pod ztd-probe ztd-egress-role-probe ztd-ingress-role-probe --ignore-not-found --wait=false >/dev/null 2>&1
  "$cz" -n "$cns" delete pod ztd-egress-role-probe ztd-ingress-role-probe --ignore-not-found --wait=false >/dev/null 2>&1
  "$ez" -n "$ens" delete telemetry ztd-participant-host-probe --ignore-not-found >/dev/null 2>&1
  "$cz" -n "$cns" delete pod ztd-ingress-leave-probe ztd-egress-leave-probe ztd-direct-probe --ignore-not-found --wait=false >/dev/null 2>&1
  "$ez" -n "$ens" delete secret ztd-probe-client-tls --ignore-not-found >/dev/null 2>&1
  "$ez" -n "$ens" delete networkpolicy ztd-probe-to-entry ztd-probe-into-entry --ignore-not-found >/dev/null 2>&1
  "$cz" -n "$cns" delete networkpolicy ztd-probe-backend-to-egress ztd-probe-backend-into-egress --ignore-not-found >/dev/null 2>&1
  if [ "$direction" = b-a ]; then
    a -n ztd-data delete pod ztd-entry-probe ztd-gwid-probe ztd-tunnel-account-probe ztd-tunnel-unnamed-probe ztd-tunnel-label-probe \
      ztd-listed-probe ztd-unlisted-probe --ignore-not-found --wait=false >/dev/null 2>&1
    a -n ztd-data delete configmap ztd-probe-public-ca --ignore-not-found >/dev/null 2>&1
    b -n ztd-train delete pod ztd-reader-tls12 ztd-reader-http-list ztd-tls12-control --ignore-not-found --wait=false >/dev/null 2>&1
    b -n ztd-train delete configmap ztd-probe-public-ca --ignore-not-found >/dev/null 2>&1
  fi
}
trap cleanup EXIT

# Records, one JSON object per line, since a time: the zone gateways' and the entry's access records,
# the attested gateways' decisions, the allow list's decisions.
# The attested roles are read by label without the probe pods of role-isolation (ztd.facis.io/probe), which
# carry a role's labels but no gateway container.
envoy_records() { "$cz" -n "$cns" logs "deploy/$1" -c envoy --since-time="$2" 2>/dev/null | grep '^{' || true; }
entry_records() { "$ez" -n "$ens" logs deploy/ztd-edge -c envoy --since-time="$1" 2>/dev/null | grep '^{' || true; }
# shellcheck disable=SC2317,SC2329 # called through hop_record
zone_entry_records() { "$1" -n "$2" logs deploy/ztd-edge -c envoy --since-time="$3" 2>/dev/null | grep '^{' || true; } # ZONE NAMESPACE SINCE
allow_events() { "$ez" -n "$ens" logs deploy/ztd-edge -c admit-peers --since-time="$1" 2>/dev/null | grep '^{' || true; }
attested() { # ZONE NAMESPACE ROLE SINCE
  "$1" -n "$2" logs -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=$3,!ztd.facis.io/probe" -c atls-gateway \
    --since-time="$4" --tail=-1 2>/dev/null | grep '^{' || true
}
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
# call GATEWAY PATH: an HTTP request of the caller zone's caller through a zone gateway; sets status, reason, body.
call() {
  "$cz" -n "$cns" exec "deploy/$caller" -c caller -- curl -s -m 60 -i "http://$1:8080$2" 2>/dev/null | tr -d '\r' >"$EVID/answer" || true
  status=$(sed -n '1s/^HTTP[^ ]* \([0-9]*\).*/\1/p' "$EVID/answer")
  reason=$(sed -n 's/^x-facis-reason-code: //Ip' "$EVID/answer" | head -1)
  body=$(sed '1,/^$/d' "$EVID/answer" | head -c 300)
  echo "$1 $2: ${status:-000} ${reason:+$reason }$body" >>"$EVID/calls.txt"
}
nonce() { head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
# settle CMD...: the last line CMD prints, waited for up to 30 s (Envoy flushes its access log on an
# interval, 10 s by default, so a record can appear seconds after its answer).
settle() {
  local out="" i
  for i in $(seq 1 15); do
    out=$("$@" | tail -1)
    [ -n "$out" ] && break
    [ "$i" -lt 15 ] && sleep 2
  done
  printf '%s' "$out"
}
# shellcheck disable=SC2317,SC2329 # invoked through settle
hop_record() { local n=$1; shift; "$@" | jq -c --arg n "$n" 'select((.path // "") | contains($n))'; } # NONCE CMD...
# shellcheck disable=SC2317,SC2329 # invoked through settle
allowed_event() { allow_events "$1" | jq -c --arg id "$LISTED" 'select(.payload.state == "allowed" and ((.payload.detail // "") | contains("peer=" + $id)))'; } # SINCE

egress_ip=$("$cz" -n "$cns" get service ztd-atls-gateway-egress -o jsonpath='{.spec.clusterIP}' 2>/dev/null)
participant_ip=$("$ez" -n "$ens" get service ztd-participant -o jsonpath='{.spec.clusterIP}' 2>/dev/null)
participant_port=$("$ez" -n "$ens" get service ztd-participant -o jsonpath='{.spec.ports[0].port}' 2>/dev/null)
# redact FILE...: the cluster's addresses replaced by the Service they belong to, the peer's by <peer>.
redact() {
  local args=() f
  [ -n "$egress_ip" ] && args+=(-e "s/${egress_ip//./[.]}:/<ztd-atls-gateway-egress>:/g")
  [ -n "$participant_ip" ] && args+=(-e "s/${participant_ip//./[.]}:/<ztd-participant>:/g")
  args+=(-e "s/${PEER_ADDRESS//./[.]}/<peer>/g" -e 's/"upstream":"[0-9]+([.][0-9]+){3}:/"upstream":"<cluster-address>:/g')
  # b-a: the stand-in's readers (zone B's entry pod), zone B's node, then every other address left (pods,
  # Services, in the reader's causes too).
  # Whole addresses only: an address is never the prefix of a longer one it replaces. Applied twice, since
  # one pass consumes the character between two adjacent occurrences.
  whole() { local e="s/(^|[^0-9.])${1//./[.]}([^0-9]|\$)/\\1$2\\2/g"; args+=(-e "$e" -e "$e"); }
  for ip in ${standin_ips:-}; do whole "$ip" '<zone-b-entry-pod>'; done
  for ip in ${tspa_pod_ips:-}; do whole "$ip" '<tspa-pod>'; done
  if [ "$direction" = b-a ]; then whole "$PUBLIC_ADDRESS" '<zone-b-node>'; fi
  # Twice: one pass leaves the second of two addresses one character apart (the character is consumed).
  args+=(-e 's/(^|[^0-9.])[0-9]{1,3}([.][0-9]{1,3}){3}([^0-9.]|$)/\1<cluster-address>\3/g')
  args+=(-e 's/(^|[^0-9.])[0-9]{1,3}([.][0-9]{1,3}){3}([^0-9.]|$)/\1<cluster-address>\3/g')
  for f in "$@"; do [ -f "$f" ] && sed -E -i "${args[@]}" "$f"; done
  return 0
}

# attested_ts ZONE NAMESPACE ROLE SINCE: the attested decisions as attested() reads them, each with the time
# the container runtime received it, as .ts.
attested_ts() {
  "$1" -n "$2" logs -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=$3,!ztd.facis.io/probe" -c atls-gateway \
    --since-time="$4" --tail=-1 --timestamps 2>/dev/null \
    | sed -n 's/^\([0-9][^ ]*\) \({.*\)$/\1\t\2/p' | jq -R -c 'split("\t") | (.[1] | fromjson) + {ts: .[0]}' 2>/dev/null || true
}
# reader_split DECISIONS READS: "<the reader's channels> <every other decision>": DECISIONS from attested_ts
# (established, refused and started), READS the reader's refresh records; each read claims at most one
# established decision inside its span.
reader_split() {
  python3 - "$1" "$2" <<'PY' 2>/dev/null || echo "unknown unknown"
import datetime, json, re, sys
def ts(s):
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)$", s)
    frac = (m.group(2) or ".0")[1:7].ljust(6, "0")
    t = datetime.datetime.fromisoformat(m.group(1) + "." + frac + ("+00:00" if m.group(3) == "Z" else m.group(3)))
    return t.timestamp()
def took(s):
    unit = {"h": 3600, "m": 60, "s": 1, "ms": 1e-3, "us": 1e-6, "\u00b5s": 1e-6, "ns": 1e-9}
    return sum(float(n) * unit[u] for n, u in re.findall(r"([0-9.]+)(h|ms|us|\u00b5s|ns|m|s)", s))
lines = lambda f: [json.loads(l) for l in open(f) if l.strip()]
spans = [(ts(r["time"]) - took(r.get("took", "0s")) - 1, ts(r["time"]) + 1) for r in lines(sys.argv[2])]
used, reader, other = set(), 0, 0
for d in sorted(lines(sys.argv[1]), key=lambda d: ts(d["ts"])):
    if d.get("decision") not in ("established", "refused", "started"):
        continue
    hit = next((i for i, (a, b) in enumerate(spans) if i not in used and a <= ts(d["ts"]) <= b), None) \
        if d["decision"] == "established" else None
    if hit is None:
        other += 1
    else:
        used.add(hit); reader += 1
print(reader, other)
PY
}

# --- other-role-unchanged (b-a, first: nothing of this run touches A -> B before it) -----------------------
if [ "$direction" = b-a ]; then
  uids() { "$1" -n "$2" get pods -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=$3,!ztd.facis.io/probe" \
    -o jsonpath='{range .items[*]}{.metadata.uid}{"\n"}{end}' 2>/dev/null | sort | paste -sd' ' -; }
  generation() { "$1" -n "$2" get "$3" -o jsonpath='{.metadata.generation}' 2>/dev/null; }
  base_a=$(jq -r '.zoneAEgress.uids' "$BASELINE" 2>/dev/null) base_b=$(jq -r '.zoneBIngress.uids' "$BASELINE" 2>/dev/null)
  base_ga=$(jq -r '.zoneAEgress.generation' "$BASELINE" 2>/dev/null) base_gb=$(jq -r '.zoneBIngress.generation' "$BASELINE" 2>/dev/null)
  base_t=$(jq -r '.at' "$BASELINE" 2>/dev/null)
  # other_role_state: compares the A -> B roles with the baseline; sets orc_detail, returns 0 when unchanged.
  # The A -> B calls of zone A's caller, as many as the baseline's warm-up opened channels for: each is
  # carried by a channel Envoy holds in its pool since the baseline, so zone A's egress records no new one
  # but the reader's. Zone A's entry reads its trust list through the channel in the background, each read
  # through one tunnel of its own pool at the zone gateway, so each read opens one channel: a channel
  # established at zone A's egress during a read (between its start, its record's time less the time it
  # took, and its record, a second either side) is that read's, one per read; every other decision since
  # the baseline counts. The reads are taken from the entry's own records, which outlive a replaced zone
  # gateway pod.
  other_role_state() {
    local now_a now_b now_ga now_gb ab_ok=0 new_channels ingress_refused n
    now_a=$(uids a ztd-data egress) now_b=$(uids b ztd-m3-b ingress)
    now_ga=$(generation a ztd-data deploy/ztd-atls-gateway-egress) now_gb=$(generation b ztd-m3-b deploy/ztd-atls-gateway-ingress)
    for _ in 1 2 3 4; do
      n=$(nonce)
      a -n ztd-data exec deploy/ztd-caller -c caller -- curl -s -m 60 -o /dev/null -w '%{http_code}' \
        "http://ztd-connector-gateway:8080/echo?msg=open-$n" 2>/dev/null | grep -qx 200 && ab_ok=$((ab_ok + 1))
    done
    sleep 2
    attested_ts a ztd-data egress "$base_t" >"$EVID/.orc-egress"
    a -n ztd-data logs deploy/ztd-edge -c admit-peers --since-time="$base_t" 2>/dev/null | grep '^{' \
      | jq -c 'select(.msg == "trust-list refresh")' >"$EVID/.orc-reads" 2>/dev/null
    read -r reader_channels new_channels < <(reader_split "$EVID/.orc-egress" "$EVID/.orc-reads")
    ingress_refused=$(attested b ztd-m3-b ingress "$base_t" | jq -c 'select(.decision == "refused" or .decision == "started")' | wc -l | tr -d ' ')
    orc_detail="zone A egress pods '$base_a' -> '$now_a' (generation $base_ga -> $now_ga), zone B ingress pods '$base_b' -> '$now_b' (generation $base_gb -> $now_gb), A -> B answered $ab_ok of 4, new decisions at zone A's egress ${new_channels:-unknown} (the reader's channels left out: ${reader_channels:-unknown}, of $(wc -l <"$EVID/.orc-reads" | tr -d ' ') reads), at zone B's ingress $ingress_refused"
    [ -n "$base_a" ] && [ -n "$base_b" ] && [ "$now_a" = "$base_a" ] && [ "$now_b" = "$base_b" ] \
      && [ -n "$base_ga" ] && [ "$now_ga" = "$base_ga" ] && [ -n "$base_gb" ] && [ "$now_gb" = "$base_gb" ] \
      && [ "$ab_ok" = 4 ] && [ "$new_channels" = 0 ] && [ "$ingress_refused" = 0 ]
  }
  other_role_state
  rc=$?
  echo "other-role-unchanged: $orc_detail" >>"$EVID/calls.txt"
  check $rc "other-role-unchanged: adding B -> A left zone A's attested egress pods and zone B's attested ingress pods as they were (same pods, same generation), and the A -> B channels open before it still carry A -> B (no new channel, no refusal)" \
    "$orc_detail"
fi

# --- request-through-channel and records-per-hop ---------------------------------------------------------
t1=$(now); sleep 1
n1=$(nonce)
call ztd-connector-gateway "/echo?msg=through-channel-$n1"
[ "$status" = 200 ] && [[ "$body" == *"through-channel-$n1"* ]]
check $? "request-through-channel: zone $CZ's caller -> ztd-connector-gateway -> attested egress -> channel -> attested ingress -> ztd-edge -> Participant, answered 200" \
  "status ${status:-000}, body $body"
sleep 3
gw_rec=$(settle hop_record "$n1" envoy_records ztd-connector-gateway "$t1")
edge_rec=$(settle hop_record "$n1" entry_records "$t1")
left=$(attested "$cz" "$cns" egress "$t1" | jq -c 'select(.decision == "established")' | tail -1)
right=$(attested "$ez" "$ens" ingress "$t1" | jq -c 'select(.decision == "established")' | tail -1)
allowed=$(settle allowed_event "$t1")
{ echo "$gw_rec"; echo "$left"; echo "$right"; echo "$allowed"; echo "$edge_rec"; } >"$EVID/records-through-channel.jsonl"
[ -n "$gw_rec" ] && [ -n "$egress_ip" ] && jq -e --arg s "$SERVER_NAME" --arg u "$egress_ip:8080" --arg r "egress:$peer" \
    '(.status | tostring) == "200" and .peer == $s and .role == $r and .upstream == $u and .tls == "TLSv1.3"' <<<"$gw_rec" >/dev/null \
  && [ -n "$left" ] && [ -n "$right" ] && [ "$(jq -r .binding <<<"$left")" = "$(jq -r .binding <<<"$right")" ] \
  && [ "$(jq -r .reason <<<"$left")" = mutual_attestation ] && [ "$(jq -r .reason <<<"$right")" = mutual_attestation ] \
  && [ "$(jq -r .tlsVersion <<<"$left")" = 772 ] && [ "$(jq -r .tlsVersion <<<"$right")" = 772 ] \
  && [ -n "$allowed" ] && [ -n "$edge_rec" ] && [ -n "$participant_ip" ] \
  && jq -e --arg p "$participant_ip:$participant_port" '(.status | tostring) == "200" and .role == "ingress" and .upstream == $p and .tls == "TLSv1.3"' <<<"$edge_rec" >/dev/null
check $? "records-per-hop: the zone gateway's record (peer $SERVER_NAME, upstream the local attested egress Service, TLS $(jq -r '.tls // "none"' <<<"${gw_rec:-{\}}" 2>/dev/null) to the entry), one channel at both attested gateways (same binding, mutual attestation, TLS 1.3), the allow list's allowed decision for $LISTED, the entry's record (upstream the Participant's Service, TLS $(jq -r '.tls // "none"' <<<"${edge_rec:-{\}}" 2>/dev/null) from the zone gateway)" \
  "gateway $gw_rec | egress $left | ingress $right | allow list $allowed | entry $edge_rec"
echo "gateway-hop-tls: zone $CZ's zone gateway -> zone $EZ's entry, a $direction call: zone gateway $(jq -r '.tls // "none"' <<<"${gw_rec:-{\}}" 2>/dev/null), entry $(jq -r '.tls // "none"' <<<"${edge_rec:-{\}}" 2>/dev/null)" >>"$EVID/calls.txt"

# --- host-rewritten ------------------------------------------------------------------------------------------
# The Host the Participant receives, read from its sidecar: for this check only, a Telemetry of the entry's
# namespace that selects the Participant logs every request it serves through the mesh's denial-log
# provider (its record carries the authority), removed after the request.
want_host="ztd-participant.$ens.svc.cluster.local"
"$ez" -n "$ens" apply -f - >/dev/null <<'EOF'
apiVersion: telemetry.istio.io/v1
kind: Telemetry
metadata: {name: ztd-participant-host-probe}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: ztd-participant}}
  accessLogging: [{providers: [{name: denial-log}]}]
EOF
# The Telemetry reaches the Participant's sidecar within seconds to a minute: a request every 6 s until the
# sidecar records one, at most 15.
th=$(now); sleep 1
hosts=""
for _ in $(seq 1 15); do
  nh=$(nonce)
  call ztd-connector-gateway "/echo?msg=host-$nh"
  sleep 6
  hosts=$("$ez" -n "$ens" logs deploy/ztd-participant -c istio-proxy --since-time="$th" 2>/dev/null | grep '^{' \
    | jq -r 'select((.code | tostring) == "200") | "\(.authority) from \(.source)"' 2>/dev/null | sort -u | paste -sd';' -)
  [ -n "$hosts" ] && break
done
"$ez" -n "$ens" delete telemetry ztd-participant-host-probe --ignore-not-found >/dev/null 2>&1
echo "host-rewritten: /echo?msg=host-$nh: ${status:-000}, Host at the Participant's sidecar: ${hosts:-none}" >>"$EVID/calls.txt"
[ "$status" = 200 ] && [[ "$body" == *"host-$nh"* ]] && [ -n "$hosts" ] && [[ "$hosts" != *";"* ]] && [ "${hosts%% from *}" = "$want_host" ] && [[ "$hosts" == *"/ns/$ens/sa/ztd-edge" ]]
check $? "host-rewritten: the entry forwards the request to the Participant with Host rewritten to the upstream Service name ($want_host)" \
  "status ${status:-000}, Host at the Participant ${hosts:-none}"

# --- allow-list-refuses --------------------------------------------------------------------------------------
t2=$(now); sleep 1
n2=$(nonce)
call ztd-unlisted-gateway "/echo?msg=unlisted-$n2"
sleep 3
denied=$(allow_events "$t2" | jq -c --arg id "$UNLISTED" 'select(.payload.state == "denied" and .payload.reason_code == "CHAN-ZONE-UNKNOWN" and ((.payload.detail // "") | contains("peer=" + $id)))' | tail -1)
edge_rec=$(settle hop_record "$n2" entry_records "$t2")
{ echo "$denied"; echo "$edge_rec"; } >"$EVID/records-allow-list.jsonl"
[ "$status" = 403 ] && [ "$reason" = CHAN-ZONE-UNKNOWN ] && [[ "$body" != *"unlisted-$n2"* ]] && [ -n "$denied" ] \
  && jq -e '(.status | tostring) == "403"' <<<"$edge_rec" >/dev/null 2>&1
check $? "allow-list-refuses: through the channel, a counter-connector the trust list does not name ($UNLISTED) is refused 403 CHAN-ZONE-UNKNOWN by zone $EZ's entry, as without the channel" \
  "status ${status:-000}, reason ${reason:-none}, decision ${denied:-none}"

# --- public-entry-read-only ------------------------------------------------------------------------------------
# The stand-in of TRAIN's public entry, by its name at the address it has from outside zone B (zone B's node),
# under its CA: the reads both entries make answer 200; a write and the TSPA's API paths answer 404.
pub_host=${PUBLIC_ENTRY#https://}; pub_host=${pub_host%%:*}; pub_port=${PUBLIC_ENTRY##*:}
api="$PUBLIC_ENTRY/tspa-service/tspa/v1/$FRAMEWORK"
# outside_curl ARGS...: curl from outside the clusters, a container on kind's network with the public entry's CA
# at /ca.crt: the nodes' addresses are reached there as from a Linux host (Docker Desktop's host does not reach them).
outside_curl() { docker run --rm --network kind -v "$PUBLIC_CA:/ca.crt:ro" "$CURL_IMAGE" "$@"; }
pub() { # METHOD URL: the status
  outside_curl -s -m 10 -o /dev/null -w '%{http_code}' --cacert /ca.crt --resolve "$pub_host:$pub_port:$PUBLIC_ADDRESS" -X "$1" "$2" 2>/dev/null || true
}
pub_seen=""
for r in "GET $api/vc/trust-list 200" "GET $api/trust-list 200" "GET $PUBLIC_ENTRY/.well-known/did.json 200" \
         "POST $api/vc/trust-list 404" "PUT $api/trust-list 404" "DELETE $api/trust-list 404" \
         "PUT $api/trust-list/tsp 404" "GET $PUBLIC_ENTRY/tspa-service/api/docs 404"; do
  read -r m u want <<<"$r"
  got=$(pub "$m" "$u")
  pub_seen+="$m ${u#"$PUBLIC_ENTRY"} $got; "
  [ "$got" = "$want" ] || pub_seen+="(want $want) "
done
echo "public-entry-read-only: $pub_seen" >>"$EVID/calls.txt"
[[ "$pub_seen" != *want* ]]
check $? "public-entry-read-only: the public entry's stand-in, by its name on zone B's node, answers the reads of the VC, the list and the DID document and 404 to every write and to the TSPA's API" \
  "$pub_seen"

# --- entry-not-reachable -----------------------------------------------------------------------------------
svc=$("$ez" -n "$ens" get service ztd-edge -o json 2>/dev/null)
exposed=$("$ez" -n "$ens" get services -o json | jq -r '.items[] | select(.spec.type == "LoadBalancer" or .spec.type == "NodePort") | .metadata.name' | sort | paste -sd' ' -)
# A meshed workload of the entry's namespace with a lane to the entry (both ends of it: ztd-m3-b denies by
# default; ztd-data admits its own pods, and the lane adds nothing there) and, in a-b, the client
# certificate of the listed zone gateway, which the entry accepts through the channel (request-through-
# channel): only the mesh's rule for the entry, the attested ingress's identity only, refuses it. With that
# rule widened to the namespace the same probe is answered 200.
"$ez" -n "$ens" apply -f - >/dev/null <<'EOF'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: ztd-probe-to-entry}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: ztd-probe}}
  policyTypes: [Egress]
  egress: [{to: [{podSelector: {matchLabels: {app.kubernetes.io/name: ztd-edge}}}], ports: [{protocol: TCP, port: 8443}]}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: ztd-probe-into-entry}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: ztd-edge}}
  policyTypes: [Ingress]
  ingress: [{from: [{podSelector: {matchLabels: {app.kubernetes.io/name: ztd-probe}}}], ports: [{protocol: TCP, port: 8443}]}]
EOF
# The listed gateway's client certificate, copied beside the entry (role-isolation's probes use it too).
"$cz" -n "$cns" get secret ztd-connector-gateway-client-tls -o json \
  | jq --arg ns "$ens" '{apiVersion, kind, type, data, metadata: {name: "ztd-probe-client-tls", namespace: $ns}}' | "$ez" apply -f - >/dev/null 2>&1
probe_tls=(--cert /tls/tls.crt --key /tls/tls.key) probe_with="the listed gateway's client certificate"
probe_volume='volumeMounts: [{name: tls, mountPath: /tls, readOnly: true}]'
probe_volumes='volumes: [{name: tls, secret: {secretName: ztd-probe-client-tls}}]'
"$ez" -n "$ens" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ztd-probe
  labels: {app.kubernetes.io/name: ztd-probe, spiffe.io/spire-managed-identity: "true"}
  annotations: {sidecar.istio.io/nativeSidecar: "true"}
spec:
  restartPolicy: Never
  containers:
    - name: probe
      image: $CURL_IMAGE
      command: [sleep, "600"]
      $probe_volume
  $probe_volumes
EOF
tp=$(now); sleep 1
np=$(nonce)
probe_out="not ready"
if "$ez" -n "$ens" wait --for=condition=Ready pod/ztd-probe --timeout=180s >/dev/null 2>&1; then
  meshed=$("$ez" -n "$ens" get pod ztd-probe -o json | jq -r '[(.spec.initContainers // [])[], .spec.containers[] | .name] | join(",")')
  probe_out=$("$ez" -n "$ens" exec ztd-probe -c probe -- curl -sk -m 20 ${probe_tls[@]+"${probe_tls[@]}"} -o /dev/null \
    -w 'status=%{http_code}' "https://ztd-edge:8443/echo?msg=probe-$np" 2>&1 || true)
fi
sleep 12   # the entry's access log is flushed on an interval: a record of the probe would be there by now
probe_rec=$(hop_record "$np" entry_records "$tp" | tail -1)
echo "probe in $ens (containers ${meshed:-none}, $probe_with) -> ztd-edge:8443: $probe_out, entry record: ${probe_rec:-none}" >>"$EVID/calls.txt"
jq -e '.spec.type == "ClusterIP" and ([.spec.ports[] | select(.nodePort)] | length == 0) and ((.spec.externalIPs // []) | length == 0)' <<<"$svc" >/dev/null \
  && [ "$exposed" = ztd-atls-gateway-ingress ] && [[ "${meshed:-}" == *istio-proxy* ]] && [[ "$probe_out" == *"status=000"* ]] && [ -z "$probe_rec" ]
check $? "entry-not-reachable: zone $EZ's ztd-edge is ClusterIP only, the namespace's one exposed Service is the attested ingress, and another meshed workload of $ens given a lane to it and a client certificate the entry accepts gets no answer and leaves no record at the entry" \
  "service $(jq -c '{type: .spec.type, ports: .spec.ports}' <<<"$svc"), exposed '$exposed', probe containers ${meshed:-none}, probe $probe_out, entry record ${probe_rec:-none}"
"$ez" -n "$ens" delete pod ztd-probe --ignore-not-found --wait=false >/dev/null 2>&1
"$ez" -n "$ens" delete networkpolicy ztd-probe-to-entry ztd-probe-into-entry --ignore-not-found >/dev/null 2>&1

# --- no-lane-out ---------------------------------------------------------------------------------------------
policies=$("$cz" -n "$cns" get networkpolicy,ciliumnetworkpolicy -o json | jq -c '[.items[]
  | select(.metadata.name | startswith("ztd-connector-gateway") or startswith("ztd-unlisted-gateway"))]')
addressed=$(jq -r '[.[] | select(tostring | test("toCIDR|ipBlock|fromCIDR|toEntities|toFQDNs")) | .metadata.name] | join(" ")' <<<"$policies")
by_account=$("$cz" -n "$cns" get ciliumnetworkpolicy -o json | jq -r '[.items[]
  | select(.spec.endpointSelector.matchLabels["io.cilium.k8s.policy.serviceaccount"] // "" | test("^ztd-(connector|unlisted)-gateway$")) | .metadata.name] | join(" ")')
before=$(attested "$ez" "$ens" ingress "$started" | jq -c 'select(.decision == "refused")' | wc -l | tr -d ' ')
impostor_out=$("$cz" -n "$cns" run ztd-impostor --rm -i --restart=Never --quiet --pod-running-timeout=3m --image "$CURL_IMAGE" \
  --labels app.kubernetes.io/name=ztd-connector-gateway,spiffe.io/spire-managed-identity=true \
  --annotations sidecar.istio.io/nativeSidecar=true \
  --overrides '{"spec":{"serviceAccountName":"ztd-connector-gateway"}}' \
  -- curl -sk -m 20 -o /dev/null -w 'status=%{http_code}' "https://$PEER_ADDRESS:$PEER_PORT/" 2>&1 || true)
sleep 3
after=$(attested "$ez" "$ens" ingress "$started" | jq -c 'select(.decision == "refused")' | wc -l | tr -d ' ')
echo "impostor with the zone gateway's account -> zone $EZ's attested ingress: ${impostor_out//$PEER_ADDRESS/<peer>}" >>"$EVID/calls.txt"
# Each zone gateway in the channel mode renders three network policies (-callers, -channel, -dns), and one
# with the trust-list tunnel two more (-tunnel, and the deny -tunnel-others, which names pods of the
# namespace by label: no address, no account).
[ "$(jq length <<<"$policies")" -ge $((3 * ${#gateways[@]})) ] && [ -z "$addressed" ] && [ -z "$by_account" ] \
  && [[ "$impostor_out" == *"status=000"* ]] && [ "$after" = "$before" ]
check $? "no-lane-out: no policy of the zone gateways names an address or selects their accounts out of the cluster, and a pod with the zone gateway's account and labels does not reach zone $EZ's attested ingress" \
  "policies $(jq -r '[.[].metadata.name] | join(" ")' <<<"$policies"), addressed '$addressed', by account '$by_account', impostor $impostor_out, ingress refusals $before -> $after"

# --- ingress-no-lane-out (b-a) -------------------------------------------------------------------------------
# Beside zone B's attested gateway, a meshed pod with the shared account atls-gateway and the ingress role's
# labels (and a probe label of its own), never Ready, opens a connection to zone A's attested ingress: no
# policy admits it and zone A's ingress records nothing. The control, the same pod with the egress role's
# labels, reaches it over the egress role's lane out (the account and the egress label) and is recorded
# there: the lane out tells the roles apart by the label alone.
if [ "$direction" = b-a ]; then
  # leave_probe ROLE: sets leave_out, leave_meshed, leave_seen (zone A's ingress decisions during the probe).
  leave_probe() {
    local role=$1 t
    b -n ztd-m3-b apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ztd-$role-leave-probe
  labels: {app.kubernetes.io/name: atls-gateway, app.kubernetes.io/component: $role, app.kubernetes.io/part-of: facis-zero-trust-demonstrator, ztd.facis.io/probe: leave, spiffe.io/spire-managed-identity: "true"}
  annotations: {sidecar.istio.io/nativeSidecar: "true"}
spec:
  restartPolicy: Never
  serviceAccountName: atls-gateway
  readinessGates: [{conditionType: ztd.facis.io/never-an-endpoint}]
  containers:
    - name: probe
      image: $CURL_IMAGE
      command: [sleep, "600"]
EOF
    leave_out="not running" leave_meshed=""
    t=$(now); sleep 1
    if b -n ztd-m3-b wait --for=condition=ContainersReady "pod/ztd-$role-leave-probe" --timeout=180s >/dev/null 2>&1; then
      leave_meshed=$(b -n ztd-m3-b get pod "ztd-$role-leave-probe" -o json | jq -r '[(.spec.initContainers // [])[], .spec.containers[] | .name] | join(",")')
      leave_out=$(b -n ztd-m3-b exec "ztd-$role-leave-probe" -c probe -- curl -sk -m 20 -o /dev/null \
        -w 'status=%{http_code}' "https://$PEER_ADDRESS:$PEER_PORT/" 2>&1 || true)
    fi
    sleep 3
    leave_seen=$(attested a ztd-data ingress "$t" | jq -c 'select(.decision != "started")' | wc -l | tr -d ' ')
    b -n ztd-m3-b delete pod "ztd-$role-leave-probe" --ignore-not-found --wait=true --timeout=120s >/dev/null 2>&1
    echo "ingress-no-lane-out: $role-role pod in ztd-m3-b (containers ${leave_meshed:-none}) -> zone A's attested ingress: ${leave_out//$PEER_ADDRESS/<peer>}, decisions at zone A's ingress: $leave_seen" >>"$EVID/calls.txt"
  }
  leave_probe ingress
  in_out=$leave_out in_meshed=$leave_meshed in_seen=$leave_seen
  leave_probe egress
  [[ "$in_meshed" == *istio-proxy* ]] && [[ "$in_out" == *"status=000"* ]] && [ "$in_seen" = 0 ] \
    && [[ "$leave_meshed" == *istio-proxy* ]] && [ "$leave_seen" -ge 1 ]
  check $? "ingress-no-lane-out: a meshed pod with the shared account atls-gateway and zone B's attested ingress role's labels does not reach zone A's attested ingress (no decision recorded there), and the same pod with the egress role's labels does (recorded)" \
    "ingress-role probe (containers ${in_meshed:-none}) ${in_out//$PEER_ADDRESS/<peer>}, decisions $in_seen; egress-role control (containers ${leave_meshed:-none}) ${leave_out//$PEER_ADDRESS/<peer>}, decisions $leave_seen"
fi

# --- direct-caller-refused (b-a) ------------------------------------------------------------------------------
# Zone B's caller ztd-backend calls the attested egress directly, for zone A's entry (its server name, so that
# zone A's entry records the request when it is carried). Which layer refuses is measured against a probe pod
# that differs from ztd-backend in one thing only, its identity: the zone gateway's account (which the egress's
# mesh rule admits) with ztd-backend's labels (which no lane of the chart selects), never Ready. Both present
# the same listed client certificate (zone A's entry asks for one), from ztd-backend's secret
# ztd-backend-client-tls; every call records whether the caller held it, and each must have.
#   1. ztd-backend, its own lanes (to the zone gateway alone): no answer;
#   2. the probe, the same lanes: no answer: the network refuses ztd-backend's labels, whatever the identity;
#   3. with a lane for ztd-backend's labels to the egress added at both ends, the probe: answered 200 and
#      recorded at zone A's entry: the lane is open and the call's shape carries a request the rule admits;
#   4. ztd-backend, the same lane: no answer: only the identity differs from 3, so the egress's mesh rule
#      refuses it.
# Zone A's entry records none of 1, 2 and 4. A refused call counts only as a refused connection (curl's exit
# 7 not connected, 28 timed out, 35 TLS failed, 52 empty reply, 56 reset): a call that never left the pod (a
# bad URL, an unknown name) fails. The caller's own sidecar ends curl's connection, so curl reads the same
# refusal (exit 35) whichever layer refused: the layer is told by the probe, not by the exit code.
# The probe lanes and the probe pod are removed before the section (a run killed before its cleanup leaves
# them; what was found is recorded) and after it; the check fails when either removal leaves one or the
# listing that tells fails. ztd-backend is called by its pod's name (a Ready pod not terminating), since the
# probe carries its labels.
if [ "$direction" = b-a ]; then
  # direct_call TARGET TAG: from TARGET (ztd-backend's pod -c caller, or the probe pod), sets direct_out
  # (status and curl's exit), direct_refused and direct_rec (zone A's entry record of the call, empty when
  # none). TAG goes into the URL: no space.
  direct_call() {
    local n t rc target=$1
    n=$(nonce) t=$(now); sleep 1
    # shellcheck disable=SC2016,SC2086 # expanded by the pod's shell, from its arguments; TARGET is words
    direct_out=$(b -n ztd-m3-b exec $target -- sh -c 'c="" h=no; [ -r /tls/tls.crt ] && c="--cert /tls/tls.crt --key /tls/tls.key" h=yes
      curl -sk -m 20 $c -o /dev/null -w "status=%{http_code}" \
      --connect-to "$1:8080:ztd-atls-gateway-egress:8080" "https://$1:8080/echo?msg=$2"; r=$?; echo " cert=$h curl=$r"' sh \
      "$SERVER_NAME" "direct-$2-$n" 2>/dev/null)
    rc=$(sed -n 's/.* curl=\([0-9]*\)$/\1/p' <<<"$direct_out")
    case $rc in 7|28|35|52|56) direct_refused=1 ;; *) direct_refused=0 ;; esac
    sleep 12   # the entry's access log is flushed on an interval: a record of the call would be there by now
    direct_rec=$(hop_record "$n" entry_records "$t" | tail -1)
    echo "direct-caller-refused: ${target%% *} -> ztd-atls-gateway-egress:8080 ($2): ${direct_out:-no output}, zone A's entry record ${direct_rec:-none}" >>"$EVID/calls.txt"
  }
  # refused OUT REFUSED REC: the caller held the certificate, and the call got no answer, as a refused
  # connection, and left no record.
  refused() { [[ "$1" == *"cert=yes"* ]] && [[ "$1" == *"status=000"* ]] && [ "$2" = 1 ] && [ -z "$3" ]; }
  # temporary_objects: sets direct_left to the probe lanes and probe pod present, "" when none; returns 1 and
  # sets direct_left to "unknown" when the listing itself fails (an API error is never read as none left).
  temporary_objects() {
    local objects
    if ! objects=$(b -n ztd-m3-b get networkpolicy,pod -o name 2>&1); then
      direct_left="unknown (the listing failed: ${objects//$'\n'/ })"
      return 1
    fi
    direct_left=$(grep -E '/(ztd-probe-backend-to-egress|ztd-probe-backend-into-egress|ztd-direct-probe)$' <<<"$objects" | paste -sd' ' -)
  }
  # drop_temporary: removes the probe lanes and the probe pod (an earlier run killed before its own cleanup
  # leaves them); 0 when the listing afterwards succeeds and names none, else direct_left says what is left.
  drop_temporary() {
    b -n ztd-m3-b delete networkpolicy ztd-probe-backend-to-egress ztd-probe-backend-into-egress --ignore-not-found >/dev/null 2>&1
    b -n ztd-m3-b delete pod ztd-direct-probe --ignore-not-found --wait=true --timeout=120s >/dev/null 2>&1
    temporary_objects && [ -z "$direct_left" ]
  }
  temporary_objects
  found_before=${direct_left:-none}
  drop_temporary
  left_before=${direct_left:-none}
  # ztd-backend's own pod, by name: the probe carries its labels, so deploy/ztd-backend could resolve to it.
  # A Ready pod that is not terminating (during a rollout the list also holds the old one).
  backend_pod=$(b -n ztd-m3-b get pods -l 'app.kubernetes.io/name=ztd-backend,!ztd.facis.io/probe' -o json 2>/dev/null \
    | jq -r '[.items[] | select(.metadata.deletionTimestamp == null)
        | select(any(.status.conditions[]?; .type == "Ready" and .status == "True"))][0].metadata.name // empty')
  b -n ztd-m3-b apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ztd-direct-probe
  labels: {app.kubernetes.io/name: ztd-backend, ztd.facis.io/probe: direct, spiffe.io/spire-managed-identity: "true"}
  annotations: {sidecar.istio.io/nativeSidecar: "true"}
spec:
  restartPolicy: Never
  serviceAccountName: ztd-connector-gateway
  readinessGates: [{conditionType: ztd.facis.io/never-an-endpoint}]
  containers:
    - name: probe
      image: $CURL_IMAGE
      command: [sleep, "600"]
      volumeMounts: [{name: tls, mountPath: /tls, readOnly: true}]
  volumes: [{name: tls, secret: {secretName: ztd-backend-client-tls}}]
EOF
  probe_up=0
  b -n ztd-m3-b wait --for=condition=ContainersReady pod/ztd-direct-probe --timeout=180s >/dev/null 2>&1 && probe_up=1
  direct_call "${backend_pod:-no-backend-pod} -c caller" backend-own-lanes
  d1_out=$direct_out d1_ok=0; refused "$direct_out" "$direct_refused" "$direct_rec" && d1_ok=1
  d2_out="probe not running" d2_ok=0
  if [ "$probe_up" = 1 ]; then
    direct_call "ztd-direct-probe -c probe" gateway-identity-own-lanes
    d2_out=$direct_out; refused "$direct_out" "$direct_refused" "$direct_rec" && d2_ok=1
  fi
  b -n ztd-m3-b apply -f - >/dev/null <<'EOF'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: ztd-probe-backend-to-egress}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: ztd-backend}}
  policyTypes: [Egress]
  egress: [{to: [{podSelector: {matchLabels: {app.kubernetes.io/name: atls-gateway, app.kubernetes.io/component: egress}}}], ports: [{protocol: TCP, port: 8080}]}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: ztd-probe-backend-into-egress}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: atls-gateway, app.kubernetes.io/component: egress}}
  policyTypes: [Ingress]
  ingress: [{from: [{podSelector: {matchLabels: {app.kubernetes.io/name: ztd-backend}}}], ports: [{protocol: TCP, port: 8080}]}]
EOF
  sleep 5
  d3_out="probe not running" d3_rec="" d3_ok=0
  if [ "$probe_up" = 1 ]; then
    direct_call "ztd-direct-probe -c probe" gateway-identity-lane
    d3_out=$direct_out d3_rec=$direct_rec
    [[ "$direct_out" == *"cert=yes"* ]] && [[ "$direct_out" == *"status=200"* ]] && [ -n "$direct_rec" ] && d3_ok=1
  fi
  direct_call "${backend_pod:-no-backend-pod} -c caller" backend-lane
  d4_out=$direct_out d4_ok=0; refused "$direct_out" "$direct_refused" "$direct_rec" && d4_ok=1
  drop_temporary
  left_after=${direct_left:-none}
  echo "direct-caller-refused: ztd-backend pod ${backend_pod:-none}; temporary lanes and probe found at the start ${found_before}, left after removing them ${left_before}, left at the end ${left_after}" >>"$EVID/calls.txt"
  [ -n "$backend_pod" ] && [ "$left_before" = none ] && [ "$left_after" = none ] \
    && [ "$d1_ok" = 1 ] && [ "$d2_ok" = 1 ] && [ "$d3_ok" = 1 ] && [ "$d4_ok" = 1 ]
  check $? "direct-caller-refused: zone B's ztd-backend calling the attested egress directly gets no answer and leaves no record at zone A's entry; with its own lanes the network refuses it (a pod with the zone gateway's account and ztd-backend's labels is refused too), and with a lane to the egress at both ends the egress's mesh rule does (that pod is then answered 200 and recorded)" \
    "ztd-backend pod ${backend_pod:-none}, temporary objects found at the start $found_before, left after removing them $left_before, left at the end $left_after; 1 ztd-backend, own lanes: $d1_out; 2 gateway identity, own lanes: $d2_out; 3 gateway identity, lane at both ends: $d3_out, entry record ${d3_rec:+recorded}; 4 ztd-backend, lane at both ends: $d4_out"
fi

# --- the trust-list read through the channel (b-a) ------------------------------------------------------------
# Zone A's entry reads its list through the zone gateway's tunnel port, the attested channel and zone B's entry,
# which ends the tunnel at the stand-in of TRAIN's public entry. Zone A's records: the entry's reader (stderr,
# beside the allow list's decisions), the zone gateway's tunnel records (role tunnel:zone-b, a CONNECT has no
# path: told apart by its authority); zone B's: the entry's CONNECT records, the stand-in's access records (the
# direct peer of each read). Zone B's entry reads the same stand-in for itself, so the source address alone
# does not tell zone A's reads from zone B's: the tunnel records and the window do.
if [ "$direction" = b-a ]; then
  auth=${PUBLIC_ENTRY#https://} pub_name=${auth%%:*} pub_port=${auth##*:}
  connector_image=$(tr ' ' '\n' <<<"${IMAGES:-}" | sed -n 's/^connector=//p')
  reader_records() { a -n ztd-data logs deploy/ztd-edge -c admit-peers --since-time="$1" 2>/dev/null | grep '^{' | jq -c 'select(.msg != null)' 2>/dev/null || true; }
  tunnel_records() { a -n ztd-data logs deploy/ztd-connector-gateway -c envoy --since-time="$1" 2>/dev/null | grep '^{' | jq -c 'select(.role == "tunnel:zone-b")' 2>/dev/null || true; }
  tunnel_ends() { b -n ztd-m3-b logs deploy/ztd-edge -c envoy --since-time="$1" 2>/dev/null | grep '^{' | jq -c 'select(.method == "CONNECT")' 2>/dev/null || true; }
  standin_records() { b -n ztd-train logs deploy/tspa-public --since-time="$1" 2>/dev/null | grep '^{' || true; }
  entry_b_ips() { b -n ztd-m3-b get pods -l 'app.kubernetes.io/name=ztd-edge,!ztd.facis.io/probe' -o jsonpath='{range .items[*]}{.status.podIP}{"\n"}{end}' 2>/dev/null | sort -u | paste -sd' ' -; }
  # The TSPA reads the list it publishes back from the public entry (its request.get.mapping), so its pod is
  # the stand-in's other reader in zone B.
  tspa_ips() { b -n ztd-train get pods -l app.kubernetes.io/name=tspa -o jsonpath='{range .items[*]}{.status.podIP}{"\n"}{end}' 2>/dev/null | sort -u | paste -sd' ' -; }
  # readers_ok PEERS ENTRY_IPS: every reader of the stand-in is zone B's entry pod or the TSPA's.
  readers_ok() { local p; for p in $1; do [[ " $2 $(tspa_ips) " == *" $p "* ]] || return 1; done; }
  # read_verified SINCE TIMEOUT: waits for a verified refresh record of zone A's reader after SINCE.
  read_verified() {
    local i
    for i in $(seq 1 $(($2 / 5))); do
      reader_records "$1" | jq -e 'select(.msg == "trust-list refresh" and .outcome == "verified")' >/dev/null 2>&1 && return 0
      sleep 5
    done
    return 1
  }
  # The stand-in's CA, for the probes that read it.
  for z in "a ztd-data" "b ztd-train"; do
    read -r zz zns <<<"$z"
    "$zz" -n "$zns" create configmap ztd-probe-public-ca --from-file=ca.crt="$PUBLIC_CA" --dry-run=client -o yaml 2>/dev/null | "$zz" apply -f - >/dev/null 2>&1
  done

  # through_channel SINCE: sets tc_detail; 0 when, since SINCE, zone A's read went through the channel.
  through_channel() {
    local since=$1 refresh_rec tunnel_a tunnel_b reads peers ips eg ig match n
    refresh_rec=$(reader_records "$since" | jq -c 'select(.msg == "trust-list refresh" and .outcome == "verified")' | tail -1)
    tunnel_a=$(tunnel_records "$since" | jq -c --arg au "$auth" 'select(.method == "CONNECT" and .authority == $au and (.status | tostring) == "200")' | tail -1)
    tunnel_b=$(tunnel_ends "$since" | jq -c --arg au "$auth" 'select(.authority == $au and (.status | tostring) == "200")' | tail -1)
    ips=$(entry_b_ips)
    reads=$(standin_records "$since")
    peers=$(jq -r '.peer' <<<"$reads" 2>/dev/null | sort -u | paste -sd' ' -)
    eg=$(attested a ztd-data egress "$since" | jq -r 'select(.decision == "established") | .binding' | sort -u)
    ig=$(attested b ztd-m3-b ingress "$since" | jq -r 'select(.decision == "established") | .binding' | sort -u)
    match=$(comm -12 <(printf '%s\n' "$eg") <(printf '%s\n' "$ig") | grep -m1 . || true)
    n=$(nonce)
    call ztd-connector-gateway "/echo?msg=read-window-$n"
    allowed=$(settle allowed_event "$since")
    tc_detail="reader ${refresh_rec:-none} | zone A tunnel ${tunnel_a:-none} | zone B tunnel end ${tunnel_b:-none} | channel ${match:-none} at both attested gateways | stand-in reads $(grep -c . <<<"$reads") from '${peers:-none}' (zone B's entry pod '${ips:-none}', the TSPA's '$(tspa_ips)') | B -> A call ${status:-000}, decision ${allowed:-none}"
    echo "trust-list-read-tls: zone A's zone gateway -> zone B's entry, a trust-list read: zone gateway $(jq -r '.tls // "none"' <<<"${tunnel_a:-{\}}" 2>/dev/null), entry $(jq -r '.tls // "none"' <<<"${tunnel_b:-{\}}" 2>/dev/null)" >>"$EVID/calls.txt"
    [ -n "$refresh_rec" ] && [ -n "$tunnel_a" ] && [ -n "$tunnel_b" ] \
      && [ "$(jq -r .tls <<<"$tunnel_a")" = TLSv1.3 ] && [ "$(jq -r .tls <<<"$tunnel_b")" = TLSv1.3 ] \
      && [ -n "$match" ] && [ -n "$reads" ] && [ -n "$ips" ] && [[ " $peers " == *" $ips "* ]] && readers_ok "$peers" "$ips" \
      && [ "$status" = 200 ] && [ -n "$allowed" ]
  }
  tt=$(now); sleep 1
  sleep $((READ_REFRESH + 15))   # longer than one refresh interval: at least one read in the window
  through_channel "$tt"
  rc=$?
  echo "trust-list-through-channel: $tc_detail" >>"$EVID/calls.txt"
  check $rc "trust-list-through-channel: over a window longer than one refresh interval, zone A's reader verified the list read through the zone gateway's tunnel port (tunnel records at zone A's zone gateway and at zone B's entry, TLS 1.3), over a channel established at zone A's attested egress and zone B's attested ingress (same binding), the stand-in read from zone B's entry pod (and the TSPA's) only, and a B -> A call allowed" \
    "$tc_detail"
  # -detects: zone B's entry without its tunnel route (its configuration edited, the pod restarted), the same
  # check over a new window fails; the route restored, zone A's read recovers before the next check.
  b -n ztd-m3-b get configmap ztd-edge -o json 2>/dev/null \
    | jq 'del(.metadata.resourceVersion, .metadata.uid, .metadata.creationTimestamp, .metadata.managedFields)' >"$EVID/.entry-b-config.json"
  python3 - "$EVID/.entry-b-config.json" "$EVID/.entry-b-config-cut.json" <<'PY'
import json, sys, yaml
cm = json.load(open(sys.argv[1]))
conf = yaml.safe_load(cm["data"]["envoy.yaml"])
for l in conf["static_resources"]["listeners"]:
    for c in l["filter_chains"]:
        for f in c["filters"]:
            for vh in f["typed_config"]["route_config"]["virtual_hosts"]:
                vh["routes"] = [r for r in vh["routes"] if "connect_matcher" not in r["match"]]
cm["data"]["envoy.yaml"] = yaml.safe_dump(conf, sort_keys=False)
json.dump(cm, open(sys.argv[2], "w"))
PY
  restart_entry_b() { b replace -f "$1" >/dev/null 2>&1 && b -n ztd-m3-b rollout restart deploy/ztd-edge >/dev/null 2>&1 \
    && b -n ztd-m3-b rollout status deploy/ztd-edge --timeout=240s >/dev/null 2>&1; }
  cut_ok=0; restart_entry_b "$EVID/.entry-b-config-cut.json" && cut_ok=1
  td=$(now); sleep 1
  sleep $((READ_REFRESH + 15))
  through_channel "$td"
  detect_rc=$?
  echo "trust-list-through-channel-detects: route cut $cut_ok: $tc_detail" >>"$EVID/calls.txt"
  restored=0; restart_entry_b "$EVID/.entry-b-config.json" && restored=1
  tr_=$(now)
  recovered=0; read_verified "$tr_" 150 && recovered=1
  rm -f "$EVID/.entry-b-config.json" "$EVID/.entry-b-config-cut.json"
  [ "$cut_ok" = 1 ] && [ "$detect_rc" -ne 0 ] && [ "$restored" = 1 ] && [ "$recovered" = 1 ]
  check $? "trust-list-through-channel-detects: with the tunnel route removed from zone B's entry the same check fails; restored, zone A's read is verified again" \
    "route removed $cut_ok, check failed $([ "$detect_rc" -ne 0 ] && echo yes || echo no), restored $restored, read verified again $recovered: $tc_detail"

  # --- entry-no-lane-out -------------------------------------------------------------------------------------
  # A pod like zone A's entry (its account ztd-edge and its labels, so the entry's own lanes apply; never Ready,
  # so no Service routes to it) reads the stand-in by its address on zone B's node, where the host reaches it:
  # no answer, and its nonce is never in the stand-in's log. The control, the same pod through the tunnel port,
  # is answered and recorded; the host control reaches the address. Then every live policy of zone A named
  # ztd-edge* is read for an address.
  a -n ztd-data apply -f - >/dev/null 2>&1 <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ztd-entry-probe
  labels: {app.kubernetes.io/name: ztd-edge, ztd.facis.io/probe: lane, spiffe.io/spire-managed-identity: "true"}
  annotations: {sidecar.istio.io/nativeSidecar: "true"}
spec:
  restartPolicy: Never
  serviceAccountName: ztd-edge
  readinessGates: [{conditionType: ztd.facis.io/never-an-endpoint}]
  containers:
    - name: probe
      image: $CURL_IMAGE
      command: [sleep, "1200"]
      volumeMounts: [{name: ca, mountPath: /ca, readOnly: true}]
  volumes: [{name: ca, configMap: {name: ztd-probe-public-ca}}]
EOF
  entry_probe_up=0
  a -n ztd-data wait --for=condition=ContainersReady pod/ztd-entry-probe --timeout=180s >/dev/null 2>&1 && entry_probe_up=1
  # ep ARGS...: a request of the entry-like probe; prints connect=<CONNECT status> status=<status> exit=<curl's>
  ep() { local out rc=0; out=$(a -n ztd-data exec ztd-entry-probe -c probe -- curl -s -m 30 -o /dev/null --cacert /ca/ca.crt \
    -w 'connect=%{http_connect} status=%{http_code}' "$@" 2>/dev/null) || rc=$?; echo "${out:-connect=000 status=000} exit=$rc"; }
  tl=$(now); sleep 1
  nl=$(nonce) nc_=$(nonce) nh=$(nonce)
  by_address="probe not running" via_tunnel="probe not running"
  if [ "$entry_probe_up" = 1 ]; then
    by_address=$(ep --resolve "$pub_name:$pub_port:$PUBLIC_ADDRESS" "https://$auth/.well-known/did.json?lane=$nl")
    via_tunnel=$(ep --proxy http://ztd-connector-gateway:8081 "https://$auth/.well-known/did.json?lane=$nc_")
  fi
  host_rc=0
  host_out=$(outside_curl -s -m 20 -o /dev/null -w 'status=%{http_code}' --cacert /ca.crt --resolve "$pub_name:$pub_port:$PUBLIC_ADDRESS" \
    "https://$auth/.well-known/did.json?lane=$nh" 2>/dev/null) || host_rc=$?
  sleep 12   # the stand-in's access log is flushed on an interval
  lane_reads=$(standin_records "$tl")
  seen() { grep -q "lane=$1" <<<"$lane_reads" && echo yes || echo no; }
  lane_policies=$(a -n ztd-data get networkpolicy,ciliumnetworkpolicy -o json 2>/dev/null | jq -c '[.items[] | select(.metadata.name | startswith("ztd-edge"))]')
  lane_addressed=$(jq -r '[.[] | select(tostring | test("toCIDR|ipBlock|fromCIDR|toEntities|toFQDNs|toServices")) | .metadata.name] | join(" ")' <<<"$lane_policies")
  lane_detail="by address: $by_address, its nonce in the stand-in's log $(seen "$nl"); through the tunnel port: $via_tunnel, logged $(seen "$nc_"); the host by address: ${host_out:-status=000} exit=$host_rc, logged $(seen "$nh"); live ztd-edge* policies $(jq -r '[.[].metadata.name] | join(" ")' <<<"$lane_policies"), naming an address '${lane_addressed}'"
  echo "entry-no-lane-out: $lane_detail" >>"$EVID/calls.txt"
  [ "$entry_probe_up" = 1 ] && [[ "$by_address" == *"status=000"* ]] && [ "$(seen "$nl")" = no ] \
    && [[ "$via_tunnel" == *"connect=200 status=200"* ]] && [ "$(seen "$nc_")" = yes ] \
    && [ "$host_out" = status=200 ] && [ "$(seen "$nh")" = yes ] \
    && [ "$(jq length <<<"$lane_policies")" -ge 1 ] && [ -z "$lane_addressed" ]
  check $? "entry-no-lane-out: a pod with zone A's entry's account and labels gets no answer from the stand-in by its address (its nonce never reaches it) but is answered through the tunnel port; the host reaches the address; no live ztd-edge* policy of zone A names an address" \
    "$lane_detail"

  # --- public-entry-limits -----------------------------------------------------------------------------------
  # Through the tunnel (zone A's zone gateway presents the listed certificate at zone B's entry), another path
  # and a POST: the stand-in answers 404 to both and records them, as the zone's public entry does
  # (docs/environments/osc.md: GET and HEAD of the list, its VC and the DID document only).
  tlim=$(now); sleep 1
  nlp=$(nonce) nlw=$(nonce)
  lim_path="probe not running" lim_post="probe not running"
  if [ "$entry_probe_up" = 1 ]; then
    lim_path=$(ep --proxy http://ztd-connector-gateway:8081 "https://$auth/tspa-service/api/docs?limit=$nlp")
    lim_post=$(ep --proxy http://ztd-connector-gateway:8081 -X POST --data '{}' "https://$auth/tspa-service/tspa/v1/$FRAMEWORK/vc/trust-list?limit=$nlw")
  fi
  sleep 12
  lim_reads=$(standin_records "$tlim")
  lim_seen() { jq -c --arg n "limit=$1" 'select((.path // "") | contains($n))' <<<"$lim_reads" 2>/dev/null | tail -1; }
  lp=$(lim_seen "$nlp") lw=$(lim_seen "$nlw")
  echo "public-entry-limits: another path $lim_path, recorded ${lp:-none}; POST $lim_post, recorded ${lw:-none}" >>"$EVID/calls.txt"
  [[ "$lim_path" == *"connect=200 status=404"* ]] && [[ "$lim_post" == *"connect=200 status=404"* ]] \
    && jq -e '(.status | tostring) == "404" and .method == "GET"' <<<"${lp:-{\}}" >/dev/null 2>&1 \
    && jq -e '(.status | tostring) == "404" and .method == "POST"' <<<"${lw:-{\}}" >/dev/null 2>&1
  check $? "public-entry-limits: through the tunnel with the listed certificate, the stand-in refuses another path and a POST (404) and records both" \
    "another path $lim_path, record ${lp:-none}; POST $lim_post, record ${lw:-none}"

  # --- trust-list-refusals -------------------------------------------------------------------------------------
  # 1. Another authority at zone A's tunnel port, from the entry-like pod: no route (404) at the zone gateway.
  # 2. Another authority at zone B's entry, directly, with zone A's listed certificate: a pod with zone A's zone
  #    gateway's account and labels (never Ready), its client certificate and the CA of zone B's entry, speaks
  #    TLS to zone B's entry through zone A's attested egress and sends a CONNECT: the allow list admits the
  #    peer, the route refuses the authority (404); the control, the public entry's authority, is answered.
  # 3. An http:// list location and 4. a stand-in capped at TLS 1.2: a reader of the run's connector image in
  #    ztd-train (the public name a host alias of the stand-in's Service), its first read refused, its records
  #    giving the cause; the TLS 1.2 stand-in answers a TLS 1.2 client (the control) and refuses TLS 1.3.
  tref=$(now); sleep 1
  other_tunnel="probe not running"
  [ "$entry_probe_up" = 1 ] && other_tunnel=$(ep --proxy http://ztd-connector-gateway:8081 "https://other.kind.invalid:$pub_port/.well-known/did.json")
  egress_a=$(a -n ztd-data get service ztd-atls-gateway-egress -o jsonpath='{.spec.clusterIP}' 2>/dev/null)
  a -n ztd-data apply -f - >/dev/null 2>&1 <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ztd-gwid-probe
  labels: {app.kubernetes.io/name: ztd-connector-gateway, ztd.facis.io/probe: authority, spiffe.io/spire-managed-identity: "true"}
  annotations: {sidecar.istio.io/nativeSidecar: "true"}
spec:
  restartPolicy: Never
  serviceAccountName: ztd-connector-gateway
  readinessGates: [{conditionType: ztd.facis.io/never-an-endpoint}]
  containers:
    - name: probe
      image: $CURL_IMAGE
      command: [sleep, "900"]
      volumeMounts:
        - {name: tls, mountPath: /tls, readOnly: true}
        - {name: peer, mountPath: /peer, readOnly: true}
        - {name: ca, mountPath: /ca, readOnly: true}
  volumes:
    - {name: tls, secret: {secretName: ztd-connector-gateway-client-tls}}
    - {name: peer, configMap: {name: ztd-connector-gateway, items: [{key: peer-ca.crt, path: ca.crt}]}}
    - {name: ca, configMap: {name: ztd-probe-public-ca}}
EOF
  gp() { local out rc=0; out=$(a -n ztd-data exec ztd-gwid-probe -c probe -- curl -s -m 40 -o /dev/null --cacert /ca/ca.crt \
    --proxy "https://$TUNNEL_END_NAME:8080" --resolve "$TUNNEL_END_NAME:8080:$egress_a" --proxy-cacert /peer/ca.crt \
    --proxy-cert /tls/tls.crt --proxy-key /tls/tls.key -w 'connect=%{http_connect} status=%{http_code}' "$1" 2>/dev/null) || rc=$?
    echo "${out:-connect=000 status=000} exit=$rc"; }
  other_entry="probe not running" entry_control="probe not running"
  if a -n ztd-data wait --for=condition=ContainersReady pod/ztd-gwid-probe --timeout=180s >/dev/null 2>&1; then
    other_entry=$(gp "https://other.kind.invalid:$pub_port/.well-known/did.json")
    entry_control=$(gp "https://$auth/.well-known/did.json")
  fi
  a -n ztd-data delete pod ztd-gwid-probe --ignore-not-found --wait=false >/dev/null 2>&1
  sleep 12
  other_rec_a=$(tunnel_records "$tref" | jq -c 'select(.authority == "other.kind.invalid:'"$pub_port"'")' | tail -1)
  other_rec_b=$(tunnel_ends "$tref" | jq -c 'select(.authority == "other.kind.invalid:'"$pub_port"'")' | tail -1)
  admitted=$(b -n ztd-m3-b logs deploy/ztd-edge -c admit-peers --since-time="$tref" 2>/dev/null | grep '^{' \
    | jq -c --arg id "$LISTED_A" 'select(.payload.state == "allowed" and ((.payload.detail // "") | contains("peer=" + $id)))' | tail -1)
  # reader_probe NAME SERVICE: a reader of the connector image, the public name an alias of SERVICE's address;
  # prints its records (one JSON object per line) after its first read.
  reader_probe() {
    local ip
    ip=$(b -n ztd-train get service "$2" -o jsonpath='{.spec.clusterIP}' 2>/dev/null)
    b -n ztd-train apply -f - >/dev/null 2>&1 <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, labels: {ztd.facis.io/probe: reader}}
spec:
  restartPolicy: Never
  hostAliases: [{ip: "$ip", hostnames: ["$pub_name"]}]
  securityContext: {runAsNonRoot: true, runAsUser: 65532, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: reader
      image: $connector_image
      args: [admit-peers, --zone=b, --addr=127.0.0.1:50051, "--tspa-url=$PUBLIC_ENTRY/tspa-service/tspa/v1", "--trust-framework=$FRAMEWORK",
             "--trust-list-issuer=$ISSUER", --trust-ca-file=/ca/ca.crt, --refresh=1m]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: ca, mountPath: /ca, readOnly: true}]
  volumes: [{name: ca, configMap: {name: ztd-probe-public-ca}}]
EOF
    b -n ztd-train wait --for=condition=Ready "pod/$1" --timeout=180s >/dev/null 2>&1
    for _ in $(seq 1 12); do
      b -n ztd-train logs "$1" 2>/dev/null | grep -q '"msg":"trust-list refresh"' && break
      sleep 5
    done
    b -n ztd-train logs "$1" 2>/dev/null | grep '^{' | jq -c 'select(.msg != null)' 2>/dev/null
    b -n ztd-train delete pod "$1" --ignore-not-found --wait=false >/dev/null 2>&1
  }
  http_recs=$(reader_probe ztd-reader-http-list tspa-http-list)
  tls12_recs=$(reader_probe ztd-reader-tls12 tspa-tls12)
  http_refused=$(jq -c 'select(.msg == "trust-list fetch" and .outcome == "refused" and ((.url // "") | startswith("http://")))' <<<"$http_recs" 2>/dev/null | head -1)
  http_failed=$(jq -c 'select(.msg == "trust-list refresh" and .outcome == "failed")' <<<"$http_recs" 2>/dev/null | head -1)
  # The refresh record names the document that failed; the fetch record the TLS refusal.
  tls12_failed=$(jq -c 'select(.msg == "trust-list refresh" and .outcome == "failed")' <<<"$tls12_recs" 2>/dev/null | head -1)
  tls12_fetch=$(jq -c 'select(.msg == "trust-list fetch" and .outcome == "failed" and ((.cause // "") | test("protocol version")))' <<<"$tls12_recs" 2>/dev/null | head -1)
  ip12=$(b -n ztd-train get service tspa-tls12 -o jsonpath='{.spec.clusterIP}' 2>/dev/null)
  b -n ztd-train apply -f - >/dev/null 2>&1 <<EOF
apiVersion: v1
kind: Pod
metadata: {name: ztd-tls12-control, labels: {ztd.facis.io/probe: reader}}
spec:
  restartPolicy: Never
  hostAliases: [{ip: "$ip12", hostnames: ["$pub_name"]}]
  containers:
    - name: probe
      image: $CURL_IMAGE
      command: [sleep, "600"]
      volumeMounts: [{name: ca, mountPath: /ca, readOnly: true}]
  volumes: [{name: ca, configMap: {name: ztd-probe-public-ca}}]
EOF
  tls12_control="not running" tls13_control="not running"
  if b -n ztd-train wait --for=condition=Ready pod/ztd-tls12-control --timeout=180s >/dev/null 2>&1; then
    tls12_control=$(b -n ztd-train exec ztd-tls12-control -- curl -s -m 20 -o /dev/null --cacert /ca/ca.crt --tlsv1.2 --tls-max 1.2 \
      -w 'status=%{http_code}' "https://$auth/.well-known/did.json" 2>/dev/null; echo " exit=$?")
    tls13_control=$(b -n ztd-train exec ztd-tls12-control -- curl -s -m 20 -o /dev/null --cacert /ca/ca.crt --tlsv1.3 \
      -w 'status=%{http_code}' "https://$auth/.well-known/did.json" 2>/dev/null; echo " exit=$?")
  fi
  b -n ztd-train delete pod ztd-tls12-control --ignore-not-found --wait=false >/dev/null 2>&1
  ref_detail="1 another authority at zone A's tunnel port: $other_tunnel, zone A's record ${other_rec_a:-none}; 2 another authority at zone B's entry, listed certificate: $other_entry, zone B's record ${other_rec_b:-none}, decision ${admitted:-none}, control (the public entry's authority) $entry_control; 3 http:// list location: fetch ${http_refused:-none}, read ${http_failed:-none}; 4 TLS 1.2 stand-in: read ${tls12_failed:-none}, fetch ${tls12_fetch:-none}, a TLS 1.2 client $tls12_control, a TLS 1.3 client $tls13_control"
  echo "trust-list-refusals: $ref_detail" >>"$EVID/calls.txt"
  [[ "$other_tunnel" == *"connect=404"* ]] && jq -e '(.status | tostring) == "404" and .flags == "NR"' <<<"${other_rec_a:-{\}}" >/dev/null 2>&1 \
    && [[ "$other_entry" == *"connect=404"* ]] && jq -e '(.status | tostring) == "404" and .flags == "NR"' <<<"${other_rec_b:-{\}}" >/dev/null 2>&1 \
    && [ -n "$admitted" ] && [[ "$entry_control" == *"connect=200 status=200"* ]] \
    && [ -n "$http_refused" ] && [ -n "$http_failed" ] \
    && [ -n "$tls12_failed" ] && [ -n "$tls12_fetch" ] && [[ "$tls12_control" == "status=200 exit=0" ]] && [[ "$tls13_control" != *"status=200"* ]]
  check $? "trust-list-refusals: another authority is refused at zone A's tunnel port and at zone B's entry (whose allow list admits the listed peer), a reader refuses an http:// list location and a stand-in capped at TLS 1.2 (which answers a TLS 1.2 client), each with its cause recorded" \
    "$ref_detail"

  # --- tunnel-port-network-layer and tunnel-port-mesh-layer ---------------------------------------------------
  # The tunnel port admits zone A's entry alone, at each layer by itself. Two meshed probe pods beside the zone
  # gateway (never Ready) each differ from the entry in one thing, and each sends a CONNECT for an authority of
  # its own through the tunnel port: what reaches the tunnel's listener is answered there (404, no route for
  # that authority) and recorded with the authority; what a layer refuses gets no answer and leaves no record.
  #   network: the entry's account ztd-edge, not its labels. The mesh rule admits that identity and
  #     allow-intra-plane admits every pod of the namespace to every port, so the one rule that refuses it is the
  #     CNI's deny of the port to the pods lacking the entry's label (ztd-connector-gateway-tunnel-others).
  #     Two probes, since the deny selects by NotIn: one carries another value of the entry's name label, one
  #     carries no name label at all (a pod without the key must count as not carrying the value).
  #   mesh: the entry's labels, the account default. The network rules admit those labels (the deny spares
  #     them), so the zone gateway's sidecar refuses the identity, and records the denial.
  # Each check has its own control: the pod like the entry (its account and its labels), the same request with
  # an authority of its own, answered 404 by the tunnel's listener and recorded there. The probe's own sidecar
  # ends curl's connection, so curl reads the same refusal whichever layer refused: the layer is told by what
  # the probe differs in, by the listener's record and by the sidecar's denial, not by curl.
  # Each probe pod also has a positive of its own, so that no answer at the tunnel port is a refusal of that
  # port and not a pod the network or the mesh does not know yet: before and after its CONNECT, the same pod
  # sends a GET to the gateway's application port 8080, which allow-intra-plane admits at the network layer
  # and the gateway's sidecar refuses 403 (neither probe account is a caller of the gateway), recording the
  # pod's identity and address. That record shows the pod's packets and its identity arriving at the gateway
  # in the same window. The first positive is repeated until it is answered; the CONNECT comes only after it,
  # and the second positive after the CONNECT. The mesh's denial log has no port: an HTTP denial carries the
  # request's authority (the application port) in `detail`, a refused connection of the opaque tunnel port
  # its cause in `termination` and no such authority, and the two are told apart by the authority.
  # gateway_log CONTAINER SINCE: a container's lines of the zone gateway's own pods (the probes that carry its
  # labels left out).
  gateway_log() { a -n ztd-data logs -l 'app.kubernetes.io/name=ztd-connector-gateway,!ztd.facis.io/probe' -c "$1" --since-time="$2" --tail=-1 2>/dev/null | grep '^{' || true; }
  # tunnel_probe NAME ACCOUNT LABEL: a probe pod with LABEL (key: value) beside the probe's own labels; sets
  # tp_up (1 when its containers run) and tp_meshed (their names).
  tunnel_probe() {
    a -n ztd-data apply -f - >/dev/null 2>&1 <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $1
  labels: {$3, ztd.facis.io/probe: tunnel-port, spiffe.io/spire-managed-identity: "true"}
  annotations: {sidecar.istio.io/nativeSidecar: "true"}
spec:
  restartPolicy: Never
  serviceAccountName: $2
  readinessGates: [{conditionType: ztd.facis.io/never-an-endpoint}]
  containers:
    - name: probe
      image: $CURL_IMAGE
      command: [sleep, "600"]
EOF
    tp_up=0 tp_meshed="" tp_ip=""
    if a -n ztd-data wait --for=condition=ContainersReady "pod/$1" --timeout=180s >/dev/null 2>&1; then
      tp_up=1
      tp_meshed=$(a -n ztd-data get pod "$1" -o json | jq -r '[(.spec.initContainers // [])[], .spec.containers[] | .name] | join(",")')
      tp_ip=$(a -n ztd-data get pod "$1" -o jsonpath='{.status.podIP}' 2>/dev/null)
    fi
  }
  # tunnel_connect POD AUTHORITY: a CONNECT of POD for AUTHORITY at the tunnel port; prints
  # connect=<the CONNECT's status> time=<seconds>s exit=<curl's>.
  tunnel_connect() { local out rc=0; out=$(a -n ztd-data exec "$1" -c probe -- curl -sk -m 30 -o /dev/null \
    -w 'connect=%{http_connect} time=%{time_total}s' --proxy http://ztd-connector-gateway:8081 "https://$2/" 2>/dev/null) || rc=$?; echo "${out:-connect=000} exit=$rc"; }
  # closed OUT: a CONNECT that got no answer because its connection was ended or never made, by curl's own
  # exit code (7 could not connect, 52 nothing received, 56 the connection ended while reading). Any other
  # code is not a refusal: a failed exec, or curl's own time limit (28), which no refusal here takes.
  closed() { [[ "$1" == "connect=000 "* ]] && [[ "$1" =~ \ exit=(7|52|56)$ ]]; }
  # app_get POD: a GET of POD at the gateway's application port; prints status=<code> exit=<curl's>.
  app_get() { local out rc=0; out=$(a -n ztd-data exec "$1" -c probe -- curl -s -m 20 -o /dev/null \
    -w 'status=%{http_code}' "http://ztd-connector-gateway:8080/echo?msg=tunnel-port-positive" 2>/dev/null) || rc=$?; echo "${out:-status=000} exit=$rc"; }
  # app_denial ACCOUNT ADDRESS SINCE: the last denial of a request to the application port, of that account's
  # identity from that address, that the zone gateway's sidecar recorded.
  # shellcheck disable=SC2317,SC2329 # invoked through settle
  app_denial() { gateway_log istio-proxy "$3" | jq -c --arg s "/ns/ztd-data/sa/$1" --arg ip "$2" \
    'select(((.source // "") | endswith($s)) and .address == $ip and ((.authority // "") | endswith(":8080"))
       and ((.detail // "") | test("rbac_access_denied")))' 2>/dev/null | tail -1; }
  # positive POD ACCOUNT ADDRESS TRIES: POD reaches the gateway's application port: answered 403 there, and the
  # zone gateway's sidecar records the denial of that identity from that address since this call began. The
  # GET is repeated up to TRIES times, 3 s apart, until it is answered 403. Sets pos_out and pos_rec; returns
  # 0 when both hold.
  positive() {
    local since i
    since=$(now); sleep 1
    pos_out="" pos_rec=""
    for i in $(seq 1 "$4"); do
      pos_out=$(app_get "$1")
      [ "$pos_out" = "status=403 exit=0" ] && break
      [ "$i" -lt "$4" ] && sleep 3
    done
    [ "$pos_out" = "status=403 exit=0" ] || return 1
    pos_rec=$(settle app_denial "$2" "$3" "$since")
    [ -n "$pos_rec" ]
  }
  # tunnel_record AUTHORITY SINCE: the tunnel listener's record of a CONNECT for AUTHORITY.
  tunnel_record() { gateway_log envoy "$2" | jq -c --arg au "$1" 'select(.role == "tunnel:zone-b" and .authority == $au)' 2>/dev/null | tail -1; }
  # reached OUT RECORD: answered 404 by the tunnel's listener and recorded there.
  reached() { [[ "$1" == "connect=404 "* ]] && jq -e '(.status | tostring) == "404"' <<<"${2:-{\}}" >/dev/null 2>&1; }
  # refused_connection ACCOUNT ADDRESS SINCE: every denial of that account's identity from that address that
  # the zone gateway's sidecar recorded, but those of requests to the application port (the positives, told by
  # their authority). A refused connection of the opaque tunnel port has its cause in `termination`; a denial
  # with its cause in `detail` and another authority, or none, is counted too, so nothing the sidecar refused
  # of the probe's CONNECT is left out.
  refused_connection() { gateway_log istio-proxy "$3" | jq -c --arg s "/ns/ztd-data/sa/$1" --arg ip "$2" \
    'select(((.source // "") | endswith($s)) and .address == $ip
       and (((.detail // "") + " " + (.termination // "")) | test("rbac_access_denied"))
       and (((.authority // "") | endswith(":8080")) | not))' 2>/dev/null || true; }
  # one_layer NAME ACCOUNT LABEL: runs the probe pod, its positive before, the control, the probe's CONNECT and
  # its positive after; sets ol_since, ol_probe, ol_probe_rec, ol_control, ol_control_rec, ol_meshed, ol_up,
  # ol_ip (the probe's address), ol_before and ol_after (1 when that positive held) and ol_positives (their
  # detail).
  one_layer() {
    local n c
    n="probe-$(nonce).kind.invalid:$pub_port" c="control-$(nonce).kind.invalid:$pub_port"
    tunnel_probe "$1" "$2" "$3"
    ol_up=$tp_up ol_meshed=$tp_meshed ol_ip=$tp_ip ol_probe="probe not running" ol_control="probe not running"
    ol_before=0 ol_after=0 ol_positives="not made"
    ol_since=$(now); sleep 1
    if [ "$ol_up" = 1 ] && [ -n "$ol_ip" ]; then
      # Until the gateway answers this pod: its address and identity are known there before the CONNECT.
      positive "$1" "$2" "$ol_ip" 10 && ol_before=1
      ol_positives="before the CONNECT: ${pos_out:-none}, the zone gateway's sidecar's record ${pos_rec:-none}"
    fi
    [ "$entry_probe_up" = 1 ] && ol_control=$(tunnel_connect ztd-entry-probe "$c")
    [ "$ol_up" = 1 ] && ol_probe=$(tunnel_connect "$1" "$n")
    if [ "$ol_up" = 1 ] && [ -n "$ol_ip" ]; then
      # Once: the pod still reaches the gateway after its CONNECT got no answer.
      positive "$1" "$2" "$ol_ip" 1 && ol_after=1
      ol_positives+="; after it: ${pos_out:-none}, the zone gateway's sidecar's record ${pos_rec:-none}"
    fi
    sleep 12   # the zone gateway's access log is flushed on an interval
    ol_control_rec=$(tunnel_record "$c" "$ol_since") ol_probe_rec=$(tunnel_record "$n" "$ol_since")
  }

  # The live objects of the two rules the network layer rests on, as zone A holds them, and the Cilium that
  # applies them: the version the kind zones are set up with, not the zones' version.
  deny_policy=$(a -n ztd-data get ciliumnetworkpolicy ztd-connector-gateway-tunnel-others -o json 2>/dev/null \
    | jq -c '{kind, name: .metadata.name, namespace: .metadata.namespace, spec}' 2>/dev/null)
  intra_plane=$(a -n ztd-data get networkpolicy allow-intra-plane -o json 2>/dev/null \
    | jq -c '{kind, name: .metadata.name, namespace: .metadata.namespace, spec}' 2>/dev/null)
  cilium_running=$(a -n kube-system get daemonset cilium -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null \
    | sed -E 's/@.*$//; s/^.*://')
  cilium_line="zone A runs Cilium ${cilium_running:-unknown} (the cilium DaemonSet's image tag), the version the kind zones are set up with (scripts/verify-atls-gateway/verify.sh): this run measures that version, not the zones' (cni.cilium.version of their zone files)"
  echo "tunnel-port-network-layer: $cilium_line" >>"$EVID/calls.txt"
  # network_probe NAME LABEL WHAT: one probe with the entry's account and LABEL; sets np_ok (1 when the probe
  # reached the application port before and after, was refused at the tunnel port before the mesh layer, and
  # its control was answered) and appends to net_detail.
  network_probe() {
    local denials
    one_layer "$1" ztd-edge "$2"
    # The mesh layer saw nothing of its CONNECT: no connection of the entry's identity from the probe's address
    # refused at the zone gateway's sidecar.
    denials=$(refused_connection ztd-edge "$ol_ip" "$ol_since" | grep -c . || true)
    a -n ztd-data delete pod "$1" --ignore-not-found --wait=true --timeout=120s >/dev/null 2>&1
    net_detail+="; probe with $3 (account ztd-edge, containers ${ol_meshed:-none}): $ol_probe, tunnel record ${ol_probe_rec:-none}, connections of sa/ztd-edge from the probe refused at the zone gateway's sidecar $denials, the same pod at the application port 8080 $ol_positives, its control (the pod like the entry): $ol_control, tunnel record ${ol_control_rec:-none}"
    np_ok=0
    [ "$ol_up" = 1 ] && [[ "$ol_meshed" == *istio-proxy* ]] && reached "$ol_control" "$ol_control_rec" \
      && [ "$ol_before" = 1 ] && [ "$ol_after" = 1 ] \
      && closed "$ol_probe" && [ -z "$ol_probe_rec" ] && [ "$denials" = 0 ] && np_ok=1
  }
  net_detail="$cilium_line; live deny ${deny_policy:-none}; live allow-intra-plane of ztd-data ${intra_plane:-none}"
  network_probe ztd-tunnel-account-probe "app.kubernetes.io/name: ztd-tunnel-probe" "another value of the entry's name label"
  other_value_ok=$np_ok
  network_probe ztd-tunnel-unnamed-probe "app.kubernetes.io/component: ztd-tunnel-probe" "no name label"
  no_key_ok=$np_ok
  echo "tunnel-port-network-layer: $net_detail" >>"$EVID/calls.txt"
  jq -e '.spec.ingressDeny | length >= 1' <<<"${deny_policy:-{\}}" >/dev/null 2>&1 && jq -e '.spec.ingress | length >= 1' <<<"${intra_plane:-{\}}" >/dev/null 2>&1 \
    && [ -n "$cilium_running" ] && [ "$other_value_ok" = 1 ] && [ "$no_key_ok" = 1 ]
  check $? "tunnel-port-network-layer: beside allow-intra-plane, a meshed pod with zone A's entry's account but not its labels (another value of its name label; no name label at all) gets no answer at the zone gateway's tunnel port (its connection closed), leaves no record at its listener and no refused connection at its sidecar (the mesh rule admits the account: the CNI's deny refused the pod), while the same pod reaches the gateway's application port before and after (403 from the gateway's sidecar, recorded with the pod's identity and address); the pod like the entry is answered at the tunnel port" \
    "$net_detail"

  one_layer ztd-tunnel-label-probe default "app.kubernetes.io/name: ztd-edge"
  mesh_denial=$(refused_connection default "$ol_ip" "$ol_since" | tail -1)
  a -n ztd-data delete pod ztd-tunnel-label-probe --ignore-not-found --wait=true --timeout=120s >/dev/null 2>&1
  mesh_detail="probe (account default, label ztd-edge, containers ${ol_meshed:-none}): $ol_probe, tunnel record ${ol_probe_rec:-none}, its connection refused at the zone gateway's sidecar ${mesh_denial:-none}, the same pod at the application port 8080 $ol_positives; control (the pod like the entry): $ol_control, tunnel record ${ol_control_rec:-none}"
  echo "tunnel-port-mesh-layer: $mesh_detail" >>"$EVID/calls.txt"
  [ "$ol_up" = 1 ] && [[ "$ol_meshed" == *istio-proxy* ]] && reached "$ol_control" "$ol_control_rec" \
    && [ "$ol_before" = 1 ] && [ "$ol_after" = 1 ] \
    && closed "$ol_probe" && [ -z "$ol_probe_rec" ] && [ -n "$mesh_denial" ]
  check $? "tunnel-port-mesh-layer: a meshed pod with zone A's entry's labels but another account gets no answer at the zone gateway's tunnel port (its connection closed) and leaves no record at its listener, and the zone gateway's sidecar records its connection refused, from its address (the network admits the labels: the mesh rule refused the account), while the same pod reaches the gateway's application port before and after (403 from the gateway's sidecar, recorded with the pod's identity and address); the pod like the entry is answered at the tunnel port" \
    "$mesh_detail"

  # --- unlisted-connect-refused --------------------------------------------------------------------------------
  # The tunnel's end judges the client certificate before the tunnel exists. A pod with the account, labels,
  # client certificate and entry CA of zone A's ztd-unlisted-gateway (never Ready), whose certificate the trust
  # list does not name, speaks TLS to zone B's entry through zone A's attested egress, as that gateway does,
  # and sends a CONNECT for the public entry's authority: zone B's entry answers the CONNECT 403, its allow list
  # records the denied decision for that certificate, and the request inside never reaches the stand-in. The
  # control, the same pod shape for the listed ztd-connector-gateway, is answered through the tunnel.
  # egress_probe NAME GATEWAY: sets ep_up.
  egress_probe() {
    a -n ztd-data apply -f - >/dev/null 2>&1 <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $1
  labels: {app.kubernetes.io/name: $2, ztd.facis.io/probe: connect, spiffe.io/spire-managed-identity: "true"}
  annotations: {sidecar.istio.io/nativeSidecar: "true"}
spec:
  restartPolicy: Never
  serviceAccountName: $2
  readinessGates: [{conditionType: ztd.facis.io/never-an-endpoint}]
  containers:
    - name: probe
      image: $CURL_IMAGE
      command: [sleep, "600"]
      volumeMounts:
        - {name: tls, mountPath: /tls, readOnly: true}
        - {name: peer, mountPath: /peer, readOnly: true}
        - {name: ca, mountPath: /ca, readOnly: true}
  volumes:
    - {name: tls, secret: {secretName: $2-client-tls}}
    - {name: peer, configMap: {name: $2, items: [{key: peer-ca.crt, path: ca.crt}]}}
    - {name: ca, configMap: {name: ztd-probe-public-ca}}
EOF
    ep_up=0
    a -n ztd-data wait --for=condition=ContainersReady "pod/$1" --timeout=180s >/dev/null 2>&1 && ep_up=1
  }
  # entry_connect POD URL: a request of POD for URL through a CONNECT at zone B's entry; prints
  # connect=<the CONNECT's status> status=<the request's> exit=<curl's>.
  entry_connect() { local out rc=0; out=$(a -n ztd-data exec "$1" -c probe -- curl -s -m 40 -o /dev/null --cacert /ca/ca.crt \
    --proxy "https://$TUNNEL_END_NAME:8080" --resolve "$TUNNEL_END_NAME:8080:$egress_a" --proxy-cacert /peer/ca.crt \
    --proxy-cert /tls/tls.crt --proxy-key /tls/tls.key -w 'connect=%{http_connect} status=%{http_code}' "$2" 2>/dev/null) || rc=$?
    echo "${out:-connect=000 status=000} exit=$rc"; }
  egress_a=$(a -n ztd-data get service ztd-atls-gateway-egress -o jsonpath='{.spec.clusterIP}' 2>/dev/null)
  tun=$(now); sleep 1
  nun=$(nonce) nli=$(nonce)
  unlisted_out="probe not running" listed_out="probe not running"
  egress_probe ztd-unlisted-probe ztd-unlisted-gateway
  [ "$ep_up" = 1 ] && unlisted_out=$(entry_connect ztd-unlisted-probe "https://$auth/.well-known/did.json?connect=$nun")
  a -n ztd-data delete pod ztd-unlisted-probe --ignore-not-found --wait=true --timeout=120s >/dev/null 2>&1
  egress_probe ztd-listed-probe ztd-connector-gateway
  [ "$ep_up" = 1 ] && listed_out=$(entry_connect ztd-listed-probe "https://$auth/.well-known/did.json?connect=$nli")
  a -n ztd-data delete pod ztd-listed-probe --ignore-not-found --wait=true --timeout=120s >/dev/null 2>&1
  sleep 12   # the entry's and the stand-in's access logs are flushed on an interval
  un_denied=$(b -n ztd-m3-b logs deploy/ztd-edge -c admit-peers --since-time="$tun" 2>/dev/null | grep '^{' \
    | jq -c --arg id "$UNLISTED" 'select(.payload.state == "denied" and .payload.reason_code == "CHAN-ZONE-UNKNOWN" and ((.payload.detail // "") | contains("peer=" + $id)))' 2>/dev/null | tail -1)
  un_rec=$(tunnel_ends "$tun" | jq -c --arg au "$auth" 'select(.authority == $au and (.status | tostring) == "403")' 2>/dev/null | tail -1)
  un_reads=$(standin_records "$tun")
  un_seen=$(grep -q "connect=$nun" <<<"$un_reads" && echo yes || echo no) li_seen=$(grep -q "connect=$nli" <<<"$un_reads" && echo yes || echo no)
  un_detail="unlisted certificate ($UNLISTED): $unlisted_out, decision ${un_denied:-none}, zone B's entry record ${un_rec:-none}, its request in the stand-in's log $un_seen; control, listed certificate: $listed_out, its request in the stand-in's log $li_seen"
  echo "unlisted-connect-refused: $un_detail" >>"$EVID/calls.txt"
  [[ "$unlisted_out" == "connect=403 "* ]] && [ -n "$un_denied" ] && [ -n "$un_rec" ] && [ "$un_seen" = no ] \
    && [[ "$listed_out" == "connect=200 status=200 "* ]] && [ "$li_seen" = yes ]
  check $? "unlisted-connect-refused: a CONNECT for the public entry's authority at zone B's entry with a client certificate the trust list does not name ($UNLISTED) is refused 403 CHAN-ZONE-UNKNOWN before any tunnel exists (the decision, the entry's record, nothing at the stand-in); with the listed certificate it is answered" \
    "$un_detail"
  a -n ztd-data delete pod ztd-entry-probe --ignore-not-found --wait=false >/dev/null 2>&1

  # --- read-fails-channel-down ---------------------------------------------------------------------------------
  # Zone B's attested ingress scaled to zero: no channel reaches zone B. Once zone A's held list lapses (a
  # failed read with nothing held), the reader's records give the cause, zone A's entry answers 503
  # CHAN-TRUST-UNREACHABLE, and the stand-in receives no read but zone B's entry pod's own (no tunnel end at
  # zone B's entry): no other path. Restored, the read is verified again, and both directions answer.
  replicas=$(b -n ztd-m3-b get deploy/ztd-atls-gateway-ingress -o jsonpath='{.spec.replicas}' 2>/dev/null)
  down=0
  if b -n ztd-m3-b scale deploy/ztd-atls-gateway-ingress --replicas=0 >/dev/null 2>&1; then
    for _ in $(seq 1 24); do
      left_pods=$(b -n ztd-m3-b get pods -l 'app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=ingress,!ztd.facis.io/probe' -o name 2>/dev/null) \
        && [ -z "$left_pods" ] && { down=1; break; }
      sleep 5
    done
  fi
  # The window starts once the ingress pods are gone and the access logs of reads before have been flushed.
  sleep 12; tdn=$(now); sleep 1
  lapsed=""
  for _ in $(seq 1 $(((READ_REFRESH * 3 + 120) / 5))); do
    lapsed=$(reader_records "$tdn" | jq -c 'select(.msg == "trust-list refresh" and .outcome == "failed" and .held_until == "none")' | tail -1)
    [ -n "$lapsed" ] && break
    sleep 5
  done
  down_fetch=$(reader_records "$tdn" | jq -c 'select(.msg == "trust-list fetch" and .outcome == "failed")' | tail -1)
  nd=$(nonce)
  call ztd-connector-gateway "/echo?msg=channel-down-$nd"
  down_status=$status down_reason=$reason
  down_ends=$(tunnel_ends "$tdn" | grep -c . || true)
  down_peers=$(standin_records "$tdn" | jq -r '.peer' 2>/dev/null | sort -u | paste -sd' ' -)
  down_ips=$(entry_b_ips)
  b -n ztd-m3-b scale deploy/ztd-atls-gateway-ingress --replicas="${replicas:-1}" >/dev/null 2>&1
  b -n ztd-m3-b rollout status deploy/ztd-atls-gateway-ingress --timeout=240s >/dev/null 2>&1
  tup=$(now)
  back=0; read_verified "$tup" 180 && back=1
  nb=$(nonce)
  call ztd-connector-gateway "/echo?msg=channel-back-$nb"
  back_status=$status
  ab_back=$(a -n ztd-data exec deploy/ztd-caller -c caller -- curl -s -m 60 -o /dev/null -w '%{http_code}' \
    "http://ztd-connector-gateway:8080/echo?msg=channel-back-$nb" 2>/dev/null || true)
  down_detail="ingress scaled to 0: $down; lapsed ${lapsed:-none}; fetch ${down_fetch:-none}; B -> A ${down_status:-000} ${down_reason:-}; tunnel ends at zone B's entry $down_ends; stand-in readers '${down_peers:-none}' (zone B's entry pod '${down_ips:-none}', the TSPA's '$(tspa_ips)'); restored to ${replicas:-1}: read verified again $back, B -> A $back_status, A -> B ${ab_back:-000}"
  echo "read-fails-channel-down: $down_detail" >>"$EVID/calls.txt"
  [ "$down" = 1 ] && [ -n "$lapsed" ] && [ -n "$(jq -r '.cause // empty' <<<"${lapsed:-{\}}" 2>/dev/null)" ] \
    && [ "$down_status" = 503 ] && [ "$down_reason" = CHAN-TRUST-UNREACHABLE ] && [ "$down_ends" = 0 ] \
    && readers_ok "$down_peers" "$down_ips" \
    && [ "$back" = 1 ] && [ "$back_status" = 200 ] && [ "$ab_back" = 200 ]
  check $? "read-fails-channel-down: with zone B's attested ingress down, zone A's held list lapses, the reader records the failure and its cause, zone A's entry answers 503 CHAN-TRUST-UNREACHABLE and no read reaches the stand-in by another path (its readers zone B's entry and the TSPA); restored, the read recovers and both directions answer" \
    "$down_detail"
fi

# --- channel-recovers ---------------------------------------------------------------------------------------
old=$("$cz" -n "$cns" get pods -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress,!ztd.facis.io/probe" -o jsonpath='{.items[*].metadata.name}')
"$cz" -n "$cns" delete pod -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress,!ztd.facis.io/probe" --wait=true >/dev/null 2>&1
"$cz" -n "$cns" rollout status deploy/ztd-atls-gateway-egress --timeout=240s >/dev/null 2>&1
t3=$(now)
for _ in $(seq 1 60); do
  attested "$cz" "$cns" egress "$t3" | jq -e 'select(.decision == "started")' >/dev/null 2>&1 && break
  "$cz" -n "$cns" logs -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress,!ztd.facis.io/probe" -c atls-gateway --tail=-1 2>/dev/null \
    | jq -e 'select(.decision == "started")' >/dev/null 2>&1 && break
  sleep 2
done
new=$("$cz" -n "$cns" get pods -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress,!ztd.facis.io/probe" -o jsonpath='{.items[*].metadata.name}')
n3=$(nonce)
call ztd-connector-gateway "/echo?msg=after-cut-$n3"
[ "$status" = 200 ] && [[ "$body" == *"after-cut-$n3"* ]] && [ -n "$new" ] && [ "$new" != "$old" ]
first=$(jq -r '.binding // empty' <<<"$left" 2>/dev/null)
# shellcheck disable=SC2317,SC2329 # invoked through settle
established() { # BINDING ZONE NAMESPACE ROLE SINCE: the established decisions, of that binding when given
  local binding=$1; shift
  attested "$@" | jq -c --arg b "$binding" 'select(.decision == "established" and ($b == "" or .binding == $b))'
}
new_left=$(settle established "" "$cz" "$cns" egress "$t3")
new_binding=$(jq -r '.binding // empty' <<<"$new_left" 2>/dev/null)
new_right=""
[ -n "$new_binding" ] && new_right=$(settle established "$new_binding" "$ez" "$ens" ingress "$t3")
{ echo "$new_left"; echo "$new_right"; } >"$EVID/records-channel-recovers.jsonl"
[ "$status" = 200 ] && [[ "$body" == *"after-cut-$n3"* ]] && [ -n "$new" ] && [ "$new" != "$old" ] \
  && [ -n "$new_binding" ] && [ -n "$first" ] && [ "$new_binding" != "$first" ] && [ -n "$new_right" ] \
  && [ "$(jq -r .reason <<<"$new_left")" = mutual_attestation ] && [ "$(jq -r .reason <<<"$new_right")" = mutual_attestation ]
check $? "channel-recovers: with the attested egress pod replaced (its channels cut), the next request is answered 200 without a caller error, over a new channel recorded at both attested gateways" \
  "pods '$old' -> '$new', status ${status:-000}, body $body, first binding ${first:-none}, new egress ${new_left:-none}, new ingress ${new_right:-none}"

# --- role-isolation and a-b-again (b-a) ---------------------------------------------------------------------
if [ "$direction" = b-a ]; then
  # Both roles' pods of both zones under the shared account atls-gateway.
  accounts=""
  for z in a b; do
    zns=ztd-data; [ "$z" = b ] && zns=ztd-m3-b
    for role in ingress egress; do
      got=$("$z" -n "$zns" get pods -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=$role,!ztd.facis.io/probe" \
        -o jsonpath='{range .items[*]}{.spec.serviceAccountName}{"\n"}{end}' 2>/dev/null | sort -u | paste -sd, -)
      accounts+="zone ${z^^} $role: ${got:-none}; "
      [ "$got" = atls-gateway ] || accounts+="(want atls-gateway) "
    done
  done
  # Both roles share the mesh identity sa/atls-gateway, which the entry's mesh rule admits: between them the
  # separation is by pod label at the network layer only (the entry's NetworkPolicy admits the ingress
  # role's pods, the lane to the entry is the ingress role's). A meshed pod beside an entry with the shared
  # account and one role's labels (and a label of its own), never Ready, so no Service of the attested
  # gateway routes to it, given no probe lane, calls the entry by its ClusterIP (no name to resolve) and
  # presents a listed client certificate, which the entry asks for, so a missing certificate is never read
  # as a drop. Zone B's entry in ztd-m3-b, which denies by default, is the check: with the egress role's
  # labels the network drops the pod (no answer, no record at the entry), with the ingress role's labels and
  # that role's own lanes, the control, it is answered and recorded; the two differ in the label alone, which
  # no mesh rule reads. Zone A's entry in ztd-data is recorded as the limit, not counted: the umbrella's
  # allow-intra-plane opens that namespace to every pod of the plane, so no layer separates the roles there.
  # role_probe ZONE NAMESPACE ROLE SECRET: sets probe_out, probe_meshed, probe_rec.
  role_probe() {
    local z=$1 ns=$2 role=$3 secret=$4 n t ip host rc
    "$z" -n "$ns" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ztd-$role-role-probe
  labels: {app.kubernetes.io/name: atls-gateway, app.kubernetes.io/component: $role, app.kubernetes.io/part-of: facis-zero-trust-demonstrator, ztd.facis.io/probe: role, spiffe.io/spire-managed-identity: "true"}
  annotations: {sidecar.istio.io/nativeSidecar: "true"}
spec:
  restartPolicy: Never
  serviceAccountName: atls-gateway
  readinessGates: [{conditionType: ztd.facis.io/never-an-endpoint}]
  containers:
    - name: probe
      image: $CURL_IMAGE
      command: [sleep, "600"]
      volumeMounts: [{name: tls, mountPath: /tls, readOnly: true}]
  volumes: [{name: tls, secret: {secretName: $secret}}]
EOF
    t=$(now); sleep 1
    n=$(nonce) host="ztd-edge.$ns.svc.cluster.local"
    ip=$("$z" -n "$ns" get service ztd-edge -o jsonpath='{.spec.clusterIP}' 2>/dev/null)
    probe_out="not running" probe_meshed=""
    if "$z" -n "$ns" wait --for=condition=ContainersReady "pod/ztd-$role-role-probe" --timeout=180s >/dev/null 2>&1; then
      probe_meshed=$("$z" -n "$ns" get pod "ztd-$role-role-probe" -o json | jq -r '[(.spec.initContainers // [])[], .spec.containers[] | .name] | join(",")')
      rc=0
      probe_out=$("$z" -n "$ns" exec "ztd-$role-role-probe" -c probe -- curl -sk -m 20 --resolve "$host:8443:$ip" \
        --cert /tls/tls.crt --key /tls/tls.key -o /dev/null -w 'status=%{http_code} time=%{time_total}s' \
        "https://$host:8443/echo?msg=$role-role-$n" 2>/dev/null) || rc=$?
      probe_out="${probe_out:-status=none} curl-exit=$rc"
    fi
    sleep 12   # the entry's access log is flushed on an interval
    probe_rec=$(hop_record "$n" zone_entry_records "$z" "$ns" "$t" | tail -1)
    # Gone before the next read of the role's records: a pod with the role's labels and no gateway
    # container would fail every read of the role's logs by label.
    "$z" -n "$ns" delete pod "ztd-$role-role-probe" --ignore-not-found --wait=true --timeout=120s >/dev/null 2>&1
    echo "role-isolation: zone ${z^^} $role-role pod in $ns (containers ${probe_meshed:-none}, no probe lane, $secret) -> $host:8443 by its ClusterIP: $probe_out, entry record: ${probe_rec:-none}" >>"$EVID/calls.txt"
  }
  # Zone B: the listed certificate of zone B's own zone gateway (beside the entry, in the list).
  role_probe b ztd-m3-b egress ztd-connector-gateway-client-tls
  b_egress_out=$probe_out b_egress_meshed=$probe_meshed b_egress_rec=$probe_rec
  role_probe b ztd-m3-b ingress ztd-connector-gateway-client-tls
  b_ingress_out=$probe_out b_ingress_meshed=$probe_meshed b_ingress_rec=$probe_rec
  # Zone A: the listed certificate entry-not-reachable copied beside zone A's entry.
  role_probe a ztd-data egress ztd-probe-client-tls
  a_egress_out=$probe_out a_egress_rec=$probe_rec
  role_probe a ztd-data ingress ztd-probe-client-tls
  a_ingress_out=$probe_out a_ingress_rec=$probe_rec
  limit="zone A's entry (ztd-data, the limit, not counted): egress-role probe $a_egress_out, entry record $([ -n "$a_egress_rec" ] && echo yes || echo none); ingress-role control $a_ingress_out, entry record $([ -n "$a_ingress_rec" ] && echo yes || echo none)"
  echo "role-isolation: $accounts" >>"$EVID/calls.txt"
  echo "role-isolation: $limit" >>"$EVID/calls.txt"
  [[ "$accounts" != *want* ]] && [[ "$b_egress_meshed" == *istio-proxy* ]] && [[ "$b_egress_out" == *"status=000"* ]] && [ -z "$b_egress_rec" ] \
    && [[ "$b_ingress_meshed" == *istio-proxy* ]] && [[ "$b_ingress_out" == *"status=200"* ]] && [ -n "$b_ingress_rec" ]
  check $? "role-isolation: both attested roles' pods run under the shared account atls-gateway in both zones; beside zone B's entry (ztd-m3-b, default deny), with no probe lane and a listed client certificate, a meshed pod with that account and the egress role's labels gets no answer and leaves no record (the network drops it; the entry's mesh rule admits the account), and the same pod with the ingress role's labels is answered and recorded; zone A's entry recorded as the limit" \
    "${accounts}zone B egress-role probe (containers ${b_egress_meshed:-none}) $b_egress_out, entry record ${b_egress_rec:-none}; zone B ingress-role control (containers ${b_ingress_meshed:-none}) $b_ingress_out, entry record ${b_ingress_rec:-none}; $limit"

  # A -> B once more, after everything B -> A did.
  n4=$(nonce)
  a -n ztd-data exec deploy/ztd-caller -c caller -- curl -s -m 60 -i "http://ztd-connector-gateway:8080/echo?msg=a-b-again-$n4" 2>/dev/null \
    | tr -d '\r' >"$EVID/answer" || true
  ab_status=$(sed -n '1s/^HTTP[^ ]* \([0-9]*\).*/\1/p' "$EVID/answer") ab_body=$(sed '1,/^$/d' "$EVID/answer" | head -c 300)
  echo "zone A ztd-connector-gateway /echo?msg=a-b-again-$n4: ${ab_status:-000} $ab_body" >>"$EVID/calls.txt"
  [ "$ab_status" = 200 ] && [[ "$ab_body" == *"a-b-again-$n4"* ]]
  check $? "a-b-again: after B -> A, zone A's caller -> ztd-connector-gateway -> channel -> zone B's ztd-edge -> Participant is still answered 200" \
    "status ${ab_status:-000}, body $ab_body"
fi

# --- records -------------------------------------------------------------------------------------------------
# The last request's records, waited for as the first request's were, before the run's records are read.
settle hop_record "$n3" envoy_records ztd-connector-gateway "$started" >/dev/null
settle hop_record "$n3" entry_records "$started" >/dev/null
for gw in "${gateways[@]}"; do envoy_records "$gw" "$started" >"$EVID/records-$gw.jsonl"; done
entry_records "$started" >"$EVID/records-ztd-edge.jsonl"
allow_events "$started" >"$EVID/decisions-allow-list.jsonl"
attested "$cz" "$cns" egress "$started" >"$EVID/decisions-$cz-egress.jsonl"
attested "$ez" "$ens" ingress "$started" >"$EVID/decisions-$ez-ingress.jsonl"
if [ "$direction" = b-a ]; then
  # The trust-list read: zone A's zone gateway's tunnel records, zone B's entry's tunnel ends, the stand-in's
  # access records, the attested gateways of that path (zone A's egress, zone B's ingress); the reader's
  # records are in decisions-allow-list.jsonl, beside the allow list's decisions.
  tunnel_records "$started" >"$EVID/records-tunnel-zone-a.jsonl"
  tunnel_ends "$started" >"$EVID/records-tunnel-end-zone-b.jsonl"
  standin_records "$started" >"$EVID/records-public-stand-in.jsonl"
  attested a ztd-data egress "$started" >"$EVID/decisions-a-egress.jsonl"
  attested b ztd-m3-b ingress "$started" >"$EVID/decisions-b-ingress.jsonl"
  standin_ips=$(entry_b_ips) tspa_pod_ips=$(tspa_ips)
fi
# --- other-role-unchanged-detects (b-a, last: after the run's records are read) -------------------------------
# The comparison of other-role-unchanged, run again on two changes it must report: first zone A's zone
# gateway pod replaced (its pooled connections to zone A's attested egress dropped, the A -> B role pods
# untouched, so the A -> B calls open new channels), then zone B's attested ingress pod replaced. The checks
# before it changed the roles on purpose (read-fails-channel-down replaced zone B's attested ingress pod), so
# the comparison starts from a baseline taken here, as kind.sh took the first: A -> B channels warmed up by ten
# calls, then the roles' pods, generations and the time; unchanged, the comparison must pass on it first.
if [ "$direction" = b-a ]; then
  for i in $(seq 1 10); do
    a -n ztd-data exec deploy/ztd-caller -c caller -- curl -s -m 60 -o /dev/null "http://ztd-connector-gateway:8080/echo?msg=rewarm-$i" >/dev/null 2>&1
  done
  sleep 2
  base_a=$(uids a ztd-data egress) base_b=$(uids b ztd-m3-b ingress)
  base_ga=$(generation a ztd-data deploy/ztd-atls-gateway-egress) base_gb=$(generation b ztd-m3-b deploy/ztd-atls-gateway-ingress)
  base_t=$(now); sleep 1
  other_role_state; rebase_rc=$? rebase_detail=$orc_detail
  echo "other-role-unchanged-detects: from the new baseline, unchanged: $rebase_detail" >>"$EVID/calls.txt"
  a -n ztd-data delete pod -l app.kubernetes.io/name=ztd-connector-gateway --wait=true >/dev/null 2>&1
  a -n ztd-data rollout status deploy/ztd-connector-gateway --timeout=240s >/dev/null 2>&1
  other_role_state; drop_rc=$? drop_detail=$orc_detail
  echo "other-role-unchanged-detects: A -> B connections dropped: $drop_detail" >>"$EVID/calls.txt"
  b -n ztd-m3-b delete pod -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=ingress,!ztd.facis.io/probe" --wait=true >/dev/null 2>&1
  b -n ztd-m3-b rollout status deploy/ztd-atls-gateway-ingress --timeout=240s >/dev/null 2>&1
  other_role_state; repl_rc=$? repl_detail=$orc_detail
  echo "other-role-unchanged-detects: zone B ingress pod replaced: $repl_detail" >>"$EVID/calls.txt"
  [ "$rebase_rc" -eq 0 ] && [ "$drop_rc" -ne 0 ] && [ "$repl_rc" -ne 0 ]
  check $? "other-role-unchanged-detects: from a baseline taken after the run's other checks, the comparison of other-role-unchanged passes unchanged, then reports the A -> B connections dropped (role pods unchanged) and zone B's attested ingress pod replaced" \
    "unchanged: $rebase_detail; dropped: $drop_detail; replaced: $repl_detail"
fi
rm -f "$EVID/answer" "$EVID/.orc-egress" "$EVID/.orc-reads"
redact "$EVID"/*.jsonl "$EVID/calls.txt" "$EVID/verdict.txt"
jq -n --arg started "$started" --arg ended "$(now)" --arg commit "$(git rev-parse HEAD)" --arg direction "$direction" \
  --argjson dirty "$([ -z "$(git status --porcelain)" ] && echo false || echo true)" \
  --arg k8s "$(a version -o json 2>/dev/null | jq -r .serverVersion.gitVersion)" --arg kind_node "$KIND_NODE_IMAGE" \
  --arg envoy "$ENVOY_IMAGE" --arg images "${IMAGES:-}" --argjson failures "$failures" \
  --arg cilium "$(a -n kube-system get daemonset cilium -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null | sed -E 's/@.*$//; s/^.*://')" \
  --arg cilium_note "zone A's running Cilium, the version the kind zones are set up with: not the zones' version" \
  '{proof: "verify-connector-channel", direction: $direction, started: $started, ended: $ended, commit: $commit, dirty: $dirty,
    kubernetes: $k8s, kind_node_image: $kind_node, envoy: $envoy,
    cilium: $cilium, cilium_note: $cilium_note,
    images: $images, failures: $failures}' >"$EVID/environment.json"
if [ "$failures" -eq 0 ]; then echo "verdict: all checks passed" | tee -a "$EVID/verdict.txt"
else echo "verdict: $failures check(s) failed" | tee -a "$EVID/verdict.txt"; fi
exit "$failures"
