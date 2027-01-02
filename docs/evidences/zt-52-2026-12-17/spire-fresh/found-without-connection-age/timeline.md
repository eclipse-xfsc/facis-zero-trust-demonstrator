# Fresh protected requests on an established session, SPIRE away: 2026-12-17T22:22:41Z
context kind-ztd-zt52, commit 4c750835, SVID_TTL 5m
== 1 ttl
PASS  1 SVID lifetime 5m: the Participant's SVID expires 22:27:56 UTC, the guard's 22:27:56 UTC
== 2 healthy
PASS  2 152 requests over 180 s, all served (an SVID rotated during it)
== 3 outage
SVIDs held before the outage: the Participant's proxy 22:30:18 to 22:30:18 UTC (oldest and newest it holds), the guard's until 22:30:14 UTC
SPIRE stopped at 22:26:40 UTC
PASS  3 SpireServerDown firing 20 s after SPIRE stopped
PASS  3 SpireAgentDown firing 15 s after SPIRE stopped
== 4 expiry
the guard's first MESH-SVID-EXPIRED: caller_svid_expired; the caller's certificate (as forwarded) expires 22:27:56 UTC, the guard's own 22:30:14 UTC
during the outage before the first expiry (22:27:56 UTC): 42 requests, 0 not served (the last served -1.6 s from it); from it: 93 requests, 0 served, 0 without an answer
PASS  4 every one of the 93 requests from the first SVID expiry on refused, none with the resource's data
PASS  4 first refusal 0.6 s after the first SVID expiry (fresh-222756-195, caller_svid_expired)
== 5 reconnect
the Participant's connections to the guard's sidecar before the reset: 203.0.113.54:47632 203.0.113.54:60174 203.0.113.54:60630 ; one request met the reset (refused)
established after the reset: 203.0.113.54:47632 203.0.113.54:60174 203.0.113.54:60630  (a port not listed before is a new connection)
PASS  5 after the reset, 5 requests refused, none with the resource's data
== 6 recovery
SPIRE restore started 22:31:30 UTC, ready 2026-12-17T22:32:02Z
FAIL  stopped early (exit 143)

The addresses of the cluster and the zone in this record are replaced by documentation addresses (RFC 5737,
`203.0.113.0/24`), the same address always by the same one; nothing else is changed.
