# Fresh protected requests on an established session, SPIRE away: 2026-12-17T23:14:54Z
context kind-ztd-zt52, commit 002ec6c0 with uncommitted changes, SVID_TTL 5m
== 1 ttl
PASS  1 SVID lifetime 5m: the Participant's SVID expires 23:20:09 UTC, the guard's 23:20:09 UTC
== 2 healthy
PASS  2 254 requests over 300 s, all served (an SVID rotated during it)
== 3 outage
SVIDs held before the outage: the Participant's proxy 23:24:54 to 23:24:54 UTC (oldest and newest it holds), the guard's until 23:25:05 UTC
SPIRE stopped at 23:20:53 UTC
PASS  3 SpireServerDown firing 17 s after SPIRE stopped
PASS  3 SpireAgentDown firing 22 s after SPIRE stopped
== 4 expiry (5 reconnect inside it)
5 at 2026-12-17T23:25:02Z, 8 s after the earlier SVID the proxies hold expired: the Participant's connections to the guard's sidecar 203.0.113.54:48134 ; one request met the reset (refused)
5 established after the reset: 203.0.113.54:48134 203.0.113.54:48136 (a port not listed before is a new connection)
PASS  5 after the reset, 5 requests refused, none with the resource's data
the guard's first MESH-SVID-EXPIRED: caller_svid_expired; the caller's certificate (as forwarded) expires 23:24:54 UTC, the guard's own 23:25:05 UTC
during the outage before the first expiry (23:24:54 UTC): 119 requests, 0 not served (the last served -0.3 s from it); from it: 29 requests, 0 served, 0 without an answer
PASS  4 every one of the 29 requests from the first SVID expiry on refused, none with the resource's data
PASS  4 first refusal 1.9 s after the first SVID expiry (fresh-232455-374, caller_svid_expired)
== 6 recovery
SPIRE restore started 23:26:06 UTC, ready 2026-12-17T23:26:38Z
PASS  6 served again 33 s after the restore started
PASS  6 SpireServerDown and SpireAgentDown resolved by 2026-12-17T23:26:39Z
PASS  every refused request has no record at the protected resource
NOTE  refusals after the expiry, by the guard's decision (none: the request did not reach the guard): denied MESH-SVID-EXPIRED caller_svid_expired: 22; none: 13
NOTE  the five requests after the reset, by the guard's decision: denied MESH-SVID-EXPIRED caller_svid_expired, denied MESH-SVID-EXPIRED caller_svid_expired, denied MESH-SVID-EXPIRED caller_svid_expired, denied MESH-SVID-EXPIRED caller_svid_expired, denied MESH-SVID-EXPIRED caller_svid_expired

The addresses of the cluster and the zone in this record are replaced by documentation addresses (RFC 5737,
`203.0.113.0/24`), the same address always by the same one; nothing else is changed.
