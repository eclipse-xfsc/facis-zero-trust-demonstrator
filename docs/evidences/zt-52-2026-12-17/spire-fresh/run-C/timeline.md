# Fresh protected requests on an established session, SPIRE away: 2026-12-17T23:37:36Z
context kind-ztd-zt52, commit 263e1f53 with uncommitted changes, SVID_TTL 5m
== 1 ttl
PASS  1 SVID lifetime 5m: the Participant's SVID expires 23:42:51 UTC, the guard's 23:42:51 UTC
== 2 healthy
PASS  2 154 requests over 180 s, all served (an SVID rotated during it)
== 3 outage
GUARD_FIRST: the Participant's pod replaced before the outage (ztd-participant-666f944d6d-hqspc); the request served again: served
SVIDs held before the outage: the Participant's proxy 23:46:39 to 23:46:39 UTC (oldest and newest it holds), the guard's until 23:45:07 UTC
SPIRE stopped at 23:41:43 UTC
PASS  3 SpireServerDown firing 17 s after SPIRE stopped
PASS  3 SpireAgentDown firing 22 s after SPIRE stopped
== 4 expiry (5 reconnect inside it)
5 at 2026-12-17T23:45:16Z, 8 s after the earlier SVID the proxies hold expired: the Participant's connections to the guard's sidecar 203.0.113.55:47178 ; one request met the reset (refused)
5 established after the reset: 203.0.113.55:47178 (a port not listed before is a new connection)
PASS  5 after the reset, 5 requests refused, none with the resource's data
the guard's first MESH-SVID-EXPIRED: own_svid_expired; the caller's certificate (as forwarded) expires 23:46:39 UTC, the guard's own 23:45:07 UTC
during the outage before the first expiry (23:45:07 UTC): 101 requests, 0 not served (the last served -2.2 s from it); from it: 66 requests, 0 served, 0 without an answer
PASS  4 every one of the 66 requests from the first SVID expiry on refused, none with the resource's data
PASS  4 first refusal 0.0 s after the first SVID expiry (fresh-234506-257, own_svid_expired)
== 6 recovery
SPIRE restore started 23:47:41 UTC, ready 2026-12-17T23:48:14Z
PASS  6 served again 33 s after the restore started
PASS  6 SpireServerDown and SpireAgentDown resolved by 2026-12-17T23:48:14Z
PASS  every refused request has no record at the protected resource
NOTE  refusals after the expiry, by the guard's decision (none: the request did not reach the guard): denied MESH-SVID-EXPIRED own_svid_expired: 4; none: 68
NOTE  the five requests after the reset, by the guard's decision: none, none, none, none, none

The addresses of the cluster and the zone in this record are replaced by documentation addresses (RFC 5737,
`203.0.113.0/24`), the same address always by the same one; nothing else is changed.
