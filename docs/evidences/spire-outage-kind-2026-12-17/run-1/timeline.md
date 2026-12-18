# SPIRE outage under a protected request: 2026-12-17T12:07:23Z
context kind-ztd, commit 714b48ca, SVID_TTL 5m
== 1 ttl
PASS  1 SVID lifetime 5m (server.conf default_x509_svid_ttl: default_x509_svid_ttl": "5m"); the Participant's SVID expires 12:12:59 UTC, the caller's 12:12:59 UTC
== 2 before
PASS  2 2026-12-17T12:08:42Z: the Participant answers 200, outcome success, with the resource's data (spire-outage-120841-1)
== 3 outage
SVIDs held before the outage: the Participant's until 12:12:59 UTC, the caller's until 12:12:59 UTC
SPIRE stopped at 12:08:44 UTC: server scaled to 0, agents given a nodeSelector that matches no node
PASS  3 SpireServerDown for zone kind firing at 12:09:05 UTC, 21 s after SPIRE stopped, also in ALERTS{ztd_source="collector"}
PASS  3 SpireAgentDown for zone kind firing at 12:09:00 UTC, 16 s after SPIRE stopped, also in ALERTS{ztd_source="collector"}
== 4 refusal
PASS  4 first refusal at 12:13:49 UTC (305 s after SPIRE stopped, 50 s after the later SVID expiry): HTTP 503, outcome unavailable, reason TOKEN_RESOURCE_UNAVAILABLE, no resource data; 26 request(s) served during the outage before it
PASS  4 two more requests 10 s apart refused the same way
== 6 recovery
SPIRE restore started at 12:14:11 UTC, server and agents ready at 2026-12-17T12:14:45Z
PASS  6 served again at 12:15:18 UTC, 67 s after the restore started
PASS  6 SpireServerDown and SpireAgentDown resolved by 2026-12-17T12:15:18Z
