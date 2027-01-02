# SPIRE outage under a protected request: 2026-12-17T12:31:25Z
context kind-ztd, commit 714b48ca with uncommitted changes, SVID_TTL 5m
== 1 ttl
PASS  1 SVID lifetime 5m (server.conf default_x509_svid_ttl: 5m); the Participant's SVID expires 12:36:56 UTC, the caller's 12:36:56 UTC
== 2 before
PASS  2 2026-12-17T12:32:39Z: the Participant answers 200, outcome success, with the resource's data (spire-outage-123238-1)
== 3 outage
SVIDs held before the outage: the Participant's until 12:36:56 UTC, the caller's until 12:36:56 UTC
SPIRE stopped at 12:32:41 UTC: server scaled to 0, agents given a nodeSelector that matches no node
PASS  3 SpireServerDown for zone kind firing at 12:33:01 UTC, 20 s after SPIRE stopped, also in ALERTS{ztd_source="collector"}
PASS  3 SpireAgentDown for zone kind firing at 12:33:01 UTC, 20 s after SPIRE stopped, also in ALERTS{ztd_source="collector"}
== 4 refusal
NOTE  4 no refusal until 12:39:56 UTC, 3 min after the later SVID expiry (12:36:56 UTC): 38 request(s) served during the outage, 16 of them after the expiry
== 5 new pod
the Participant's pod ztd-participant-54b46b9575-pvvtn deleted at 12:40:01 UTC, SPIRE still down
PASS  5 the request is refused at 12:40:02 UTC with the Participant's pod replaced during the outage: HTTP 503, reason , no resource data
== 6 recovery
SPIRE restore started at 12:40:03 UTC, server and agents ready at 2026-12-17T12:40:42Z
PASS  6 served again at 12:40:54 UTC, 51 s after the restore started
PASS  6 SpireServerDown and SpireAgentDown resolved by 2026-12-17T12:40:54Z
refused spire-outage-124001-40: the resource's record none
