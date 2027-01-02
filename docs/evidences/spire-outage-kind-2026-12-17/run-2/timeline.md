# SPIRE outage under a protected request: 2026-12-17T12:18:00Z
context kind-ztd, commit 714b48ca with uncommitted changes, SVID_TTL 5m
== 1 ttl
PASS  1 SVID lifetime 5m (server.conf default_x509_svid_ttl: 5m); the Participant's SVID expires 12:23:38 UTC, the caller's 12:23:38 UTC
== 2 before
PASS  2 2026-12-17T12:19:29Z: the Participant answers 200, outcome success, with the resource's data (spire-outage-121926-1)
== 3 outage
SVIDs held before the outage: the Participant's until 12:23:38 UTC, the caller's until 12:23:38 UTC
SPIRE stopped at 12:19:36 UTC: server scaled to 0, agents given a nodeSelector that matches no node
PASS  3 SpireServerDown for zone kind firing at 12:19:55 UTC, 19 s after SPIRE stopped, also in ALERTS{ztd_source="collector"}
PASS  3 SpireAgentDown for zone kind firing at 12:19:55 UTC, 19 s after SPIRE stopped, also in ALERTS{ztd_source="collector"}
== 4 refusal
NOTE  4 no refusal until 12:26:38 UTC, 3 min after the later SVID expiry (12:23:38 UTC): 37 request(s) served during the outage, 16 of them after the expiry
== 5 new pod
the Participant's pod participant-probe deleted at 12:26:40 UTC, SPIRE still down
FAIL  5 the request is still served 180 s after the Participant's pod was replaced during the outage
== 6 recovery
SPIRE restore started at 12:29:42 UTC, server and agents ready at 2026-12-17T12:30:18Z
PASS  6 served again at 12:30:20 UTC, 38 s after the restore started
PASS  6 SpireServerDown and SpireAgentDown resolved by 2026-12-17T12:30:21Z
