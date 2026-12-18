# The common path of ZT-73/74 on two kind zones: 2026-12-17T15:24:35Z, commit 8bb23e88b6cd031b10be9692fefa24f4a2dab071

== 0 the slice's images from the working tree, into the run's registry by digest
      8 images, listed in images.txt

== 1 room on the Docker host: what the B -> A path does not use, scaled to 0
      7 Deployments scaled to 0 (scaled-down.txt)

== 1 zone A: ztd-openbao with the token path's Kubernetes auth roles, and the guard
PASS  1a ztd-openbao is installed on zone A and its bootstrap log names both roles, both signing keys and the root token revoked
PASS  1b the guard is installed on zone A in ztd-data (release ztd-guard, rendered by the zone installer from the zone file)

== 2 zone A: the stand-in Participant out, the token path's slice in (scripts/install-token-path)
PASS  2a scripts/install-token-path/install.sh install: the five releases of the slice are installed on zone A
      the zone's facts (releases, images by digest, server v1.35.8, commit and tree) in environment.json
PASS  2b scripts/install-token-path/install.sh prove on zone A: every case passed but E1, its record of the zone's facts, which here is environment.json (token path on kind-ztd-atls-a (b420b053-b15f-4fa5-8929-e62e00ebb3c6): FAIL (13 case(s) passed, 1 failed) at 2026-12-17T15:34:47Z)

== 3 zone A: the entry ztd-edge's upstream, the Participant on its port
PASS  3a the entry ztd-edge in ztd-data forwards to {"name":"ztd-participant","port":8085} (Helm upgrade of the run's b-a values)
PASS  3b the entry's allow list holds the verified trust list, refreshed after the upgrade: {"time":"2026-12-17T15:34:59.582278897Z","framework":"facis-ztd.local","verified":"2026-12-17T15:34:59Z","held_until":"2026-12-17T15:35:59Z"}

== 4 one request from zone B through the attested channel to the Participant, the guard and the resource
      the Participant's state before the request: {"mode":"token","state":"ready","lastErrorCode":""}
PASS  P1 the caller in zone B (ztd-m3-b/ztd-backend) receives 200, outcome success, the resource's data (FACIS-SAMPLE-REPORT-001) under request cp-4fd4cc25a81a48ef
PASS  P2 zone B's zone gateway ztd-connector-gateway logs request cp-4fd4cc25a81a48ef: {"ts":"2026-12-17T15:35:26.781615914Z","role":"egress:zone-a","method":"POST","path":"/demo","status":200,"upstream":"10.96.168.141:8080"}
PASS  P3 the request's channel, opened after zone B's attested egress was replaced: established at zone B's egress {"ts":"2026-12-17T15:35:23.297361970Z","decision":"established","reason":"mutual_attestation","binding":"534b8b05475b3ddf771fd1fbb6a38a93d3b17235ba4e6bb3e28338272f2f4988"} and at zone A's ingress {"ts":"2026-12-17T15:35:23.311042074Z","decision":"established","reason":"mutual_attestation"}, the same binding (1 channel(s) established at zone B's egress since 2026-12-17T15:35:06Z; the gateways cannot read the request, so the link is the binding and the time)
PASS  P4 zone A's entry ztd-edge served the one POST /demo of the window, under an id of its own (linked by time): {"time":"2026-12-17T15:35:23.345Z","role":"ingress","method":"POST","path":"/demo","status":200,"tls":"TLSv1.3","request_id":"87990a31-c63c-4363-91e7-5a62809dafca"}; its allow list admitted the peer: {"ts":"2026-12-17T15:35:23.422763311Z","state":"allowed","detail":"peer=did:web:connector-b.facis-ztd.local listed active in the trust list of facis-ztd.local, issuer did:web:tspa-public.kind.invalid%3A30444, valid until 2027-01-16T14:48:29Z"}
PASS  P5 the Participant logs request cp-4fd4cc25a81a48ef: {"ts":"2026-12-17T15:35:24.298610747Z","time":"2026-12-17T15:35:24.297983649Z","level":"INFO","msg":"participant demo request completed","requestId":"cp-4fd4cc25a81a48ef","correlationId":"cp-4fd4cc25a81a48ef","source":"sample","outcome":"success","reasonCode":"RESOURCE_SUMMARY_RETURNED"}
PASS  P6 the guard's one allowed decision since 2026-12-17T15:35:06Z (the guard names it by its own correlation id, so it is linked by time and caller): {"ts":"2026-12-17T15:35:24.270710241Z","correlation_id":"5dfdd313a7c27afcaa8d1c167d8eec18","state":"allowed","rule":"m3-report-summary","caller":"spiffe://kind.facis-ztd.local/ns/ztd-data/sa/ztd-participant","subject":"GTCQhmcGMhkxYWvuRkyFr2p5EppW7DSntYDb6H6bO84jO0sJch20Xl5DqPtrHWay"}
PASS  P7 the resource logs request cp-4fd4cc25a81a48ef served: {"ts":"2026-12-17T15:35:24.279859084Z","outcome":"success","client_id":"UJT51E4iIjzgZwSZWnQS9lyHysQGzK6I6XDhHU9FveFoClwwPPZSiPguG4ZVQx9P","requestId":"cp-4fd4cc25a81a48ef","correlationId":"cp-4fd4cc25a81a48ef"}
PASS  P0 the Participant's authorization: its token session acquired between 2026-12-17T15:31:05.631892157Z and 2026-12-17T15:31:06.308893089Z, the connector's token request then {"ts":"2026-12-17T15:31:06.304129123Z","path":"/oauth2/token","status":200}; client GTCQhmcGMhkxYWvuRkyFr2p5EppW7DSntYDb6H6bO84jO0sJch20Xl5DqPtrHWay registered at the connector (2026-12-17T15:29:04.955681514Z); the guard's decision for cp-4fd4cc25a81a48ef names the token's subject GTCQhmcGMhkxYWvuRkyFr2p5EppW7DSntYDb6H6bO84jO0sJch20Xl5DqPtrHWay

== 5 the same request through the zone gateway that the TRAIN allow list does not name
PASS  R1 the caller receives 403 and no protected data for request cp-4fd4cc25a81a48ef-unlisted: {"error":"peer_not_listed","reason_code":"CHAN-ZONE-UNKNOWN"}
PASS  R2 nothing of cp-4fd4cc25a81a48ef-unlisted reached the Participant (0 records), the guard (0 decisions since 2026-12-17T15:35:46Z) or the resource (0 records)
PASS  R3 zone A's entry refused it: its allow list's decision {"ts":"2026-12-17T15:35:48.779293975Z","state":"denied","reason":"CHAN-ZONE-UNKNOWN","detail":"peer=did:web:connector-x.facis-ztd.local not an active service of the trust list of facis-ztd.local"}, the reason the caller received

== 6 the same request from the Participant's own pod without its token: the guard refuses it
PASS  R4 the guard answers 401 and no protected data to request cp-4fd4cc25a81a48ef-no-token sent without the token
PASS  R5 the guard's decision for that answer (correlation id b90cccaab2989e987713b53dd7a90287) refuses the Participant's identity without a token, and the resource has no record of cp-4fd4cc25a81a48ef-no-token: {"ts":"2026-12-17T15:36:12.207025642Z","state":"denied","reason":"TOK-MISSING","rule":"not_evaluated","caller":"spiffe://kind.facis-ztd.local/ns/ztd-data/sa/ztd-participant"}

== 7 the record holds no secret
PASS  S1 no file under the record holds a client secret, a token, a private key or an OpenBao token

