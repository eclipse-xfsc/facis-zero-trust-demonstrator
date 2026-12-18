# The Connector's zone gateway inside the attested channel, both directions with the TRAIN allow list, on kind

Run of 2026-12-07, 17:54 to 18:41 UTC, on a workstation: two kind clusters (`kindest/node` v1.35.8, one
control-plane and one worker each, Cilium with `cni.exclusive=false`), set up by
`scripts/verify-connector-channel/kind.sh` on top of the two zones of `scripts/verify-atls-gateway/`
(participant zones through `scripts/install-zone`: umbrella, SPIRE, Istio sidecar mode, zone-policy,
`ztd-openbao`, `otel-node`, `otel-gateway`, `ztd-estserver`, `ztd-cmcd` and `ztd-atls-gateway`, both attested
roles under the one service account `atls-gateway`); Envoy v1.36.10; images built from the working tree for
`linux/amd64`. Commit `b12a0fc3` (tree clean), this record's parent. Forty-seven minutes from two empty clusters to
the last verdict: the attested gateway's own thirty-one checks first (17:54 to 18:04 UTC,
`atls-gateway/verdict.txt`), A → B's eight checks (18:07 to 18:11), B → A's set-up and its fourteen checks
(18:12 to 18:24, `*/environment.json`), then the plane-separation proof on zone A (to 18:41).

Reproduce:

```
ZTD_EVIDENCE_DIR=<an empty directory outside the repository> scripts/verify-connector-channel/kind.sh
```

One run proves both directions; it replaces the one-direction mode `DIRECTION=b-a` whose record,
[connector-channel-b2a-kind-2026-12-04](../connector-channel-b2a-kind-2026-12-04/README.md), stays as run
at its own commit.

## The gateway image

The run builds the attested gateway from the working tree, so it proves the gateway's source at this
commit, not a released digest. The zone files take the image of release v0.1.0-rc.2,
`sha256:fcf37c4962cc013269accd887fe6a39a6f9021490966c5e3a79997b65117b0cd`, built from this source (the
attested handshake-complete message carries the wrapper's whole verdict). The measurement it presents is
the one TRAIN already holds, since the value comes from the zone's attestation configuration with a mock
rootfs, not from the image; only the `image-digest` of the records in `deployment/train/measurements/`,
which the resolver ignores, still names the 2 Dec build and is to be updated for coherence. (Later note:
the records now name the rc.2 image; the measurement values are unchanged.)

## What the run set up

| Part | Where | What |
|---|---|---|
| Trust list | zone B, `ztd-train` | the run's TSPA publishes one trust list of framework `facis-ztd.local` naming `did:web:connector-a.facis-ztd.local` and `did:web:connector-b.facis-ztd.local` as active services, signed under the issuer `did:web:tspa-public.kind.invalid%3A30444` |
| Public entry stand-in | zone B, `ztd-train`, `tspa-public` | an Envoy reached by one name, `tspa-public.kind.invalid`, on port 30444, TLS 1.3 under the run's public-entry CA; `GET` and `HEAD` of the list, its VC and `/.well-known/did.json`, 404 to anything else |
| Name resolution | both clusters | one CoreDNS `hosts` entry per cluster: zone B's resolves the name to the stand-in's `ClusterIP`, zone A's to zone B's worker; the port is 30444 on both paths |
| Zone B's entry | `ztd-m3-b`, `ztd-edge` | the allow list on; its trust-list lane by selector (`ztd-train`, `tspa-public`, 8443) |
| Zone A's entry | `ztd-data`, `ztd-edge` | the allow list on; its trust-list lane the edge hop `<entry>-trust-list` (one `ipBlock` /32, zone B's worker, TCP 30444); it asks for a client certificate under the counter-connectors' CA |
| Zone B's zone gateways | `ztd-m3-b` | `ztd-connector-gateway` presenting `did:web:connector-b.facis-ztd.local` (listed) and `ztd-unlisted-gateway` presenting `did:web:connector-x.facis-ztd.local` (not listed), both in the channel mode |
| Zone B's stand-in caller | `ztd-m3-b`, `ztd-backend` | its lane reaches the zone gateways only; it holds the listed certificate for `direct-caller-refused` |

## Result

`atls-gateway/verdict.txt`: the attested gateway's own thirty-one checks passed, among them both roles of
both zones under `atls-gateway`, each attester's metadata fetch from its enrolment server and the server
closed to the data plane.

`a-b/verdict.txt`, all eight passed: 200 through the channel (binding `1a27dc7f3dd6a2e8…` at both attested
gateways, `mutual_attestation`, TLS 1.3), the allow list's `allowed` decision for
`did:web:connector-a.facis-ztd.local`, the Host rewritten by the entry, 403 `CHAN-ZONE-UNKNOWN` for
`did:web:connector-x.facis-ztd.local`, the public entry read-only, the entry unreachable from its namespace,
no lane out, and a new channel (`e4c21044c8e56964…`) after the egress pod's replacement.

`b-a/verdict.txt`, all fourteen passed: `other-role-unchanged`; `request-through-channel` (zone B's
`ztd-backend` → `ztd-connector-gateway` → attested egress → channel → zone A's attested ingress → `ztd-edge`
→ Participant, 200); `records-per-hop` (binding `23c70d88c6ba69e9…`, the allow list `allowed`
`did:web:connector-b.facis-ztd.local`); `host-rewritten`; `allow-list-refuses` (403 `CHAN-ZONE-UNKNOWN` at
zone A's entry); `public-entry-read-only`; `entry-not-reachable`; `no-lane-out`; `ingress-no-lane-out` (a
pod with the shared account and zone B's ingress role's labels does not reach zone A's attested ingress; with
the egress role's labels it does); `direct-caller-refused`; `channel-recovers` (new binding
`b9feab04642d2baa…`); `role-isolation`; `a-b-again`; `other-role-unchanged-detects`.

`role-isolation`, the separation of the two roles that share `atls-gateway` (`b-a/calls.txt`): all four role
pod sets run under `atls-gateway`. Beside zone B's entry (`ztd-m3-b`, default deny), with no probe lane and a
listed client certificate, a meshed pod with the egress role's labels got no answer (`status=000` after
10.0 s, curl exit 35) and left no record; the same pod with the ingress role's labels got 200 and was
recorded. The network drops the egress-labelled pod; the entry's mesh rule admits the shared account. Zone
A's entry, recorded as the limit and not counted: in `ztd-data`, where the intra-plane lane opens the
network, the egress-labelled probe got 200 and was recorded, as did the control
([the limit](../../atls-gateway.md#the-two-roles-of-one-namespace)). (Later note: this run had the allow
list on and the probe held a listed client certificate. Without the allow list the entry asks for no client
certificate, so a pod with the egress role's labels reaches zone A's entry with 200 whatever it holds; that
case follows from the chart and was not measured in this run. Zone A's entry therefore takes no cross-zone
traffic before its allow list is on.)

The allow list's decisions (`*/decisions-allow-list.jsonl`): eleven `allowed`, four for
`did:web:connector-a.facis-ztd.local` at zone B's entry and seven for `did:web:connector-b.facis-ztd.local` at
zone A's, and two `denied`, one per direction, each for `did:web:connector-x.facis-ztd.local`.

`plane-separation-a/verdict.txt`: `role-rows` passed: for the shared rows `atls-gateway-to-cmcd` and
`atls-gateway-to-tcr`, the impostor under another account was refused by the mesh (403 RBAC) and the
unlabelled caller under `atls-gateway` by the network (curl 28) (`plane-separation-a/roles.txt`); the rows do
not separate the roles. That proof counted seven failures among its other rows, none of them a row's
impostor or unlabelled caller: the legitimate caller of `atls-gateway-to-cmcd` read 415 where it expects
200 on `/`, the attested ingress's public AuthorizationPolicy, which admits every caller on 443, and five
probes from management-plane namespaces to that ingress port, closed with an empty reply (curl 52) rather
than the reset or the 403 it expects. They concern the attested gateway's design before this composition
and are not checks of this record.

The records: `*/verdict.txt`, `*/environment.json` (direction, commit, dirty flag, versions, image digests),
`*/calls.txt`, `*/records-*.jsonl` and `*/decisions-*.jsonl` per direction, `b-a/baseline.json`,
`atls-gateway/verdict.txt` and `plane-separation-a/` (its verdict and the role rows). Cluster and node
addresses are written as placeholders. The installer logs, zone files and release values of the run stay in
the run directory.

## Limits

- The gateway is built from the tree, not pulled by the zones' digest (above).
- The public entry is a stand-in under a name of the `.invalid` domain, resolved by each cluster's CoreDNS,
  with a certificate of the run's CA, and the issuer carries a port (`%3A30444`). On the zones it is TRAIN's
  public entry, its address given at install ([OSC](../../environments/osc.md#b-a-on-the-zones)).
- Two zones on one workstation, over kind's Docker network; the zones' evidence is the two-zone proof's
  mock evidence, and the entry CAs are the run's own.
- `kind.sh` writes its own values; the committed zone files are checked by the renders and the policy
  checks, not by this run.
- The composition is not installed on the zones.
