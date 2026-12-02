# verify-connector-channel

The proof of the Connector's zone gateway inside the attested channel, A → B, on two kind zones
([Through the attested channel](../../docs/architecture.md#through-the-attested-channel),
[Interface for the routing](../../docs/atls-gateway.md#interface-for-the-routing)). One request of a zone A
caller crosses six hops: the zone gateway in its channel mode, the attested egress of its namespace, the
mutually attested channel, zone B's attested ingress, the entry `ztd-edge` behind the channel with the TRAIN
allow list on, and the Participant.

```bash
ZTD_EVIDENCE_DIR=<an empty directory outside the repository> scripts/verify-connector-channel/kind.sh
```

`kind.sh` sets the composition up and runs `verify.sh` on it:

1. the two zones of `scripts/verify-atls-gateway/verify.sh --kind` (its own checks must pass first), run
   with `KEEP=1` into `<run>/atls-gateway`: kind clusters with Cilium, the participant zone's releases,
   each zone's evidence, cmcd and the attested gateway;
2. the connector (`admit-peers`) and TSPA images, built from the working tree into that run's registry;
3. zone B: the M3 namespace `ztd-m3-b` (`scripts/verify-connector-routing/fixtures/m3-namespace.yaml`, with
   its stand-in Participant), the attested gateway moved there through `scripts/install-zone` (ingress only,
   `ingress.upstream` the entry on 8443, `protocol: tls`; the umbrella's lanes to cmcd follow it), a trust
   list naming one counter-connector published by a TSPA of the run (namespace `ztd-train`: Keycloak's test
   realm, the TSPA, the issuer's DID document over HTTPS under a CA of the run), and `ztd-edge`
   (`ingress.behindChannel`, `ingress.peerAllowList`);
4. zone A: the attested gateway reduced to its egress, admitting the two zone gateways, and the zone
   gateways in the channel mode: `ztd-connector-gateway`, whose client certificate the list names, and
   `ztd-unlisted-gateway`, whose certificate (the same CA) it does not, each with
   `egress.channel.maxConnections: 60`, so the two stay below the attested egress's 128 connections;
5. `verify.sh`, then the clusters and the registry removed (`KEEP=1` keeps them).

| Check | Passes when |
|---|---|
| `request-through-channel` | the caller's request through `ztd-connector-gateway` is answered 200 by the Participant, its body echoed |
| `records-per-hop` | the zone gateway's record carries `peer` (the entry's server name) and the local attested egress Service's address as `upstream`; both attested gateways recorded one channel (the same binding, `mutual_attestation`, TLS 1.3); the allow list recorded `allowed` for the listed peer; the entry recorded the request |
| `allow-list-refuses` | through `ztd-unlisted-gateway` the entry answers 403 `CHAN-ZONE-UNKNOWN` with the `denied` decision: the allow list decides on the zone gateway's own certificate, inside the channel |
| `entry-not-reachable` | `ztd-edge` is `ClusterIP` with no node port, the namespace's one exposed Service is the attested ingress, and a meshed workload of `ztd-m3-b` (its proxy running) given a lane to the entry (both ends) and the listed zone gateway's client certificate, which the entry accepts through the channel, gets no answer and leaves no record at the entry: only the mesh's rule for the entry refuses it (widened to the namespace, the same probe is answered 200) |
| `no-lane-out` | no policy of the zone gateways names an address or selects their accounts out of the cluster, and a pod with the zone gateway's account and labels does not reach zone B's attested ingress (which records no new handshake) |
| `channel-recovers` | with the attested egress pod replaced, its channels cut, the next request is answered 200 without a caller error, over a new channel: a binding other than the first, `mutual_attestation`, recorded at both attested gateways |

The run directory receives `verdict.txt`, `environment.json` (commit, dirty flag, versions, images),
`calls.txt`, the records of each hop (`records-*.jsonl`, `decisions-*.jsonl`; cluster addresses written as the Service they
belong to, `<ztd-atls-gateway-egress>`, `<ztd-participant>`, or `<cluster-address>`, the peer's as `<peer>`), the zone files and release
values of the run, the installer logs, and the two-zone proof's own run under `atls-gateway/`. Exit status:
the number of failed checks, or 125 when the set-up is refused or fails. It needs what
`scripts/verify-atls-gateway/verify.sh` needs, curl, network access for the images and Keycloak's test realm,
and room for two zones with the TRAIN stand-ins (several GiB of memory beyond the host's own load).

Limits: B → A and an entry for zone A are not part of the composition. The zones' evidence is the two-zone
proof's (mock evidence rendered from Git). The trust list is the run's own, published by our TSPA image,
not zone B's. The entry's server name is its cluster-local name, a zone fact on the zones. `channel-recovers` cuts the
channel by replacing zone A's attested egress pod, not by letting the peer's evidence end: that the attested
gateway closes a channel at the end of the peer's evidence is tested in Go (`TestChannelExpires`,
`internal/connectorgateway`); the zone gateway's next request is observed here after the pod's cut only.
