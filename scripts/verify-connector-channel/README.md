# verify-connector-channel

The proof of the Connector's zone gateway inside the attested channel, A → B then B → A, on two kind zones
([Through the attested channel](../../docs/architecture.md#through-the-attested-channel),
[Interface for the routing](../../docs/atls-gateway.md#interface-for-the-routing)). One request of a zone A
caller crosses six hops: the zone gateway in its channel mode, the attested egress of its namespace, the
mutually attested channel, zone B's attested ingress, the entry `ztd-edge` behind the channel with the TRAIN
allow list on, and the Participant. B → A then crosses the same six hops the other way, on the same two zones,
also with the allow list: zone B's caller, zone B's zone gateway and attested egress, the channel, zone A's attested
ingress, zone A's entry and a stand-in Participant. Both entries read the trust list from a read-only stand-in of
TRAIN's public entry, reached by one name, as on the zones: zone B's entry in its own cluster, zone A's through its
zone gateway's tunnel port, the attested channel and zone B's entry, which ends the tunnel at the stand-in
([The proxy](../../docs/connector.md)).

```bash
ZTD_EVIDENCE_DIR=<an empty directory outside the repository> scripts/verify-connector-channel/kind.sh
```

One run proves both directions. An earlier B → A run of this proof, one direction per run with the mode
`DIRECTION=b-a` and zone A's entry in `ztd-m3-a`, is recorded as run at its own commit `86086231`
([connector-channel-b2a-kind-2026-12-04](../../docs/evidences/connector-channel-b2a-kind-2026-12-04/README.md));
`kind.sh` no longer has that mode.

`kind.sh` sets the composition up, A → B first, and runs `verify.sh` on each direction:

1. the two zones of `scripts/verify-atls-gateway/verify.sh --kind` (its own checks must pass first), run
   with `KEEP=1` into `<run>/atls-gateway`: kind clusters with Cilium, the participant zone's releases,
   each zone's evidence, cmcd and the attested gateway;
2. the connector (`admit-peers`) and TSPA images, built from the working tree into that run's registry;
3. zone B: the M3 namespace `ztd-m3-b` (`scripts/verify-connector-routing/fixtures/m3-namespace.yaml`, with
   its stand-in Participant), the attested gateway moved there through `scripts/install-zone` (ingress only,
   `ingress.upstream` the entry on 8443, `protocol: tls`; the umbrella's lanes to cmcd follow it), a trust
   list naming both zones' listed gateways, published by a TSPA of the run (namespace `ztd-train`: Keycloak's
   test realm, the TSPA) and read through `tspa-public`, a read-only Envoy stand-in of TRAIN's public entry:
   TLS 1.3 under a CA of the run, `GET` and `HEAD` of the list, its VC and the issuer's DID document, 404 for
   every other method or path. Those are the three documents the reader requests; the zones' public entry
   serves a fourth public document, the DID configuration (a fact of that entry, read on the zone on
   8 Dec 2026), which the stand-in does not serve and this proof does not measure. It is reached by one name and port, `tspa-public.kind.invalid:30444`, and the
   issuer is `did:web:tspa-public.kind.invalid%3A30444`: zone B's CoreDNS resolves the name to the stand-in's
   ClusterIP Service (port 30444, also its node port); zone A's cluster does not resolve it. The stand-in
   records every request (its direct peer, method, path, status, TLS version). The TSPA reads the
   list it publishes back from that name, trusting the run's CA through a truststore. Beside it, for the
   reader's refusals, `tspa-refusals`: a listener capped at TLS 1.2 (Service `tspa-tls12`) and one serving the
   run's VC re-signed with an `http://` list location (Service `tspa-http-list`; `vcsign/` signs it with the
   run's key as the TSPA does). Then `ztd-edge` (`ingress.behindChannel`, `ingress.peerAllowList`, its
   trust-list lane a selector to the stand-in's pods, `ingress.tunnel` ending zone A's tunnel at `tspa-public`);
4. zone A: the attested gateway reduced to its egress, admitting the two zone gateways, and the zone
   gateways in the channel mode: `ztd-connector-gateway`, whose client certificate the list names, and
   `ztd-unlisted-gateway`, whose certificate (the same CA) it does not, each with
   `egress.channel.maxConnections: 60`, and the listed one with the trust-list tunnel (`egress.tunnel`, port
   8081, the one authority `tspa-public.kind.invalid:30444`, its caller zone A's entry; one connection of its
   own pool), so the two stay below the attested egress's 128 connections (127 at most);
5. `verify.sh --direction a-b`, into `<run>/a-b`;
6. B → A beside it, with the TRAIN allow list: zone A's entry `ztd-edge` in `ztd-data` (`ingress.behindChannel`,
   its server certificate under a zone A entry CA of the run, `ClusterIP`; `ingress.peerAllowList` reading
   through `ingress.peerAllowList.proxy` `http://ztd-connector-gateway:8081`, its one lane a selector to the zone
   gateway on 8081, every minute) with the fixture's stand-in Participant
   behind it; zone B's stand-in caller `ztd-backend` in `ztd-m3-b`, holding the listed zone gateway's client
   certificate (for `direct-caller-refused`); a baseline of the A → B roles (zone A's
   attested egress pods, zone B's attested ingress pods, A → B channels held open); one upgrade per zone adding
   zone A's attested ingress (node port 30443, `ingress.upstream` the entry on 8443, `protocol: tls`) and zone B's
   attested egress (its peer zone A's ingress, its callers the two zone gateways); zone B's two zone gateways in
   the channel mode, `ztd-connector-gateway` with the listed certificate and `ztd-unlisted-gateway` with the
   unlisted one, each with `egress.channel.maxConnections: 60`;
7. `verify.sh --direction b-a`, into `<run>/b-a`; then `entry-open-without-list`, a measurement, not a check:
   zone A's entry upgraded with the allow list off, called by a pod with the shared account `atls-gateway` and
   the egress role's labels without a client certificate, then the list on again and the same call
   (`b-a/entry-open-without-list.txt`); then `tunnel-port-from-node`, a second measurement: from the zone
   gateway's own node and from zone A's other node, on the host's network, whether a TCP connection to the
   gateway's pod is made on the tunnel port and on the application port (`b-a/tunnel-port-from-node.txt`;
   the deny of the tunnel port names pods and no host, and a connection that is made still ends at the pod's
   sidecar, which requires the entry's identity);
8. `scripts/verify-plane-separation/verify.sh` on zone A (context `kind-ztd-atls-a`, the run's zone file), into
   `<run>/plane-separation-a`: `role-rows` passes when each allowMatrix row of the attested gateway,
   `atls-gateway-to-cmcd` and `atls-gateway-to-tcr` (both roles use them), refuses its impostor, a pod with the
   row's labels under another account (mesh, 403), and its unlabelled caller, the shared account `atls-gateway`
   without the row's labels (network, dropped) (`plane-separation-a/roles.txt`); the rows do not tell the roles
   apart. The proof's other rows are recorded beside them and not counted here. That
   proof does not run in CI or without `istioctl`: the step is then recorded as not run. Then the clusters and
   the registry are removed (`KEEP=1` keeps them).

`verify.sh --direction a-b` runs the eight checks below without a direction. `--direction b-a` runs the same
eight the other way, and the checks marked b-a. Every probe that must reach an entry presents the listed
gateway's client certificate, so the refusal it measures is never the allow list's.

| Check | Passes when |
|---|---|
| `request-through-channel` | the caller's request through `ztd-connector-gateway` is answered 200 by the Participant, its body echoed |
| `records-per-hop` | the zone gateway's record carries `peer` (the entry's server name), the local attested egress Service's address as `upstream` and `tls` TLS 1.3 to the entry; both attested gateways recorded one channel (the same binding, `mutual_attestation`, TLS 1.3); the allow list recorded `allowed` for the listed peer; the entry recorded the request with `tls` TLS 1.3 |
| `host-rewritten` | the Participant's sidecar received the request with Host rewritten to the upstream Service name (`ztd-participant.<namespace>.svc.cluster.local`), from the entry's identity: read through a Telemetry of the entry's namespace, for this check only, that logs the Participant's served requests with the mesh's `denial-log` provider |
| `allow-list-refuses` | through `ztd-unlisted-gateway` the entry answers 403 `CHAN-ZONE-UNKNOWN` with the `denied` decision: the allow list decides on the zone gateway's own certificate, inside the channel |
| `public-entry-read-only` | the public entry's stand-in, by its name on zone B's node under the run's CA, answers `GET` of the VC, the list and the DID document with 200, and 404 to `POST`, `PUT` and `DELETE` and to the TSPA's API paths |
| `entry-not-reachable` | `ztd-edge` is `ClusterIP` with no node port, the namespace's one exposed Service is the attested ingress, and a meshed workload of the entry's namespace (its proxy running) given a lane to the entry (both ends) and the listed zone gateway's client certificate, which the entry accepts through the channel, gets no answer and leaves no record at the entry: only the mesh's rule for the entry refuses it (widened to the namespace, the same probe is answered 200) |
| `no-lane-out` | no policy of the zone gateways names an address or selects their accounts out of the cluster, and a pod with the zone gateway's account and labels does not reach zone B's attested ingress (which records no new handshake) |
| `ingress-no-lane-out` (b-a) | beside zone B's attested gateway, a meshed pod with the shared account `atls-gateway` and the ingress role's labels (never Ready) gets no connection to zone A's attested ingress, which records no decision; the same pod with the egress role's labels, the control, reaches it and is recorded: the lane out (`ztd-atls-gateway-peer`) selects the account and the egress label, so the label alone tells the roles apart there |
| `direct-caller-refused` (b-a) | zone B's caller `ztd-backend`, calling the attested egress directly for zone A's entry, gets no answer and leaves no record there, and the layer that refuses it is measured with a probe pod that differs from it in its identity only (the zone gateway's account, `ztd-backend`'s labels, never Ready; both present the same listed client certificate, which zone A's entry asks for, and each call records that the caller held it): with `ztd-backend`'s own lanes the probe is refused too (the network refuses those labels); with a lane to the egress added at both ends the probe is answered 200 and recorded, and `ztd-backend` is still refused (the egress's mesh rule). Curl reads every refusal alike (exit 35, its own sidecar ends the connection), so the layer comes from the probe, not from the exit code. The probe's lanes and pod are removed before and after the check (what was found at the start is recorded), which fails when one is left or the listing that tells fails; `ztd-backend` is called by its pod's name, a Ready pod not terminating |
| `trust-list-through-channel` (b-a) | over a window longer than one refresh interval: zone A's reader recorded a verified refresh; zone A's zone gateway recorded a tunnel (`CONNECT`, the public entry's authority, 200, TLS 1.3) and zone B's entry its end (the same, TLS 1.3 from the zone gateway); a channel established at zone A's attested egress has the binding of one at zone B's attested ingress; the stand-in was read from zone B's entry pod only; a B → A call is allowed |
| `trust-list-through-channel-detects` (b-a) | with the tunnel route removed from zone B's entry (its ConfigMap edited, the pod restarted), the same check over a new window fails; restored, zone A's read is verified again |
| `entry-no-lane-out` (b-a) | a pod with zone A's entry's account and labels (never Ready) gets no answer from the stand-in by its address on zone B's node, and its nonce never reaches the stand-in's log; through the tunnel port it is answered and logged; the host reaches that address; no live `ztd-edge*` policy of zone A names an address |
| `public-entry-limits` (b-a) | through the tunnel, with the listed certificate presented at zone B's entry, the stand-in answers 404 to another path and to a `POST`, and records both |
| `tunnel-port-network-layer` (b-a) | beside the umbrella's `allow-intra-plane` of `ztd-data`, a meshed pod with zone A's entry's account `ztd-edge` but not its labels (never Ready; once with another value of the entry's name label, once with no name label at all, since the deny selects by `NotIn`) sends a `CONNECT` for an authority of its own to the zone gateway's tunnel port: no answer (curl ends on a closed connection, exit 7, 52 or 56; its own time limit or a failed exec does not count), no record at the tunnel's listener and no connection of that pod refused at the zone gateway's sidecar. The mesh rule admits that account, so the refusal is the network's: the CNI's deny `ztd-connector-gateway-tunnel-others`. The same pod is shown reaching the gateway in the same window: before the `CONNECT` (repeated until answered, so a pod the network does not know yet cannot pass for a refusal) and after it, its `GET` to the application port 8080 is answered 403 by the zone gateway's sidecar, which records the pod's identity and address. The control, the pod with the entry's account and labels, is answered by the listener (404, no route for its authority) and recorded. `calls.txt` holds the live deny and `allow-intra-plane` objects and the running Cilium version, which is the kind zones' (1.20.2), not the zones' |
| `tunnel-port-mesh-layer` (b-a) | a meshed pod with zone A's entry's labels but the account `default` (never Ready) sends the same `CONNECT`: no answer (a closed connection, as above), no record at the tunnel's listener, and the zone gateway's sidecar records its connection refused (`rbac_access_denied`, from the pod's address, not a denial of its request to the application port). The network admits those labels, so the refusal is the mesh's. The same positive of the same pod at the application port, before and after, and the same control; `calls.txt` holds the probe's containers (its sidecar among them) |
| `unlisted-connect-refused` (b-a) | a pod with the account, labels, client certificate and entry CA of zone A's `ztd-unlisted-gateway` (never Ready) sends a `CONNECT` for the public entry's authority to zone B's entry through zone A's attested egress: refused 403, the allow list's `denied` decision `CHAN-ZONE-UNKNOWN` for that certificate, the entry's record 403, and the request inside never in the stand-in's log. The control, the same pod shape for the listed `ztd-connector-gateway`, is answered 200 and logged by the stand-in |
| `trust-list-refusals` (b-a) | another authority at zone A's tunnel port is refused 404 (`NR`) there; another authority sent straight to zone B's entry by a pod with zone A's zone gateway's account, labels and listed certificate is refused 404 (`NR`) there while the allow list admits the peer (the public entry's authority, the control, is answered); a reader of the run's connector image refuses the `http://` list location and the TLS 1.2 stand-in, its records giving the cause; the TLS 1.2 stand-in answers a TLS 1.2 client and no TLS 1.3 one |
| `read-fails-channel-down` (b-a) | zone B's attested ingress scaled to zero: zone A's held list lapses, the reader records the failure and its cause, zone A's entry answers 503 `CHAN-TRUST-UNREACHABLE`, zone B's entry ends no tunnel and the stand-in is read by zone B's entry pod alone; restored, the read is verified again and both directions answer 200 |
| `channel-recovers` | with the attested egress pod replaced, its channels cut, the next request is answered 200 without a caller error, over a new channel: a binding other than the first, `mutual_attestation`, recorded at both attested gateways |
| `other-role-unchanged` (b-a) | the B → A upgrades left zone A's attested egress pods and zone B's attested ingress pods as the baseline found them (same pod UIDs, same Deployment generation), and the A → B channels opened before them still carry A → B: four calls answered 200, no new decision at either attested gateway but the trust-list reader's (an `established` decision at zone A's egress inside one of zone A's reads, from its start, its record's time less `took`, to its record, a second either side, one per read; the decision's time is the container runtime's, `kubectl logs --timestamps`) |
| `role-isolation` (b-a) | both roles' pods run under the shared account `atls-gateway` in both zones; beside zone B's entry in `ztd-m3-b`, which denies by default, a meshed pod with that account and the egress role's labels (never Ready, no probe lane, calling the entry by its ClusterIP with a listed client certificate) gets no answer and leaves no record there, and the same pod with the ingress role's labels and that role's own lanes, the control, is answered and recorded. The two differ in the label alone, which no mesh rule reads: the network drops the egress-labelled pod, and the entry's mesh rule admits the shared account. The same pair beside zone A's entry in `ztd-data` is recorded as the limit and not counted: the umbrella's `allow-intra-plane` opens that namespace to every pod of the plane, so no layer separates the roles there |
| `a-b-again` (b-a) | after everything B → A did, zone A's caller is answered 200 through the channel A → B |
| `other-role-unchanged-detects` (b-a, last) | from a baseline taken after the other checks (ten A → B calls first), the comparison of `other-role-unchanged` passes unchanged, then reports two changes: zone A's zone gateway pod replaced (its connections to the attested egress dropped, the role pods unchanged: new channels at zone A's egress), then zone B's attested ingress pod replaced (another UID) |

Each direction's directory, `a-b/` or `b-a/`, receives `verdict.txt`, `environment.json` (direction, commit,
dirty flag, versions, the running Cilium of zone A, images), `calls.txt`, the records of each hop (`records-*.jsonl`, `decisions-*.jsonl`; cluster addresses written as the Service they
belong to, `<ztd-atls-gateway-egress>`, `<ztd-participant>`, or `<cluster-address>`, the peer's as `<peer>`, zone B's entry
pod as `<zone-b-entry-pod>`, zone B's node as `<zone-b-node>`; in `b-a/`, `records-tunnel-zone-a.jsonl`,
`records-tunnel-end-zone-b.jsonl` and `records-public-stand-in.jsonl` for the trust-list read), and the
zone files, release values and installer logs of its set-up (`b-a/baseline.json` too); the two-zone proof's own
run is under `atls-gateway/`. Exit status: the number of failed checks of both directions, plus one when `role-rows` fails, or 125 when the
set-up of either direction is refused or fails. It needs what
`scripts/verify-atls-gateway/verify.sh` needs, curl, network access for the images and Keycloak's test realm,
and room for two zones with the TRAIN stand-ins (several GiB of memory beyond the host's own load).

Limits: the zones' evidence is the two-zone proof's (mock evidence rendered from Git). The trust list is the
run's own, published by our TSPA image, not zone B's, and the public entry is a stand-in (Envoy, not the zones'
Caddy), on the stand-in's node port rather than 443; its name resolves through a hosts entry in zone B's
CoreDNS. The reader's refusals of an `http://` location and of TLS 1.2 are made by a reader pod beside the
stand-ins, not by zone A's entry through the channel (whose stand-in is TLS 1.3 only). Each entry's server name is its cluster-local name, a zone fact on the zones. `channel-recovers` cuts the
channel by replacing the caller zone's attested egress pod, not by letting the peer's evidence end: that the attested
gateway closes a channel at the end of the peer's evidence is tested in Go (`TestChannelExpires`,
`internal/connectorgateway`); the zone gateway's next request is observed here after the pod's cut only. `verify.sh` expects the
composition as `kind.sh` leaves it: re-run on zones kept from an earlier run (`KEEP=1`), the zone gateway's pooled
channel carries the first request, so `records-per-hop` and `channel-recovers` find no new channel and fail.
