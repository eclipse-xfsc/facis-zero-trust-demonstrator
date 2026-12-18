# Attested-channel gateway

The zone's attested-channel gateway (ZT-28, ZT-65; [docs/atls-gateway.md](../../../docs/atls-gateway.md)):
the binary `cmd/connector-gateway` over the attested-channel library `internal/atls`
([Attested channel control](../../../docs/attested-channel.md)). One release holds the zone's roles; at
least one is enabled. Every channel is mutual attestation over TLS 1.3; there is no plain-TLS mode, no
one-sided mode and no switch for either.

**Ingress** (`ingress.enabled`): the zone's attested entry. The peer zone's egress reaches
`ingress.port` behind a Service of `ingress.service.type` (`externalTrafficPolicy` `Local`, the
default and the only value the chart accepts, keeps the peer's source address as the lane sees it and sends a
connection only to a pod on the node it arrived at; the chart refuses `Cluster`, which rewrites the source to a
node's address for a connection that crossed nodes, so the lane would have to admit node addresses;
`ingress.service.loadBalancerIP`, empty by default and rendered
only when set, fixes a LoadBalancer's address, a zone fact set at rollout and never committed); each channel is terminated here, its peer's certificate
checked for `ingress.peerIdentity` and its evidence verified by the zone's cmcd, and the stream is
forwarded as it is, bytes intact, to `ingress.upstream` (`name` is both the Service dialled and the
pods' `app.kubernetes.io/name` label of the network lane; `port` the port of both), whose own rules
must admit this release's identity (`<trust domain>/ns/<namespace>/sa/atls-gateway`). The upstream's
Service port must be opaque to the sidecar: a TCP port (`tcp`, `tcp-…`) or a TLS port (`tls`, `tls-…`,
`https`, `https-…`), by its `appProtocol` when set (it decides over the name, as in Istio) and by its name
otherwise, never an HTTP one (`http…`, `grpc…`, `appProtocol: http`): the bytes carry the
peer zone's Host header, and an HTTP port would make the ingress's sidecar route by that header; a TLS
port is never decrypted by the sidecar. `ingress.upstream.protocol` says which the upstream is, `tcp`
(default; plain streams) or `tls` (the peer's TLS end to end, as for the Connector's entry behind the
channel, [Interface for the routing](../../../docs/atls-gateway.md#interface-for-the-routing)); the
`<name>-upstream` policy carries it (`ztd.facis.io/upstream-protocol`) and the composed render of a zone
checks it against the upstream's Service (`scripts/ci/check-policy-l7-owner.sh`): the Service must select
the pods named `name`, and one of its ports must be `port` with a `targetPort` equal to it (an absent
`targetPort` counts as equal). Since `appProtocol` decides, a port named `tcp-…` with
`appProtocol: https` is a TLS port, not a TCP one; a UDP port is neither. A
Service whose `targetPort` is named cannot be compared and is refused, so an application service
(deployment/helm/application-service, `targetPort: http`) cannot be this upstream. An upstream Service
missing from a zone's composed render fails the check; the chart's own CI renders report it as not checked. Mesh mutual TLS
is off on the entry's port only (`<name>-tls`: the channel's own TLS 1.3 and attestation take its
place); `<name>-public` admits that port; `<name>-entry` is the network lane from
`ingress.sourceRanges`; `<name>-upstream` the lane to the upstream. A LoadBalancer Service also carries
`ingress.sourceRanges` as its `loadBalancerSourceRanges`, a second filter on the peer's own address at
the balancer. It applies to the balancer's address only: a direct connection to a node port is refused by
the pod-level lane, which under `Local` sees the peer's own address, so `ingress.sourceRanges` lists
the peer zone's egress address only. The chart refuses a range that is not an IPv4 CIDR or is wider than /16 (`0.0.0.0/0`, `::/0`,
two `/1`): the ingress has 8 handshake slots, and each silent connection holds one for up to 10 s. It also
refuses more than 8 ranges, a range with host bits set (`192.0.2.10/24`; the message names the network,
`192.0.2.0/24`), and a range or a gateway address (`ingress.service.loadBalancerIP`, `egress.peer.address`)
in `0.0.0.0/8`, loopback `127.0.0.0/8`, link-local `169.254.0.0/16`, multicast `224.0.0.0/4` or
`240.0.0.0/4` (reserved, with the broadcast address): none of them carries a peer zone's address.

**One ingress pod on every node** (`ingress.perNode`, default `false`). Under `Local` a node without a
ready ingress pod drops the connections the balancer sends it, and a zone's balancer sends to every node.
With `ingress.perNode: true` the ingress role is a DaemonSet instead of the one-replica Deployment: the
same labels, selector, annotations and container, behind the same Service and `<name>-entry` lane, and a
rolling update with `maxSurge: 1` and `maxUnavailable: 0`, so a node keeps its pod until the new one is
ready. A new node gets its pod. Each pod has its own 8 handshake slots. The egress role stays a
Deployment. A zone whose balancer sends to every node sets it; kind's proofs leave it off (each zone has a control
plane and one worker, and the gateway's pods are pinned to the worker).
A pod on every node means every node the scheduler may use: the chart refuses `ingress.perNode` with a
non-empty `nodeSelector` (under `Local` the nodes it leaves out would drop their share of the calls), and a
`perNode` that is not a boolean (`--set-string ingress.perNode=false` would otherwise render a DaemonSet).
A tainted node gets no ingress pod either, and under `Local` drops its share of the calls; the chart
cannot see the nodes, so this is checked at rollout (a ready ingress pod on every node), not refused.

**Egress** (`egress.enabled`): admits the callers of `egress.callers` (their pods' labels at the
network layer, their service accounts at the mesh layer) on `egress.port`, plain TCP over mesh mutual
TLS, and carries each stream to the peer zone's ingress at `egress.peer.address`:`egress.peer.port`
over a channel it originates and attests, the peer's certificate checked for `egress.peer.identity`.
Its one lane out of the cluster, to that address/32 on that port, is the CiliumNetworkPolicy
`<name>-peer`, bound to the gateway's service account and to the egress role
(`app.kubernetes.io/component: egress`), so the ingress pods, which share the account, get no lane out; the
address is a zone fact given at install, never committed. `<name>-callers` (NetworkPolicy and
AuthorizationPolicy) admit the callers; the Connector's zone gateway in its channel mode is one
(`{serviceAccount: ztd-connector-gateway, podSelector: {app.kubernetes.io/name: ztd-connector-gateway}}`).

**Identity and trust.** The gateway's own certificate is `tlsSecret`, a `kubernetes.io/tls` Secret
issued by the zone PKI with the URI subject alternative name `spiffe://<zone>/gateway`
([ADR-0010](../../../docs/adr/0010-session-attestation-through-cmcd.md), decision 5: a static zone
certificate, never the mesh SVID); `trustCaCert` holds the CA(s) of both zones' gateway certificates.
The zone's attester is `cmcd.address`, the Service of [deployment/helm/cmcd](../cmcd/README.md) in the
management plane, reached over the umbrella's lane `atls-gateway-to-cmcd`; the pods carry the label
`app.kubernetes.io/name=atls-gateway` and the service account `atls-gateway` that lane names
([docs/umbrella-chart.md](../../../docs/umbrella-chart.md)). Workload names start with `name`
(`ztd-…`, the zone's naming rule): `<name>-ingress`, `<name>-egress`.

**Startup check** (`attestation`, on by default): before a role serves, it obtains a fresh report
from the zone's cmcd and requires its measured values to be exactly those of `attestation.zone`, the
zone's attestation configuration as kept in Git (`deployment/attestation/<zone>.json`; the installer
passes the file), verified against `attestation.metadataCaCert` (the installer's metadata CA file,
`ATTESTATION_CA`, unless the zone file gives one)
([Attestation evidence provisioning](../../../docs/attestation-provisioning.md), step 5). A zone whose
evidence is not the one in Git does not serve: the pod exits 2 (report rejected) or 3 (no report) and
records why. Off (`attestation.enabled: false`) only for a render with no attester to ask.

**TRAIN check** (`train`, off by default): once a peer's evidence verified, the gateway asks the zone's
Trust Content Resolver, `train.tcr` (an origin by Service name, reached over the umbrella's lane
`atls-gateway-to-tcr`; an http origin inside the mesh, whose mutual TLS carries it, else https with
`train.caCert`), for the TEEM-sha256 values TRAIN publishes under the peer's identity, and refuses the
peer unless one equals a measurement of its verified evidence
([TRAIN resolution at the handshake](../../../docs/train-resolve.md)). The check runs after the
channel's own verdict and never instead of it; its resolution is cached for `train.ttlSeconds` (the
trust-list staleness window), a failure to consult TRAIN never is, and one resolution has
`train.resolveTimeoutSeconds` (below the channel's 10 s handshake). `train.pointers` names the
trust-scheme pointers for peer identities that carry no trust domain; empty, the pointer is the host of
the peer identity URI. Off (`train.enabled: false`) for a zone or a render without a resolver: the
decision then rests on the attestation verdict alone.

Every decision is one JSON line on stdout: `started` with `evidence_verified` (with `train.enabled`, also the TRAIN entry of its own measurement, without which it does not serve); `established` with
`mutual_attestation`, the peer identity, the channel binding, the TLS version and, with the TRAIN check,
`train` (the entry that vouched for the peer, how many values it held, whether the resolution came
from the cache); `refused` with the reason (`atls: peer does not speak attested TLS 1.3`,
`atls: handshake timed out`, `atls: local attester unavailable`, `evidence_rejected`,
`channel_expired`, …) and, when the TRAIN check refused the attested peer, its `code`
(`CHAN-MEASUREMENT-MISMATCH`, `CHAN-MEASUREMENT-UNPUBLISHED`, `CHAN-ZONE-UNKNOWN`,
`CHAN-TRUST-UNREACHABLE`), its `detail` and the `peer`. No application byte, header or credential is
logged. The gateway reads its configuration at start, so the pod carries the
configuration's digest and a change rolls it. Neither channel port has a probe: a connect to the ingress
port is an attested handshake the gateway records as a refusal, and a connect to the egress port
opens a channel to the peer. Readiness is `GET /healthz` on `healthPort`, which the gateway opens only
once the startup check passed and the role listens: a rollout keeps the verified pod until the new
one serves, and a pod that refuses to serve is never Ready. The pod carries the digest of its
configuration and of the material it reads at start (trust anchors, the zone's attestation
configuration, the metadata CA, the resolver's CA), so a change of any of them rolls it.

Each policy carries its hop (`ztd.facis.io/connector-hop`) and that hop's single L7 owner:
caller-to-gateway and entry-to-upstream `sidecar`, gateway-to-peer and outside-to-entry `none`;
`scripts/ci/check-policy-l7-owner.sh` holds every rendering to that mapping, and
`scripts/ci/check-policy-addresses.sh` declares the two hops that leave the mesh as the only policies
that name an address (ZT-25 governs the mesh). The namespace provides the DNS lane, the xDS lane to
istiod and the lanes to cmcd and to the TCR (the umbrella's); the chart opens none of them.

## From the zone file

`scripts/install-zone/install.sh` installs this chart as release `ztd-atls-gateway` when the zone
file sets `atlsGateway.install: true`, into `atlsGateway.namespace` (the data plane; zone B's
`ztd-m3-b`, beside the entry the ingress forwards to, whose proxy runtime the injector gives every pod
there: the chart refuses a `sidecar.istio.io/proxyImage` override, which zone-policy refuses), with
`atlsGateway.values` as this chart's values, `trustDomain` from `zone.trustDomain` and, unless the
values give it, `attestation.zone` from `deployment/attestation/<zone.name>.json`; `install.sh render
ztd-atls-gateway` renders it the same way, and the policy checks (`scripts/ci/render-zones.sh`) render
it for every shipped zone file that sets it. Each install and upgrade needs the gateway's measurement
record, and stops before its first release unless that measurement is proven in TRAIN
([TRAIN publication step](../../../docs/train-publish.md#the-gate-in-the-lifecycle-step)); a Helm command
of one's own skips that gate. The attester release `ztd-cmcd` is installed first (`cmcd.install`). The two Secrets, `tlsSecret` and the attester's material, are the zone's facts:
created before the releases, never committed.

`ci/values.yaml` (both roles), `ci/egress-only-values.yaml`, `ci/ingress-only-values.yaml`,
`ci/no-startup-check-values.yaml`, `ci/train-values.yaml` (the TRAIN check over an http origin),
`ci/train-https-values.yaml` (over TLS, with the resolver's CA), `ci/tls-upstream-values.yaml` (the
ingress forwarding to a TLS upstream), `ci/fixed-address-values.yaml` (the ingress's fixed address),
`ci/per-node-values.yaml` (the ingress as a DaemonSet, `ingress.perNode`) and
`ci/envoy-caller-values.yaml` (the egress admitting the Connector's zone gateway) carry
documentation addresses and placeholder material for rendering only; `ci/refused/` holds the
values the chart refuses. `scripts/verify-atls-gateway/verify.sh --kind` installs two zones on kind and
proves the channel between them.
