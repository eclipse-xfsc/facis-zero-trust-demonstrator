# Attested-channel gateway

The gateway is the one endpoint of a zone that speaks attested TLS to the peer zone (ZT-28, ZT-65;
SRS 5.2). It carries application streams between the zones over a channel whose two ends have
verified each other's evidence, bound to the TLS session; the streams themselves, HTTP or gRPC,
headers, bodies and trailers, cross byte for byte. The channel itself is the library `internal/atls`
([Attested channel control](attested-channel.md)); this page is the process around it, its image,
its chart, the attester beside it, and the proof that two zones establish the channel.

## The process

`cmd/connector-gateway` runs one role per process over `internal/connectorgateway`:

| Role | Listens | Dials | What it is |
|---|---|---|---|
| `ingress` | an attested listener (`atls.Listen`) on the entry port | plain TCP to one in-zone upstream, through the mesh | the zone's attested entry |
| `egress` | plain TCP from the zone's callers, through the mesh | an attested channel (`atls.Dial`) to the peer zone's ingress | the zone's attested exit |

Both roles require mutual attestation and refuse to start in any other mode; neither has a plain-TLS
path. Each stream's lifetime is bounded by the channel verdict's (`ValidUntil`, 15 minutes by
default): a pooled HTTP/2 stream does not outlive the evidence it was admitted on.

The configuration is one JSON file (`--config`, default `/etc/gateway/gateway.json`, unknown fields
refused): `role`, `listen`, `target`, `certificate`, `key`, `ca`, `cmcd`, `peerIdentity`, and the
optional `attestation` block of the startup check below.

**Decisions.** Every decision is one JSON line on stdout, never application metadata or
credentials:

| `decision` | `reason` | When |
|---|---|---|
| `started` | `evidence_verified` | the startup check passed; the role serves |
| `refused` | `evidence_rejected`, `attester_unavailable` | the startup check failed; the process exits (2, 3) and serves nothing |
| `established` | `mutual_attestation` | a channel opened: `peer` (the identity expected and found), `binding` (RFC 9266, the same at both ends), `tlsVersion` (772, TLS 1.3) |
| `refused` | the refusal's sentinel (`atls: peer does not speak attested TLS 1.3`, `atls: handshake timed out`, `atls: local attester unavailable`, `atls: peer certificate identity rejected`, …), `upstream_unavailable`, `channel_expired` | a handshake or stream was refused or ended by the gateway |

The record is the proof's input: the two zones' records of one channel must carry the same binding.

**Startup check (fail closed).** With the `attestation` block, the role first does what
[Attestation evidence provisioning](attestation-provisioning.md) calls step 5: it obtains a fresh
report from the zone's cmcd and verifies it in process (`provision.Check`) against the metadata CA
(`metadataCA`) and the zone's attestation configuration as kept in Git (`zone`,
`deployment/attestation/<zone>.json`): every verified measured value must be exactly the configured
one, and the aggregate the evidence signs must be the configuration's. A zone whose evidence is not
the one in Git does not serve: exit status 2 when a report was obtained and rejected, 3 when none
could be obtained, after recording the refusal. The check runs at start, and the readiness endpoint
(`health`, `GET /healthz`) opens only after it passed and the role listens; the chart puts the
digest of the configuration and of the material read at start (trust anchors, the zone's
attestation configuration, the metadata CA) on the pod, so a change of any of them rolls the pod,
and the new pod checks the new inputs before it is Ready. The rollout keeps the previously verified
pod serving until then: a change that the attester's evidence does not match leaves the new pod
exiting 2 and the entry on the configuration it was verified against.

The unit tests of the binary (`cmd/connector-gateway/main_test.go`) run two processes' worth of roles
over the test attesters and hold the decisions, the refusals, the configuration refusals and the
startup gating; `TestGatewayProof` (`internal/connectorgateway`) and the ZT-19 BDD row hold the
channel itself over two real `cmcd` processes.

## Image

`deployment/docker/atls-gateway`: the binary at `/atls-gateway` on an empty base, user 65532, built
with CGO off and CMC's tags `nodefaults,grpc` (the gRPC attester stays; the in-process backend and
the TEE drivers, one of which needs cgo, are left out; [attester selection](attested-channel.md#attester-selection-and-builds)).
The path and user are those the zone's attestation configuration measures
(`deployment/attestation/<zone>.json`); its `rootfs_sha256` stays a mock value, since nothing measures
a running container ([ADR-0011](adr/0011-mock-tee-evidence-format-and-provisioning.md)). The image is
built, scanned, signed and released by the pipeline like every other context under
`deployment/docker/` ([CI/CD](ci-cd.md)).

`deployment/docker/cmcd`: CMC's `cmcd` at the version `go.mod` pins, built in a scratch module from
that version, with the tags `nodefaults,grpc,socket,sw` (the `socket` tag is required by cmcd's gRPC
server at this version). The dependencies CMC shares with the repository (containerd, go-jose,
go-attestation, `x/crypto`, `x/net`, `x/text`, grpc, protobuf) are raised to the versions the
repository's `go.mod` pins, the ones the image scan holds every Go image to, so the attester ships
the same patched libraries as the gateway built against it. The configuration selects the gRPC API
alone.

## Charts

Two releases of a participant zone, installed by the zone installer from the zone file
([deployment/helm/atls-gateway/README.md](../deployment/helm/atls-gateway/README.md),
[deployment/helm/cmcd/README.md](../deployment/helm/cmcd/README.md)):

| Release | Plane | Zone file | Pods |
|---|---|---|---|
| `ztd-cmcd` | management | `cmcd.install`, `cmcd.namespace`, `cmcd.values` | `app.kubernetes.io/name=cmcd`, service account `cmcd`, Service `cmcd` |
| `ztd-atls-gateway` | data (zone B: `ztd-m3-b`, beside its entry) | `atlsGateway.install`, `atlsGateway.namespace`, `atlsGateway.values` | `app.kubernetes.io/name=atls-gateway`, service account `atls-gateway`; one Deployment per role, or for the ingress a DaemonSet with one pod on every node (`ingress.perNode`) |

The labels and accounts are the umbrella's contract for the lanes `atls-gateway-to-cmcd` and
`atls-gateway-to-tcr` ([Umbrella chart](umbrella-chart.md)): the network lane and the mesh allow rule
from the gateway's namespace to cmcd are the umbrella's and zone-policy's, not the charts'. Their
source is `atlsGateway.namespace` when the zone sets it (`namespaceOf: atlsGateway` in the rows), the
data plane otherwise. In `ztd-m3-b` the pods take that namespace's proxy runtime from the injector, as
every pod there does; the chart refuses a `sidecar.istio.io/proxyImage` override, which zone-policy's
capture rule would refuse at admission. No chart and no installer creates `atlsGateway.namespace`, and
none should: `ztd-m3-b` is the zone's own namespace, with its own proxy runtime and admission. The
zone's operator creates it before the install, with the zone's mesh label (`istio-injection: enabled`
in `mesh.mode: sidecar`, or `istio.io/rev` with `mesh.revision`) and a plane label `ztd.facis.io/plane`
(zone-policy's ClusterSPIFFEID registers pods only in namespaces carrying it): the identity rules there
(the entry's `-upstream`, the Participant's `-entry`) hold only for pods with a sidecar and an SVID
under the zone's mesh-wide STRICT mutual TLS. The installer checks that the namespace exists, not its
labels. Only the two-zone kind proof
(`scripts/verify-connector-channel/kind.sh`) creates a stand-in for it on its throwaway cluster, from
`scripts/verify-connector-routing/fixtures/m3-namespace.yaml`, in the operator's place. Because the umbrella renders `allow-atls-gateway-to-cmcd-egress`
and `allow-atls-gateway-to-tcr-egress` there whenever `atlsGateway.namespace` is set, even with
`atlsGateway.install: false`, `scripts/install-zone/install.sh install` checks it after rendering and stops
before it changes the cluster, naming the namespace and the release, when it does not exist
([Zone installer](https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/tree/main/scripts/install-zone)). What the gateway
chart adds is its own two edges and their hops:

| Hop | Policy | Layer | L7 owner |
|---|---|---|---|
| caller-to-gateway (egress) | `<name>-callers` NetworkPolicy by the callers' labels; `<name>-callers` AuthorizationPolicy by their principals | mesh mutual TLS | sidecar |
| gateway-to-peer (egress) | `<name>-peer` CiliumNetworkPolicy: the gateway's service account and the egress role (`app.kubernetes.io/component: egress`, so the ingress pods of the same account get no lane out) to the peer ingress's address/32 and port, the namespace's one lane out | the attested channel | none |
| outside-to-entry (ingress) | `<name>-entry` NetworkPolicy from `ingress.sourceRanges` (and, on a LoadBalancer, the Service's `loadBalancerSourceRanges`); `<name>-tls` PeerAuthentication STRICT with the entry port DISABLE; `<name>-public` AuthorizationPolicy for that port | the attested channel | none |
| entry-to-upstream (ingress) | `<name>-upstream` NetworkPolicy to the upstream's pods and port; the upstream's Service port is opaque to the sidecar, a TCP port (`tcp`, `tcp-…`) or a TLS port (`tls`, `tls-…`, `https`, `https-…`), by its `appProtocol` when set (it decides over the name, as in Istio) and by its name otherwise, never an HTTP one (`http…`, `grpc…`, `appProtocol: http`) and never UDP, since the bytes carry the peer zone's Host header and an HTTP port would have the sidecar route by it; `ingress.upstream.protocol` (`tcp` or `tls`) says which, and the composed render checks it against the upstream's Service | mesh mutual TLS | sidecar |

Mesh mutual TLS is off on the entry port because the peer's egress is not a workload of this mesh:
the channel's own TLS 1.3, its mutual authentication under the zone PKI and its mutual attestation
replace it on that port and nowhere else. The capture annotations that would exclude the port from
the sidecar are refused at admission in a plane namespace (zone-policy's capture rule), so the
port-level setting is the one mechanism. The two hops that leave the mesh are the only policies of
a zone that name an address; `scripts/ci/check-policy-addresses.sh` declares them as the connector
gateway's and refuses every other address, and `scripts/ci/check-policy-l7-owner.sh` holds each hop
to its owner.

The attester's material and the gateway's certificate are zone facts, Secrets created before the
releases and never committed: `cmcd-material` (the signed reference metadata, the measurement log
and the metadata CA, as the pipeline delivers them) in the management plane, and the
`kubernetes.io/tls` Secret of the gateway's zone certificate (URI SAN `spiffe://<zone>/gateway`,
issued by the zone PKI) in the data plane. Both zones' gateway CAs are the trust anchors each
gateway is given.

## Interface for the routing

How the Connector's zone gateway (`deployment/helm/connector-gateway`) composes with this gateway:
**TLS inside aTLS**. The zone gateway keeps its own TLS to the peer zone's entry, and the attested
gateways carry those bytes between the zones without terminating or reading them. The six hops, their
identities, policies and owners are in [Zero Trust Connector routing](architecture.md#through-the-attested-channel).
This is the interface the routing (from Ingress or Gateway API resources, ZT-34) and a GatewayClass
operator build against.

**The egress side (zone A).** The attested egress listens on `egress.port` (8080), Service
`<name>-egress`, port name `tcp-egress`: plain TCP over mesh mutual TLS, carrying whatever the caller
sends, here the zone gateway's TLS. Its admitted caller is the zone gateway, in the same namespace:
`egress.callers` lists `{serviceAccount: ztd-connector-gateway, podSelector: {app.kubernetes.io/name:
ztd-connector-gateway}}` (identity at the mesh layer, labels at the network layer). The Host the peer
entry sees is inside the TLS: the zone gateway's `egress.peer.serverName`, also its SNI and the DNS name
it checks on the entry's certificate.

**The ingress side (zone B).** The attested ingress forwards every stream, unchanged, to
`ingress.upstream`, a Service of its own namespace: the entry `ztd-edge` on 8443, port name `https`
(`ingress.upstream.protocol: tls`), under mesh mutual TLS STRICT. So the attested gateway is installed in
the entry's namespace, `ztd-m3-b`. The entry admits only the attested ingress's pods and identity
(`<trustDomain>/ns/ztd-m3-b/sa/atls-gateway`) in its `ingress.behindChannel` mode, and the zone's public
address becomes the attested ingress's. Zone B's balancer sends connections to every node, and the
ingress's Service keeps `externalTrafficPolicy: Local`: the pod sees zone A's egress address, so its
`<name>-entry` lane and the Service's `loadBalancerSourceRanges` both admit that one address, and a node
without a ready ingress pod drops what it is sent. So zone B sets `ingress.perNode`: the ingress runs as a
DaemonSet, one pod on every node (a new node gets its own), behind the same Service and lane, and its
rolling update starts a node's new pod before it stops the old one (`maxSurge: 1`, `maxUnavailable: 0`).
`scripts/ci/check-per-node-ingress.sh` (with its test, in CI) renders the chart with
`ci/per-node-values.yaml` and fails unless the ingress is that one DaemonSet, with no ingress Deployment,
the egress a Deployment and the Service on `Local`.
The chart refuses `Cluster` for the ingress: it rewrites the source of a connection that crossed nodes
to a node's address, which the lane would then have to admit. The balancer's `loadBalancerSourceRanges`
applies to the balancer's address only: a direct connection to a node port is refused by the pod's
`<name>-entry` lane, which under `Local` sees the true source. A pod on every node means every node the
scheduler may use: the chart refuses `ingress.perNode` with a non-empty `nodeSelector`, and a tainted
node gets no ingress pod and under `Local` drops its share of the calls (the chart cannot see the
nodes, so the rollout checks a ready ingress pod on every node). Kind's proofs leave `ingress.perNode`
off: each zone has a control plane and one worker, and the gateway's pods are pinned to the worker.

**Gateway API mapping.** With an operator, the egress side is an `HTTPRoute` per peer zone whose
`backendRef` is the attested egress Service and port (`ztd-atls-gateway-egress`, 8080), a
`BackendTLSPolicy` on that backend with `hostname` the peer entry's server name and the peer entry's CA
as its validation, and the client certificate from the Gateway's `tls.backend.clientCertificateRef`. On
the ingress side the operator writes the attested ingress's `ingress.upstream`. Without an operator,
the same values are the zone gateway's channel-mode values (`egress.channel`, `egress.peer.serverName`,
`egress.peer.caCert`, `egress.peer.clientTlsSecret`) and the entry's `ingress.behindChannel`.

| Written by the routing or the operator | Zone facts (the zone file and its Secrets) |
|---|---|
| `egress.port`, `egress.callers`; `ingress.upstream` (`name`, `port`, `protocol`); per peer: its name, its entry's server name and CA (the zone gateway's `egress.peer.name`, `serverName`, `caCert`) | the peer's attested ingress address and port (`egress.peer.address`, `egress.peer.port`), the peer gateway's identity; the Secrets (`tlsSecret`, the zone gateway's client certificate, the entry's certificate); `attestation`, `cmcd.address`, `trustDomain`; `ingress.sourceRanges`, `ingress.service.loadBalancerIP`, `ingress.perNode` (`ingress.service.externalTrafficPolicy` stays `Local`, the only value the chart accepts); `atlsGateway.namespace` |

**Health.** Each role's readiness is `GET /healthz` on `healthPort`, opened only once the startup check
passed and the role listens; nothing probes the channel ports (a connect to the egress port opens a
channel to the peer, a connect to the ingress port is a handshake recorded as a refusal). The channel's
state is in the decision records (`established`, `refused` with its reason), not in a probe.

**Stream lifetime and retry.** The egress dials and attests after it accepts the caller's connection
(handshake up to 10 s), so the zone gateway's connect timeout is 15 s in its channel mode
(`egress.peer.connectTimeout`); its route timeout stays 30 s, which holds the worst case of two
attempts of 10 s. A stream is cut no later than the earlier of 15 minutes and the end of the peer's
evidence. The zone gateway retries a request once, and only when the request never reached the entry:
on a connect failure (a channel refused or not yet open) or a reset before the request was sent
(`retry_on: connect-failure,reset-before-request`). Never `reset`: it also retries after a reset of a
request already sent, and with the channel cut while a `POST` was in flight (Envoy 1.36.10, the real
gateways) the entry received that `POST` twice while the caller saw one answer. A request cut in flight
is not repeated; to keep that from happening at the channel's end, the zone gateway closes each
connection to the attested egress after `egress.peer.maxConnectionDuration` (14 minutes in the channel
mode), once it is idle and letting a request in flight finish, so a connection ends before its channel
is cut. The duration must stay below the channel's lifetime minus the route timeout (15 min − 30 s); the
chart refuses 14m30s or more. The attested gateway accepts at most 128 connections per role; a further
one is not accepted and waits until the zone gateway's connect timeout. In its channel mode the zone gateway
caps its connections to the attested egress with the `peer` cluster's circuit breaker (`max_connections`)
from `egress.channel.maxConnections`, 100 by default; the chart refuses 0 and 128 or more. Above it a
request waits in Envoy's queue for a free connection, within the route's 30 s timeout. Envoy's documentation
bounds its overshoot of the cap by one connection per endpoint and connection pool (one endpoint, two
workers: two more; not measured here), and the 128 are per attested egress: the sum of the caps of every
zone gateway sending into the same attested egress, plus two per gateway, must stay at or below 128 (one
gateway at the default: 102; kind's proof runs two at 60). The retry rule and the presence of the duration
and the cap are fixed in the chart's template, not values, so `scripts/ci/check-channel-route.sh` (with its test, in CI) fails any channel-mode render whose route retries
on anything but `connect-failure` and `reset-before-request` or more than once (`num_retries` must be
set, 0 or 1), or whose `peer` cluster has no `max_connection_duration` below 870 s or no `max_connections`
from 1 to 127.

**A stopping ingress pod.** A stopping pod's preStop hook waits 5 s; then, on SIGTERM, the attested
gateway closes every connection it holds (read from the gateway's code, not measured in a rollout). An idle channel ends
cleanly, and the zone gateway opens a new one on its next request. A request in flight gets 503 and is
not repeated (the retry rule above), as when a channel is cut at the end of the peer's evidence. The
DaemonSet's update (`maxSurge: 1`, `maxUnavailable: 0`) keeps a ready pod on every node for new
connections, but does not protect the channels already open on the pod that stops; the same holds for
the one-replica Deployment. Letting a request in flight finish before the pod stops is a change to the
gateway, not to the chart.

**The channel's limits.** The routing and the zone gateway stay within them:

| Limit | Value | What it means for the composition |
|---|---|---|
| Attested handshake | up to 10 s, the wait for a handshake slot included | the zone gateway's 15 s connect timeout |
| Handshakes at once | 8 per gateway process (per ingress pod: with `ingress.perNode`, 8 on each node) | a connection that sends nothing holds a slot for up to 10 s: the ingress's `sourceRanges` admits the peer zone's egress address only, at the balancer (`loadBalancerSourceRanges`, on the peer's own address) and on the pod's lane (`<name>-entry`); the chart refuses a range wider than /16, more than 8 ranges, a range with host bits set, and a range or gateway address in `0.0.0.0/8`, loopback, link-local, multicast or `240.0.0.0/4` |
| Connections | 128 per role | the zone gateway's connections to the attested egress count against it; held by its circuit breaker (`egress.channel.maxConnections`, default 100; the sum over the zone gateways on one attested egress, plus two each, at most 128), checked by `scripts/ci/check-channel-route.sh` |
| Channels | one per zone-gateway connection | 40 concurrent requests from the zone gateway open 40 channels |

## Proof: two zones on kind

`scripts/verify-atls-gateway/verify.sh --kind [--out DIR]` creates two kind clusters with Cilium as
the zones run it, installs each as a participant zone through `scripts/install-zone` (umbrella,
SPIRE, Istio sidecar mode, zone-policy), provisions each zone's evidence as the pipeline does (render
from Git, sign with `metatool` under a metadata CA created for the run), hands it over as Secrets,
installs `ztd-cmcd` and `ztd-atls-gateway` (both roles) from the zone file, and runs:

| Check | Shows |
|---|---|
| startup | each gateway role recorded `started`/`evidence_verified` before serving |
| A → B, B → A | a caller's HTTP request in one zone, through its egress and the peer's ingress, answered by the peer's echo; both ends recorded one channel: mutual attestation, TLS 1.3, the same binding, the peer identity each expected |
| plain TLS | a TLS client outside the zone PKI, speaking no attestation, at zone B's entry from outside the mesh: no application answer, the refusal recorded |
| attester | zone A's cmcd scaled to zero: the next channel is refused (`atls: local attester unavailable`), the caller gets no answer; the attester back, the next call goes through |
| tamper | zone A's attestation configuration changed in place (another rootfs digest) and the ingress restarted: the new pod exits 2 with `evidence_rejected` and is never Ready, so the rollout keeps the verified pod serving; restored, the new pod serves and zone B's call is answered again |

The peer is reached at the peer zone's worker node and the entry's NodePort over kind's Docker
network; the entry's network lane admits that network, and `externalTrafficPolicy: Local` keeps the
source address the lane sees. The run's records (the gateways' decisions, the installer and tool logs,
`environment.json`, `verdict.txt`) go to `--out`; the committed evidence is
[docs/evidences/atls-gateway-kind-2026-11-25](evidences/atls-gateway-kind-2026-11-25/README.md) (17
checks, all passed, ten and a half minutes from two empty clusters).
On the zones the same releases take the peer's entry address and the zone PKI's certificates as zone
facts; the CUG interconnect (SRS 2.4.3) is the transport this hop will run over.

## Not covered here

- **TRAIN at the handshake.** The peer's measurement is verified against the configuration the
  attester holds, not yet against TRAIN: the resolver of the TRAIN work plugs into
  `atls.Config.PeerVerifier` ([Attested channel control, interface](attested-channel.md#interface))
  when that work lands.
- **The Connector's routing on the zones.** The composition with the Connector's zone gateway is
  rendered by both charts, checked by the policy checks and proven on two kind zones
  (`scripts/verify-connector-channel/`, its README; record
  [docs/evidences/connector-channel-kind-2026-11-30](evidences/connector-channel-kind-2026-11-30/README.md),
  six checks); on the zones the inter-zone hop stays the Connector routing over verified TLS until the
  rollout installs it ([Specifications](specifications.md)). B → A, and an entry for zone A, are not
  part of it. The proof cuts the channel by replacing zone A's attested egress pod, not by letting the
  peer's evidence end: that the attested gateway closes a channel at the end of the peer's evidence is
  tested in Go (`TestChannelExpires`, `internal/connectorgateway`); the zone gateway's next request is
  observed on kind after the pod's cut only, not after a cut at the end of the evidence.
- **The TCR lane** stays reserved until the TCR has a chart.
- **Real measurement.** The attester signs a measurement log rendered from Git; nothing measures the
  running container.
