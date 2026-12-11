# Connector gateway

The Zero Trust Connector's zone gateway: the Envoy that forwards application traffic across the zone
boundary ([Architecture §6, Zero Trust Connector routing](../../../docs/architecture.md#zero-trust-connector-routing-zt-26)).
A release has one role.

**Egress** (`egress.enabled`): admits the callers of `egress.callers` (their pods' labels at the network
layer, their service accounts at the mesh layer) on `egress.port`, plain HTTP over mesh mutual TLS, and
forwards every request to the peer zone's entry over TLS that the gateway originates and verifies: the CA
in `egress.peer.caCert`, the subject alternative name `egress.peer.serverName` (default: the address).
Its one lane out of the cluster, to `egress.peer.address`/32 on `egress.peer.port`, is the
CiliumNetworkPolicy `<name>-peer`, which selects the gateway's service account, not a label another pod
could carry; the address is a zone fact given at install, never committed. `<name>-callers` (NetworkPolicy
and AuthorizationPolicy) admit the callers. Each policy carries its hop (`ztd.facis.io/connector-hop`) and
that hop's L7 owner: caller-to-gateway `sidecar`, gateway-to-peer `none`; in the ingress role
outside-to-entry `none` (`<name>-entry`, `<name>-public`) and entry-to-upstream `sidecar` (`<name>-upstream`);
in the channel modes gateway-to-channel and channel-to-entry `sidecar`, and every route policy also carries
`ztd.facis.io/connector-mode` (`channel` or `behind-channel`).
`scripts/ci/check-policy-l7-owner.sh` holds every rendering to that mapping and fails a channel mode that
renders a hop out of the mesh.

**Egress in the channel mode** (`egress.channel.enabled`, off by default): the gateway keeps its own TLS to
the peer entry, its client certificate and its checks, and sends that TLS into the attested-channel egress
of its namespace ([Attested-channel gateway](../../../docs/atls-gateway.md#interface-for-the-routing)),
which carries the bytes, unread, to the peer zone's attested ingress, which delivers them to the peer entry.
The `peer` cluster is `STRICT_DNS` to `egress.channel.service` (default `ztd-atls-gateway-egress`) on
`egress.channel.port` (8080); `egress.peer.address` and `egress.peer.port` are not used. `egress.peer.serverName`
is required, a DNS name: the SNI, the Host sent and the DNS subject alternative name checked on the entry's
certificate (zone B's entry: `ztd-edge.ztd-m3-b.svc.cluster.local`). `egress.peer.connectTimeout` defaults to
15 s in this mode (5 s in the direct mode), above the attested handshake's 10 s, which runs before the
gateway's TLS handshake can complete; the route retries once, only when the request never reached the entry:
a connect failure (a channel refused or not yet open) or a reset before the request was sent
(`connect-failure,reset-before-request`). Never `reset`: a channel cut while a request is in flight would
deliver that request to the entry twice. `egress.peer.maxConnectionDuration` (empty: 14 min in this mode, unset
in the direct mode; `<n>m`, `<n>s` or `<n>m<n>s` of at most four digits each, rendered in seconds) closes each connection to the attested
egress after that time, once idle, letting a request in flight finish: one connection is one attested channel,
cut at 15 min at the latest, so the chart refuses 14m30s or more (the channel's lifetime minus the route's
30 s), and a connection ends before its channel is cut instead of a request in flight getting a 503.
`egress.channel.maxConnections` (default 100, an integer from 1 to 127; the chart refuses 0 and 128 or more) is
the `peer` cluster's circuit breaker (`max_connections`), rendered in this mode only: the attested gateway
accepts at most 128 connections per role, and Envoy's own default is 1024. Above the threshold a request waits
in Envoy's queue for a free connection, within the route's 30 s timeout, instead of a connect left unaccepted
until the 15 s connect timeout. The 128
are per attested egress: the sum of this value over every zone gateway sending into the same attested egress,
plus two per gateway (Envoy's documentation bounds its overshoot by one connection per endpoint and connection pool: one
endpoint, two workers; not measured here), must
stay at or below 128 (one gateway at the default: 102; kind's proof runs two at 60). The gateway then has no lane
out of the cluster: `<name>-peer` is not rendered, and `<name>-channel` (NetworkPolicy, hop
`gateway-to-channel`, owner `sidecar`) is its lane to the attested egress pods (`app.kubernetes.io/name:
atls-gateway`, `app.kubernetes.io/component: egress`) on that port, with `<name>-dns` to the cluster DNS
(`egress.channel.dns`, 53 by default, 8053 on the zones). The attested egress's `egress.callers` must admit
this gateway (`{serviceAccount: ztd-connector-gateway, podSelector: {app.kubernetes.io/name:
ztd-connector-gateway}}`).

**Ingress** (`ingress.enabled`): the zone's entry. TLS terminated with `ingress.tlsSecret` on
`ingress.port` behind a Service of `ingress.service.type`, every request routed to the Service
`ingress.upstream.name` of the namespace, whose own rules must admit this release's identity
(`<trust domain>/ns/<namespace>/sa/<name>`) and pods. Mutual TLS is off on the entry's port only
(`<name>-tls`); `<name>-public` admits that port.

**Ingress behind the channel** (`ingress.behindChannel.enabled`, off by default): the zone's public address
belongs to the attested-channel ingress, which forwards the peer's TLS, unread, to this entry. The Service is
`ClusterIP` with the pod's own port (`ingress.port`, 8443, named `https`; `ingress.service.type` must be
`ClusterIP`, and `ingress.service.port` and `ingress.sourceRanges` are not used), without
`helm.sh/resource-policy: keep`. The port stays under the namespace's mesh mutual TLS (STRICT; no `<name>-tls`):
`<name>-entry` admits only the attested ingress's pods (hop `channel-to-entry`, owner `sidecar`), and
`<name>-channel` (AuthorizationPolicy, in place of `<name>-public`) admits only its identity,
`<trustDomain>/ns/<namespace>/sa/atls-gateway` (`ingress.behindChannel.serviceAccount`), on that port, with
no HTTP field (the port carries TLS). `trustDomain` is required in this mode. The TRAIN allow list below works
unchanged: the client certificate the entry sees is the peer gateway's own.

**The TRAIN allow list** (`ingress.peerAllowList`, off by default; ZT-18): the entry demands a client
certificate issued by `clientCaCert` and asks `connector admit-peers`, a second container of the pod (the
connector image), before forwarding each request. The peer is admitted only when a subject alternative
name of its certificate is an active service of the framework's trust list, retrieved from `tspaUrl` and
verified under `issuerDid`; refused otherwise (403 `CHAN-ZONE-UNKNOWN`, or 503 `CHAN-TRUST-UNREACHABLE`
while the list cannot be retrieved or verified). `<name>-trust-list` is the pod's lane to the TSPA and the
DID document's host, given as NetworkPolicy rules in `egress` (selectors, no addresses). The egress role
presents its certificate with `egress.peer.clientTlsSecret`. See
[TRAIN allow list of the zone entry](../../../docs/connector.md#train-allow-list-of-the-zone-entry-zt-18).

Both roles log one JSON line per request on stdout (time, role, method, path, status, upstream, user agent,
request id; no credential, body or other header). The egress role adds `peer`, the peer entry's server name
(its address in the direct mode without a server name): in the channel mode `upstream` is the address of the
local attested egress Service, so `peer` is the field that names the peer in both modes. Envoy reads its configuration at start, so the pod
carries the configuration's digest and a route change rolls it.

The namespace provides the DNS lane and the xDS lane to istiod (a plane namespace's baseline, or
`ztd-dns`/`ztd-mesh-control` in `ztd-m3-b`); the chart opens neither. The image is the pinned Envoy by
digest; an admission-labelled namespace needs the admitted mirror. The injected proxy's image comes from the
injector (`mesh.namespaceProxyImages` of the umbrella); no image-override annotation is admitted in a plane
namespace, so `podAnnotations` carries other annotations only.

Adopting an entry applied by hand (zone B's `ztd-edge`): `helm upgrade --install ztd-edge . --take-ownership
--force-conflicts` with `name: ztd-edge` and the ingress values; the Service is updated in place, so it
keeps its UID, node port and load-balancer address, and the Deployment rolls once. The hand-applied pod
has no preStop pause, so a call in flight while it is replaced can fail; the chart's pod pauses 5 s before
it stops, and its own rollouts lose no call. An uninstall keeps the entry's Service (`helm.sh/resource-policy: keep`). Remove the hand-applied
rule `ztd-m3-edge-public` afterwards: `ztd-edge-public` replaces it. `scripts/verify-connector-routing/kind.sh`
rehearses exactly this.

`ci/values.yaml` (egress), `ci/ingress-values.yaml`, `ci/allowlist-values.yaml`, `ci/client-cert-values.yaml`,
`ci/channel-values.yaml` (egress in the channel mode) and `ci/behind-channel-values.yaml` (the entry behind the
channel, with the allow list) carry documentation addresses for rendering only; `ci/refused/` holds the values
the chart refuses. The composed render of each zone (`deployment/helm/ztd/ci/composition/`: both gateway
charts, and in zone B the Participant from `deployment/helm/application-service`) is checked by
`scripts/ci/check-policy-l7-owner.sh` and `scripts/ci/check-policy-addresses.sh`.
