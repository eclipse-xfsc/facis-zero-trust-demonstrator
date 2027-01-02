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
certificate (zone B's entry, for A → B: `ztd-edge.ztd-m3-b.svc.cluster.local`; zone A's entry, for B → A:
`ztd-edge.ztd-data.svc.cluster.local`). `egress.peer.clientTlsSecret` is optional in the chart; on the zones
both zone gateways present one, since both entries run the TRAIN allow list. `egress.peer.connectTimeout` defaults to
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
stay at or below 128 (one gateway at the default: 102; kind's proof runs two at 60), with the trust-list
tunnel's pool (below) adding its one connection and two more for its overshoot (one gateway at the default:
105; kind: 127). The gateway then has no lane
out of the cluster: `<name>-peer` is not rendered, and `<name>-channel` (NetworkPolicy, hop
`gateway-to-channel`, owner `sidecar`) is its lane to the attested egress pods (`app.kubernetes.io/name:
atls-gateway`, `app.kubernetes.io/component: egress`) on that port, with `<name>-dns` to the cluster DNS
(`egress.channel.dns`, 53 by default, 8053 on the zones). The attested egress's `egress.callers` must admit
this gateway (`{serviceAccount: ztd-connector-gateway, podSelector: {app.kubernetes.io/name:
ztd-connector-gateway}}`).
In every mode the hop to the entry is TLS 1.3 only (minimum and maximum: Envoy's upstream maximum is
otherwise 1.2). In this mode the access record adds `tls`, the version negotiated with the entry.

**The trust-list tunnel** (`egress.tunnel`, off by default, channel mode only): a second listener on
`egress.tunnel.port` (8081), a Service port named `tcp-tunnel` so the sidecars carry it as opaque TCP, on
which the gateway proxies an HTTP `CONNECT` for exactly one authority, `egress.tunnel.authority` (the
host:port of TRAIN's public read-only entry), to `peer` unchanged: no `connect_config` (the tunnel is not
ended here), no authority rewrite, route timeout 0, and the high route priority, which gives the tunnels a
connection pool of their own in `peer`, capped at one connection (a second tunnel waits for it): on the
default priority a `CONNECT` would take an idle connection of the application route, one attested channel,
and end it with the tunnel. The reader of the zone's entry runs its own TLS to the
public entry inside it, and the peer zone's entry ends the tunnel (`ingress.tunnel` there). Any other
authority, and any request that is not a `CONNECT`, finds no route (404). A tunnel ends after
`egress.tunnel.maxStreamDuration` (default 5m; `<n>m`, `<n>s` or `<n>m<n>s`), which the chart refuses at
14m30s or more, as `maxConnectionDuration`. Its record carries `authority` and `tls`.

The tunnel port has one caller, `egress.tunnel.caller` (default the entry `ztd-edge`: its pods' labels and
its service account), and each layer refuses any other by itself:

| Layer | What admits the caller | What refuses every other |
|---|---|---|
| mesh | `<name>-tunnel` (AuthorizationPolicy, hop `caller-to-gateway`, owner `sidecar`, the port without an HTTP field): the caller's principal on that port | the mesh's default deny: no other rule names the port. A pod with the caller's labels and another account is refused here, and only here |
| network | `<name>-tunnel` (NetworkPolicy): the caller's pods on that port, over TCP | `<name>-tunnel-others` (CiliumNetworkPolicy, `ingressDeny`): the port denied to every pod of the namespace that lacks a label of the caller. A pod with the caller's account and other labels is refused here, and only here |

The deny is needed because Kubernetes policies only add: in a plane namespace the umbrella's
`allow-intra-plane` admits every pod of the namespace to every port, the tunnel port included, and the
tunnel's own NetworkPolicy cannot take that back. A deny rule of Cilium goes before every allow, Kubernetes
policies included. It selects the gateway's pods, names that port alone, admits nothing, and leaves the
application port to `allow-intra-plane` and the mesh as before. It reaches the pods of the gateway's
namespace; from another namespace or an address no rule admits to the port (the namespace's
default deny), and the route check fails a render in which one does. It does not reach the gateway's own
node: the deny selects pods by label and names no host, and Cilium by default admits a node's own host to
the pods on it, so that node's host and a pod on its host network reach the port at the network layer
(measured on kind, Cilium 1.20.2: a TCP connection from the host of the gateway's own node to the pod's
tunnel port was made, one from the zone's other node got no answer in 10 s) and
are held by the mesh layer alone, which requires the caller's identity (the chart renders no deny of the
host: its effect on the kubelet's probes of the gateway was not established). The tunnel therefore needs Cilium, as
every meshed zone does (the umbrella refuses a mesh without it). Whether a pod lacking the label counts as
not carrying its value is Cilium's reading of `NotIn`, measured by the kind proof
(`tunnel-port-network-layer`, with a pod of another value and a pod without the label, each shown to reach
the gateway's application port from the same pod before and after the refusal); the mesh layer by
`tunnel-port-mesh-layer`. The kind proof measures the Cilium its clusters are set up with, 1.20.2
(`scripts/verify-atls-gateway/verify.sh`), and records the running version; the zones run
1.19.6, and for that version the two behaviours the deny rests on (a deny goes before every allow, a pod
without the key matches `NotIn`) are established from Cilium's source and documentation, not measured.

The chart refuses the tunnel without `egress.channel.enabled`, with an authority that is not exactly one
`host:port` (a list, a second authority, a wildcard), with a port equal to `egress.port`, or without a
caller. Two rules hold for `egress.tunnel.caller` and for every `egress.callers` entry alike: the service
account is one exact name (`*` and `ztd-*` are wildcards in a mesh principal), and the labels are not
empty, each a label key with a non-empty value. One rule holds for `egress.tunnel.caller` only: its
selector names the workload by `app.kubernetes.io/name` (an `egress.callers` entry may select by any
label). `trustDomain`, the first part of every principal, must be a name.
`scripts/ci/check-channel-route.sh` fails a render in which
any rule, of any policy, admits more or other than that one caller to the tunnel port (a second principal,
a namespace, every pod, an address range, a rule without ports), in which no policy names the port, or in
which the deny is missing or is not exactly the one above (another port, other pods, another label, an
allow). A rule counts for the port whatever pods or namespace its policy selects, and however it names the
port: the number, the container port's name (`tcp-tunnel`), a range that holds it (`endPort`), a mesh
operation with `notPorts` only. The one rule of each layer names the port by its number alone (over TCP in
the NetworkPolicy), and a rule the check cannot read (a port name that no container port of the render
carries, a mesh port that is not a number, ports that are not a list, a spec that is not a mapping) fails
it. It reads NetworkPolicy, AuthorizationPolicy and the Cilium policies (a Cilium rule that admits to the
port fails), and the items of a `List`. For a release of the composition it also reads the policies of the
zone's other releases that can select the gateway's pods (its namespace, the mesh's root namespace
`istio-system` for a mesh rule, a cluster-wide Cilium policy): there the umbrella's `allow-intra-plane` is
left out only because the deny overrides it, a rule that admits pods of the namespace alone, and any rule
open to another namespace or an address fails. Of the shipped zones it reads one render the same way:
`zones/zone-a.ztd-connector-gateway.yaml`, the one zone file that sets the tunnel, layered on
`ci/values.yaml` and `ci/channel-values.yaml` (the file is what an upgrade adds to a running release, and
the release's other values are given at install), with the policies of the shipped zone A's render
(`deployment/helm/ztd/zones/zone-a.yaml`). The other zone files are not read: zone B's zone gateway has no
tunnel port, and the two entries need values given at install. The tunnel's listener carries the tunnel route alone, and
its match is one exact authority and nothing else (no `invert_match`, no second route).

**Ingress** (`ingress.enabled`): the zone's entry. TLS terminated with `ingress.tlsSecret` on
`ingress.port` behind a Service of `ingress.service.type`, every request routed to the Service
`ingress.upstream.name` of the namespace, whose own rules must admit this release's identity
(`<trust domain>/ns/<namespace>/sa/<name>`) and pods. Mutual TLS is off on the entry's port only
(`<name>-tls`); `<name>-public` admits that port. The entry resumes no TLS session, by ticket or by
session cache, in every mode: each connection makes the full handshake, and where the entry requires a
client certificate (the allow list on) it is checked again on each one, so a session cannot outlive a
change to the client CA or to the allow list's certificate requirement (Envoy advisory
GHSA-cgpp-6xcr-2533).

**Ingress behind the channel** (`ingress.behindChannel.enabled`, off by default): the zone's public address
belongs to the attested-channel ingress, which forwards the peer's TLS, unread, to this entry. The Service is
`ClusterIP` with the pod's own port (`ingress.port`, 8443, named `https`; `ingress.service.type` must be
`ClusterIP`, and `ingress.service.port` and `ingress.sourceRanges` are not used), without
`helm.sh/resource-policy: keep`. The port stays under the namespace's mesh mutual TLS (STRICT; no `<name>-tls`):
`<name>-entry` admits only the attested ingress's pods (hop `channel-to-entry`, owner `sidecar`), and
`<name>-channel` (AuthorizationPolicy, in place of `<name>-public`) admits only its identity,
`<trustDomain>/ns/<namespace>/sa/atls-gateway` (`ingress.behindChannel.serviceAccount`), on that port, with
no HTTP field (the port carries TLS). `trustDomain` is required in this mode. The TRAIN allow list below works
unchanged: the client certificate the entry sees is the peer gateway's own. The entry accepts TLS 1.3 only, as in
every mode, and in this mode its access record adds `tls`, the version the zone gateway negotiated.

**The end of the trust-list tunnel** (`ingress.tunnel`, off by default): a `CONNECT` for exactly one
authority, `ingress.tunnel.authority`, from a peer the allow list admitted, is ended here
(`connect_config`) at one fixed cluster, the Service `tspa-public` of the namespace `ztd-train` on
`ingress.tunnel.port` (443): TRAIN's public read-only entry, whatever the client asked for. That entry
answers only `GET` and `HEAD` of five public documents (the DID document, the DID configuration, each
framework's list and credential, and the DID document of the release signing keys) and 404 or 405 to
anything else. The reader requests three of them (the list, its credential and the DID document), but the
tunnel lets the five be read: it carries the reader's TLS end to end, so neither gateway can tell the
documents apart. The end is
fixed, not a list of what it may not be: `ingress.tunnel.service` and `ingress.tunnel.namespace` state it
and the chart refuses any other value (the cluster's own API Service, a workload of the data plane, the
same name in another namespace), as it refuses the TSPA's API (the Service `tspa` or `tspa-service`, the
port 16003); the port is a port of that Service. Any other authority finds no route. The entry's access
record then carries `authority`. The chart refuses it without `ingress.peerAllowList.enabled` or
`ingress.behindChannel.enabled`, and with an authority that is not exactly one `host:port`. The entry's
lane to that Service is `peerAllowList.egress`, and with the tunnel it carries the peer's read, so every
destination of it must have the shape of a lane to the public entry's pods: the namespace `ztd-train` by
`kubernetes.io/metadata.name` and a `podSelector` of non-empty `matchLabels`, on single TCP ports that are
not 16003; another namespace, every namespace (`namespaceSelector: {}`) or every pod is refused. The shape
is all the chart and the check hold: neither knows the labels of the `tspa-public` pods, so which pods of
`ztd-train` the lane's labels select is the operator's read on the zone
([OSC, prerequisite 5 of the trust-list read](../../../docs/environments/osc.md)).
`scripts/ci/check-channel-route.sh` fails a render whose tunnel ends elsewhere or whose lane has another
shape, one with a second tunnel route, and one whose allow-list check can be passed without a decision
(`failure_mode_allow`, the filter disabled or sampled, a per-route override of `ext_authz`, an upgrade of
the connection manager with filters of its own, a filter chain of the tunnel's listener without the check
or the client certificate).

**The TRAIN allow list** (`ingress.peerAllowList`, off by default; ZT-18): the entry demands a client
certificate issued by `clientCaCert` and asks `connector admit-peers`, a second container of the pod (the
connector image), before forwarding each request. The peer is admitted only when a subject alternative
name of its certificate is an active service of the framework's trust list, retrieved from `tspaUrl` and
verified under `issuerDid`; refused otherwise (403 `CHAN-ZONE-UNKNOWN`, or 503 `CHAN-TRUST-UNREACHABLE`
while the list cannot be retrieved or verified). The reader fetches `https` only, over TLS 1.3: it refuses to
start with a `tspaUrl` of any other scheme, and so does the chart at render. `proxy` (`--trust-proxy`, empty by default) is `http://host:port`, the zone gateway's
tunnel port: every fetch then goes through it as a `CONNECT` tunnel, never directly. `<name>-trust-list`
is the pod's lane to the trust list, given as NetworkPolicy rules in `egress`, selectors only: TRAIN's
public entry inside the cluster or, with `proxy`, the zone gateway's pods on its tunnel port. The chart
refuses a rule without destinations or ports and any address (`ipBlock`): the entry has no lane out of
the cluster. The egress role
presents its certificate with `egress.peer.clientTlsSecret`. See
[TRAIN allow list of the zone entry](../../../docs/connector.md#train-allow-list-of-the-zone-entry-zt-18).

Both roles log one JSON line per request on stdout (time, role, method, path, status, upstream, user agent,
request id, and `authority` and `tls` where said above; no credential, body or other header). The egress role adds `peer`, the peer entry's server name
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
`ci/channel-values.yaml` (egress in the channel mode), `ci/tunnel-values.yaml` (with the trust-list tunnel),
`ci/behind-channel-values.yaml` (the entry behind the channel, with the allow list), `ci/entry-tunnel-values.yaml`
(that entry ending the tunnel) and `ci/entry-proxy-values.yaml` (that entry reading through the zone
gateway's tunnel port) carry documentation addresses for rendering only; `ci/refused/` holds the values
the chart refuses. The composed render of each zone (`deployment/helm/ztd/ci/composition/`: both gateway
charts, and in zone B the Participant from `deployment/helm/application-service`) is checked by
`scripts/ci/check-policy-l7-owner.sh` and `scripts/ci/check-policy-addresses.sh`.
