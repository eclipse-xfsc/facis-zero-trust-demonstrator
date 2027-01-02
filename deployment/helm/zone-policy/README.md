# zone-policy — the identity policy of one zone

The one project chart of the identity path, and the seventh of the eight releases of a zone
(`scripts/install-zone/install.sh`), because it uses the CRDs the SPIRE and Istio releases own; the
secret store `ztd-openbao` follows it, so that its pods are registered at creation. It
installs into `istio-system`, the mesh root namespace (the pair rules go into their destination's
namespace):

- **`ClusterSPIFFEID` `plane-workloads`**: the registration by selector. Every pod with
  `spiffe.io/spire-managed-identity: "true"` in a namespace that carries the umbrella's plane label
  gets `spiffe://<trust domain>/ns/<namespace>/sa/<service account>`. A regular resource that the
  SPIRE controller-manager reconciles into entries, never a hook.
- **`PeerAuthentication` `default`** in `istio-system`: mesh-wide mutual TLS in `STRICT` mode, so a
  workload without a mesh certificate (a SPIRE entry, where the zone runs SPIRE) has no mesh
  connection.
- **`ValidatingAdmissionPolicy` `proxy-takes-spire-socket`** and its binding: in every namespace
  with the plane label, a pod may not choose its injection templates (`inject.istio.io/templates`),
  and every mesh proxy of a pod (a container, init container or ephemeral container named
  `istio-proxy`, running a proxy image (`proxyv2`, or the name of an image in
  `proxySocketPolicy.proxyImage` or `namespaceProxyImages`), or naming `pilot-agent`; the injector's
  `istio-validation` init container aside) must mount the `csi.spiffe.io` volume `workload-socket`
  at `/var/run/secrets/workload-spiffe-uds`. Without it a pod could drop the `spire` injection
  template, or run Istio's agent under another name, and that agent would take a certificate from
  istiod's CA, which stays on because it also signs istiod's own serving certificates. Evaluated
  after injection, on pod creation, pod updates and ephemeral containers; pods without a proxy are
  not concerned by this socket rule (STRICT leaves them outside the mesh), but the capture rule
  below refuses them. A program without these marks can still ask istiod's CA for a certificate;
  no peer trusts it (docs/workload-identity.md, "The proxy"). An image is recognised by its name: a
  copy of a proxy image under another name bears none of the marks, and neither this rule nor the
  proxy rule holds it.
  The same policy holds **the capture rule** and **the proxy rule** (see below).
- **`ValidatingAdmissionPolicy` `l7-owner-is-the-mesh`** and its two bindings (see
  [The L7 owner rule](#the-l7-owner-rule)): a Cilium policy in a plane namespace, or any cluster-wide
  one, may not carry a port field that sends traffic to Cilium's L7 proxy (an HTTP, Kafka or generic
  L7 rule, a custom Envoy listener, an SNI allow-list, TLS termination or origination), and no
  Cilium Envoy configuration may be created in a plane namespace or cluster-wide, so the mesh's
  sidecar stays the single L7 owner of every path between plane namespaces. DNS rules are admitted.
- **The mesh authorization** (see [Mesh authorization](#mesh-authorization)): the
  `AuthorizationPolicy` `default-deny` with an empty spec in `istio-system`, one
  `AuthorizationPolicy` `allow-<name>` per declared pair by SPIFFE identity, and the `Telemetry`
  `mesh-default` that logs every denial with both identities.
- **The identity-band checks**: three post-install and post-upgrade Jobs in the `identity` band of
  the hook-weight scheme (`templates/_hooks.tpl` is a copy of the umbrella's helper). They only read,
  through the Kubernetes API, with a read-only ServiceAccount, and a failure fails the release:

| Job | Weight | Fails the release when |
|---|---|---|
| `server-healthy` | 20 | the SPIRE server's StatefulSet is not Ready (its readiness probe is the server's health endpoint) or an agent is not Ready |
| `trust-bundle-published` | 25 | the server has published no X.509 authority in `spire-bundle`, or the controller-manager or the mesh runs with another trust domain than `trustDomain` |
| `registrations-reconciled` | 30 | the controller-manager reports an entry or render failure, a selected pod without its entry, or fewer selected pods than the labelled pods of the plane namespaces past Pending (running, or finished: the controller-manager selects a completed job's pod too) |

Each check waits up to `checks.timeoutSeconds` for its condition. A failed job is kept for an hour
so that its log can be read; a successful one is removed by the hook delete policy.

The design is in [docs/workload-identity.md](../../../docs/workload-identity.md).

## Mesh authorization

STRICT peer authentication makes every mesh connection carry a SPIRE identity; the authorization
decides which identity may reach which workload. The chart renders it in three parts, none of them
naming a path, a method, a host or an address:

- **The default deny.** `default-deny` in the mesh root namespace (`mesh.namespace`) with an empty
  spec: an ALLOW policy without rules, which matches nothing (Istio's "allow-nothing"). Every meshed
  workload of the zone then refuses, with `403 RBAC: access denied`, every request that no pair's
  rule admits. It is not a DENY policy: Istio evaluates DENY before ALLOW, and a DENY that matched
  everything would refuse the pairs too. In the root namespace it covers every plane namespace,
  those a component task adds included.
- **One rule per pair.** Each entry of `pairs` renders `allow-<name>` in the destination's
  namespace, with `selector.matchLabels` the destination's `podSelector`, the caller in
  `rules[0].from[0].source.principals` as `<trustDomain>/ns/<namespace>/sa/<serviceAccount>` (the
  SPIFFE ID without its scheme), or in `source.namespaces` when the source is a whole plane, and the
  destination's `ports` in `rules[0].to[0].operation.ports` when the pair names any. A pair names
  its caller by `serviceAccount` or by `wholePlane: true`, never both and never neither (the schema
  refuses either); an endpoint names a `plane` (resolved through `planes.<plane>.namespace`) or a
  `namespace`. Pair names are unique: the template refuses two of the same name. Each rule carries
  its pair's L7 owner as the annotation `ztd.facis.io/l7-owner` (`l7Owner`, `sidecar` or `none`,
  default `sidecar`), the record of the path's single L7 decision point: the installer copies it from
  the umbrella's `allowMatrix` row, and an intra-plane pair, which names none, records `sidecar`. The
  rules themselves take no L7 decision (no path, method or host); the owner is the destination's
  sidecar, and [the L7 owner rule](#the-l7-owner-rule) keeps Cilium from adding a second one. In a
  zone without SPIRE (`spire.enabled: false`, the ambient mesh) every rule records `none`, whatever
  the pair says, as the umbrella's policies do under `mesh.mode: ambient`: no proxy is injected
  there and ztunnel enforces the rules on L4 only ([A zone without SPIRE](#a-zone-without-spire)).
- **Caller identity over XFCC** (sidecar mode only: in ambient mode no sidecar runs and none is
  rendered, so the installer refuses the guard and the tenants, which read the header, on that path). `xfcc-sanitize-set`, an `EnvoyFilter` in the root namespace, sets
  `forward_client_cert_details: SANITIZE_SET` on every inbound sidecar: the destination replaces any
  `X-Forwarded-Client-Cert` a client sent with the one it builds from the certificate it verified,
  so the guard and the token store, which take their caller from it, see only the authenticated
  caller. It is mesh-wide and not per pod because the proxy rule below refuses `proxy.istio.io/config`
  and any `PROXY_CONFIG` but `{}`; `meshConfig.defaultConfig.proxyHeaders` would be written into
  every pod's `PROXY_CONFIG` by the injector. It also forwards the verified client certificate itself
  (`Cert`, URL-encoded PEM): the guard refuses a request once that certificate has expired, on a
  reused or resumed connection too (ZT-52, [Fail-closed behaviour](../../../docs/fail-closed.md#spire)).
- **The denial log.** `mesh-default`, a `Telemetry` in the mesh root namespace, enables the
  access-log provider `denialLog.provider` (`denial-log`, defined by the `istiod` release in
  `deployment/helm/values/istiod.yaml`) with the filter
  `response.code_details.startsWith("rbac_access_denied") || connection.termination_details.startsWith("rbac_access_denied") || response.code_details == "filter_chain_not_found"`:
  only the requests (HTTP) and connections (TCP) the proxy's authorization refused, and the
  connections without mutual TLS a STRICT listener closed. The filter is
  on the authorization decision, not on the status code, so an application's own `403` and every
  served request leave no line. The destination's proxy writes one JSON line to its stdout with the
  caller's SPIFFE ID (`source`), its own (`destination`), the authority, the code and the decision
  detail (`rbac_access_denied_matched_policy[none]`); read it with
  `kubectl logs <pod> -c istio-proxy`. A workload outside the mesh (no proxy, or no
  SPIRE entry) presents no identity, so no line names it: the listener logs its closed connection
  with an empty `source`, the detail `filter_chain_not_found` and the caller's `address`. On the
  ambient path the provider is defined in `deployment/helm/values/istiod-ambient.yaml` under the same
  name and the `Telemetry` is rendered alike; ztunnel enforces the authorization there, and whether
  its denials reach this provider has not been shown yet (a render does not show it; the cluster
  proof will).

The pairs come from four places, rendered by one template here or by the release that owns them:

| Where a pair is declared | How it reaches a rule |
|---|---|
| a row of the umbrella's `allowMatrix` (data plane → management plane), with the caller's `serviceAccount`, or a whole-plane source (`podSelector: {}`) | `scripts/install-zone/install.sh` copies the merged rows into `pairs`; the umbrella renders the network-policy lane of the same row |
| an entry of the umbrella's `intraPlanePairs` (two components of different releases in one plane) | copied after the rows into `pairs`; the umbrella renders nothing for it, as the network layer is open inside a plane |
| a release whose own pods call one another (the secret store's jobs → its server) | that release's chart renders its own `AuthorizationPolicy` (`deployment/helm/ztd-openbao`), not this one |
| a release whose service accounts carry its release name, calling another release's pods in the same plane (the OCM wallet → the OpenBao server, NATS, Cassandra) | the caller's chart renders the `AuthorizationPolicy`, by its principal and the destination's port (`deployment/helm/ocm-wallet`), not this one, so that the zone values need not repeat a release name chosen at install. Like a release's own pairs, these rules are outside the installer's coupling check below |

The installer refuses a zone whose rendered `allow-*` rules are not exactly one per row and
intra-plane pair, with the row's namespaces, selector, principal or source namespace and ports
(`pairs_coupling`, beside the proxy-image coupling), so the two layers cannot drift apart.

## The capture rule

The Istio CNI plugin builds each injected pod's redirect rules from the pod's capture annotations.
A registered pod annotated `traffic.sidecar.istio.io/excludeInboundPorts: "8080"` has that port
delivered to the application outside its proxy: the mesh-wide `STRICT` policy never sees the
connection, and an unregistered pod of the same namespace reaches it in plaintext. The third
validation of `proxy-takes-spire-socket` therefore pins the capture, in every namespace with the
plane label:

- The injector writes four capture annotations onto **every** pod it injects, and the policy runs
  after the injector, so it cannot refuse their presence; it compares their values with the
  injector's defaults instead. A pod is admitted only when each of them that it carries equals:

  | Annotation | Required value |
  |---|---|
  | `sidecar.istio.io/interceptionMode` | `REDIRECT` (not `NONE`, not `TPROXY`) |
  | `traffic.sidecar.istio.io/includeInboundPorts` | `*` |
  | `traffic.sidecar.istio.io/excludeInboundPorts` | the status port alone, `proxySocketPolicy.statusPort` (`15020`) |
  | `traffic.sidecar.istio.io/includeOutboundIPRanges` | `*` |

- These are refused whenever present: the optional capture annotations
  `traffic.sidecar.istio.io/excludeOutboundIPRanges`, `includeOutboundPorts`,
  `excludeOutboundPorts`, `excludeInterfaces`, `kubevirtInterfaces` and
  `istio.io/reroute-virtual-interfaces`; `status.sidecar.istio.io/port`, which moves the status
  port and so excludes an application port without naming `excludeInboundPorts`;
  `proxy.istio.io/config`, which can point the proxy at another discovery server;
  `sidecar.istio.io/proxyImage`, `sidecar.istio.io/bootstrapOverride`,
  `sidecar.istio.io/userVolume` and `userVolumeMount`, which swap the proxy's image, replace its
  bootstrap or mount the pod's volumes into it; and `proxy.istio.io/overrides`, which the injector
  writes when the pod brings its own `istio-proxy` container and merges it over the injected one.
  The injector writes none of these on a pod that does not ask for them.
- The injection opt-out `sidecar.istio.io/inject`, as an annotation or a label and whatever its
  value, is refused in a namespace with the injection label (`istio-injection` or `istio.io/rev`),
  because a pod without a proxy there is reachable in plaintext like an excluded port. The plane
  namespaces the zone file declares `mesh: false` (`istio-system`, `spire-system`) carry no
  injection label, and istiod and the `istio-cni` node agents, which opt out of injection, are
  admitted there, so their controllers can recreate them. The umbrella writes the injection label
  from the plane entry's `mesh` field and its verification hook checks it; every other clause
  applies in those namespaces too.

**The proxy rule** (fourth validation): every mesh proxy must be the injector's own. A proxy of
another image, or a second proxy container with its own `--templateFile`, `PROXY_CONFIG` or
bootstrap, that mounts the SPIRE socket would pass the socket rule and could accept plaintext on the
inbound capture port, and `proxy.istio.io/overrides` does not catch every path (a pod that arrives
with `sidecar.istio.io/status` already set has its own `istio-proxy` merged over the injected one
without the annotation). So a mesh proxy is admitted only:

- in a namespace with the injection label (none in a `mesh: false` plane namespace, where nothing is
  injected), and only under the name `istio-proxy`, so there is no second proxy under another name;
- with the image `proxySocketPolicy.proxyImage` and no command;
- with the arguments the 1.31.5 injector writes: `proxy sidecar --domain
  $(POD_NAMESPACE).svc.<cluster domain>`, the three log-level flags, and only `--stsPort`,
  `--log_as_json` or `--outlierLogPath` besides;
- with no `envFrom`, only the environment variables the injector writes, `PILOT_CERT_PROVIDER`,
  `CA_ADDR`, `ISTIO_META_INTERCEPTION_MODE` and `TRUST_DOMAIN` at the injector's values, and
  `PROXY_CONFIG` an empty object (the zone sets no per-pod proxy configuration, so the injector
  writes `{}`; `ISTIO_BOOTSTRAP_OVERRIDE` is not among the allowed names);
- with only the injector's volume mounts, each at the injector's path, and the service-account
  token, none with `subPath`, `subPathExpr` or mount propagation, over volumes of the injector's
  kinds: the SPIRE socket a `csi.spiffe.io` volume, `istio-podinfo` the downward API, `istio-token`
  a projected service-account token and nothing else, `istiod-ca-cert` and `istio-ca-crl` their
  configMaps (`istio-ca-root-cert`, `istio-ca-crl`), `istio-envoy`, `istio-data`,
  `credential-socket` and `workload-certs` `emptyDir` (on an injected pod the injector's template
  owns these volumes; the pin matters where the injector does not run);
- with the injector's lifecycle: none, or `exec [pilot-agent, wait]` as `postStart` (when
  `holdApplicationUntilProxyStarts` is on) and `exec [pilot-agent, request,
  --debug-port=<status port>, POST, drain]` as `preStop` (native sidecars), so no command of the pod
  runs in the proxy container as UID 1337;
- with the injector's probes: no liveness probe, and the startup and readiness probes, when present,
  `httpGet /healthz/ready` on `15021` with no host (their timings follow the
  `readiness.status.sidecar.istio.io/*` annotations and stay free);
- with the injector's `securityContext`: `runAsUser` and `runAsGroup` 1337, `runAsNonRoot`, no
  privilege escalation, not privileged, read-only root filesystem, capabilities `drop: [ALL]` and
  none added, and no `seLinuxOptions`, `seccompProfile`, `appArmorProfile`, `procMount` or
  `windowsOptions`. `sidecar.istio.io/capNetBindService: "true"`, with which the injector runs the
  proxy as root with `NET_BIND_SERVICE`, is therefore refused.

The allowed environment variables (`proxyEnv`) are the ones the 1.31.5 injector writes for this
zone, from the template and from its code after the template: `ISTIO_KUBE_APP_PROBERS` when it
rewrites an application's probes, and `ISTIO_PROMETHEUS_ANNOTATIONS` when a pod carries
`prometheus.io/*` annotations (the mesh sets `enablePrometheusMerge`). Variables it writes only
under settings the zone does not make (`COMPLIANCE_POLICY`, `GODEBUG`, `ISTIO_META_NETWORK`, the
datadog tracer's, `meshConfig.defaultConfig.proxyMetadata` keys) are refused; the change that makes
such a setting extends `proxyEnv`.

**Updates.** The policy also runs on every pod update (a label, a finalizer, an image, an added
ephemeral container) and on every update of `pods/status`, which can change a pod's annotations and
labels as well (the agent rereads its annotations from the downward-API file `istio-podinfo`
whenever the proxy restarts, and the CNI plugin reads them when the pod's sandbox is recreated).
The capture and proxy rules look only at what the update changes: an annotation or label whose
value is unchanged, and a container whose name and image are unchanged (nothing else of an existing
container can change), is not checked again, so a pod admitted before an Istio upgrade still takes
metadata updates while its proxy runs the previous image. A changed image or a new ephemeral proxy
is checked in full. An update may not remove `sidecar.istio.io/status` or one of the four capture
annotations the injector wrote, nor change `sidecar.istio.io/status`: the CNI plugin sets up no
redirect for a pod without the status annotation the next time it runs for the pod. The template
and socket rules, which do not depend on the Istio version, check the whole pod on every pod
update; they do not run on a status update, which cannot change the pod's spec, so the kubelet's
and the controllers' status updates are never refused by them.

An ordinary pod satisfies both rules with exactly what the injector writes. A workload that needs a
capture exception or a proxy setting gets it mesh-wide through the charts (for example
`meshConfig.defaultConfig`) in its own change, never through a pod annotation. The rule does not
cover what bypasses the capture without an annotation: capture is iptables inside the pod's
network namespace, so a host-networked pod or a container with `NET_ADMIN` steps around it, and the
redirect rules let UID and GID 1337, the proxy's own, leave without capture, so an application
container running as 1337 (by its `securityContext` or its image's `USER`) sends its outbound
traffic past the proxy. The injector also skips host-networked pods, so such a pod could bring its
own `istio-proxy` with its own environment. Those belong to a Pod Security level on the plane
namespaces with a `runAsUser`/`runAsGroup` rule, the follow-up change. Under the mesh's
`enablePrometheusMerge`, the proxy's agent fetches the metrics path a pod names in its
`prometheus.io/*` annotations from the application and serves it on the status port, which is
outside the capture: that one path is readable in plaintext, as on any Istio sidecar with the merge
on. The probe rewrite (`ISTIO_KUBE_APP_PROBERS`, on by default) does the same for every `httpGet`
probe of an application container: the agent fetches the probe's path from the application and
serves it on the status port as `/app-health/<container>/livez`, `readyz` or `startupz`, readable
in plaintext by any pod of the namespace. The variable is not pinned: a pod chooses its own probe
paths and the injector writes whatever they are, so a probe path must reveal nothing beyond health.
Two more things stay open for the Pod Security follow-up: the proxy's other environment values
(`ISTIO_META_CLUSTER_ID`, `ISTIO_META_NODE_NAME`, `ISTIO_META_WORKLOAD_NAME`, `ISTIO_META_OWNER`,
`OTEL_RESOURCE_ATTRIBUTES`, also through `valueFrom`) are not pinned; they change how istiod files
and labels the proxy (registry lookup, telemetry), not its certificate, which SPIRE issues for the
pod's service account. And an ephemeral container that targets `istio-proxy`, or
`shareProcessNamespace`, lets another container (as root, or as UID 1337) reach the proxy's process.

**Status-port coupling.** `proxySocketPolicy.statusPort` must equal the `istiod` release's
`global.proxy.statusPort`, which `deployment/helm/values/istiod.yaml` leaves at Istio's default,
`15020`. If the two differ, the injector writes a different exclusion than the policy expects and
every injected pod in a plane namespace is refused: the symptom is loud on purpose, rather than an
application port silently excluded.

**Proxy-image coupling.** `proxySocketPolicy.proxyImage` must equal the `istiod` release's
`global.proxy.image` in `deployment/helm/values/istiod.yaml`, the whole reference with its digest.
If the two differ, every injected pod in a plane namespace is refused by the proxy rule; an Istio
upgrade changes both. `scripts/install-zone/install.sh` refuses to render or install a zone whose
two proxy images or two status ports differ, and CI runs that check with every render.

## The L7 owner rule

On every path between plane namespaces the L7 enforcement owner is the mesh: the destination's Envoy
sidecar, recorded per path as the annotation `ztd.facis.io/l7-owner` on the umbrella's NetworkPolicy
pair and on the rule `allow-<name>` of this chart (the umbrella's `allowMatrix` field `l7Owner`). In
ambient mode (a zone without SPIRE, ADR-0018) there is no sidecar and no waypoint: ztunnel enforces
on L4 only, nothing takes an L7 decision, and the owner recorded on every path is `none` (on the
umbrella's policies, on `allow-<name>` and on the lane-port policies). The rule below is the same
there: Cilium's proxy may still not take an L7 decision on a path whose owner is `none`. SRS
2.3.3 (Table 4) forbids the mesh and Cilium to enforce L7 policy on the same traffic. Anything that
sends a meshed path's traffic to Cilium's own Envoy proxy, a `CiliumNetworkPolicy` with HTTP rules
or a `CiliumEnvoyConfig`, applied by hand or by another release, would be a second L7 decision point
on it. The `ValidatingAdmissionPolicy` `l7-owner-is-the-mesh`
(`templates/validatingadmissionpolicy-l7-owner.yaml`, values `l7OwnerPolicy`) refuses it at the API
server, with `failurePolicy: Fail`:

- **What it refuses, in a network policy.** On `CREATE` and `UPDATE`, a policy whose `spec`, or any
  entry of whose `specs` list, carries under `ingress`, `egress`, `ingressDeny` or `egressDeny` a
  `toPorts[]` field that sends the port's traffic to Cilium's L7 proxy, read from the Cilium CRDs
  (`PortRule`):
  - `rules.http`, `rules.kafka`, `rules.l7` or `rules.l7proto`, the L7 rule kinds. 1.19, the zones'
    version, defines all four (and `dns`); 1.20, the pinned `CILIUM_CRDS_VERSION`, defines `http`
    (and `dns`) only, so there the others are refused by the CRD schema before the rule sees them;
  - `listener`, a redirect to a custom Envoy listener of a `CiliumEnvoyConfig`;
  - `serverNames`, an allow-list of TLS SNI values decided by the proxy (Istio's mTLS sends its SNI in
    the clear, so this is a decision on a meshed path);
  - `terminatingTLS` and `originatingTLS`, TLS terminated or originated by the proxy.

  The four last are in both versions. The deny directions carry only `ports` in either version (the
  schema refuses or prunes anything else); the rule checks them all the same. The refusal message
  names the field found and the sidecar as the L7 owner. An update that adds such a field to an
  admitted policy is refused the same way.
- **What it refuses, in an Envoy configuration.** Every `CiliumEnvoyConfig` in a plane namespace and
  every `CiliumClusterwideEnvoyConfig`, on `CREATE` and `UPDATE`, whatever it holds: its `services`
  send a Service's traffic to Cilium's Envoy without any network policy, and its listeners are what a
  policy's `listener` points to. A `CiliumEnvoyConfig` in another namespace is not refused. Its
  `services[]` are forced into its own namespace, so it cannot redirect a plane Service, but its
  `backendServices[]` may name one (their namespace only defaults to the configuration's), and it is
  admitted; so is the configuration of Cilium's Ingress in shared mode, which lives in Cilium's own
  namespace. That traffic starts outside the planes and reaches plane pods in plaintext from Cilium's
  Envoy, where the plane's default-deny NetworkPolicy and the destination sidecar's STRICT mTLS still
  refuse it: it is not a second L7 decision on a path between planes. A provider feature that
  creates an Envoy configuration in a plane namespace (Cilium's Ingress or Gateway API there) is
  refused, which is the point; none is expected on a zone, and the listing below shows it before
  installing.
- **Why DNS is admitted.** `rules.dns` is not matched. DNS goes to the cluster resolver in plaintext,
  outside the mesh, on a path whose L7 owner is `none` (the DNS lane `allow-dns-egress` carries
  `ztd.facis.io/l7-owner: none`), so a DNS-aware rule adds no second decision point on a meshed path,
  and ZT-26 keeps that bypass open.
- **Two bindings.** `l7-owner-is-the-mesh` matches `ciliumnetworkpolicies` and `ciliumenvoyconfigs`
  in the namespaces that carry the plane label (`registration.planeLabel`), like the proxy policy; a
  policy with an HTTP rule in any other namespace is not refused. The binding follows the label: a
  namespace from which the label is removed leaves this rule (and the proxy policy), so who may
  label namespaces is part of the trust in it. The umbrella's verification hook fails the release,
  after each install or upgrade, when a plane namespace lacks its label; between releases nothing
  watches it. `l7-owner-is-the-mesh-clusterwide` matches every
  `ciliumclusterwidenetworkpolicies` and `ciliumclusterwideenvoyconfigs`: a cluster-wide object has
  no namespace, can select plane pods through its `endpointSelector` or name plane Services, and the
  zone has no legitimate cluster-wide L7 configuration. A future one would need a declared exception.
  Each binding names its resources, since a `namespaceSelector` never excludes a cluster-scoped
  object.
- **Existing objects.** An admission policy does not act on what is stored, only on its updates.
  Before installing or upgrading to this chart on a zone, list the Cilium policies that already send
  traffic to the proxy, and the Envoy configurations; none is expected:

  ```bash
  kubectl get cnp,ccnp -A -o json | jq -r '.items[]
    | . as $p | [($p.spec // empty), ($p.specs // [])[]][]
    | [.ingress, .egress, .ingressDeny, .egressDeny][]?[]?.toPorts[]? // empty
    | select((.rules // {} | has("http") or has("kafka") or has("l7") or has("l7proto"))
        or has("listener") or has("serverNames") or has("terminatingTLS") or has("originatingTLS"))
    | "\($p.kind) \($p.metadata.namespace // "<cluster>")/\($p.metadata.name)"' | sort -u
  kubectl get ciliumenvoyconfigs,ciliumclusterwideenvoyconfigs -A
  ```

The charts themselves render none of these: `scripts/ci/check-policy-l7-owner.sh` fails the
pipeline on any Cilium policy rendered with such a field, on any Cilium Envoy configuration rendered
in any namespace, and on any rendered allow-matrix policy without its owner annotation. The mesh
identity proof sends every case of its fixture to the API server and records each refusal and
admission (`scripts/verify-mesh-identity/README.md`, `cilium-l7-refused-in-planes`). Rollback:
uninstall or roll back this release; the `l7Owner` record is inert without the rule.

## A zone without SPIRE

`spire.enabled: false` is the zone without SPIRE: the demonstrator cluster, which runs the mesh in
ambient mode with istiod's CA as the only certificate source (`docs/adr/0018-service-mesh-on-the-demonstrator-cluster.md`).
The chart then renders the `PeerAuthentication`, the admission policy `no-sidecar-in-planes`, the
lane-port policies, and, as in a sidecar zone, [the mesh authorization](#mesh-authorization) (the
mesh default deny, enforced by ztunnel, one `allow-<name>` per pair, every one with the L7 owner
`none`, and the denial log) and [the L7 owner rule](#the-l7-owner-rule). The `ClusterSPIFFEID`, the
admission policy `proxy-takes-spire-socket` (there is no injected proxy and no SPIRE socket) and the
identity-band checks are left out. `scripts/install-zone/install.sh` sets `spire.enabled: false`
and `tracing.enabled: false` (the path has no zone gateway, and `istiod-ambient.yaml` defines no
tracing provider) on its ambient path; a sidecar zone keeps the defaults and renders exactly as
before.

- `no-sidecar-in-planes` (`templates/validatingadmissionpolicy-no-sidecar.yaml`): in a namespace with
  the plane label, a pod may not choose its injection templates (`inject.istio.io/templates`) and may
  not ask for injection (`sidecar.istio.io/inject: "true"`, label or annotation). istiod still ships
  its injector and templates in ambient mode, and other requests reach it too (a pod label
  `istio.io/rev`, a namespace label `istio-injection` or `istio.io/rev`). Admission policies are
  evaluated after the mutating webhooks, so the policy also refuses what the injector leaves behind,
  whatever asked for it: the annotation `sidecar.istio.io/status`, an init container `istio-init` or
  `istio-validation`, and, outside the mesh root namespace (`mesh.namespace`), a container or init
  container named `istio-proxy`. The root namespace carries the plane label as well; ztunnel's own
  container there is named `istio-proxy` and istiod there carries `istio.io/rev`, so neither the name
  in that namespace nor the label as such is refused. This keeps the injector unused in the planes.
  The name rule also refuses a hand-added proxy and a waypoint (istiod's waypoint pods run a
  container `istio-proxy`) outside the root namespace; the ambient zone uses no waypoint, its policies
  are L4 and enforced by ztunnel. In a namespace enrolled in the ambient mesh (namespace label
  `istio.io/dataplane-mode=ambient`: the meshed plane namespaces, not the mesh root namespace) the
  policy also keeps every pod in the mesh, as `proxy-takes-spire-socket` does on the sidecar path: a
  pod label `istio.io/dataplane-mode` other than `ambient` (the opt-out `none`), the annotation
  `ambient.istio.io/bypass-inbound-capture` (inbound traffic left uncaptured by ztunnel), and the
  host network (`hostNetwork`, a `hostPort`) are refused. Istio SNATs every connection from a node's
  network namespace to an ambient pod to `169.254.7.127`, which ztunnel lets past without mTLS (the
  kubelet's probes need it), so a host-network pod there would reach every port of every ambient pod
  in plaintext. So are the other ways into the node, its network or the pod's own capture rules,
  the other controls of the Pod Security Standards `baseline` profile (Kubernetes 1.35): a
  privileged container, `hostPID` (a privileged `hostPID` pod can `nsenter` the node's network
  namespace), `hostIPC`, a `hostPath` volume; an added capability outside `baseline`'s list
  (`AUDIT_WRITE`, `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `KILL`, `MKNOD`, `NET_BIND_SERVICE`,
  `SETFCAP`, `SETGID`, `SETPCAP`, `SETUID`, `SYS_CHROOT`), compared case-insensitively and with or
  without `CAP_`, so `NET_ADMIN` (which could delete the capture rules istio-cni writes in the pod's
  network namespace), `SYS_ADMIN`, `ALL`, `SYS_MODULE`, `DAC_READ_SEARCH`, `SYS_RAWIO` and
  `SYS_PTRACE` (`kubectl debug --profile=general`) are refused; seccomp or AppArmor `Unconfined`
  (the field, or an annotation `container.apparmor.security.beta.kubernetes.io/*` other than
  `runtime/default` or `localhost/*`); a `procMount` other than `Default`; a Windows `hostProcess`;
  an SELinux type other than `container_t`, `container_init_t`, `container_kvm_t` or
  `container_engine_t`, or an SELinux user or role; a sysctl outside `baseline`'s safe set; and a
  host in a probe or a lifecycle hook (the kubelet would call it from the node's network
  namespace). Each holds in containers, init containers and ephemeral containers, and at pod level
  where the field exists there. The policy matches `pods`, `pods/status` (which can change a pod's labels and
  annotations, so the opt-outs cannot be written there either) and `pods/ephemeralcontainers`
  (`kubectl debug`), like `proxy-takes-spire-socket`. istio-cni and ztunnel, which add `NET_ADMIN`
  and `SYS_ADMIN` (istio-cni also `SYS_PTRACE`, with AppArmor `Unconfined`) and mount `hostPath`
  volumes (neither is privileged nor host-network), run in the
  root namespace, which is not enrolled. The namespace label `istio.io/dataplane-mode=ambient` is the
  trust anchor of all these rules: removing it takes the namespace out of the mesh and out of the
  rules at once, which needs namespace-update rights. What stays open (what `baseline` admits and only `restricted` would
  refuse: root containers, privilege escalation, `baseline`'s own capabilities; a
  `hostPath`-backed PersistentVolume, a kernel or runtime escape, other namespaces, the node) is listed
  in ADR-0018. CI checks each refusal and the mesh's own pod templates in a kind cluster
  (`scripts/verify-ambient-mesh/admission-kind.sh`).
- The lane-port policies (`templates/authorizationpolicy-lane-ports.yaml`): in ambient mode a lane of
  the umbrella's allow matrix that names ports also opens the HBONE port 15008 at the network layer,
  where ztunnel then delivers the connection to any port of the destination pod. One DENY
  `AuthorizationPolicy` per destination of those lanes, enforced by ztunnel, refuses every other port
  from the lane's source namespace. The mesh default deny and the lane's own `allow-<name>` (on the
  same ports) already admit the lane on its ports only; the DENY holds the source namespace to those
  ports whatever other ALLOW rule admits it, which an ALLOW cannot (ALLOW rules add up). Together
  they give the lane's ports and nothing else; each carries `ztd.facis.io/l7-owner: none`, as it
  belongs to an allow-matrix lane (`ztd.facis.io/allow-matrix`). Because DENY rules add up and the source
  is a whole namespace, the render fails on a matrix whose policies would hold another lane to the
  wrong ports: a lane that names ports without a destination `podSelector`; lanes between the same
  namespaces and to the same destination of which only some name ports, or whose source
  `podSelector`s and ports both differ (lanes to one destination with the same ports share one
  policy, named after the first lane, and lose nothing); a lane that names ports whose destination selector overlaps another lane's
  between the same namespaces (two selectors are disjoint only when they share a label key with
  different values); and a port given by name or as a range (`endPort`). The installer fills `lanePorts` from the
  zone document on its ambient path only.

## Values

| Key | Default | Meaning |
|---|---|---|
| `trustDomain` | none, required | The zone's trust domain, `zone.trustDomain` of the zone file (the installer fills it) |
| `spire.enabled` | `true` | `false` for a zone without SPIRE (ADR-0018): the `PeerAuthentication`, `no-sidecar-in-planes` and the lane-port policies are rendered, nothing of SPIRE |
| `spire.namespace` | `spire-system` | Where the `spire` release runs |
| `spire.className` | `spire-system-spire` | The controller-manager's class: `<release namespace>-<release name>` of the `spire` release |
| `spire.serverStatefulSet`, `spire.agentDaemonSet` | `spire-server`, `spire-agent` | Read by `server-healthy` |
| `spire.bundleConfigMap`, `spire.controllerManagerConfigMap` | `spire-bundle`, `spire-controller-manager` | Read by `trust-bundle-published` |
| `mesh.namespace`, `mesh.configMap` | `istio-system`, `istio` | The mesh root namespace and the mesh configuration |
| `registration.name` | `plane-workloads` | Name of the `ClusterSPIFFEID` |
| `registration.identityLabel` | `spiffe.io/spire-managed-identity: "true"` | The switch a workload carries to get an identity |
| `registration.planeLabel` | `ztd.facis.io/plane` | The umbrella's plane label; namespaces that carry it are selected |
| `peerAuthentication.mode` | `STRICT` | The only value accepted |
| `tracing.enabled`, `tracing.provider`, `tracing.randomSamplingPercentage` | `true`, `ztd-otel-gateway`, `100` | A mesh-wide `Telemetry` resource in the mesh root namespace that enables istiod's OpenTelemetry provider (`deployment/helm/values/istiod.yaml`, same name): every proxy reports a span per request to the zone gateway and propagates `traceparent`. The installer sets `false` on the ambient path |
| `proxySocketPolicy.name` | `proxy-takes-spire-socket` | Name of the admission policy and its binding |
| `proxySocketPolicy.volume`, `proxySocketPolicy.mountPath`, `proxySocketPolicy.driver` | `workload-socket`, `/var/run/secrets/workload-spiffe-uds`, `csi.spiffe.io` | The volume, mount path and CSI driver every mesh proxy must have; those of Istio's `sidecar` template and the istiod values file |
| `proxySocketPolicy.statusPort` | `15020` | The proxy's status port, the one inbound port the capture rule lets the injector exclude; must equal the `istiod` release's `global.proxy.statusPort` (integer, required) |
| `proxySocketPolicy.proxyImage` | `docker.io/istio/proxyv2@sha256:3a85…` | The injected proxy's whole image reference, by digest; the proxy rule admits no other image for a mesh proxy; must equal the `istiod` release's `global.proxy.image` (string, required) |
| `pairs` | `[]` | The declared pairs, each `{name, from: {plane\|namespace, serviceAccount \| wholePlane: true}, to: {plane\|namespace, podSelector, ports?}, l7Owner?}` (`l7Owner`: `sidecar` or `none`, default `sidecar`, rendered as the annotation `ztd.facis.io/l7-owner`; `none` on every pair when `spire.enabled` is `false`); each renders `allow-<name>` in the destination's namespace. Filled by the installer from the umbrella's `allowMatrix` and `intraPlanePairs` |
| `planes.management.namespace`, `planes.data.namespace` | `""` | The namespaces a pair's `plane` resolves to (zone facts; required when a pair names that plane) |
| `denialLog.provider` | `denial-log` | The `istiod` release's access-log provider the `Telemetry` `mesh-default` enables for denials; must equal the provider's name in `deployment/helm/values/istiod.yaml` and, on the ambient path, `istiod-ambient.yaml` |
| `l7OwnerPolicy.enabled` | `true` | The L7 owner rule ([The L7 owner rule](#the-l7-owner-rule)) |
| `l7OwnerPolicy.name` | `l7-owner-is-the-mesh` | Name of the admission policy and its namespaced binding; the cluster-wide binding is `<name>-clusterwide` |
| `noSidecarPolicy.name` | `no-sidecar-in-planes` | Name of the no-sidecar admission policy and its binding (zone without SPIRE) |
| `lanePorts.allowMatrix`, `lanePorts.namespaces.management`, `lanePorts.namespaces.data` | `[]`, `""`, `""` | The zone's allow matrix and plane namespaces, filled by the installer on the ambient path; empty, no lane-port policy is rendered |
| `checks.enabled` | `true` | The identity-band jobs |
| `checks.image` | `curlimages/curl` by digest | Image of the jobs (the umbrella's verification image) |
| `checks.timeoutSeconds` | `180` | How long each check waits before it fails the release |

`ci/values.yaml` is the kind zone, the file the CI chart job renders with: its trust domain, its
plane namespaces, the six `allowMatrix` rows in the shape the installer hands over, and one
intra-plane pair that exists only there, so the render shows a same-plane rule as well.

```bash
helm lint deployment/helm/zone-policy -f deployment/helm/zone-policy/ci/values.yaml
helm template zone-policy deployment/helm/zone-policy -n istio-system \
  -f deployment/helm/zone-policy/ci/values.yaml
```
