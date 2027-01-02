# Values of the upstream releases

The SPIRE and Istio releases of a zone are the upstream charts, installed as they ship, one Helm
release per chart. The charts are pinned by version and by the sha256 of their archive in
`scripts/install-zone/install.sh` and in `docs/dependencies.md`; the container images they run are
pinned by tag and digest here, in the values files (see "Images" below). No wrapper chart and no
subchart: each release installs, upgrades and removes its own CRDs. This folder holds one values
file per release; this README lists every upstream value the repository sets and why. Anything not
listed is the chart's default.

**Images.** Every image a release runs is pinned by tag and digest, the digest being the
multi-arch index digest of that tag as its registry serves it (`docker buildx imagetools inspect
<image>:<tag>`). The tags are the charts' own defaults for the pinned chart versions, except the
SPIRE server's `kubectl` hook image (below). The SPIRE charts take the pin in the image's `tag`
value as `<tag>@sha256:<digest>`; the Istio charts take a full reference in their `image` value.
Images the charts already pin by digest (`cgr.dev/chainguard/bash`) are left as they ship. One
image stays a tag: `busybox:1.28` in Istio's `grpc-simple` injection template, which runs only in a
pod that chooses its injection templates, which the `zone-policy` admission policy refuses in every
plane namespace. An upgrade of a chart re-reads every digest.

| Release | Value | Image |
|---|---|---|
| `spire` | `spire-server.image.tag` | `ghcr.io/spiffe/spire-server:1.15.5` |
| `spire` | `spire-server.controllerManager.image.tag` | `ghcr.io/spiffe/spire-controller-manager:0.8.0` |
| `spire` | `spire-server.chown.image.tag` | `busybox:1.37.0-uclibc` (the datastore volume's ownership, init container) |
| `spire` | `spire-server.tools.kubectl.image.tag` | `registry.k8s.io/kubectl:v1.35.5` (install, upgrade and delete hooks); the chart's default follows the cluster's version, so the image would change with the cluster; the pin is the kind node's version when it was pinned (the node runs v1.35.8 now), within kubectl's one-minor skew of zones at 1.34 to 1.36 |
| `spire` | `spire-agent.image.tag` | `ghcr.io/spiffe/spire-agent:1.15.5` |
| `spire` | `spiffe-csi-driver.image.tag` | `ghcr.io/spiffe/spiffe-csi-driver:0.2.7` |
| `spire` | `spiffe-csi-driver.nodeDriverRegistrar.image.tag` | `registry.k8s.io/sig-storage/csi-node-driver-registrar:v2.15.0` |
| `istiod` | `pilot.image` | `docker.io/istio/pilot:1.31.5` |
| `istiod` | `global.proxy.image` | `docker.io/istio/proxyv2@sha256:3a85…` (the 1.31.5 digest, no tag), the injected proxy; the whole reference, digest included, is mirrored in `zone-policy` `proxySocketPolicy.proxyImage` |
| `istiod` | `global.proxy_init.image` | `docker.io/istio/proxyv2@sha256:3a85…`, the injected `istio-validation` init container (the chart would otherwise build it from hub and tag, without a digest); the same reference as the proxy |
| `istio-cni` | `cni.image` | `docker.io/istio/install-cni:1.31.5` |
| `istiod` (ambient) | `pilot.image` | `docker.io/istio/pilot:1.31.4` |
| `istiod` (ambient) | `global.proxy.image`, `global.proxy_init.image` | `docker.io/istio/proxyv2:1.31.4` (rendered into istiod's injection configuration; no pod is injected on the ambient path) |
| `istio-cni` (ambient) | `cni.image` | `docker.io/istio/install-cni:1.31.4` |
| `ztunnel` (ambient) | `image` | `docker.io/istio/ztunnel:1.31.4` |

| Release | Chart | Source | Namespace |
|---|---|---|---|
| `spire-crds` | `spire-crds` 0.6.1 | `https://spiffe.github.io/helm-charts-hardened/` | `spire-system` |
| `spire` | `spire` 0.30.4 (SPIRE v1.15.5) | `https://spiffe.github.io/helm-charts-hardened/` | `spire-system` |
| `istio-base` | `base` 1.31.5 | Istio 1.31.5 release archive, `manifests/charts/base` | `istio-system` |
| `istiod` | `istiod` 1.31.5 | Istio 1.31.5 release archive, `manifests/charts/istio-control/istio-discovery` | `istio-system` |
| `istio-cni` | `cni` 1.31.5 | Istio 1.31.5 release archive, `manifests/charts/istio-cni` | `istio-system` |

The ambient path of the installer (a zone file with `mesh.mode: ambient`: the demonstrator cluster,
ADR-0018) installs Istio from its own pin, apart from the zones' 1.31.5 (the live zones run 1.31.4
under the exception recorded in `docs/dependencies.md`), and installs no SPIRE
release:

| Release | Chart | Source | Namespace |
|---|---|---|---|
| `istio-base` | `base` 1.31.4 | Istio 1.31.4 release archive, `manifests/charts/base` | `istio-system` |
| `istiod` | `istiod` 1.31.4 | Istio 1.31.4 release archive, `manifests/charts/istio-control/istio-discovery` | `istio-system` |
| `istio-cni` | `cni` 1.31.4 | Istio 1.31.4 release archive, `manifests/charts/istio-cni` | `istio-system` |
| `ztunnel` | `ztunnel` 1.31.4 | Istio 1.31.4 release archive, `manifests/charts/ztunnel` | `istio-system` |

The namespaces are created by the umbrella chart as management-plane namespaces without the mesh
label; no release here creates a namespace. The Istio charts come from the release archive, pinned
by its published sha256, because that one digest covers the three charts; Istio's OCI registry
serves the same charts at 1.31.5.

**Zone facts.** A value marked *zone fact* is empty in its file and filled by the installer from
the zone file; the installer refuses to render the release when the zone file does not state it,
naming the fact:

| Release | Value | Zone fact |
|---|---|---|
| `spire` | `global.spire.trustDomain` | `zone.trustDomain` |
| `spire` | `global.spire.clusterName` | `zone.name` |
| `spire` | `global.spire.persistence.storageClass` | `zone.storageClass` |
| `spire` | `global.spire.caSubject.commonName` | `zone.trustDomain` |
| `istiod` | `meshConfig.trustDomain` | `zone.trustDomain` (both paths) |
| `zone-policy` (project chart) | `trustDomain` | `zone.trustDomain` |

## `spire-crds.yaml`

| Value | Set to | Why |
|---|---|---|
| `annotations` | `helm.sh/resource-policy: null`, `ztd.facis.io/removed-with-release: spire-crds` | the chart annotates its CRDs `helm.sh/resource-policy: keep` by default, which would leave them on the cluster after `helm uninstall`; the CRDs belong to this release and leave with it. Helm merges a values map with the chart's default, so `{}` would keep the key; setting it to null deletes it. The chart cannot render an empty annotations map, so one annotation of the zone takes its place |

## `spire.yaml`

| Value | Set to | Why |
|---|---|---|
| `global.spire.trustDomain` | zone fact | the zone's trust domain (`docs/workload-identity.md`); shared with the mesh, fixed at first install |
| `global.spire.clusterName` | zone fact | the cluster name in the agents' node-attestation IDs and the controller-manager's entries |
| `global.spire.recommendations.enabled` | `false` | keeps every component in the release namespace `spire-system`; the recommended layout would split server and agents across `spire-server` and `spire-system` and label the namespaces |
| `global.spire.namespaces.create` | `false` | the umbrella creates `spire-system`, a management-plane namespace under the default deny |
| `global.spire.persistence.storageClass` | zone fact | the server's datastore volume (SQLite, the chart's default) on the zone's storage class |
| `global.spire.caSubject.organization` | `FACIS ZTD` | the subject of the server's CA, which every SVID names as issuer (the SVIDs themselves carry `O = SPIRE`); the chart's placeholder `Example` is replaced |
| `global.spire.caSubject.commonName` | zone fact | the trust domain, so that the issuer names the zone; the country stays the chart's placeholder |
| `spire-server.caKeyType` | `ec-p256` | the key of the server's X.509 CA and JWT signing keys; the chart's default `rsa-2048` is below the [cryptographic baseline](../../../docs/crypto-baseline.md). A server installed with the default keeps its RSA CA until that CA rotates |
| `spire-server.experimental.enabled`, `spire-server.experimental.requirePQKEM` | `true` | the server's listener refuses every TLS version below 1.3 (ADR 005); the default minimum is TLS 1.2. The chart does not render the server's `tls_config.min_tls_version`; this option requires a post-quantum hybrid key exchange, which only TLS 1.3 has, and raises the minimum with it. It takes effect on this listener from SPIRE v1.15.4 |
| `spire-server.controllerManager.tlsConfig.minTLSVersion` | `VersionTLS13` | the same minimum on the controller-manager's webhook; needs controller-manager 0.8.0 |
| `spire-server.telemetry.prometheus.enabled` | `true` | the server's metrics on pod port 9988, the contract with the observability collector |
| `spire-server.federation.enabled` | `false` | each zone is its own trust domain; zones never federate |
| `spire-server.ingress.enabled` | `false` | the agents reach the server inside the cluster only |
| `spire-server.tornjak.enabled` | `false` | no management UI |
| `spire-server.controllerManager.enabled` | `true` | reconciles the zone's `ClusterSPIFFEID` (release `zone-policy`) into entries |
| `spire-server.controllerManager.identities.clusterSPIFFEIDs.default.enabled` | `false` | the chart's catch-all registration would give every pod of every namespace an identity, the opposite of "no label, no entry" |
| `spire-server.controllerManager.identities.clusterSPIFFEIDs.oidc-discovery-provider.enabled` | `false` | no OIDC discovery provider is installed |
| `spire-server.controllerManager.identities.clusterSPIFFEIDs.test-keys.enabled` | `false` | no test registrations in a zone |
| `spire-agent.hostNetwork` | `auto` (the default, stated) | the agents run on the host network, so they reach the kubelet over the host's loopback and need no kubelet opening; the umbrella opens the server to them by node entity (`identityServer`) |
| `spire-agent.kubeletAddress.mode` | `auto` (the default, stated) | `localhost` off OpenShift: workload attestation through the kubelet on 127.0.0.1 |
| `spire-agent.sds.enabled` | `true` | the Envoy SDS endpoint the mesh proxy reads its certificate and bundle from; off by default |
| `spire-agent.sds.defaultSVIDName` | `default` | the name Istio's proxy asks for its workload certificate (the SDS contract) |
| `spire-agent.sds.defaultBundleName` | `"null"` | the string `null` disables the own-bundle resource, which would otherwise also answer `ROOTCA` |
| `spire-agent.sds.defaultAllBundlesName` | `ROOTCA` | the name Istio's proxy asks for its validation context, served with every bundle so that federation later changes nothing |
| `spire-agent.telemetry.prometheus.enabled` | `true` | the agents' metrics on port 9988 of each node, the contract with the observability collector |
| `spire-agent.telemetry.prometheus.host` | `127.0.0.1` | the agent runs on the host network, where the chart's `0.0.0.0` would open an unauthenticated metrics endpoint on every node address, out of reach of any network policy; on the loopback it answers only a collector on the node's host network |
| `spiffe-csi-driver.enabled` | `true` | mounts the agent's Workload API socket into pods as the read-only `csi.spiffe.io` volume |
| `spiffe-oidc-discovery-provider.enabled` | `false` | no JWT consumer outside the zone |
| `tornjak-frontend.enabled` | `false` | no management UI |
| `upstream.enabled` | `false` | no nested SPIRE |

The telemetry endpoints (server 9988, agents 127.0.0.1:9988 on the node, controller-manager 8082) are switched
on and their ports fixed here as the contract the observability work scrapes with its collector;
the collector and its lane into `spire-system` are not part of this folder.

## `istio-base.yaml`

| Value | Set to | Why |
|---|---|---|
| `defaultRevision` | `default` | the default revision's validation, selected together with the default injector by the `istio-injection=enabled` label the umbrella sets |
| `base.validationFailurePolicy` | `Fail` | the chart renders its validation webhook fail-open (`Ignore`) on a first install only and omits the policy on upgrades, so a second install would change the manifest; `Fail` makes every run render alike and the webhook fail closed |

The chart marks its CRDs `helm.sh/resource-policy: keep` in its files, not in a value; the
installer's uninstall removes the CRDs the release owned.

## `istiod.yaml`

| Value | Set to | Why |
|---|---|---|
| `meshConfig.trustDomain` | zone fact | the mesh's trust domain equals SPIRE's; a mismatch fails silently at the first mTLS handshake |
| `meshConfig.meshMTLS.minProtocolVersion` | `TLSV1_3` | the security baseline sets TLS 1.3 as the minimum (ADR 005, `docs/adr/tdr-decisions.md`) and Istio's default minimum for mesh mTLS is TLS 1.2; the CI render asserts the value in the rendered `istio` ConfigMap, and `scripts/verify-mesh-identity/verify.sh` shows a TLS 1.3 handshake accepted and one capped at TLS 1.2 refused. Only mesh mTLS is set: `tlsDefaults` governs traffic that is not `ISTIO_MUTUAL`, of which the zone has none |
| `meshConfig.extensionProviders` | `denial-log`: `envoyFileAccessLog` to `/dev/stdout`, JSON labels `source` (`%DOWNSTREAM_PEER_URI_SAN%`), `destination` (`%DOWNSTREAM_LOCAL_URI_SAN%`), `authority`, `code`, `detail` (`%RESPONSE_CODE_DETAILS%`, an HTTP request's decision), `termination` (`%CONNECTION_TERMINATION_DETAILS%`, a TCP connection's), `flags`, `address` (`%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%`), `time` | the denial log of the mesh authorization: the destination's proxy writes one line per refused request with the caller's and its own SPIFFE ID, the authority and the decision detail (`rbac_access_denied_matched_policy[none]`), and nothing of the body or other headers; a connection without mutual TLS, closed by a STRICT listener, leaves a line with no identity, the detail `filter_chain_not_found` and the caller's `address`. Defined here, enabled only for denials by the `Telemetry` `mesh-default` of `zone-policy` (its `denialLog.provider`); no `accessLogFile` is set, so served requests are not logged. The CI render asserts the provider and its two identity labels in the rendered `istio` ConfigMap |
| `meshConfig.extensionProviders` | a second provider, `ztd-otel-gateway` (`opentelemetry`), at `otel-gateway.ztd-mgmt.svc.cluster.local:4317` | Envoy spans to the zone gateway (ADR-0017); enabled mesh-wide by the `Telemetry` resource of `zone-policy` (`tracing.provider`, the same name), so every proxy reports a span per request and propagates `traceparent` |
| `pilot.env.ENABLE_NATIVE_SIDECARS` | `"true"` | the proxy is injected as an init container with `restartPolicy: Always` (Kubernetes 1.33 or later) |
| `pilot.extraContainerArgs` | `--tls-min-version=1.3` | istiod's own TLS servers, xDS on 15012 and the webhooks on 15017, whose default minimum is TLS 1.2; `meshMTLS` does not cover them |
| `pilot.cni.enabled` | `true` | traffic redirection by the Istio CNI plugin (release `istio-cni`), so the injected pod has no privileged `istio-init` container |
| `sidecarInjectorWebhook.templates.spire` | a patch of the pod's `workload-socket` volume into the `csi.spiffe.io` read-only volume | the default sidecar template mounts `workload-socket` into the proxy at `/var/run/secrets/workload-spiffe-uds`; with the SPIRE agent's socket there the proxy takes its certificate and bundle from SPIRE over SDS and never from istiod's CA |
| `base.validationFailurePolicy` | `Fail` | as in `istio-base`: identical manifests on every run, and the webhook fails closed |
| `sidecarInjectorWebhook.defaultTemplates` | `[sidecar, spire]` | the `spire` template applies to every injection, so a workload does not lose the SPIRE socket by leaving out an annotation; a pod that names its own templates (`inject.istio.io/templates`) is refused in the plane namespaces by the `zone-policy` admission policy `proxy-takes-spire-socket`, because istiod's CA, which also signs istiod's own serving certificates, cannot be switched off |

`global.proxy.statusPort` is not set and stays at Istio's default, `15020`. The `zone-policy` chart
mirrors it in `proxySocketPolicy.statusPort`: its admission policy admits a pod in a plane namespace
only when the injector's `traffic.sidecar.istio.io/excludeInboundPorts` is that port alone (the
capture rule, `deployment/helm/zone-policy/README.md`). Changing the status port here without
changing it there refuses every injected pod in the plane namespaces.

`global.proxy.image` is mirrored the same way in `zone-policy` `proxySocketPolicy.proxyImage`: the
proxy rule of the same policy admits a mesh proxy only with that exact image reference, digest
included, so an Istio upgrade changes both, or every injected pod in the plane namespaces is
refused. `scripts/install-zone/install.sh` compares both pairs (image and status port) before it
renders or installs, and refuses a zone where they differ.

## `istio-cni.yaml`

| Value | Set to | Why |
|---|---|---|
| `cni.chained` | `true` | append the Istio plugin to the configuration Cilium wrote (Cilium runs with `cni.exclusive=false`), never replace it |
| `cni.cniBinDir` | `/opt/cni/bin` | the CNI binary directory of the nodes (kind's, and the chart's default); a zone whose nodes differ overrides it |
| `cni.cniConfDir` | `/etc/cni/net.d` | the CNI configuration directory of the nodes, as above |
| `cni.ambient.enabled` | `false` | sidecar mode (ADR-0009) on the zones; ambient is the demonstrator cluster's (`istio-cni-ambient.yaml`, ADR-0018) |

## `istiod-ambient.yaml`

The values of the `istiod` release on the ambient path. `istio-base` reads `istio-base.yaml` on both
paths.

| Value | Set to | Why |
|---|---|---|
| `profile` | `ambient` | Istio's ambient profile: `PILOT_ENABLE_AMBIENT`, HBONE for the proxies istiod configures |
| `meshConfig.trustDomain` | zone fact | the mesh's trust domain; on the demonstrator cluster the interim `ionos.trust.invalid`, not federated with any zone |
| `meshConfig.meshMTLS.minProtocolVersion` | `TLSV1_3` | as in `istiod.yaml` (ADR 005) |
| `meshConfig.extensionProviders` | `denial-log`, the same provider as in `istiod.yaml` | `zone-policy`'s `Telemetry` `mesh-default` enables it by name (`denialLog.provider`) on this path too, as the ambient path adopts the zones' mesh authorization (default deny, one rule per pair, the denial log). ztunnel enforces the authorization on L4 and logs its denials in its own log, where they are read on this path (`docs/workload-identity.md`); that they also reach this Envoy provider is not assumed, and the cluster proof looks for them in ztunnel's log. No tracing provider: the demonstrator cluster has no zone gateway, and the installer turns `zone-policy`'s tracing off on this path |
| `global.proxy.image`, `global.proxy_init.image`, `pilot.image` | the 1.31.4 images by digest | every image by digest; the full references make the ambient profile's `distroless` variant irrelevant |
| `base.validationFailurePolicy` | `Fail` | as in `istiod.yaml` |

No SPIRE socket, injection template or certificate provider is set: upstream ambient mode does not
support SPIRE, and istiod's CA is the only certificate source. istiod trusts the ServiceAccount
`istio-system/ztunnel` to request certificates for the pods of its node (the chart's default
`CA_TRUSTED_NODE_ACCOUNTS`), which is why the release is named `ztunnel`.

## `istio-cni-ambient.yaml`

| Value | Set to | Why |
|---|---|---|
| `profile` | `ambient` | Istio's ambient profile for the CNI agent |
| `cni.image` | the 1.31.4 image by digest | every image by digest |
| `cni.chained` | `true` | append the Istio plugin to the configuration Calico wrote (`10-calico.conflist`), never replace it |
| `cni.cniBinDir`, `cni.cniConfDir` | `/opt/cni/bin`, `/etc/cni/net.d` | the directories the provider's Calico uses on the demonstrator cluster's node |
| `cni.ambient.enabled` | `true` | the agent redirects the traffic of every ambient pod into its node's ztunnel |

## `ztunnel.yaml`

| Value | Set to | Why |
|---|---|---|
| `profile` | `ambient` | Istio's ambient profile |
| `image` | the 1.31.4 image by digest | every image by digest |

The `istio-cni` and `ztunnel` charts set `priorityClassName: system-node-critical` on their
DaemonSets themselves; it is not a value, so these files do not set it, and the CI render asserts
it. The demonstrator cluster admitted both shapes (privileged, host paths, `NET_ADMIN`,
`SYS_ADMIN`, `NET_RAW`, root) in a server-side dry run.

## Rendering

The CI chart job renders every release from its pinned chart with these files and the kind zone's
facts, and never installs:

```bash
scripts/install-zone/install.sh render            # all eight releases of a sidecar zone, no cluster
scripts/install-zone/install.sh render spire      # one release
ZONE_VALUES=deployment/helm/ztd/zones/ionos.yaml ZONE_OVERLAY=deployment/helm/ztd/ci/ionos.overlay.yaml \
  scripts/install-zone/install.sh render          # the demonstrator cluster: the six releases of the
                                                  # ambient path, then the four backends' releases
```

## The observability releases

`otel-node.yaml`, `otel-gateway.yaml`, `otel-entry.yaml`, `prometheus.yaml` and
`jaeger.yaml` are the values of the observability stack ([ADR-0017](../../../docs/adr/0017-central-observability-backends.md)).
Unlike the identity and mesh releases above, their charts **and images** are pinned in
`scripts/tools/pins.env`, and the installer sets the images on the charts (values marked
`installer:`), together with the values that follow from the zone file (the exporter's endpoint, the
entry's per-zone listeners, the silent-zone rules, the volumes; see `scripts/install-zone/README.md`).
Each file's header states what the release does; the choices that matter:

| File | Value | Set to | Why |
|---|---|---|---|
| `otel-node.yaml` | `mode`, `hostNetwork`, `dnsPolicy` | DaemonSet, `true`, `ClusterFirstWithHostNet` | only a host-network collector reaches the SPIRE agent's loopback endpoint and every pod's log files |
| `otel-node.yaml` | `extraVolumes` | `/var/log/pods` read-only (`hostPath`, nothing else of the host), an `emptyDir` for the queue and file offsets, the zone's client certificate | the least host access that reads the logs |
| `otel-node.yaml` | `securityContext` | root, every capability dropped, no privilege escalation, read-only root file system | the kubelet writes the log files root-only readable |
| `otel-node.yaml` | `ports.*`, `service.enabled` | all off | no listener on the host but the health check the kubelet probes on the node address (13133, status only); the collector's own metrics on the loopback |
| `otel-node.yaml` | `config.receivers.filelog` | the container parser, a JSON parser into attributes for a line that starts with `{`, `ztd.if01: true` on a line with `run_id` and `seq`; a line that does not parse is kept | IF-01 fields queryable, no line dropped for being malformed |
| `otel-node.yaml` | `config.exporters.otlp/entry.sending_queue` | file-backed, 2000 batches, retry window 30 min | buffering through an outage of the export path, bounded |
| `otel-gateway.yaml` | `nameOverride`, `fullnameOverride` | `otel-collector`, `otel-gateway` | the label of the allow-matrix row `workloads-to-otel-collector`, and the Service the mesh's tracing provider names |
| `otel-gateway.yaml` | `podLabels` | `spiffe.io/spire-managed-identity: "true"` | the gateway is registered and holds an SVID, so the allow-matrix row stays enforced by the mesh |
| `otel-gateway.yaml` | `clusterRole.rules` | read-only on nodes and workloads | the `k8s_cluster` receiver: node readiness and the SPIRE agent DaemonSet's desired node count |
| `otel-gateway.yaml` | `config.receivers.prometheus` | `spire-server-metrics.spire-system.svc` on 9988 and 8082, its own metrics with `collector: otel-gateway`, every 5 s | the server and controller-manager scrapes; the gateway's uptime is the silent-zone signal |
| `otel-gateway.yaml` | `config.receivers.http_check/revocation` | every 5 s, `timeout: 2s` per request | ZT-51's availability monitoring of the revocation endpoint; the timeout keeps a hanging probe inside the alert's lookback |
| `otel-gateway.yaml`, `otel-node.yaml` | `config.processors.resource/collector`, the pipeline `metrics/collector` (gateway) and `metrics` (node) | `ztd.source=collector` on the collectors' own scrapes, `k8s_cluster` and the probe, in pipelines without OTLP | the alert rules read only series with `ztd_source="collector"` |
| `otel-gateway.yaml` | `config.processors.filter/reserved`, `config.processors.transform/workload`, the pipeline `metrics/workloads` | the data plane's OTLP metrics: names Prometheus would store as a health input, a `ztd:` rule series or `ALERTS` are dropped; the rest gets `ztd.source=workload`, over any client value | no workload series can join, shadow or fake what the alerts read |
| `otel-gateway.yaml`, `otel-entry.yaml` | `podSecurityContext.fsGroup`, Secret `defaultMode` | 10001, `0440` | the non-root collector reads the mounted certificate and key |
| `otel-entry.yaml` | `service.*` | type and source ranges from the zone file, `externalTrafficPolicy: Local` | the only public listener of the demonstrator cluster, restricted to the zones' egress addresses, which the ingress policy then sees unchanged |
| `otel-entry.yaml` | `config.exporters.file/<zone>` (installer), `logExport`, `extraManifests` | one file per zone, `/var/lib/ztd-logs/<zone>.jsonl`, OTLP JSON lines, rotated by size with 9 backups, on the volume `otel-entry-logs` | the logs of every zone are exported to files on the demonstrator cluster; the rotation size is set so that every zone's files fit in the volume |
| `otel-entry.yaml` | `rollout.rollingUpdate` | `maxSurge: 0`, `maxUnavailable: 1` | one writer of the log files at a time: the old pod stops before the new one starts |
| `otel-entry.yaml` | `config.exporters.prometheus_remote_write.resource_to_telemetry_conversion` | enabled | `zone` and the Kubernetes attributes become labels |
| `prometheus.yaml` | `server.extraFlags` | `web.enable-remote-write-receiver` | the metrics arrive by remote write; Prometheus scrapes no zone |
| `prometheus.yaml` | `server.global.evaluation_interval`, rule groups `interval` | `5s` | the detection budget (23 to 25 s worst case, by alert) |
| `prometheus.yaml` | `server.tsdb.out_of_order_time_window` | `1h` | telemetry buffered through an outage arrives late and possibly out of order |
| `prometheus.yaml` | `scrapeConfigs.*`, subcharts, `rbac.create` | Prometheus's own job only; all subcharts off; no RBAC | no service discovery, no target in a zone |
| `prometheus.yaml` | `serverFiles.alerting_rules.yml`, no `alerting` block, `alertmanager.enabled` | the rules; no alert sender; `false` | a rule in the `firing` state is the alert, read from `/api/v1/alerts` and the `ALERTS{ztd_source="collector"}` series (every rule labels its alert so) |
| `jaeger.yaml` | `userconfig`, `extraObjects` | Jaeger v2 with Badger on a persistent volume, 30-day TTL | traces survive a restart |
