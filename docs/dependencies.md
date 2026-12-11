# OSS dependencies and external references

Third-party components the demonstrator depends on, and the upstream projects it integrates with
but does not own.

## Licence compliance

Every dependency clears Eclipse Dash before it ships. The scan runs on every pull request, and a
dependency Dash marks `restricted` fails the licence gate — which blocks the merge once the gate is a
required check of the `main` ruleset ([CI/CD](ci-cd.md#branch-protection)); anything Dash cannot clear automatically goes
to the Eclipse IP team for review. See [CI/CD](ci-cd.md).

A dependency under a licence the project cannot accept is replaced, not waived. The exception below
is the only other route, and it is not a way to waive the rule.

Generated inventories — the CycloneDX SBOM and the Dash summary — are published with each release
and are the authoritative list. This page records the components chosen and why.

### Pending Eclipse IP review

Dependencies Dash cannot clear yet. They are not exceptions: each stays here until Eclipse approves it,
and is removed then. The earlier two, `golang.org/x/text` v0.42.0
([iplab #32075](https://gitlab.eclipse.org/eclipsefdn/emo-team/iplab/-/work_items/32075)) and
`github.com/santhosh-tekuri/jsonschema/v6` v6.0.3
([iplab #32387](https://gitlab.eclipse.org/eclipsefdn/emo-team/iplab/-/work_items/32387)), were approved
by 23 October 2026. Pending, each awaiting the IP review request a committer files:

| Module | Version | Licence |
|---|---|---|
| `go.opentelemetry.io/otel` | v1.47.0 | Apache-2.0 AND BSD-3-Clause |
| `go.opentelemetry.io/otel/metric` | v1.47.0 | Apache-2.0 AND BSD-3-Clause |
| `go.opentelemetry.io/otel/trace` | v1.47.0 | Apache-2.0 AND BSD-3-Clause |
| `go.opentelemetry.io/otel/log` | v1.47.0 | Apache-2.0 AND BSD-3-Clause |
| `go.opentelemetry.io/otel/sdk` | v1.47.0 | Apache-2.0 AND BSD-3-Clause |
| `go.opentelemetry.io/otel/sdk/metric` | v1.47.0 | Apache-2.0 AND BSD-3-Clause |
| `go.opentelemetry.io/otel/exporters/otlp/otlptrace` | v1.47.0 | Apache-2.0 AND BSD-3-Clause |
| `go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp` | v1.47.0 | Apache-2.0 AND BSD-3-Clause |
| `github.com/grpc-ecosystem/grpc-gateway/v2` | v2.30.0 | BSD-3-Clause |
| `google.golang.org/genproto/googleapis/api` | v0.0.0-20260928230214-8a89bd6388cc | Apache-2.0 |
| `github.com/envoyproxy/protoc-gen-validate` | v1.3.3 | Apache-2.0 |
| `github.com/jackc/pgx/v5` | v5.11.0 | MIT |

## Licence exceptions

When a component under a non-Apache-2.0-compatible licence is **prescribed by the requirements** and
therefore cannot be replaced, the Technical Development Requirements oblige us to inform the client
in writing *before* it is included. The merge stays blocked until the client's written decision
arrives.

A licence exception notice states:

- the component, its version and its licence;
- the requirement that prescribes it, and why no compliant alternative satisfies that requirement;
- how the component is consumed — a deployed service called through its API, or code linked into a
  deliverable — since that is what decides whether its obligations reach project code;
- the effect on the Apache-2.0 outbound licence of the demonstrator;
- the decision requested, and what happens if it is declined.

### Worked example — OpenBao

**Licence Exception Notice v1.0** (8 September 2026, submitted with Project Plan v1.7) covers
OpenBao, MPL-2.0, prescribed by ZT-11, and Grafana, AGPL-3.0, for optional internal use. OpenBao is
deployed as a cluster-internal service and consumed unmodified through its API, so its file-level
copyleft does not reach newly developed components, which stay Apache-2.0. The FACIS decision is
open and tracked as follow-up requirement F-07.

The reasoning, the consequences if the exception is declined, and the references are recorded in
[ADR-0004](adr/0004-openbao-as-x509-key-value-store.md).

## External XFSC components

The demonstrator integrates XFSC components rather than reimplementing them: the Trust Services API
for policy evaluation, the Organisation Credential Manager for wallets, TRAIN for trust anchoring,
and ORCE for orchestration. Versions are pinned at deployment and recorded with the release.

The OCM W-Stack wallet lane ([OCM wallet](ocm-wallet.md)) runs these published XFSC images, by
digest, from the XFSC Harbor on the client's registry host; the digests are in
`scripts/tools/pins.env`. All are Apache-2.0.

| Image | Version | Role |
|---|---|---|
| `tsa/signer` (crypto-provider-service) | 2.3.9 | the wallet's signer: DID document, JWKS, signing and verification |
| `tsa/crypto-provider-hashicorp-vault-plugin` | 2.0.6 | the signer's engine against OpenBao transit |
| `ocm-wstack/storage-service` | 1.3.3 | the wallet's credential store |
| `ocm-wstack/credential-retrieval-service` | 1.1.7 | OID4VCI on the holder's side |
| `library/cassandra`, `library/nats` (Docker Hub) | 5.0.5, 2.12.1 | the zone's stores behind the lane |
| `nginxinc/nginx-unprivileged` (Docker Hub) | 1.29 | the edge that serves the did:web document; under the mesh also the signer's `LIST` translator |
| `library/python` (Docker Hub) | 3.13-slim | the publisher Job that checks and publishes the did:web document (standard library only) |

## Go dependencies

Direct dependencies of the Go module. Transitive dependencies are listed in the SBOM.

| Dependency | Version | Licence | Purpose |
|---|---|---|---|
| `authelia.com/provider/oauth2` | v0.3.2 | Apache-2.0 | OAuth 2.0 framework behind the connector's provider adapter: RFC 7591 client registration and RFC 9449 DPoP. Requires Go 1.27.x. |
| `golang.org/x/crypto` | v0.58.0 | BSD-3-Clause | bcrypt hashing of client secrets |
| `github.com/cucumber/godog` | v0.16.0 | MIT | runs the Go acceptance scenarios (`internal/bdd`) |
| `github.com/cucumber/gherkin/go/v42` | v42.0.0 | MIT | parses the feature files for the Annex verbatim check (`cmd/bddpack`) |
| `github.com/cucumber/messages/go/v34` | v34.2.0 | MIT | the Gherkin document model used with it |
| `github.com/santhosh-tekuri/jsonschema/v6` | v6.0.3 | Apache-2.0 | validates SBOMs and mock attestations against their JSON Schemas at admission |
| `github.com/jackc/pgx/v5` | v5.11.0 | MIT | PostgreSQL driver of the token store: the schema migrations today (`services/token-store`), the service's queries as they land |
| `github.com/envoyproxy/go-control-plane/envoy` | v1.37.0 | Apache-2.0 | the Envoy `ext_authz` and `ext_proc` API types the guard policy hook is served through (`cmd/policy-hook-probe`); only its `envoyhook` package may import them |
| `google.golang.org/grpc` | v1.83.2 | Apache-2.0 | gRPC transport of the policy hook's Envoy services |
| `go.opentelemetry.io/otel`, `/otel/sdk`, `/otel/trace`, `/otel/exporters/otlp/otlptrace/otlptracehttp` | v1.47.0 | Apache-2.0 AND BSD-3-Clause | the OpenTelemetry Go SDK of the observability proof's echo service (`tools/trace-echo`): W3C trace-context propagation and one server span per request, exported by OTLP/HTTP |

The admission check validates SBOMs against the official CycloneDX 1.5, 1.6 and 1.7 JSON Schemas and
the schemas they reference (CycloneDX specification tag 1.7.2, Apache-2.0), vendored in
`internal/cosignverify/schemas/` and pinned by SHA-256. CycloneDX 1.7 is accepted because it is what
the pinned Syft and Grype write by default.

## JavaScript development dependencies

Used by the acceptance harness only; never shipped in an image.

| Dependency | Version | Licence | Purpose |
|---|---|---|---|
| `@cucumber/cucumber` | 13.2.1 | MIT | runs the JavaScript acceptance scenarios |
| `ajv` | 8.20.0 | MIT | validates the interface contracts (JSON Schema and OpenAPI documents) against their fixtures |
| `ajv-formats` | 3.0.1 | MIT | the string formats (date-time, uri, …) Ajv checks |
| `yaml` | 2.9.1 | ISC | reads the OpenAPI documents for validation (already present as a dependency of `@cucumber/cucumber`) |

The contract check also uses the official OpenAPI 3.1 JSON Schema (`schema/2025-09-15`, Apache-2.0,
from the OpenAPI Initiative), vendored in `docs/contracts/tooling/oas-3.1/` and pinned by SHA-256.

## Supply-chain, policy and test tooling

Used by CI and the release workflow; never shipped inside a demonstrator image. Everything is pinned in
`scripts/tools/pins.env`, except PyYAML, pinned in `scripts/tools/requirements-ci.txt`:

- the executables (cosign, Syft, Grype, gator) and the Gatekeeper chart archive by SHA-256 — installed
  by `scripts/tools/install.sh`, which refuses a download whose checksum does not match;
- the container images (Gatekeeper, PostgreSQL, OpenBao, the test registry) by digest — pulled by
  digest where they are used.

The JavaScript packages above are pinned by exact version with integrity hashes in `package-lock.json`.

| Tool | Version | Licence | Purpose |
|---|---|---|---|
| cosign (Sigstore) | v2.6.2 | Apache-2.0 | signs images by digest and attaches attestations (classic `.sig`/`.att` layout, key-based) |
| Syft (Anchore) | 1.52.0 | Apache-2.0 | CycloneDX SBOM of each image and of the repository |
| Grype (Anchore) | 0.119.0 | Apache-2.0 | adds the known-vulnerability references to the SBOM before it is signed |
| gator (OPA Gatekeeper) | v3.23.1 | Apache-2.0 | offline tests of the admission constraints |
| OPA Gatekeeper (Helm chart) | 3.23.1 | Apache-2.0 | admission control with the first-party external-data provider |
| PostgreSQL | 16.10 (test service) | PostgreSQL License | token-store integration tests and lifecycle proof |
| OpenBao | 2.7.0 (test service) | MPL-2.0 | the token-store lifecycle proof only; its use in the demonstrator is the declared licence exception |
| OpenBao (Helm chart `openbao`) | chart 0.28.3, server v2.5.4 | MPL-2.0 | the zone's X.509 key-value store, the release `ztd-openbao`: a dependency of the project chart `deployment/helm/ztd-openbao`, locked in its `Chart.lock`, its archive pinned by sha256 in `dependencies.sha256` ([Secrets](secrets.md)); covered by the declared licence exception |
| Docker Distribution registry | 2.8.3 (test service) | Apache-2.0 | a local registry for signing and verification tests in CI |
| PyYAML | 6.0.4 | MIT | YAML parsing in the CI steps that render a zone and test `scripts/install-zone/roll-proxies.sh`, installed only when the runner's Python lacks it, by exact version and wheel SHA-256 (`scripts/tools/requirements-ci.txt`) |

The admission provider talks to OCI registries through a small first-party client built on the Go
standard library rather than a general-purpose registry library, to keep its dependency set minimal.

## Identity and service mesh

The identity path and the mesh ([Workload identity](workload-identity.md)) are installed from the
upstream charts as they ship, one Helm release per chart, by `scripts/install-zone/install.sh`,
which pins each chart by version and by the sha256 of the chart archive (the Istio charts: of the
release archive). The container images the charts run are pinned separately, by tag and digest
(the multi-arch index digest of the tag, read from its registry), in the values files under
`deployment/helm/values/`: the SPIRE server, agent, controller-manager and SPIFFE CSI driver, the
CSI node-driver registrar, the server's `busybox` init container and `kubectl` hook image, and
Istio's `pilot`, `proxyv2` (the injected proxy and the injected `istio-validation` init container)
and `install-cni`. The images the charts already pin by digest are left
as they ship. One image stays a tag: `busybox:1.28` in Istio's `grpc-simple` injection template,
which only a pod that chooses its injection templates would run, and the `zone-policy` admission
policy refuses such a pod in every plane namespace. The values the repository sets on the charts
are listed with their reasons in `deployment/helm/values/README.md`.

| Component | Version | Installed through | Licence | Why |
|---|---|---|---|---|
| SPIRE (server, agent, controller-manager, SPIFFE CSI driver) | v1.15.3 | chart `spire` 0.30.2 and chart `spire-crds` 0.6.1, from the SPIFFE hardened charts `https://spiffe.github.io/helm-charts-hardened/` | Apache-2.0 | the only issuer of workload and mesh identities (ZT-24): attests every pod and serves its SVID over the CSI-mounted Workload API socket and to the mesh proxy over SDS |
| Istio, sidecar mode | 1.31.5 | charts `base`, `istiod` and `cni` 1.31.5, from the Istio release archive `istio-1.31.5-linux-amd64.tar.gz` (`manifests/charts`), pinned by its published sha256; the lowest acceptable release is set by [ISTIO-SECURITY-2026-010](https://istio.io/latest/news/security/istio-security-2026-010/) (see below) | Apache-2.0 | the service mesh of [ADR-0009](adr/0009-service-mesh-mode-istio-sidecar-with-cilium.md): native sidecars that take their certificates from SPIRE, mesh-wide STRICT mTLS, the CNI plugin chained behind Cilium |
| Cilium | 1.20.2 on kind (1.19.6, then 1.20.2, in the upgrade proof); 1.19.6 in tunnel mode on the participant clusters | kind: chart `cilium/cilium` 1.20.2, by `scripts/dev/kind-cilium-up.sh`, the version a kind run of `scripts/verify-mesh-identity/verify.sh` shows; `scripts/verify-cni-chaining-upgrade/verify.sh` installs chart 1.19.6 on its own disposable kind cluster through the same script and upgrades it to the pin (`CILIUM_CRDS_VERSION`, 1.20.2) from `https://helm.cilium.io/`, checking the CNI chain on both sides; the participant clusters of zone A and zone B: installed and upgraded by the provider (Gardener), never by the zone, found at 1.19.6 with tunnel routing (VXLAN), the version and routing mode a participant-cluster run of the same script shows in its preconditions and `environment.json` (see `scripts/verify-mesh-identity/README.md`) (the chaining and the mesh on every node, with calls between nodes, are proven on the provider's network by the participant-cluster run, not by a kind pass on 1.20.2; that run, on 1.19.6 in tunnel mode, has passed on both zones with the keep opt-in) | Apache-2.0 | the CNI and the enforcer of the network policies, with `cni.exclusive=false` (`cni-exclusive=false` in `cilium-config`) so that the Istio plugin can chain |
| istioctl | 1.31.5 | the operator's machine | Apache-2.0 | reads a proxy's secrets and sync status in the proof; never installs |

The Istio charts are taken from the release archive, the release Istio publishes, because one
published sha256 covers the three charts. Istio's OCI registry (`oci://ghcr.io/istio/release/charts`)
serves the same charts at 1.31.5, file for file; on 2026-10-06 Istio's Helm repository's index stopped
at 1.31.0-rc.0.

**Security floor.** The sidecar release is held outside the affected range of every advisory that
applies to the zones as they are installed, with one approved exception, below. Approved by the project
lead on 9 December 2026: the zones stay on Istio 1.31.4 until the zone window, with
GHSA-r567-vfff-9c27 open on them until then. The floor is set by the Istio security bulletin
[ISTIO-SECURITY-2026-010](https://istio.io/latest/news/security/istio-security-2026-010/) of
2 December 2026, which affects every 1.31 release before 1.31.5 and is fixed in 1.31.5, the lowest
acceptable release. One of its seven advisories applies:

- [GHSA-r567-vfff-9c27](https://github.com/istio/istio/security/advisories/GHSA-r567-vfff-9c27)
  (CVE-2026-145368, High, 8.6): an xDS NACK for a resource type the stream never subscribed to makes
  istiod exit, and repeating it keeps istiod down. Port 15012 accepts any valid workload identity of
  the mesh, and both zone files open it to every meshed plane namespace
  (`networkPolicy.meshControlPlane`), because the sidecars need it; the advisory states that "No
  configuration-only mitigation exists for port 15012". Before 1.31.5, any workload with a mesh
  identity could stop istiod through port 15012. The unauthenticated port 15010 has no opening, and
  `scripts/verify-mesh-identity/verify.sh` shows it refused from a plane pod.

The others do not apply to what the charts install, or are not exploitable as installed:

| Advisory | Why it does not apply, or is not exploitable as installed |
|---|---|
| [GHSA-jjv7-h974-mjch](https://github.com/istio/istio/security/advisories/GHSA-jjv7-h974-mjch) (CVE-2026-145366, 8.2) | needs an external signer that copies the CSR's SANs into the certificate. SPIRE is an external signer, but for a workload entry it takes only the public key from the CSR; the SPIFFE ID and the DNS names come from the registration entry (`BatchNewX509SVID` in `pkg/server/api/svid/v1/service.go`, SPIRE v1.15.3), and the zone's `ClusterSPIFFEID` sets no DNS name template. SPIRE's separate mint call reads DNS names from the CSR, but the server accepts it only from an admin identity or its local socket (`pkg/server/authpolicy/policy_data.json`, v1.15.3), and no chart here declares an admin identity |
| [GHSA-vwc3-94w5-r373](https://github.com/istio/istio/security/advisories/GHSA-vwc3-94w5-r373) (CVE-2026-145372, 7.7) | needs `PILOT_ENABLE_GATEWAY_API=false`; the default is `true` (`pilot/pkg/features/experimental.go`), and neither `deployment/helm/values/istiod.yaml` nor the chart sets it |
| [GHSA-7vw6-2xxx-fch6](https://github.com/istio/istio/security/advisories/GHSA-7vw6-2xxx-fch6) (CVE-2026-145370, 7.7) | not exploitable as installed, given who may create a `RequestAuthentication`: the default configuration is affected, but the attacker must be able to create or update a `RequestAuthentication`, or control a JWKS endpoint that one names; no chart in `deployment/` installs a `RequestAuthentication`, and no RBAC rule in the repository names Istio's API groups (the rules on every API group grant only reads) |
| [GHSA-g435-phf9-7g5m](https://github.com/istio/istio/security/advisories/GHSA-g435-phf9-7g5m) (CVE-2026-145371, 7.7) | needs ambient mode and a namespace enrolled in a waypoint; the charts render `ServiceEntry` resources, but the zones run sidecar mode (`cni.ambient.enabled: false`) and no waypoint |
| [GHSA-2crx-44xc-8wq7](https://github.com/istio/istio/security/advisories/GHSA-2crx-44xc-8wq7) (CVE-2026-145367, 6.8) | ztunnel only; the advisory states that "Sidecars and waypoint proxies enforce these restrictions", and the zones run no ztunnel |
| [GHSA-94hp-7c48-x2x3](https://github.com/istio/istio/security/advisories/GHSA-94hp-7c48-x2x3) (CVE-2026-145369, 6.4) | not exploitable as installed, given who may create a `Gateway`: it needs a managed Gateway API gateway for the attacker's `Gateway` to merge into; the charts install no `Gateway` of either kind, no RBAC rule in the repository names the Gateway API's or Istio's API groups (the rules on every API group grant only reads), and "Sidecars and ambient workloads are not affected" |
| `CA_TRUSTED_NODE_ACCOUNTS` (a fix of the bulletin without an advisory) | not exploitable as installed: the istiod chart sets `CA_TRUSTED_NODE_ACCOUNTS=istio-system/ztunnel` when the values leave it empty (`templates/deployment.yaml` of the release archive), so the rendered istiod carries it, and istiod's CA still answers certificate requests on 15012. Only a workload with the identity of the `ztunnel` ServiceAccount in `istio-system` can use the path. No chart installs that ServiceAccount (the zones run sidecar mode, `cni.ambient.enabled: false`), creating one needs write access to `istio-system`, which no RBAC rule in the repository grants, and a certificate of istiod's CA is not in the SPIRE bundle the sidecars trust (they take their trust bundle from the SPIRE agent over SDS). A `ztunnel` ServiceAccount in `istio-system`, for example from an ambient installation, reopens it |

These verdicts cover what the repository installs. A zone whose live state differs (a
`RequestAuthentication`, a `Gateway`, an RBAC rule on Istio's API groups, istiod's environment) is
read before its upgrade, and a difference changes the verdict here. The upgrade to 1.31.5 closes all
seven either way.

The previous floor, [ISTIO-SECURITY-2026-009](https://istio.io/latest/news/security/istio-security-2026-009/)
of 6 November 2026, affects 1.31.0 to 1.31.3 and is fixed in 1.31.4; 1.31.5 stays outside it. One
of its advisories applies:

- [GHSA-635j-qv98-9275](https://github.com/istio/istio/security/advisories/GHSA-635j-qv98-9275)
  (High, 7.7): any workload with a mesh identity can crash istiod with a crafted `istio.io/debug`
  xDS request; the bulletin counts every installation as affected.

The others of that bulletin do not apply to the zones:

| Advisory | Why it does not apply |
|---|---|
| GHSA-cxwg-46mx-q8hf | needs a sidecar with TPROXY inbound interception; the advisory states that "Deployments using the default REDIRECT mode are not affected". The bulletin's wider wording (any sidecar interception with iptables or nftables) is narrowed by the advisory. No values file sets a mesh-wide interception mode, and in the plane namespaces `zone-policy`'s `proxy-takes-spire-socket` policy admits a pod only with `sidecar.istio.io/interceptionMode: REDIRECT` and `ISTIO_META_INTERCEPTION_MODE=REDIRECT` (`deployment/helm/zone-policy/README.md`) |
| GHSA-7m6f-j3gp-2r53 | needs an AuthorizationPolicy `when` condition on `request.headers[:authority]` or `request.headers[host]`; no policy the charts install uses one |
| GHSA-9gqj-583v-mpqp | needs `ipBlocks`, `notIpBlocks` or `source.ip` in a policy for an ambient waypoint or a sidecar receiving HBONE traffic; the charts use none of these fields and the zones carry no HBONE |
| GHSA-rr2c-p22p-6r9r | ambient mode only (port-level PeerAuthentication); the zones run sidecar mode |
| GHSA-8jw7-82jp-wr2c | ambient mode only (AuthorizationPolicy with an empty `to` or `from`); the zones run sidecar mode |
| GHSA-77vw-rg85-wx5x | ztunnel only; the zones run no ztunnel |
| GHSA-gf6w-6mxv-5fj4 | multicluster installations only; each zone is a single-cluster mesh |
| JWKS background refresh (a fix of the bulletin without an advisory) | istiod's JWKS resolver, used for `RequestAuthentication` JWT rules; no chart in `deployment/` installs a `RequestAuthentication` |

A later bulletin that raises the floor for an advisory that applies moves the pin the same way.

**Upgrades.** An upgrade changes the pinned version and digest in the installer and re-reads the
digest of every image tag in the values files (`docker buildx imagetools inspect <image>:<tag>`
prints the index digest), then reruns `scripts/verify-mesh-identity/verify.sh`, whose record goes
to the run directory outside the repository. A zone that is already installed moves to a new
Istio pin in place: the installer is rerun, then `scripts/install-zone/roll-proxies.sh` restarts the
workloads whose proxies still run the previous image and fails while any proxy does
(`scripts/install-zone/README.md`). The local proof runs on kind node v1.35.8 with Cilium
1.20.2; the participant clusters run Kubernetes v1.34.7 with the provider's
Cilium 1.19.6 in tunnel mode, and the same proof is re-run there with the keep opt-in after every
upgrade, the provider's included: a kind pass does not prove the provider's network. A change of the
Cilium pin or of the zones' Cilium version also reruns `scripts/verify-cni-chaining-upgrade/verify.sh`,
which upgrades Cilium from the zones' version (1.19.6) to the pin on kind and checks that the Istio CNI
plugin stays chained after Cilium on every node. At every Istio minor upgrade the
[ADR-0009](adr/0009-service-mesh-mode-istio-sidecar-with-cilium.md) reopen check
(`scripts/mesh-mode/check-upstream-state.sh`) runs alongside the proof. The SPIRE charts are
upgraded as a pair (`spire-crds` first), because the controller-manager in `spire` is built
against the CRDs of its `spire-crds`.

## Observability

The observability stack ([ADR-0017](adr/0017-central-observability-backends.md)) is installed from
upstream charts by `scripts/install-zone/install.sh`: the collectors in each participant zone, the
backends on the demonstrator cluster. Every chart is pinned by version and by the sha256 of its archive
(the digest its repository's `index.yaml` publishes), and every image by tag and multi-arch index
digest, all in `scripts/tools/pins.env`; the installer sets the images on the charts. The values the
repository sets are in `deployment/helm/values/` (`otel-node.yaml`, `otel-gateway.yaml`,
`otel-entry.yaml`, `prometheus.yaml`, `jaeger.yaml`).
`scripts/verify-observability/check-rendered-images.sh` fails CI when a rendered image of these
releases is not pinned by digest, is not in its list of accepted images with their licences, or is a
Grafana or Loki component.

| Component | Version | Installed through | Licence | Why |
|---|---|---|---|---|
| OpenTelemetry Collector (contrib distribution) | 0.162.0 | chart `opentelemetry-collector` 0.176.1, `https://open-telemetry.github.io/opentelemetry-helm-charts`, three releases: `otel-node`, `otel-gateway` (zones), `otel-entry` (demonstrator cluster) | Apache-2.0 | ZT-27's primary aggregation and export tool: pod logs, SPIRE metrics, OTLP from workloads and proxies, the revocation probe, the mutual-TLS entry |
| Prometheus | v3.15.0 | chart `prometheus` 29.37.0, `https://prometheus-community.github.io/helm-charts`, release `prometheus`, subcharts off | Apache-2.0 | ZT-27's metrics store, by remote write; the alert rules of ZT-52 and ZT-51, whose `firing` state is the alert ("emit alerts via the observability stack"), read from the alerts API and the `ALERTS{ztd_source="collector"}` series |
| Prometheus config reloader | v0.94.1 | the reloader the chart runs beside the server | Apache-2.0 | reloads the rules when their ConfigMap changes |
| Jaeger (v2, all-in-one, Badger storage) | 2.22.0 | chart `jaeger` 4.16.1, `https://jaegertracing.github.io/helm-charts`, release `jaeger` | Apache-2.0 | ZT-27's OTel-compatible tracing backend |
| cert-manager | v1.21.2 | on the demonstrator cluster: installed there already, found at v1.21.2; on kind: chart `cert-manager` v1.21.2, `https://charts.jetstack.io`, by `scripts/dev/kind-cert-manager-up.sh` | Apache-2.0 | issues the telemetry CA, the entry's server certificate and the zones' client certificates (project chart `deployment/helm/telemetry-issuers`) |
| Cilium CLI | v0.20.1 | `scripts/tools/install.sh cilium-cli`, CI only | Apache-2.0 | waits for Cilium in the kind run of the observability proof |

**Excluded: Grafana and Loki.** Both are AGPL-3.0, which breaches the Apache-2.0-compatibility rule;
neither is installed. The Prometheus and Jaeger interfaces, reached with cluster access, are the
visualization of the observability data on the IONOS cluster until the demonstrator UI takes over
([Specifications](specifications.md)). The logs are exported to files by the receiving collector's
`file` exporter (part of the pinned contrib image); no log query service is installed, so none has a
row here.

**Upgrades.** An upgrade changes a version and its digest in `scripts/tools/pins.env` (and, for an
image, the index digest read with `docker buildx imagetools inspect <image>:<tag>`), then reruns
`scripts/verify-observability/verify.sh` on kind.
