# TDR decisions ADR 001–006

The Technical Development Requirements prescribe six architecture decisions for the project. They
are binding and not reopened here; this page records how each is applied, where to see it, and
what is not in place yet. The project's own decisions are the numbered records in the
[overview](index.md). Two deviations are open, both from ADR 005, neither approved yet and both declared in
[Specification changes](../specifications.md#tls-1-2-endpoints): the managed API servers and the enrolment
server, which accept TLS 1.2 (accepted by the Project Leader on 9 December 2026; the Technical Design Authority's approval is pending, through the deviation package), and the public ingress of the IONOS cluster, which accepts it until its TLS
option is applied.

Status as of 23 September 2026 (the M2 BDD submission).

## ADR 001 — Deployment engine

> Decision: Helm is the mandatory deployment engine for all ESB modules.
> Consequence: Repeatable Kubernetes-native deployments.

**Applied.** Everything the demonstrator installs is a Helm chart; deploy, redeploy and uninstall
go through Helm, driven by ORCE (`scripts/lifecycle.sh`, Helm v4.3.0 pinned). Charts are linted and
rendered on every pull request (`deployment/helm/README.md` lists the charts).

Every chart passes lint, render and a server-side dry-run against a disposable cluster before a
release candidate is built (TDR-BDD-11, the chart gate in `release.yml`).

The ORCE chart (`deployment/helm/orce`) replaces the interim manifests and is deployed to IONOS by `deploy-ionos.yml`. Since 30 September 2026 the umbrella chart for a
zone (`deployment/helm/ztd`) is in place, but it is not yet the release the lifecycle scenarios
deploy (see [bdd.md](../bdd.md#the-release-under-test)).

## ADR 002 — Orchestration layer

> Decision: ORCE is the mandatory runtime for Builder execution.
> Consequence: Unified low-code deployment flow and JSON output.

**Applied.** The deployment workflow runs in ORCE: the `ztd-lifecycle` Builder Node and the
lifecycle flow ([Orchestrated flows](../flows.md), IF-08 in [API documentation](../api-docs.md)),
packaged in a first-party ORCE image. Results are JSON in the ORCE flow context. The acceptance
scenarios TDR-BDD-01..04 drive this workflow on a cluster ([BDD acceptance](../bdd.md)).

**Not yet:** the demonstrator journey flows and UI nodes (ZT-43 and the visualization rows).

## ADR 003 — Automation stack

> Decision: Node.js + Bash + YAML for UI, backend logic, and automation.
> Consequence: Stable and consistent execution environment.

**Applied.** Builder Node logic is Node.js (`ui/nodes/`), its UI HTML, JavaScript and JSON Schema;
automation is Bash under `scripts/`; Helm templates and Kubernetes manifests are YAML. Services
outside ORCE are Go, as the TDR's programming-language rules require for all other services.

## ADR 004 — Identity integration

> Decision: Keycloak mandatory for realm and client configuration.
> Consequence: Single consistent identity model across ESB modules.

**Decided, not yet deployed.** Keycloak is the identity provider, used as a stock product with its
realm held as code ([Keycloak integration](../keycloak.md)); the custom OAuth2 surface lives in the
Go connector so that Keycloak is never forked
([ADR-0003](0003-oauth2-authorisation-surface-in-the-go-connector.md)). The realm export and the
Keycloak deployment are not in the repository yet; the Keycloak integration row (TDR-BDD-05) is
pending.

## ADR 005 — Security baseline

> Decision: TLS 1.3, RBAC, Secrets for credential storage, log masking.
> Consequence: Secure, auditable deployment operations.

**Applied so far:**

- **RBAC.** Least privilege for the deployment workflow: ORCE deploys with a ServiceAccount that
  can only work inside the BDD pool namespaces, and the acceptance runner observes with a read-only
  identity (the `deployment/helm/bdd-pool` chart).
- **Secrets.** ORCE's credentials come from a Kubernetes Secret as bcrypt hashes and a read token;
  ORCE refuses to start without them. No credential is in the image or the repository.
- **Log masking.** The lifecycle node and script mask credential-shaped values in the Helm output
  before it is stored or logged, and never log the deployment values.
- **TLS 1.3 for mesh mTLS.** The `istiod` release raises the mesh-wide minimum for mesh mTLS to
  TLS 1.3 (`meshConfig.meshMTLS.minProtocolVersion: TLSV1_3` in
  `deployment/helm/values/istiod.yaml`; Istio's default minimum is TLS 1.2). The CI chart job
  asserts the value in the rendered `istio` ConfigMap, and the mesh identity proof shows a meshed
  peer's proxy completing a TLS 1.3 handshake with the caller's SPIRE SVID and refusing one capped
  at TLS 1.2 with a protocol alert, in section 8 (`mesh-identity-issued-by-spire`) of every run's
  record (see `scripts/verify-mesh-identity/README.md`).
- **TLS 1.3 on the other listeners of a zone.** istiod's own servers, the SPIRE server, its
  controller-manager's webhook and the Gatekeeper webhook have the minimum in their values, asserted
  in the CI renders; the zone entries have it in every mode of their chart. Argo CD's API and repo
  servers have it in `deployment/argocd/argocd-values.yaml`, and its installer refuses a render without it.
  `scripts/verify-tls-endpoints/verify.sh` probes them on an installed zone. The managed API servers
  and the enrolment server accept TLS 1.2 ([declared deviation](../specifications.md#tls-1-2-endpoints),
  not approved yet: accepted by the Project Leader on 9 December 2026; the Technical Design Authority's approval is pending, through the deviation package).

**Not yet:** TLS 1.3 on ORCE's endpoints. The ORCE chart exposes ORCE through the IONOS ingress,
whose TLS 1.3 minimum is the controller's default TLSOption; neither is applied to the cluster yet. The rows that check the baseline at run
time: TLS 1.3 (TDR-BDD-07) is pending; secrets and log masking (TDR-BDD-08) is proven on every
release candidate by a canary scan and a pipeline-log audit ([Secrets](../secrets.md)).

## ADR 006 — Logging and observability

> Decision: Structured JSON logs exposed via ORCE context outputs.
> Consequence: Machine-readable logs for testing and monitoring.

**Applied, within this boundary:** every record sent through the Node-RED logging API in ORCE is one
JSON object per line with `time`, `level`, `type`, `name`, `id` and `msg`, and the lifecycle
workflow's machine-readable errors are exposed in the ORCE flow context. Output written outside the
logging API — `console` calls in function or third-party nodes, Node.js warnings, the container
entrypoint — is not JSON. Details in [ORCE logging](../flows.md#orce-logging); TDR-BDD-06 proves it
on a cluster.

**Applied, for the services (ZT-27, ZT-52):** the observability stack of
[ADR-0017](0017-central-observability-backends.md). In each participant zone the node collectors read
every pod's log lines, keeping the fields of an IF-01 event (`correlation_id`, `run_id`, `seq`) as
attributes, and scrape the SPIRE agents on their loopback; the zone gateway receives the workloads'
and the mesh proxies' OTLP, scrapes the SPIRE server and the controller-manager, and probes the
revocation status list. Both export over mutual TLS to the demonstrator cluster, where Prometheus
stores the metrics and fires the alerts of a missing SPIRE target, a silent zone and an unreachable
status list within 30 seconds (a rule in the `firing` state is the alert), and
Jaeger stores the traces. `scripts/verify-observability/verify.sh`
proves it on a cluster.

The logs are exported, as this record and IF-04 ask: the receiving collector writes the JSON records
of every zone to files on the demonstrator cluster, one file per zone, rotated by size, each record
keeping its zone, namespace, pod, timestamp and IF-01 fields. No log query service is installed.

**Not yet:** the alert rules for the Policy Engine, TRAIN and OCM come with those components.
