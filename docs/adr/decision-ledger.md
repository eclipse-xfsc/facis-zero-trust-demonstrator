# Decision ledger

Every architecture decision of the demonstrator, where it is recorded, its status, and the evidence
behind it. A decision is settled only when its record is merged with status Accepted; a record in an
open pull request, or a number allocated and not yet written, is listed as such and is not presented
as settled. Status as of 8 October 2026.

## Decisions

Numbers are allocated in planning ([Architecture decisions](index.md)). The planning records of
9 September 2026, kept with the delivery plan rather than in this repository, allocated 0007–0015;
where this ledger says "planning record", that is its source, and the decision still needs a record
here before it counts as settled.

| Decision | Number | Record | Status | Spike and evidence |
|---|---|---|---|---|
| Service mesh mode | 0001 | [Istio Ambient with Cilium](0001-service-mesh-mode-istio-ambient-with-cilium.md) | Superseded by 0009 | Mesh feasibility gate (WP05) |
| Service mesh mode, fallback | 0009 | [Istio sidecar with Cilium](0009-service-mesh-mode-istio-sidecar-with-cilium.md) | Accepted on 2026-10-23 by the Technical Design Authority and the Project Leader, supersedes 0001; the demonstrator cluster's mesh is decided by 0018 (dated note of 11 December 2026) | Mesh identity evidence in pull request #20 |
| Service mesh on the demonstrator cluster | 0018 | [Istio ambient on Calico, without SPIRE](0018-service-mesh-on-the-demonstrator-cluster.md) | Accepted by the Project Leader on 2026-11-18, with the deviation (ZT-24, SRS § 5.1.2, ZT-60 on that cluster) approved; no separate approval of the Technical Design Authority is required; the FACIS written agreement (F-05) is not yet recorded | `scripts/verify-ambient-mesh/verify.sh`, passed on 2026-11-15 and again on 2026-11-23 ([record](../evidences/ambient-mesh-demonstrator/2026-11-23.md)) |
| Admission: cosign verification provider | 0002 | [Gatekeeper external data provider](0002-gatekeeper-external-data-provider-for-cosign-verification.md) | Accepted (governing) | First-party provider in `services/admission-provider`; CI admission jobs |
| Admission provider: fork or first-party | 0014 | not written | Settled by 0002: built first-party, no separate record needed | as 0002 |
| OAuth2 authorisation surface | 0003 | [In the Go connector](0003-oauth2-authorisation-surface-in-the-go-connector.md) | Accepted (governing) | DCR and DPoP spike |
| vp_token to access-token mechanism | 0007 | not written | Superseded by 0003 | — |
| OAuth2 library behind the provider contract | 0016 | [Behind the connector's provider contract](0016-oauth2-library-behind-the-connector-provider-contract.md) | Accepted on 22 November 2026 by the Project Leader | Library evaluation in pull request #19; version pin and frozen contract tests |
| Key material store | 0004 | [OpenBao](0004-openbao-as-x509-key-value-store.md) | Accepted; the client confirmed the licence decision (F-07) on 23 October 2026 | Secrets baseline in pull request #16 |
| Connector token store | 0013 | not written | Planning record: design decided, storage engine proposed; not yet recorded here | — |
| Target environment | 0005 | [Three-cluster reading](0005-three-cluster-reading-of-the-target-environment.md) | Accepted (governing), recorded assumption | — |
| Guard proxy and policy hook (Envoy, ext_authz) | 0008 | not written | Planning record: decided; not yet recorded here, waits for the ext_authz spike | ext_authz spike, not started |
| Session attestation through `cmcd` | 0010 | pull request #17 | Proposed; decision 4 amended on 8 December 2026 (the dialer owns its connection in the mutual mode) | Channel-binding evidence in pull request #17 |
| Mock TEE evidence | 0011 | [Format and provisioning](0011-mock-tee-evidence-format-and-provisioning.md) | Accepted for the format; provisioning items open | Mock-attestation samples in `docs/contracts/samples` |
| Policy artefact chains (Gatekeeper and TSA) | 0012 | not written | Planning record: decided. The client has since answered that infrastructure policies load into Gatekeeper before TSA exists and software policies go through TSA; not yet recorded here | — |
| Interface registry (IF-01 to IF-08) | 0015 | not written | Implemented as the registry in [API documentation](../api-docs.md) | Contract checks in CI |
| Observability placement: collectors per cluster, backends central on the demonstrator cluster | 0017 | [Central observability backends](0017-central-observability-backends.md) | Accepted, refines 0005 | Observability proof in `scripts/verify-observability/` |
| Endpoints that still accept TLS 1.2: the managed API servers and the enrolment server | — | [Specification changes](../specifications.md#tls-1-2-endpoints) | Declared deviation from TDR ADR 005, not approved yet: accepted by the Project Leader on 9 December 2026; the Technical Design Authority's approval is pending, through the deviation package | `scripts/verify-tls-endpoints/` |
| The IONOS public ingress accepts TLS 1.2 until its TLS option is applied | — | [Specification changes](../specifications.md), [IONOS](../environments/ionos.md#tls-13-on-the-public-ingress) | Declared deviation from TDR ADR 005, not approved | — |
| TRAIN launch-digest carrier | 0011 | [ADR-0011 § 4.2](0011-mock-tee-evidence-format-and-provisioning.md#42-carrier-and-wire-grammar-in-the-trust-list) | Accepted: `TSPCertification` pair with `Type` `TEEM-sha256` and the digest as 64 lowercase hexadecimal characters; our proposal, confirmed by the client's technical team on 30 November 2026 | TSPA API verification; local write, read-back and update round trip |
| Observability without Grafana | — | [Specification changes](../specifications.md) | Declared deviation: the SRS's alternative clause is taken (Grafana is AGPL-3.0) | — |
| Gateway API scope: a `GatewayClass`-scoped operator | — | [Specification changes](../specifications.md) | Declared reading, pending the client's confirmation | — |
| Licence scan and release SBOM as workflows in this repository | — | [Specification changes](../specifications.md), [CI/CD](../ci-cd.md) | Declared deviation: the shared organisation workflows cannot build this module | — |
| TDR ADR 001–006 | — | [TDR decisions](tdr-decisions.md) | Binding (prescribed) | — |

## Open items

- **Number conflict:** pull request #19 files the OAuth2 library record as 0012, which planning
  allocated to the policy artefact chains. One of the two takes a new number before either merges.
- **ADR-0018 F-05 agreement:** the Project Leader approved the deviation on 2026-11-18 and adds it to
  the next F-05 update; the date and the reference of FACIS's written agreement are added when it is
  recorded.
- **Records to write:** 0008 (after the ext_authz spike), 0012 (with the client's answer on the policy
  split), 0013 (when the storage engine is chosen).
- **Deviations declared to the client (F-05):** FACIS confirmed the decisions on F-05 and F-07 (ADR-0001 to ADR-0005) on 23 October 2026. The package sent on 11 September 2026 has not been
  located, so this ledger is not yet compared with it. Until it is, the deviation status in
  [Specification changes](../specifications.md#deviation-status) stands unchanged.
