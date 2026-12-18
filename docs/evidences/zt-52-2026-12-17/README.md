# ZT-52 fail-secure: the deployed alerts and the policy engine's refusal, on kind

Runs of 2026-12-17, 15:08 to 15:39 UTC (16:08 to 16:39 CET), on a macOS workstation, on one disposable
kind cluster `ztd-zt52` (Docker Desktop runtime), deleted after the runs.

- Branch `dec/zt52-spire-expiry`, base `f2b2be42` (integration candidate `merge/candidate-9dec`). The
  slice and the observability stack were installed from commit `1bc085f396bee950932281fe860cf7868ac0ffb8`,
  tree clean (`slice/environment.json`); `run-2` ran its script at `f2f8ad9c`, tree clean, which adds only
  `scripts/verify-fail-closed-alerts/verification-service.sh`. The later commits add this record,
  documentation, and `ztd_guard` to the zone gateway's OTLP reserved-name filter (the data plane's
  pipeline, not the scrape the alert reads; the cluster ran the filter without it).
- kindest/node v1.35.8, Cilium 1.20.2, Istio 1.31.5 with SPIRE, OpenBao 2.5.4. Images built from the
  tested tree, digests in `slice/environment.json`; `envoy-runtime` is zone A's published image by digest
  (`sha256:2f4c63ba…`), as its Dockerfile's pinned apt versions no longer install.

Criterion: access denied when a control-plane component is unavailable; the failure detected and
alerted within 30 s; degradation documented; each of Policy Engine, TRAIN, SPIRE and OCM. The defined
behaviour per component, with its bound, is in [Fail-closed behaviour](../../fail-closed.md).

## Commands

```
KEEP=1 ENVOY_RUNTIME_IMAGE=<zone A's envoy-runtime digest> TOKEN_PATH_KIND_CLUSTER=ztd-zt52 \
  scripts/verify-token-path-zone/verify.sh --out <slice>            # 29 PASS, no FAIL (slice/verdict.txt)
KUBE_CONTEXT=kind-ztd-zt52 scripts/dev/kind-cert-manager-up.sh
KUBE_CONTEXT=kind-ztd-zt52 ZONE_VALUES=deployment/helm/ztd/ci/demonstrator-values.yaml \
  TELEMETRY_ZONES=kind=kind-ztd-zt52 scripts/install-zone/install.sh install
KUBE_CONTEXT=kind-ztd-zt52 ZONE_VALUES=<slice>/zone.yaml scripts/install-zone/install.sh install otel-node otel-gateway
# the slice's zone file plus guard.values.metrics.scraper = the zone gateway
#   (spiffe://kind.facis-ztd.local/ns/ztd-mgmt/sa/otel-gateway, ztd-mgmt, app.kubernetes.io/name: otel-collector)
KUBE_CONTEXT=kind-ztd-zt52 ZONE_VALUES=<zone with scraper> scripts/install-zone/install.sh install ztd-guard
# run-1: stand-ins (scripts/verify-fail-closed-alerts/stand-ins.yaml), superseded by run-2
# run-2: the real services
#   the slice's zone file plus a tcr block (install true, ztd-mgmt, zone A's tcr image by digest)
KUBE_CONTEXT=kind-ztd-zt52 ZONE_VALUES=<zone with tcr> scripts/install-zone/install.sh install ztd-tcr
KUBE_CONTEXT=kind-ztd-zt52 VS_IMAGE=<zone A's verification-service image by digest> \
  scripts/verify-fail-closed-alerts/verification-service.sh          # namespace zt52-vs, Ready
KUBE_CONTEXT=kind-ztd-zt52 TCR=ztd-mgmt/ztd-tcr VS=zt52-vs/verification-service \
  scripts/verify-fail-closed-alerts/verify.sh --out <alerts>         # exit 0 (run-2/verdict.txt)
scripts/verify-observability/test-alert-rules.sh                    # promtool: SUCCESS (promtool.txt)
```

Prometheus held `ztd_guard_dependency_up{job="ztd-guard",zone="kind",ztd_source="collector"}` = 1 for
`policy_engine`, `key_set` and `token_store` before the runs (read at 15:22 UTC, not kept) and after
run-2 (`run-2/guard-gauges-after.json`): the gateway's scrape of the guard through the mesh and the new
egress opening work.

## Observed (run-2)

| Component taken away | Alert, firing after the fault | Access while away | Recovery |
|---|---|---|---|
| Policy Engine: `ztd-data/ztd-policy-evaluator` scaled to 0 at 15:36:20 | `ZtdGuardDependencyDown{dependency="policy_engine"}` at 15:36:35, **15 s**, in the alerts API and in `ALERTS{ztd_source="collector"}` | request `fail-closed-153636-1` answered 503 `TOKEN_RESOURCE_UNAVAILABLE`, `safeData` empty; the guard's decision at 15:36:36.92 `denied` `POL-PDP-UNAVAILABLE`, rule `not_evaluated`; the protected resource holds no record of it | alert resolved 19 s after the scale back; the same caller served again (`fail-closed-153655-1`) |
| TRAIN resolver: `ztd-mgmt/ztd-tcr` (the tcr chart, zone A's image) scaled to 0 at 15:36:56 | `TrainResolverDown` at 15:37:16, **20 s** | not measured here (see below) | resolved 38 s after the scale back |
| OCM verification service: `zt52-vs/verification-service` (its chart, zone A's image) scaled to 0 at 15:37:55 | `VerificationServiceDown` at 15:38:15, **20 s** | not measured here (see below) | resolved 12 s after the scale back |

`run-1-stand-ins` is the first run, with pause-container stand-ins for the resolver and the
verification service: 19 s for the policy engine (refused, recovered), 18 s and 18 s for the two
stand-ins.

Files of each run: `timeline.md` and `verdict.txt` (the run's lines), `alert-*.json` (the alert as the
alerts API held it), `alerts-series-*.json` (the matching `ALERTS` series), `attempts.jsonl` (every
request and its answer; a served answer's data not kept), `guard-decisions.jsonl` (the guard's
decisions in the window, token subject left out), `resource-log.jsonl` (the resource's records of the
run's requests: the two served ones only). `slice/verdict.txt` (29 PASS), `slice/environment.json`,
`promtool.txt`. `run-2/deployments.jsonl` links the two Deployments' namespace, name and UID (the UID
the alerts carry as `k8s_deployment_uid`) to their image by digest. `verification-service.sh` was
changed after run-2 to generate the PostgreSQL password per run (it was a fixed throwaway value);
the changed script was checked to reach Ready on the same cluster.

## Each named component

| Component | Denial | Alert within 30 s |
|---|---|---|
| Policy Engine | this run (kind, mesh); `scripts/verify-guard-catalogue` and `TestGuardFailsClosedPerDependency` (11 Dec) | this run, 15 s (19 s in run-1), in the deployed Prometheus |
| TRAIN | `CHAN-TRUST-UNREACHABLE` on kind ([3 Dec](../train-handshake-kind-2026-12-03/README.md), [8 Dec](../connector-channel-trust-list-read-kind-2026-12-08/README.md)); a new channel only after the gateway's verdict cache (300 s by default) | this run, 20 s, the real resolver |
| SPIRE | a new pod refused while SPIRE is away ([SPIRE outage, 17 Dec](../spire-outage-kind-2026-12-17/README.md)); requests kept being served after the SVID expiry (run-2 of that record: 16 in its step 4 and 17 more in step 5 before the restore), over connections or resumed sessions the record does not tell apart | 16 to 21 s, same record |
| OCM (verification service, status list) | acquisition refused, resource not reached, on kind ([11 Dec](../scenario-hooks-kind-2026-12-11/README.md)); a route already holding a token keeps it until it expires (5 min by default) | verification service: this run, 20 s, the real service; status list: the rule `RevocationEndpointDown` and its promtool test (`promtool.txt`); no timed cluster result in these records |

## Limits

- kind, one node; no zone was touched. Zone A's file sets the guard's scraper; the zone rollout is pending.
- The resolver ran without a gateway asking it, and the verification service outside the mesh with a
  throwaway PostgreSQL and a dev OpenBao: the run proves each rule and the telemetry path on the real
  Deployments. The rules fire on the loss of the last available replica; a replica that stays Ready while
  failing is not seen, and a failing readiness probe is counted only after its three failures. The zone
  entry's own trust-list read has no alert. TRAIN's and OCM's denials are the earlier records above, not
  this run.
- SPIRE: refusal comes when a new SVID or connection is needed, not at the outage; connections opened
  before an SVID's expiry keep serving ([Fail-closed behaviour](../../fail-closed.md#spire)). Not re-run here.
- Prometheus sends alerts to no receiver: the firing state is the alert.
