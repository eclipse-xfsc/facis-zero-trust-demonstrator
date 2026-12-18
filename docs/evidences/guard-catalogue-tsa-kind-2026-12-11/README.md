# Guarding through the TSA, and the TSA away, on kind

Run of 2026-12-11, 15:19:40 to 15:23:30 UTC, on a workstation (Darwin arm64):
`scripts/verify-guard-catalogue/verify.sh --tsa` from commit `31ec265d` of the integration candidate,
with no uncommitted change (`"tree": "clean"` in [`environment.json`](environment.json), read by the
script at the end of the run). The start and end times are known from the workstation's run log, not
from this record's files. From `31ec265d` to `0aac0975`, the commit this record was added on, the services, charts, policies, pins and this proof's script are unchanged. A disposable kind cluster (`kindest/node` v1.35.8, Istio 1.31.5 with
istiod's own CA, trust domain `cluster.local`, `kube-system` UID
`c8722391-993b-49b5-9bed-af5e9638064d`), deleted after the run. The TSA policy service is the pinned
`tsa/policy:1.1.4` image, its Rego bundle packed from `policies/tsa/facis/guard/1.0`, signed and
published for the run (revision `kind-guarding-1`, digest in `environment.json`). 23 checks, all
passed ([`verdict.txt`](verdict.txt)).

This is the guarding proof that decides the BDD row ZT-20 ([its record of 23 November](../bdd-guarding-2026-11-23/README.md)),
run again for its `tsa-down` case. `scripts/verify-guard-catalogue/README.md` ("The guarding proof")
says what each case does and names every file; the files are kept here as the run wrote them, except
one value (below). `catalogue.tsv` holds only its header: the catalogue's own cases do not run under
`--tsa`.

```
BIN=<dir with a linux cosign> scripts/verify-guard-catalogue/verify.sh --tsa --out <dir>
```

## What it shows

Per case, from [`cases.jsonl`](cases.jsonl):

| Case | Answer | Policy's event | The resource |
|---|---|---|---|
| `rest-authorized`, `grpc-authorized` | 200; `grpc-status` 0 | `allowed`, rule `m3-report-summary` | reached, the id in its record |
| `rest-unauthorized`, `grpc-unauthorized` | 403 `POL-RULE-DENY`; `grpc-status` 7 | `denied`, rule `m3-default-deny` | not reached |
| `rest-presentation-required`, `grpc-presentation-required` | 401 `POL-PRESENTATION-REQUIRED`; `grpc-status` 16, the OID4VP link | `denied`, rule `m3-presentation-required` | not reached |
| `tsa-down`: the TSA's Deployment scaled to zero | 503 `POL-PDP-UNAVAILABLE` ([`tsa-down.http`](tsa-down.http)) | `denied`, `POL-PDP-UNAVAILABLE`, under the guard's id `8b6702d2…` | 2 request records before and after, none under that id ([`tsa-down-resource.log`](tsa-down-resource.log)) |

Each decision of the six guarding cases is under the bundle's revision `kind-guarding-1` (`tsa-down`'s
events carry `not_evaluated`); the evaluator took 10 decisions from
the TSA, and the bundle sidecar activated that revision ([`bundle-sidecar.log`](bundle-sidecar.log)).
During `tsa-down` the guard's `/readyz` answered 503 with `policy_engine` down, seen 7 s after the scale
to zero ([`tsa-down-readyz.json`](tsa-down-readyz.json)): the guard's check asks the evaluator for a
decision, and the evaluator could not take one. Once the TSA was back with the bundle verified and
active, the same guard pod answered `/readyz` 200 with nothing down
([`tsa-down-recovered-readyz.json`](tsa-down-recovered-readyz.json)), served the authorized request
(200, [`tsa-down-recovered.http`](tsa-down-recovered.http)), with the same UID and no container restart
(`verdict.txt`).

## What it does not show

- The policy evaluator's own readiness while the TSA is away: the chart probes the evaluator's
  `/healthz` (`deployment/helm/guard/templates/workloads.yaml:56`), which in TSA mode answers 200
  without asking the TSA (`services/policyevaluator/tsa.go:116`), and the run does not record the
  evaluator's Ready condition. The refusal and the guard's readiness are what
  is shown.
- An alert: no Prometheus runs here.
- A zone: one kind node, istiod's own CA, the chain and the TSA installed by the script.

## Redacted

[`guard-namespace.yaml`](guard-namespace.yaml), the namespace's Deployments, Services and policies as
installed, held the run's OpenBao dev-mode root token twice (the `BAO_DEV_ROOT_TOKEN_ID` variable and
the same value in the `last-applied-configuration` annotation). Both are written `<redacted>`; nothing
else in the file was changed. The PostgreSQL password in it, `verify`, is the script's fixed value
(`scripts/verify-guard-catalogue/verify.sh`).

The `LAST DEPLOYED` times in the `*-install.txt` files are the workstation's local time, one hour behind
UTC; the times above are UTC.

An earlier attempt the same day stopped at the argument check (`--tsa needs a linux cosign in BIN`),
before any cluster was made; nothing of it is kept.
