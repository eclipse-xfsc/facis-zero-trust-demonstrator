# The IF-01 feed refuses records a workload pushed, on kind and with the pinned collector

Runs of 2026-12-03, on a workstation (Docker 28.5.1 on arm64). They re-run the record
[if01-central-feed-kind-2026-12-03](../if01-central-feed-kind-2026-12-03/README.md) after the
forwarder began to require the node collector's stamp, and add the proof of the stamp itself.

The gap closed: the zone gateway's OTLP logs pipeline accepts records from every data-plane workload,
and they land in the same entry file as the node collector's. Before, a workload could push a record
that set `k8s.namespace.name` and an approved `source` and pass as that component. Now:

- the node collector stamps the log records it reads from the pods' log files `ztd.source=collector`;
  their namespace, pod and container come from the file's path (`deployment/helm/values/otel-node.yaml`);
- the gateway's OTLP logs pipeline removes every `ztd.source` the client sent and sets `workload`
  (`otel-gateway.yaml`). Removing every one matters: the collector keeps a key a client sends twice,
  and `set` overwrites the first only (seen with the pinned image: `set` turned two
  `ztd.source=collector` into `workload`, `collector`);
- the forwarder refuses, as `unstamped`, a record that does not carry `ztd.source=collector` exactly
  once, or carries `zone` or `k8s.namespace.name` more than once (`internal/feedforward`).

## 1. The stamp, with the pinned collector (`stamp/`)

`scripts/verify-if01-central-feed/stamp.sh`, ending 21:43 UTC, commit `6cdeb106` (tree clean), image
`otel/opentelemetry-collector-contrib:0.162.0` (`OTEL_COLLECTOR_IMAGE`). It renders `otel-node`,
`otel-gateway` (zone values `deployment/helm/ztd/ci/values.yaml`) and `otel-entry` (`ionos.yaml`)
with the installer, runs `validate` on each (`validate.txt`: all valid), and runs one collector whose
pipelines are the rendered ones chained as on the route (`chain.yaml`: the node's `file_log` receiver
and logs processors and the gateway's OTLP receiver and logs processors, both exporting to the entry's
zone-a receiver, processors and file exporter; TLS removed, the node's file storage left out).

| Record | ztd.source in the entry's file | Check |
|---|---|---|
| `stamp-node`: guard-a's line in a pod log file of `ztd-data` | `collector` | PASS |
| `stamp-forged-preset`: pushed over OTLP/HTTP, `ztd.source=collector`, namespace `ztd-data` | `workload` | PASS |
| `stamp-forged-duplicate`: pushed, `ztd.source=collector` twice, namespace `ztd-data` twice | `workload` (namespace still twice) | PASS |
| `stamp-forged-unstamped`: pushed, namespace `ztd-data`, no `ztd.source` | `workload` | PASS |

`stamp/zone-a.jsonl` is the entry's file; an earlier run of the same configuration is
`internal/feedforward/testdata/collector-0.162.0-zone-a.jsonl`, on which the unit test
`TestTheCollectorsRecordsPassOnlyWhenReadFromAPodsLogFile` refuses the three pushed events as
`unstamped` and passes the node's.

`stamp-before/`: the same script on the configuration of `7f1bcbfe` (before the change; the script
itself not yet committed): all four FAIL. The node's record carried no `ztd.source`, and the forged
ones kept what the client sent (`collector`, `collector, collector`, none).

## 2. The route on kind

`scripts/verify-if01-central-feed/kind.sh`, run `2b488e`, ending 21:47 UTC: one kind cluster
(`kindest/node` v1.35.8, kindnet), kind v0.33.0, Helm 4.1.3, cert-manager v1.21.2, Envoy v1.36.10, the
feed-bridge image built from the working tree at `f4243081` (tree clean; `run.txt` names `6cdeb106`,
committed during the run, which changes documentation only). The cluster and its registry were
removed after the run. The set-up is the earlier record's, with every record stamped
`ztd.source=collector` and two more guard-a records in `zone-a.jsonl`, both claiming `ztd-data`:
`kind-pushed` stamped `workload` (as the gateway stamps OTLP) and `kind-unstamped` without a stamp.

`verdict.txt`: ten checks, all PASS. The nine of the earlier record, and:

| Check | Result |
|---|---|
| `pushed-refused` | PASS: `/v2/snapshot` of `kind-pushed` and `kind-unstamped` 404; the forwarder logged `event refused`, zone `zone-a`, reason `unstamped`, source `guard-a`, for each, and counted `refused.unstamped` 2 (`forwarder-before-restart.log`) |

Before the restart the forwarder had accepted 5 events and refused 4 (`unstamped` 2,
`unapproved_source` 1, `zone_mismatch` 1), with no retry, no skipped line and no replay.

## What a workload can and cannot do now

- It cannot push a record over OTLP that the forwarder takes: whatever `ztd.source`, namespace or zone
  it sends, the gateway stamps it `workload`, and duplicated keys make it `unstamped`.
- It cannot give a line on its stdout another namespace: the node collector takes the namespace from
  the log file's path, and the zone from the entry's listener.
- It can write, on its own stdout, a line claiming any source approved for its own namespace: the
  binding is the namespace, not the pod or container. An approval without `@namespace` takes the
  source from any namespace of its zone.
- Whoever holds a zone's client certificate (mounted in the node collectors and the gateway) can write
  stamped records to the entry directly; the stamp is as strong as that certificate and the nodes.

## What this does not show

- The entry and the zone collectors on a cluster: on kind the entry's files were written by a stand-in
  in the collector's format; the stamping was proved by the pinned collector in Docker, with the
  rendered pipelines, without TLS and without Kubernetes.
- IONOS: the route is not installed there.
- The rest as in the earlier record.
