# The IF-01 feed without a mesh, on kind

Run of 2026-12-03, ending 19:06:37 UTC, on a workstation (Docker on arm64): one kind cluster
(`kindest/node` v1.35.8, one node, kindnet, which enforces NetworkPolicy), kind v0.33.0, Helm 4.1.3,
cert-manager v1.21.2, Envoy v1.36.10, the feed-bridge image (bridge and forwarder) built from the
working tree for `linux/arm64`. Commit `9d4ee9be` (tree clean), set up by
`scripts/verify-if01-central-feed/kind.sh`; the cluster and its registry were removed after the run.
The directory carries the date the route was designed for; the run was on 3 December.

Reproduce:

```
ZTD_EVIDENCE_DIR=<an empty directory outside the repository> scripts/verify-if01-central-feed/kind.sh
```

## What the run set up

| Namespace | What |
|---|---|
| `ztd-observability` | the demonstrator's policies as the ztd chart renders them (default deny both ways, the lane between the backends); the volume `otel-entry-logs`; a stand-in for the entry writing the files as user 10001, owner-only (`entry-files.txt`); the release `ztd-feed-bridge` in `exposure: tls-proxy` (`values.yaml`): the bridge on the loopback, Envoy on 8443, the forwarder approving `guard-a`, `policy-a` for zone A and `guard-b` for zone B, all from `ztd-data` |
| `xfsc-orce-dev` | `orce`, labelled `app.kubernetes.io/name: orce` with the chart CA's `ca.crt`; `unlabelled`, without that label |
| `if01feed-outsider` | `outsider`, labelled as the ORCE |

The entry's files are in the format the pinned collector (0.162.0) writes, one OTLP JSON logs request
per line, with the producer's line as the record's body (the format was taken from that collector,
`internal/feedforward/testdata`). They held:

| File | Records |
|---|---|
| `zone-a-2026-12-04T09-00-00.000.jsonl` (a rotated backup) | `guard-a` run `kind-guard-a` seq 0, 1 |
| `zone-a.jsonl` | a plain text line; `guard-a` seq 2; `connector-a` run `kind-unapproved` (approved nowhere) |
| `zone-b.jsonl` | `guard-b` run `kind-guard-b` seq 0; `guard-a` run `kind-impostor` (zone A's source in zone B's file); `guard-b` seq 1 |

## Result

| Check | Result |
|---|---|
| `reader-reads-snapshot` | PASS: `/v2/snapshot?run_id=kind-guard-a` answered `as_of_seq` 2, panel `guard-a` `allowed` (`snapshot-kind-guard-a.json`); `/v2/events` from 0 gave ids 0, 1, 2 in order, the backup's before the current file's (`events-kind-guard-a.txt`); TLS 1.3, verified against the chart's CA (`tls-handshake.txt`) |
| `certificate-verified` | PASS: without the CA, curl refused the certificate (`unable to get local issuer certificate`) |
| `tls12-refused` | PASS: limited to TLS 1.2, the handshake failed (`tlsv1 alert protocol version`) |
| `outsider-refused` | PASS: the pod with the ORCE's labels in `if01feed-outsider` got no connection to 8443 (timeout after 5 s) |
| `unlabelled-refused` | PASS: the pod of `xfsc-orce-dev` without the ORCE's label got no connection (timeout after 5 s) |
| `reader-cannot-write` | PASS: from the ORCE pod, `POST /ingest`, `POST /v2/snapshot`, `GET /healthz` and `GET /ingest` were each answered 404 by Envoy (`envoy-access.log`) |
| `impostor-refused` | PASS: `/v2/snapshot?run_id=kind-impostor` 404; the forwarder logged `event refused`, zone `zone-b`, reason `zone_mismatch`, source `guard-a`, and counted `refused.zone_mismatch` 1 (`forwarder-before-restart.log`) |
| `unapproved-refused` | PASS: `/v2/snapshot?run_id=kind-unapproved` 404; reason `unapproved_source`, counted 1 |
| `restart-no-duplicates` | PASS: the forwarder's process stopped (SIGTERM from an ephemeral container in its process namespace), its container restarted (restart count 0 to 1) with its checkpoint; one event (`guard-a` seq 3) appended to `zone-a.jsonl`; the restarted forwarder's counters: `accepted` 1, `replays` 0, nothing posted again (`forwarder.log`); `/v2/events` gave ids 0, 1, 2, 3, once each, no gap (`events-after-restart.txt`) |

`verdict.txt`: nine checks, all PASS. Before the restart the forwarder had accepted 5 events (zone A 3,
zone B 2) and refused 2, with no retry, no skipped line and no replay.

## What this does not show

- The entry itself: its files were written by a stand-in in the collector's format, not by the
  `otel-entry` release, and no zone collector ran. The format is the collector's, captured from the
  pinned image with this repository's operators and exporter settings.
- IONOS: the route is not installed there. The ORCE's pod labels in `xfsc-orce-dev` are still to be
  taken from that release, and the ORCE must be given the CA (`NODE_EXTRA_CA_CERTS`).
- A certificate renewal reloaded by Envoy: Envoy loaded the certificate through file-based SDS with a
  watched directory; no renewal happened during the run.
- A restart of the bridge alone (the forwarder then reads every zone again) is covered by the unit
  tests (`internal/feedforward`), not by this run; so are rotation while the forwarder runs, a
  checkpointed file rotated out, unterminated lines, retries and oversized lines.
