# IF-01 security feed in ORCE

The Security feed is read-only. Operators and observers can inspect the same
run. ORCE reads the bridge over HTTPS. The browser only sees a restricted view
of each panel, with its source, state, time, reason and available event metadata.

## Before a live check

1. Have the platform owner confirm the IF-01 bridge address and the CA that
   signs its certificate. For a private CA, mount its PEM certificate bundle
   read-only outside the static web root and set `FACIS_IF01_CA_FILE`.
   ORCE reads it at feed startup. Only snapshot and stream requests use that
   bundle. Preserve the trust settings of the other services in this process.
2. At installation, read the current Guard and Policy run_id fields from the two
   producers' logs with the platform owner. Use the exact IDs including fractional
   seconds. The bridge has no list endpoint. Neither the journey ID nor a locally
   reconstructed timestamp can stand in for a producer ID.
3. Have the platform owner confirm read access from the **ORCE application pod**
   to the bridge. With both IDs configured, select each run through ORCE and
   verify a successful `/v2/snapshot` read and `/v2/events` stream for that ID.
   Match the UTC window and workload to the bridge records. Keep the feed check
   open if either read cannot be confirmed. A workstation check is insufficient.

| Runtime variable | Value |
| --- | --- |
| `FACIS_IF01_BASE_URL` | Approved HTTPS address of the bridge without the API suffix, credentials, query or fragment |
| `FACIS_IF01_STALE_MS` | 300000 by default. The agreed limit is 300 seconds per source, measured from that source's event timestamp. |
| `FACIS_IF01_GUARD_RUN_ID` | Exact `guard-` prefixed run ID from the running producer |
| `FACIS_IF01_POLICY_RUN_ID` | Exact `policy-` prefixed run ID from the running producer |
| `FACIS_IF01_CA_FILE` | Path to the bridge CA bundle. Leave unset only if standard Node.js trust already verifies the bridge. |
| `FACIS_IF01_PARTICIPANT_RUN_ID` | Optional. Exact `participant-a-` or `participant-b-` prefixed run ID from the running Participant. Its view also lists the run's last 50 events, replayed from sequence zero, with the phase (registration, status, request). A malformed value disables the feed. |

Every enabled feed requires both IDs in all scenario modes. A missing, swapped
or malformed pair disables the feed and produces one startup warning identifying
the settings. Each configured ID can open one stream. Other IDs consume no slots.
When a producer restarts, read its new ID, keep the other ID,
refresh the application configuration in the approved window and restart the
application if its environment changed. Check both choices. A retired selection
must show no prior panels. Preserve evidence from earlier runs separately.

## Verify a run

1. Open **Security feed** and select the configured Guard or Policy ID.
   Clear the input and select **View run** to show both choices again.
   Compare each displayed run ID with its producer. Check the two streams
   separately and correlate them by request and UTC window.
2. ORCE requests `GET /v2/snapshot?run_id=…`, then
   `GET /v2/events?run_id=…&from_seq=…` starting at `as_of_seq + 1`.
   The stream carries one JSON event per SSE message. Its `id` must match
   `seq`. Both v1 events and explicitly versioned v2 events are accepted.
3. During an approved scenario, compare the affected source, state, reason
   and UTC event time against the bridge record. For a live update also
   compare the event sequence and correlation ID when present. Snapshot
   panels alone do not supply these per-event identifiers. Repeat with both
   roles. Check an allowed request and a refusal with its expected reason.
4. Record the build, environment, role, time, run, source and observed outcome.
   The status response includes `snapshot_seq` and `last_seq` when known.
   They record the accepted snapshot and stream position. A moving cursor
   alone cannot prove that a particular panel is current. Record only the
   approved fields and omit session data, raw payloads and credentials.

## Interpret the result

| Observation | Meaning and next check |
| --- | --- |
| `FEED_UNCONFIGURED` | Check startup warnings, both producer IDs, the HTTPS address and the CA file. An unreadable or empty CA file disables the feed. |
| `FEED_RUN_REQUIRED` | Select one of the two configured producer IDs. |
| `FEED_CONNECTING` | Waiting for the initial snapshot and streaming response. |
| `FEED_UNKNOWN_RUN` (404) | Verify the run and producer. An open view retries as events arrive. |
| `FEED_EVICTED_RUN` (410) | The bridge dropped the run. Use the exported records or a new run. An active view stops retrying that run. |
| `UNKNOWN` with `VIS-STALE` on a panel | Check that source's timestamp and clock. ORCE tolerates timestamps up to two seconds ahead at receipt and display. A larger offset on arrival or a clock regression stays masked until a valid observation arrives. |
| `VIS-STALE` on the stream | A sequence gap, a skipped sequence or a stream with no progress masks the run. Recovery requires a fresh snapshot at or beyond the last required sequence. |
| `VIS-DISCONNECTED` or `FEED_INVALID_DATA` | Cached states are masked. Check reachability, the CA, certificate chain or message framing. ORCE requests a new snapshot before resuming. |

At the freshness limit, a stream with no sequence progress is reopened from
a snapshot. Heartbeats, duplicates and activity on other panels never refresh
a panel's timestamp. The next poll at least two seconds after suspension can
start recovery. A missing panel supplies no evidence for that source.

## Local regression checks

Run from the repository root with the exported flows in sync.

```sh
node --test tests/demonstrator/security-feed-v2.test.cjs tests/demonstrator/security-feed-recovery.test.cjs
```

These tests use contract fixtures, an injected HTTPS transport and a loopback
HTTP bridge. They exercise request-specific CA selection, producer restrictions,
clock skew, stream parsing, replay, gaps, stale data, reconnects and the
authenticated application response. Verify live TLS connectivity and actual
producer events separately in the target environment.
