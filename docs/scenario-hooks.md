# Scenario-hook runner

The runner (`services/scenario-hooks`, chart `deployment/helm/scenario-hooks`) is the backend ORCE calls
when an operator resets the demonstrator or revokes the seeded credential
([Scenario decisions](scenarios.md#scenario-hooks)). It runs on zone A in the data plane (`ztd-data`) and
executes one named step per call against the zone's own services. The scenario lock, the operator's
role check (`ztd-operator`) and the run record stay in ORCE; the runner keeps every call it received.

Status (7 December 2026): every step exists. The status-list, retirement, verification and acquisition
steps run when the runner has its revocation configuration (`--profile` and the flags below); without it they
answer `503 HOOK-STEP-UNAVAILABLE`. Not installed on any zone yet.

## Access

- One public listener, TLS 1.3 only (a TLS 1.2 handshake is refused), certificate for the entry's DNS
  name, behind a `LoadBalancer` whose `loadBalancerSourceRanges` is ORCE's egress range only. The chart
  refuses an empty range list and any range wider than /16 (so never `0.0.0.0/0`).
- `Authorization: Bearer <token>`, compared in constant time; the token is a Secret mounted as a file and
  read on every call, so a rotation needs no restart. Missing or wrong: `401 HOOK-UNAUTHENTICATED`.
- The port is outside mesh mutual TLS (port-level `DISABLE`, as for the zone entry); the pod's own calls
  to the zone's services go through its sidecar under its SPIFFE identity
  `spiffe://<trust domain>/ns/ztd-data/sa/scenario-hooks`.
- The Participant's and the Protected Resource's `POST /reset` admit that identity only
  (`resetCallers` of the application-service chart); their other paths keep their callers, and the
  Participant's `POST /demo` admits the runner beside them (`callers`), for `read-report`.
- Every call to a zone service carries the request's `requestId` as `X-Request-Id` and
  `X-Correlation-ID`, so one id finds a step in the records of the services it reaches: a report
  read in the Participant's and the Resource's, an acquisition in the token store's and the Connector's (a
  report read uses a token the Participant already holds). The Connector's records carry it from the first
  token store release after v0.1.0-rc.5. The guard names its decisions by an id of its own.

## Request

`POST /steps/{name}`, body (unknown fields refused, at most 64 KiB):

```json
{"requestId": "…", "scenarioId": "…", "generation": 7,
 "operator": {"preferredUsername": "…", "subject": "…"}, "value": …}
```

- `requestId`, `scenarioId`: `[A-Za-z0-9._:-]{1,128}`. `generation` >= 1. The operator is the one ORCE
  authenticated; the runner records it.
- Idempotent by `requestId`: the same request again returns the first answer without running the step; the
  same id with a different body or step is `409 HOOK-REQUEST-CONFLICT`. A call still running, or one
  interrupted before its answer was kept, is `409 HOOK-REQUEST-IN-FLIGHT` and needs a recovery reset.
- A `generation` lower than the newest the runner has seen is `409 HOOK-STALE-GENERATION`, so a late reset
  cannot undo a newer revoke.
- Every call is kept (table `hook_request`) before its step runs, and its answer is kept before it is sent;
  an answer that cannot be kept is not sent as success (`500 HOOK-RECORD-FAILED`).

## Answer

`{"requestId", "step", "value"}` on 200; `{"requestId", "step", "error": {"code", "detail", "reason", "message"}}`
otherwise. `reason` is the backend's reason code when it gave one, and `message` one readable sentence for
it from a fixed list in the runner (`services/scenario-hooks/reasons.go`); an unknown code comes without one.
A backend's non-200 answer, a malformed body or a timeout is `502`/`504 HOOK-STEP-FAILED` or
`HOOK-BACKEND-UNREACHABLE`, naming the backend's reason, never its body.

| Step | Value in | Value out | Backend |
|---|---|---|---|
| `cache-expiry` (alias `fixture-cache-expiry`) | `{statusListSeconds, trustListSeconds?}` | `true` after the wait | waits at least the configured status-list TTL (60 s); `trustListSeconds` > 0 is `400 HOOK-STEP-UNSUPPORTED` (no measurement restore here) |
| `reset-resource` | none | `{status: "reset", seedVersion: "v1"}` | Protected Resource `POST /reset` |
| `reset-participant` | none | `{state: "idle", history: [{state: "idle", reason: "reset"}]}` | Participant `POST /reset`; `503 reset_wait_timeout` fails the step |
| `observe-bootstrap` | none | `"ready"` | Participant `GET /state` until `mode=token, state=ready`; `failed_*`, sample mode or the timeout fail |
| `publish-status` | `0`/`1` | the value the status-list service acknowledged after its write | status-list `PUT /lists/{name}/entries/{idx}` (the seeded entry only) |
| `read-status` | none | `0`/`1` | the list at its canonical URI, checked as the verifier checks it (issuer, kid, signature, `sub`, expiry) |
| `retire-fixture-token` (alias `retire-token`) | the seeded profile | `true` | token store `POST /internal/retire` for the seeded route, carrying operator, scenario and request ids |
| `verify-revocation` | none | `"revoked"` or `"verified"` | presents the seeded credential under a fresh challenge and checks the signed IF-03 outcome against the verification service's key; `"revoked"` only for not-verified with cause `CRED-REVOKED`, any other refusal fails the step |
| `acquire-route` | none | `{outcome: "activated"}` or `{outcome: "refused", code, cause, message}` | token store `POST /internal/acquire` for the seeded route |
| `rotate-credential` | none | `{rotated: true, issuedAt}` once the runner's own mounted copy is the new credential (up to 4 minutes: the kubelet's sync). The token store's copy follows by its own node's sync: an acquisition before that still presents the previous credential, which has the same status entry (and is refused if it has expired). A `rotate-credential` that failed by a timeout may have rotated: ask again under a new `requestId`, as the same one replays the failure | [seed-credential's](seed-credential.md#rotation-on-demand) `POST /rotate`; without `--rotation-url` it is `503 HOOK-STEP-UNAVAILABLE` |
| `read-report` | none | `{outcome: "success", reportId}` | Participant `POST /demo` in token mode for the seeded report; any other answer fails the step |

Unknown step names are `404`.

## Configuration

Flags or `SCENARIO_HOOKS_*`: `--addr` (`:8443`), `--ops-addr` (`:9090`, `/healthz`, `/readyz` with a
database ping), `--tls-cert-file`, `--tls-key-file`, `--bearer-file`, `--database-url`, `--participant-url`,
`--resource-url`, `--status-list-seconds` (60), `--bootstrap-timeout` (120s). Revocation, all or none:
`--profile`, `--status-list-url`, `--status-list-name`, `--status-list-index`, `--issuer`, `--issuer-keys-file`,
`--verification-url`, `--outcome-keys-file`, `--holder-credential-file`, `--holder-key-file`, `--probe-audience`,
`--token-store-url`, `--route`, and optionally `--rotation-url`; the two key files are read at start. One replica.
