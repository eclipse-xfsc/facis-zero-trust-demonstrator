# Orchestrated flows

Functional breakdown of the ORCE flows in `flows/` and the Builder nodes in `ui/`.

## Structure

Flows follow the work-sample pattern supplied with the tender: one message contract, a dispatcher
that only routes, validation on the server side, and a clean separation between session, step,
model, UI and error concerns.

Every step records an explicit result. A step that fails mid-flow lands in a defined error state
rather than leaving a journey without an outcome.

## Flow inventory

| Flow | Trigger | Steps | Ends in |
|---|---|---|---|
| Successful call | Operator starts the journey from the UI | Backend registers → credential presented → token issued and DPoP-bound → attested channel established → guard permits → resource responds | Resource payload shown, every step green |
| Revoked credential | Operator revokes the credential, then starts the journey | Presentation verified → status list consulted → verification negative → grant refused → token store fails closed | Refusal with the revocation reason |
| Wrong scope | Operator starts the journey with a persona lacking the scope | Token issued → guard evaluates policy → no matching rule | Denial carrying the rule and the reason code; an OID4VP link when a presentation is required ([variants](scenarios.md#wrong-scope)) |
| Tampered measurement | Operator alters the expected measurement | Attestation requested → report returned → expected and actual compared → mismatch | Handshake aborted, with the proof that no application traffic passed |
| Credential issuance | Operator starts the issuing journey | Wallet receives the credential from the OCM W-Stack → credential unlocks the protected resource on the next call | Previously refused call now permitted |
| Configuration change | Operator edits a trust zone or a policy in the UI | Change previewed → validated → applied as a pull request → effect visible on the next journey | Journey outcome changes, with the change traceable to its pull request |
| Deployment lifecycle (`flows/lifecycle.json`) | `POST /lifecycle` (operator or acceptance run, [IF-08](api-docs.md)) | Body normalized → `ztd-lifecycle` node validates, acknowledges and runs the lifecycle script (validate → server dry-run → deploy, or uninstall) | `202` or `400` at once; the final result in the flow context, `lifecycle.jobs[requestId]` |
| Tamper scenario hook (`flows/lifecycle.json`, tab *ZTD scenario hooks*) | `POST /scenario/tamper`, `POST /scenario/tamper/restore`, `GET /scenario/tamper` (UI backend, with the viewer's access token; [Scenario decisions](scenarios.md#tamper)) | Body normalized → `ztd-scenario-tamper` node validates, verifies the viewer's token and operator role, and only then runs the hook's worker (baseline check → writer's Lease → replacement through the measurement publisher → read-back → cache window; or the restore) | `202` once the baseline holds, or the refusal (`400`, `401`, `403`, `409`) with nothing changed; the final result in the flow context, `scenarioTamper.jobs[requestId]` |

Each step reports its own result to the UI, so a journey that fails halfway shows *where* it
stopped, not merely that it stopped.

The inputs, allowed values, emitted events and roles for each journey are fixed in
[Scenario decisions](scenarios.md).

## Builder node UI and parameters

The custom Builder nodes live in `ui/`. Each node is documented with the same four things, so a node
can be configured without reading its source:

| Field | Meaning |
|---|---|
| Purpose | What the node does in one sentence, and which journey step it serves |
| Inputs | The message properties it reads, and which are required |
| Outputs | The message properties it sets, including the result and reason code |
| Configuration | Editor parameters, their types, defaults and validation |

### ztd-lifecycle

| Field | Meaning |
|---|---|
| Purpose | Deploys or uninstalls one Helm release in a provisioned namespace; the deployment step of the lifecycle flow (TDR-BDD-01..04) |
| Inputs | `msg.payload`: `{type: "command", action: "deploy" \| "uninstall", requestId, payload: {release, namespace, chart, values}}`; `chart` and `values` only for deploy. Contract: `ui/nodes/ztd-lifecycle/ztd-lifecycle.schema.json` |
| Outputs | `msg.payload`: an immediate result — `ok: true` with `data.accepted`, or `ok: false` with `errors.fields`. Progress and the final result go to the flow context, `lifecycle.jobs[requestId]` ([schema](lifecycle-result.schema.json)), with the reason code in `errors.action` |
| Configuration | `name` (text); `script` (text, optional): path of the lifecycle script, default `/opt/ztd/scripts/lifecycle.sh` |

It never creates namespaces, never logs the values, masks credentials in the Helm output, and
writes one log record per result (`lifecycle.result` or `lifecycle.refused`, with the `requestId`).

### ztd-scenario-tamper

| Field | Meaning |
|---|---|
| Purpose | The ORCE side of the tamper hook: checks the viewer's operator role, then replaces the published measurement of `gateway-b` for the tampered-measurement journey, or restores the baseline ([Scenario decisions](scenarios.md#tamper)) |
| Inputs | `msg.req.headers["x-forwarded-access-token"]`: the viewer's access token, required. `msg.payload`: `{requestId, gateway, measurement}` for tamper, `{requestId}` for restore; status reads `msg.req.query.requestId` |
| Outputs | `msg.statusCode` and `msg.payload`: `{type: "result", ok, action, requestId, data, errors}`, the reason code in `errors.action`. Progress and the final result go to the flow context, `scenarioTamper.jobs[requestId]`; calls refused before the worker to `scenarioTamper.refused` |
| Configuration | `name` (text); `operation` (`tamper`, `restore` or `status`); `script` (text, optional): path of the worker, default `/opt/ztd/scripts/scenario-tamper/tamper.sh`. The realm, the gateway's record, the probe and the writer's Lease come from the environment ([scripts/scenario-tamper](../scripts/scenario-tamper/README.md)) |

It starts nothing for a viewer whose token it cannot verify or who is not an operator, never logs or
stores a token, and writes one log record per call (`scenario.tamper.started`, `.result`, `.failed`
or `.refused`, with the `requestId` and the operator's name).

### ORCE logging

The ORCE image replaces the Node-RED console logger with a JSON handler (`logging` in
`deployment/docker/orce/settings.js`). Every record sent through the Node-RED logging API is one
line holding one JSON object with exactly these fields:

| Field | Value |
|---|---|
| `time` | ISO 8601 timestamp |
| `level` | `fatal`, `error`, `warn`, `info`, `debug`, `trace` |
| `type`, `name`, `id` | the node that logged, or `null` for the runtime |
| `msg` | the message as a string; an error contributes its message only, never its stack |

The lifecycle node's `msg` is itself a JSON object (`node`, `event`, `requestId`, `action`, `ok`,
`reason`), so a reader parses the line, then `msg`. The payload is never merged into the top level.

**What this does not cover:** output written outside the logging API — `console` calls in function
or third-party nodes, Node.js warnings, and the container entrypoint — is not JSON. The lifecycle
flow writes none: TDR-BDD-06 fails on any line of the ORCE log that is not a JSON object.

A command body that is not JSON is refused by the flow itself, with `400` and the same result
object as any other refusal. The admin API shares the root of the flow endpoints and would
otherwise parse the body first and answer with an HTML error page and a stack trace in the log, so
`httpAdminMiddleware` in `settings.js` hands the body of a command to its flow as text:
`POST /lifecycle`, and the tamper hook's `POST /scenario/tamper` and
`POST /scenario/tamper/restore`. The body is read with the limit (5 MB) of the JSON parser it
replaces, on the path as Express routes it (any case, with or without a trailing slash); a body
over the limit is refused with `413` in the same shape, before the flow, and so is not in the
context. A body that cannot be read at all (for example in a charset the reader cannot decode) is
refused the same way, with `400` and `could not be read`. ORCE does not accept compressed request
bodies: on every path Express serves (the flow endpoints, the editor and its admin API, and
uibuilder's routes), a request whose
`Content-Encoding` is anything but a single `identity` (any case) is refused with `415` before its
body is read, a command in the same shape; only an `OPTIONS` request is answered first, with `204`
by the CORS handler, which does not read the body either. WebSocket upgrades and the uibuilder
Socket.IO path never reach Express, and decode no `Content-Encoding` either. A refused malformed
`/lifecycle` body has no `requestId` to file it under; the lifecycle flow's context holds the last
one as `lifecycleMalformed`, `{result, time}`. `scripts/verify-orce-errors/verify.sh` proves these
refusals on the command paths and the admin API, and that record, against a container of the ORCE
image. It also proves that uibuilder's telemetry is off (`uibuilder.telemetryEnabled: false` in
`settings.js`): ORCE sends nothing to the plugin author's server. And it proves that the static file
route is off (`httpStatic: false`) while the editor still loads its theme's stylesheets and script;
the fonts and images those ask for under `/dynamicsrc/` are not served.

A node that alters the security outcome of a journey does not decide it: the decision stays on the
connector and guard path, and the node reports it. This is the same boundary
[ADR-0003](adr/0003-oauth2-authorisation-surface-in-the-go-connector.md) draws for the
authorisation surface.

## Governed configuration

Flows and demonstrator configuration are data, and they are governed like code rather than edited
live:

1. **Preview** — the change is shown as a diff against the running configuration before anything is
   applied.
2. **Validate** — structure is checked against JSON Schema, and interoperable content against its
   SHACL shape. Invalid configuration is refused at this step, not at runtime.
3. **Apply** — the change lands as a pull request against this repository, so it carries a review
   and an author.
4. **Roll back** — reverting the pull request restores the previous configuration; no state lives
   only in a running editor.

An export of a flow is therefore reproducible: the same repository and the same values produce the
same journey.
