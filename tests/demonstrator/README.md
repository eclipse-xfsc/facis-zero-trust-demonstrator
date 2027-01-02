# Demonstrator component tests

Run from the repository root with Node.js:

```sh
node --test tests/demonstrator/*.test.cjs
```

No npm installation, cluster access, external service access or real account credentials are required.
Connector and replacement-adapter tests start disposable HTTP servers on numeric
loopback addresses. The test process must be allowed to bind locally.
The tests generate disposable RSA keys and signed tokens. Literal test refresh tokens,
cookies and authorization values are synthetic fixtures, not deployed credentials.

## Coverage

- `december-contracts.test.cjs` checks the Zone A runner envelopes, exact acquisition refusal, request and generation binding, reload of a synthetic token file and restart continuity.
- `scenario-step-client.test.cjs` exercises transport failures and recovery using synthetic codecs. The production binding is described in the [runtime guide](../../docs/ztd-runtime-setup.md).
- `security-feed-v2.test.cjs` and `train-ui.test.cjs` cover log-derived Guard and Policy IDs, producer changes, role separation, the 300-second boundary and isolation between runs.
- The separate offline command `node scripts/application/check-train-contract.mjs` uses installed development dependencies to compare the controlled provider rehearsal to the current IF-06 and TRAIN schemas.

- `participant-token.test.cjs` covers offline validation of Participant state, history and responses, including report and summary payloads, refusal and unavailability.

- `approved-real-targets.test.cjs`: the strict reading of the approved real targets from the environment, `real` previewed and submitted only for an approved role, a recorded `real` still restored and a return to `mock` still possible without the approval (standalone and embedded identity code), and the replacement adapter's real Participant at its approved base URL only.

- `replacement-adapters.test.cjs`: 21 local checks for both role replacements, interface discovery, request preservation, response contracts, refusal and transport failures.

- `protected-resource.test.cjs`: 29 local fixture checks for role combinations, credential/scope refusal, unavailable security, Journey/Evidence, reset and observer access.

- `connector-adapter.test.cjs`: 21 module and embedded-flow contract checks for registration, DPoP, nonce handling, refusal, deadlines and sanitized events.

- `identity-boundary.test.cjs`: PKCE, signature/issuer/audience/subject checks, roles, expiry, refresh and logout boundaries.
- `identity-lifecycle.test.cjs`: callback state/nonce/replay, CSRF, session isolation, refresh concurrency/failure, logout races, lifetimes and unavailable JWKS. Each case runs against standalone and embedded identity code.
- `participant-integration.test.cjs`: simulated sample-service responses, refusal reasons, correlation, observer access and late responses.
- `delivery-contract.test.cjs`: mandatory access-token subject, backend rejection of read-only configuration edits and referenced UI assets.
- `ui-behaviour.test.cjs`: session polling, field-local validation, the real adapter offered for approved roles only, branding assets and Vue template compilation.
- `ui-install.test.cjs`: all nine staged UI assets match source bytes, installation messages use the correct paths, and completion waits for write acknowledgements.

## Verification

The Connector adapter is tested against a disposable local HTTP contract server, not a deployed Connector or the Go provider conformance suite.

The second 14 December 2026 review adds checks for preserved main symlinks, stdin imports, linked usage errors and the two-report handoff. Run the full suite from the reviewed checkout. A linked launch must produce the expected output and side effects. An import from standard input must leave the CLI idle.

The 14 December 2026 revision `1a71d3b7` passed **401 tests, zero failures and zero skipped** on Windows with Node.js 20.19.0 and 22.14.0. The suite includes flow-stop recovery, linked CLI execution, durable hook diagnostics and separate Zone A evidence.

The 13 December 2026 revision `aa861e6f` passed **392 tests, zero failures and zero skipped** on Windows with Node.js 20.19.0 and 22.14.0. The isolated package repeat on 22.14.0 also passed all 392 tests. These results cover the application suite only.

The synchronized 21 October 2026 source passed **140 tests, zero failures and zero skipped** in the supplied Node v24.19.0 Linux run and an independent Node v24.19.0 Windows run. This is component validation; target-environment checks below remain separate.

The 12 October 2026 source passed **60 tests, zero failures and zero skipped** using
Node v24.19.0 on Windows. `.github/workflows/demonstrator-tests.yml` runs the same
suite with Node 22 on GitHub. Verify the hosted result for the revision under review.

These are component tests. Identity-provider and Participant HTTP responses are
simulated. Passing them does not establish live Keycloak event delivery, cluster
installation, formal BDD acceptance or two-zone authorization.

## Target-environment checks

Use `ui/demonstrator/INSTALL.md` for fresh installation and live checks. Verify actual
refresh rotation/expiry, administrator-initiated logout, front/back-channel delivery,
and refusal of old-session commands. Run the formal BDD suite separately with the
approved accounts and environment. Never commit runtime credentials or token dumps.

Installer quality checks reject embedded asset blobs and flow-export lines above 64 KiB. Installation tests verify all nine staged assets byte for byte, including the Vue licence, and reject missing, empty or oversized assets before emitting any writes. Vendored third-party files retain their upstream format.

TRAIN application tests inject controlled HTTPS responses. They verify the
server-selected host, routes and TLS options, response projection, filtering,
unavailable handling, and refusal of issuer mutations. They do not execute any
TRAIN mutation or establish live ORCE acceptance.

## Delivery consistency

After editing the JavaScript flow sources, run
`node scripts/application/sync-flows.mjs --write`, inspect the generated diff,
then run `node scripts/application/sync-flows.mjs --check`. Source changes belong
in the individual modules, including `governed-config.js`. The sync tool preserves
node order and rejects unmatched node IDs and conflicting wiring metadata.

Run `node --test "tests/demonstrator/*.test.cjs"` on Node 22 or later. Run
`npm ci --ignore-scripts` followed by `npm run contracts` and `npm run bdd`
from the repository root. See `docs/ztd-acceptance-matrix.md` before recording
any live outcome. Component and fixture passes are separate from acceptance.
