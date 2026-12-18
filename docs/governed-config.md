# IF-06 governed changes

The UI can preview a [configuration change](scenarios.md#configuration-boundary).
To request publication, an operator needs a configured server adapter and the
scenario publication lock. The only write the adapter may initiate is a pull
request through the approved repository workflow. The external publisher owns
review enforcement, deployment and [TRAIN publication](tspa-publish-api.md).
ORCE has no direct write path to the cluster, DNS or TSPA.

## What an operator can request

| Kind | Target | Payload and conditions |
| --- | --- | --- |
| `trust-zone` | `zone-a` or `zone-b` | `zone` must equal the target. Restore the prior selection on revert. |
| `policy-ref` | `guard-a` or `guard-b` | `bundle` and `revision` must exist together in the registry. |
| `measurement` | `zone-a-gateway` or `zone-b-gateway` | `digest` must be `sha256:` plus 64 lowercase hex characters. The publisher preserves the entry identity. |
| `mock-replacement` | `participant-backend` or `protected-resource` | Only `adapter: "mock"` passes local validation. A change to the same value is rejected. A live switch awaits the approved API. |

Issuer operations depend on the IF-06 schema present in the checkout. Run
`node scripts/application/check-train-contract.mjs` after installing the
repository's development dependencies. It checks the zone review and revert
against the checked-out schema. With issuer support present, it checks the
issuer fixtures and models a suspend and exact restore in memory. It also
checks that the application refuses an unapproved issuer submission.

Confirm the reversible change kind with the provider owner. A zone selection
cannot prove issuer publication. If the agreed test is issuer-only, keep it
open pending a reviewed mapping and actual read-back. Direct changes to DNS,
TSPA and the live issuer list remain outside the application.

## Operator steps

1. Preview the intended change. Record the current effective setting and run result.
2. Submit once as `ztd-operator`. Record the returned change ID and PR URL.
   An IF-06 `applied` phase means a PR exists. Review and deployment can still be pending.
3. Refresh the same ID through review, merge, publication and read-back.
   A `ztd-observer` may also check status. A lost acknowledgement returns HTTP 202
   with `submission-unknown`. Keep that ID and reconcile it. Do not resubmit.
4. Save the PR, revision, receipt and matching read-back. After `verified`, run
   the affected journey again and collect its run ID and observed outcome.
   A configuration receipt alone cannot establish that the next run changed.
5. For restore, request a revert against that verified change ID. Review the
   new PR and check its own receipt and read-back through `rolled-back`. Repeat
   the journey and compare the result with the original baseline. A changed
   baseline or revision requires fresh review.

## Server binding

The identity flow uses the factory in `flows/demonstrator/governed-config.js`
with the existing preview validator, a server UUID generator and the scenario
gate's `beginPublication`. The latter returns a release callback or refuses a
conflicting operation. For live mode provide the approved adapter via
`functionGlobalContext.facisGovernedProvider` and the [private runtime](ztd-runtime-setup.md).
The scenario must be ready for publication. A missing provider, method,
journal or lock disables live publication. Fixture rehearsals use only
`functionGlobalContext.facisGovernedFixtureProvider`, a dedicated test
adapter with no production access. Leave that test binding out of the
shared deployment. Authentication, session validation and the CSRF check run
before command dispatch. The
workflow reads the role and preferred username from the verified session.

| Command | Data | Role |
| --- | --- | --- |
| `config-submit` | Exactly `{kind,target,payload}` | Operator |
| `config-status` | Exactly `{change_id}` | Operator or observer |
| `config-revert` | Exactly `{change_id}` | Operator |

The factory returns `{enabled,busy,command}`. Awaiting
`command(type,data,session)` returns `{status,code?,data?}`.
The data contains the IF-06 `change` and separate `progress`, with
`receipt`, `readBack`, `reverts` or `revertedBy` when available.

### Adapter required from the publishing team

The following methods describe the internal JavaScript adapter boundary.
External transport, repository, review rules and receipt verification must
be supplied by the approved integration. No live publisher is bundled.

- `validate(change, {reverts})` performs a read-only check. Resolve the
  effective baseline as `{kind,target,payload}` and its canonical Git
  revision as `baseRevision` (40 or 64 lowercase hex digits, with matching
  receipt length). Return both alongside `json_schema` and `shacl` booleans. Report
  success for SHACL only when the applicable shape checks have passed or
  the kind has no required shapes. Include `registry` for policy references.
  For TRAIN entries, supply both `framework` and stable `uuid` from the
  approved mapping. Fail if that mapping is unavailable. Leave both absent
  only for changes outside a TRAIN entry. A missing baseline cannot be
  treated as permission to create or delete an entry.
- `submit(change, context)` requests a reviewed PR exactly once per
  `change_id`. Check the expected `baseline` and `baseRevision` atomically and
  preserve any `framework`, `uuid` and original change ID in `reverts`. The
  adapter must constrain the repository, base branch and paths and record
  the request durably. Return `{change_id,pr_url}` with the canonical HTTPS
  GitHub pull request URL. Never auto-merge.
- `status(change_id)` resolves the same request independently, including
  after a lost acknowledgement. Return `{change_id,pr_url,status}`, where
  status is `review`, `merged`, `published` or `rejected`. Report rejection
  only after confirming that publication cannot take place. A rejection
  before PR creation may omit the URL. Published state requires an
  authenticated publisher receipt in `receipt` with `change_id`, a new
  `revision` and the same mapped entry identity, when applicable. Verify
  approved review, merge and the deployed revision at the provider.
- `readBack(change, receipt)` independently queries the effective state for
  that publication. Return `{effective,framework?,uuid?}`. Normalize
  `effective` to exactly `{kind,target,payload}` from the observed system.
  Echoing the requested configuration would invalidate the evidence.
  ORCE exposes a match flag and observation time.

## Durable publication state

The live adapter requires a synchronous journal. Supply it via
`functionGlobalContext.facisGovernedJournal` or `provider.journal`.
The supplied implementation takes one absolute path in a private persistent
directory with a single writer. For example, assign this instance in the
existing server settings.

```js
const facisGovernedJournal = require('/opt/facis/runtime/governed-journal.cjs')(
  '/var/lib/application/publication/governed.json'
);
```

For a new installation only, privately provision the file once with mode
`0600` and contents `{"version":1,"active":null,"records":[]}`. Preserve the
journal across upgrades and rollback. Never recreate an existing journal as
empty to bypass a fault. It contains operator identifiers, change records,
baselines and receipts. Limit access and keep it outside public paths.
An alternative implementation must provide synchronous `load()` returning
the snapshot and `save(snapshot)` returning true only after a durable commit.

The journal keeps up to 128 records. Retain the authoritative external audit
and enforce idempotency at the provider. On restart, reconcile any active
publication and refresh its ID before starting another run. A pending
publication must regain the shared lock. Missing, invalid or unexpectedly
changed state blocks publication. Resolve it with the publisher using the
private audit and approved recovery procedure.

## Failure handling and evidence limits

ORCE bounds each provider call to ten seconds by default. Set deadlines on
the provider side too. A validation timeout returns 503. Check a recorded
validation refusal by its change ID. A submission timeout leaves the outcome
unknown (202). Preserve the ID and check status without repeating the
request. Status or read-back timeouts can also return 202. Review, merge,
uncertain submission, unavailable status, missing read-back and mismatches
retain the lock. Refreshing status performs reads only. A matching read-back
or definitive rejection releases the lock. A verified status describes the
observation time. Check current effective state before relying on it later.

## Redeploy during review

Avoid a redeploy while a change is pending. On flow stop the retiring instance releases its publication lease. The journal keeps the pending change. The replacement instance reacquires the lease and resumes status checks by the original change ID. Do not resubmit. A pending review still blocks conflicting work until the outcome is reconciled.

On an affected older build a redeploy during review can leave hooks unavailable and configuration returning HTTP 503. Pause operations, confirm that no hook is in flight, preserve the journal, recovery marker, generation and audit, and ask the runtime owner to restart the single ORCE process in the approved window. Verify status against the same change ID and check hook availability after reconciliation. Repeating the flow deploy alone does not clear a stranded lease.

Run the workflow and identity integration tests from the repository root.

```sh
node --test tests/demonstrator/governed-config.test.cjs tests/demonstrator/governed-identity.test.cjs
```

These tests use an in-memory adapter. Live acceptance
requires the approved provider, an actual reviewed PR, an authoritative
receipt, observed effective state and the subsequent journey and restore
evidence.
