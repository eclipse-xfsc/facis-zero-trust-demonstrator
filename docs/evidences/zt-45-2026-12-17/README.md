# ZT-45 Demonstrator Configuration: local runs, 17 December 2026 (evening)

Result: **both halves demonstrated on local kind demonstrators.**
- The TRAIN-zone selection and the guard policy were each changed through the IF-06 command
  interface and reviewed on GitHub by a team member (`lfortes-dev`). Each change was merged, then
  observed in the running consumer and reverted the same way.
- Invalid input was refused with machine-readable codes.

Branch: `dec/zt45-governed-config` on the team fork. Base: `merge/candidate-9dec` `f2b2be42`.

| Part | Tested at | Run (UTC) | Checks | PRs, all approved by `lfortes-dev` before a fast-forward merge |
| --- | --- | --- | --- | --- |
| [TRAIN zone](trust-zone/) | `a8573a3a` | 21:26:10 to 21:34:59 | 16 passed, 0 failed | #16 change, #17 revert |
| [Policy](policy/) | `1ad902dd` | 21:44:51 to 22:01:59 | 18 passed, 0 failed | #24 change, #27 revert, #28 second change, #29 restore |

The CET run times are one hour later than the UTC times above.

An earlier full TRAIN-zone run at `d095f900` (PRs #13 and #15, also approved by `lfortes-dev`, 16
passed) is kept in `trust-zone/run-1-at-d095f900/`. The policy runs from the afternoon used
approvals by a second account of the project lead and are superseded
(`superseded-policy-runs-17dec/`).

## How it runs

- `flows/demonstrator/governed-config.js` is the IF-06 workflow.
- `flows/demonstrator/governed-publisher.cjs` is the adapter. It validates, opens one PR per
  change ID on the fork's config branch, reads status from GitHub and reads back from the running
  consumer.
- `scripts/governed-config/command.cjs` runs one IF-06 command as an operator or observer session,
  with the durable journal.
- `scripts/governed-config/reconcile.mjs` is the deployment side:
  - It merges only an approved PR, as a non-forced fast-forward of the config branch onto the
    reviewed baseline.
  - It applies the head to the cluster, then writes the receipt.
- `scripts/governed-config/approval.sh` waits for a human approval and never gives one.
  `Fune5ti` is excluded.
- The proofs are `scripts/governed-config/proof-zone.sh` and `scripts/governed-config/proof.sh`.

## TRAIN zone: `trust-zone/`

- **Consumer:** zone A's attested gateway. The selection sets its `train.pointers` to `[<zone>]`
  ([TRAIN resolution](../../train-resolve.md#the-lookup-key-and-pointer), `WithPointers`). The
  gateway resolves every peer through the TCR under that pointer at the handshake, or reuses a
  cached resolution within its TTL. The proof set the TTL to 1 s and waited it out before each
  probe, so every probe caused a fresh lookup.
- **Environment:** the two kind zones of `scripts/verify-atls-gateway/verify.sh --kind`.
  Its run passed 48 checks and failed 1, an enrolment-server log line unrelated to TRAIN
  (`setup/verify-atls-gateway-verdict.txt`).
- **TRAIN entries:** two frameworks behind the TSPA and TCR stand-ins
  (`scripts/governed-config/zone.sh setup`).
  - `zone-a.train.kind.local` lists zone A's gateway.
  - `zone-b.train.kind.local` lists zone B's gateway.
  - Both are in `setup/trust-list-zone-*.json`.
- **Read-back:** one A to B call, `zone.sh probe`. It counts only when one resolver lookup and one
  egress decision fall in that call's window. The effective zone is the pointer the resolver was
  actually asked under, which must equal the running configuration.

| Step | Lookup pointer | Call | Gateway decision |
| --- | --- | --- | --- |
| Baseline (zone B) | `zone-b` | 200 | established, entry from `zone-b.train.kind.local` |
| PR #16 open, not yet approved | `zone-b` | 200 | unchanged |
| After PR #16 (zone A) | `zone-a` | no answer | refused `CHAN-MEASUREMENT-UNPUBLISHED` |
| After revert PR #17 | `zone-b` | 200 | established again |

Refusals:
- observer: 403 `CFG-NOT-AUTHORISED`
- unknown zone: 400 `CFG-SCHEMA-INVALID`
- payload not matching its target: 400 `CFG-SCHEMA-INVALID`
- selecting the running zone: 422 `CFG-NO-CHANGE`

One PR existed per change ID after a provider-side retry. An open PR stayed `review`.

Files: `journey-before-after-revert.tsv`, `probes.jsonl`, `observations.jsonl`,
`tcr-requests.jsonl`, `independent-readbacks.json`, `revision-receipts.json`, `change-to-PR.tsv`,
`pull-requests.json`, `reviews.json`, `mergers.json`, `approvals.jsonl`, `denied.json`,
`verdict.txt`.

## Policy: `policy/`

- **Consumer:** the guard's IF-05 evaluator. The policy reference sets the active bundle of the `tsa`
  Helm release (chart `tsa-policy`) (`bundle.ref`, `bundle.revision`).
- **Environment:** `scripts/verify-tsa-policy/verify.sh` with `KEEP=1`. Its 15 checks passed
  (`setup/tsa-policy-setup-verdict.txt`).
- **Read-back:** the evaluator's decision revision plus the bundle the sidecar last activated.

| Step | Same probe request |
| --- | --- |
| Baseline (v1) | allowed, `m3-report-summary`, v1 |
| PR #24 open, not yet approved | allowed, v1 |
| After PR #24 (v2) | denied, `m3-scope-withdrawn`, v2 |
| After revert PR #27 | allowed, v1 |
| After restore PR #29 | allowed, v1 |

Refusals:
- observer: 403 `CFG-NOT-AUTHORISED`
- unknown revision: 422 `CFG-REGISTRY-INVALID`, no PR
- revert of PR #28 after an out-of-band commit to the config branch: 422 `CFG-BASELINE-CHANGED`

Every change passed through `read-back-mismatch` before `verified` or `rolled-back`. A receipt
alone never verified a change.

## Limits

- Local kind only. The TSPA and TCR are the repository's stand-ins (`fake_tspa.py`,
  `fake_tcr.py`), not the XFSC TRAIN services. IONOS publication is unverified. FACIS merge and
  target rollout are pending.
- The command interface was driven with fixed operator and observer sessions. The ORCE HTTP
  route, OIDC and the browser were not part of these runs; the handler's own checks are covered by
  `tests/demonstrator/governed-identity.test.cjs`.
- The reconciler and the PR author share the fork's writer account on this machine. The approver
  is a separate person.
- Commits after the tested SHAs:
  - `6316190e` leaves an already fast-forwarded PR open for GitHub to mark merged. That path was
    not hit in the zone run, and the policy run already included it.
  - `1ad902dd` moved the approval wait into a shared file.
  - Later commits change only evidence and documentation, unless the commit log says otherwise.
