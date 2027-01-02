# ZT-80 Zero Trust Configuration: local run, 17–18 December 2026

Result: **passed**. Each of the five classes was changed and then reverted through a reviewed pull
request, from the UI command endpoint, on disposable local services. Every forward change reached
`verified` and every revert `rolled-back` on a read-back from the running services; the observed value
after each change differed from the baseline and the value after each revert equalled it. Observer
writes and an invalid value of every class were refused with machine-readable codes before any PR.
`run-a/verdict.txt` and `run-b/verdict.txt`, cross-checked against GitHub and the receipts in
`run-*/evidence-check.txt` (45 PASS, 0 FAIL).

| | |
| --- | --- |
| Requirement | The Zero Trust setup can be configured, including protected resources, participant backends, mock replacement, attestation procedures and DNS records |
| Branch | `dec/zt80-config-classes` on the team fork, code at `afcd6ed5` (base `merge/candidate-9dec` `10ce241d`, with the ZT-45 publisher branch merged in) |
| Config branch | `config/zt80-local` on `Fune5tiAtlas/facis-zero-trust-demonstrator`, created at `10ce241d` plus `91e8ce83` (declares the five baselines); one PR head per change, `config/zt80/<change_id>` |
| Run | 17 December 2026 21:09Z to 21:51Z (22:09 to 22:51 CET): run A 21:09 to 21:31Z (refusals, protected resource), run B 21:32 to 21:51Z (refusals again, the other four classes) |
| Services | host processes on 127.0.0.1 built from this tree, plus one CoreDNS 1.12.1 container (Docker context `desktop-linux`) |
| Approvers | only `lfortes-dev`, `rgomes-ui`, `blopes-atals` count (`APPROVERS`); the PR author is the publisher account `Fune5tiAtlas` |

## What runs

`scripts/governed-config/local-up.sh` starts the disposable services that consume the five classes
(`scripts/governed-config/local.cjs`):

| Class (kind / target) | Change → revert | Deployed by the reconciler as | Read back from |
| --- | --- | --- | --- |
| Protected resource (`protected-resource` / `sample-report`) | `resource-a` → `resource-b` → `resource-a` | both participant backends restarted with that Resource's URL | the IF-01 event source of the Resource that served a journey run, and its report |
| Participant backend (`participant-backend` / `journey`) | `participant-a` → `participant-b` → `participant-a` | the journey entry restarted with that backend | the IF-01 event source of the participant on a successful journey run, with a Resource on the same run |
| Mock replacement (`mock-replacement` / `protected-resource`) | `mock` → `real` → `mock` | Resource A restarted with the `sample` adapter or the `cloud-api` adapter (interface check at start) | Resource A's request log on a journey run (`sample` / `cloud-api`) and the report (`FACIS-SAMPLE-REPORT-001` / `CLOUD-PULL-REQUESTS`) |
| Attestation procedure (`attestation-procedure` / `zone-a-zone-b`) | `mutual` → `server-side` → `mutual` | the zone A peer (`atls-probe server`, own `cmcd`) restarted in that mode; the zone B peer dials in it | each end's verdict on the other for a fresh attested channel, paired by channel binding |
| DNS record (`dns-record` / `zone-a-trust-list`) | `https://trust-a.zt80.test/lists/zone-a.json` → `https://trust-b.zt80.test/lists/zone-a.json` → back | the zone file of the authoritative CoreDNS for `zt80.test` rewritten with a new serial | `_scheme._trust.zone-a.zt80.test URI` from a caching resolver, counted only when equal to the authoritative (`aa`) answer, so after the 10 s TTL |

`scripts/governed-config/ui-host.mjs` serves the operator UI (`ui/demonstrator/src`) behind the
identity flow's own `UIAuth` boundary (`flows/demonstrator/identity-on-start.js`): signed session,
CSRF token, role from the signed realm roles, the embedded IF-06 workflow, the publisher adapter
(`flows/demonstrator/governed-publisher.cjs`) and the durable journal. The UI offers the five classes
(`ui/`). `scripts/governed-config/local-proof.sh` sends every command to that boundary as the browser
does. The reconciler (`scripts/governed-config/reconcile.mjs`, `CONSUMER=./local.cjs`) merges a PR only
after a listed approver approved its head, deploys it, and writes the receipt; the workflow reports
`verified` / `rolled-back` only on a matching read-back.

```sh
LOCAL_RUN=<dir> scripts/governed-config/local-up.sh
GITHUB_TOKEN=<fork writer> APPROVERS=lfortes-dev,rgomes-ui,blopes-atals LOCAL_RUN=<dir> JOURNAL=<dir>/governed.json \
  node scripts/governed-config/ui-host.mjs &
GITHUB_TOKEN=<fork writer> APPROVERS=lfortes-dev,rgomes-ui,blopes-atals LOCAL_RUN=<dir> \
  scripts/governed-config/local-proof.sh --out <dir>
```

## Observed

Actor: a fixture operator `zt80-operator` (and observer `zt80-observer`) using the UI command
endpoint (`POST /ztd/api/journey` through `UIAuth`), operated by the agent that ran the proof. Every
PR below was approved on its head commit by `lfortes-dev` before the merge, and merged and deployed
by the reconciler under `APPROVERS=lfortes-dev,rgomes-ui,blopes-atals` (recorded from the running UI
host's environment). That list is now fixed in `local.cjs` (`APPROVERS`): the UI host, the reconciler
and the proof refuse any other list at start, and `evidence-check.txt` asserts no decision from anyone
outside it; the PR author `Fune5tiAtlas` never counts.

| Class | Baseline | Change: PR, receipt (= merge commit), observed | Revert: PR, receipt, observed |
| --- | --- | --- | --- |
| Protected resource | `resource-a` | #12, `cd12af0c`, `resource-b` (IF-01 source `protected-resource-b`, report `FACIS-SAMPLE-REPORT-ALT-001`) | #14, `4c61773c`, `resource-a` |
| Participant backend | `participant-a` | #18, `61f22843`, `participant-b` (IF-01 source `participant-b`, on the selected Resource) | #19, `20158207`, `participant-a` |
| Mock replacement | `mock` | #20, `affb5c71`, `real` (Resource A logged `cloud-api`, report `CLOUD-PULL-REQUESTS`, answered by the local stand-in) | #21, `843444e8`, `mock` (`sample`, `FACIS-SAMPLE-REPORT-001`) |
| Attestation procedure | `mutual` | #22, `0cfe574f`, `server-side` (zone B saw `success`, zone A `not_attested`) | #23, `c07ab74b`, `mutual` (both `success`) |
| DNS record | `https://trust-a.zt80.test/lists/zone-a.json` | #25, `da113d69`, `https://trust-b…` from the resolver, equal to the authoritative `aa` answer | #26, `354b0fae`, `https://trust-a…` |

Refused, no PR opened (run A for all five classes, run B again for its four): observer `config-submit` of each class and observer `config-revert`
→ 403 `CFG-NOT-AUTHORISED`; an invalid value of each class (`{"endpoint":"http://127.0.0.1:9"}`,
`{"backend":"participant-c"}`, `{"adapter":"remote"}`, `{"mode":"none"}`, an `http:` URI) → 400
`CFG-SCHEMA-INVALID`; a real participant backend → 400 `CFG-REAL-API-UNAVAILABLE`. In the UI
(`ui/`): an invalid DNS URI → `CFG-SCHEMA-INVALID`; the observer's controls are disabled and status is
read-only; a second submission while a change is pending → 409 `SCENARIO_CONFLICT`. While each PR was
unapproved it stayed open and the running value was unchanged.

### Interruption in run A

PR #14 (the protected-resource revert) was approved and merged, but the reconciler refused to deploy
it (`refused-ineligible-merge` in `run-a/reconciler.jsonl`). It counted the PR's own `closed` event,
which GitHub stamped in the same second as the merge, as a close before the merge, a defect inherited
from the ZT-45 reconciler. Run A then recorded four FAIL lines: the revert stayed `merged` without a
receipt, and the next class got 409 `SCENARIO_CONFLICT` because the pending revert held the lock. Fix
`6cd256c8`: only a close strictly before the merge counts as a rejection. The same reconciler then
deployed PR #14 at its merge commit, the change reached `rolled-back` and the Resource observed
`resource-a` again (the last rows of `run-a/`). Run B continued with the four remaining classes, with
no failures.

## Files

| File | Content |
| --- | --- |
| `verdict.txt` | every check, PASS or FAIL |
| `commands.jsonl` | every IF-06 command as sent to the boundary and its answer |
| `change-to-PR.tsv` | change ID, PR, progress and receipt revision per step |
| `approvals.jsonl` | per PR, the effective approvers under the reconciler's rule |
| `reconciler.jsonl` | the reconciler's merges, deployments and receipts |
| `journey-before-after-revert.tsv` | the observed value of each class at baseline, in review, after the change and after the revert |
| `observations.jsonl` | the raw read-backs: IF-01 events, request logs, attested-channel verdicts, DNS answers |
| `evidence-check.txt` (per run) | `check-evidence.mjs <run> receipts.json <classes>`: for each named class a settled change and revert, the review on the merged head by the fixed approvers, merge = receipt, progress, and the observed baseline, deployed change and restored baseline |
| `receipts.json` | the reconciler's deployment receipts by change ID |
| `zone-file-final.txt` | the test zone after the DNS revert |
| `ui/` | browser captures of the operator and observer UI against the boundary host |

## Limits

- Local services only, no cluster, mesh or zone deployment. The Resource, participant backends,
  attestation peers (`atls-probe` with CMC `cmcd` v0.9.15, software attestation) and DNS are the
  repository's own components; the journey entry (`journey.mjs`) stands in for the ORCE journey step.
- The identity provider is a local fixture: sessions are signed locally as `zt80-operator` and
  `zt80-observer`; there is no Keycloak login, and the host supplies the session cookie and Origin.
  Everything after that (signature, role, CSRF, workflow) is the shipped code.
- The requester `zt80-operator` was operated by the agent running the proof; the approvals are
  GitHub reviews by team members. The publisher does not bind the UI requester to a GitHub identity.
- Mock replacement: no read-only GitHub token file was available, so the `cloud-api` adapter called
  the documented local stand-in (`cloud-stand-in.mjs`, HTTPS with a local CA, GitHub's list shape);
  `observations.jsonl` records that the stand-in answered. With `CLOUD_TOKEN_FILE` set the same run
  calls `api.github.com`. A real participant backend is refused (`CFG-REAL-API-UNAVAILABLE`).
- Inherited from the ZT-45 reconciler: it selects PRs by base and prefix without binding them to the
  journal, deploys only the newest merge (the workflow allows one change at a time), and a deployment a
  service refuses leaves a merged change without a receipt.
- The scenario hooks are reduced to the publication lock (no scenario runtime locally).
- Code: the UI host process was started at `9365f322`; the reconciler and the proof's observations ran
  from the working tree, which reached `20d160f0` (participant observation checks the selected
  Resource) before run B and `6cd256c8` (reconciler fix) before the PR #14 recovery. The host's own
  read-back for the participant backend therefore lacked the selected-Resource check; the proof's
  independent observation and `evidence-check.txt` include it.
- PRs #10 and #11 were opened by two earlier starts of this proof and closed unreviewed after review
  findings; they were never merged or deployed.
