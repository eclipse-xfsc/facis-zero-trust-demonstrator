> **Superseded.** These afternoon policy runs used approvals by the project lead's second account, operated by the agent. The evening runs in `../policy/` and `../trust-zone/` replace them.

# ZT-45 Demonstrator Configuration: local run, 17 December 2026

Result: **partial**. The policy half of the requirement passed end to end on a local kind
demonstrator: 18 checks passed, none failed (`verdict.txt`). The TRAIN-zone half was **not** demonstrated. No running component
of the local demonstrator consumes the `trust-zone` selection, so the publisher refuses that kind
before opening a PR. On this evidence the row stays **No**.

| | |
| --- | --- |
| Run | 2026-12-17 14:47:40Z to 14:52:12Z (15:47 to 15:52 CET). An earlier full run at `7f74fe68` (14:35 to 14:40Z, PRs #1 to #4, also no failures) is kept in `run-1-at-7f74fe68/` |
| Branch | `dec/zt45-governed-config` on the team fork, code tested at `138e0ffb` |
| Base | `merge/candidate-9dec` `f2b2be42` |
| Config branch | `config/zt45-local` on `Fune5tiAtlas/facis-zero-trust-demonstrator`, created at `f2b2be42` plus `2f3f1dad` (declares bundle v1) |
| Cluster | kind `ztd-zt45`, Kubernetes v1.35.8, arm64, one node |
| Images | `running-images.txt` (by digest): XFSC TSA policy 1.1.4 `sha256:0275b144…`; tsa-bundle, policy-evaluator and guard built from this tree |
| Bundles | `tsa-bundles.txt`: v1 `sha256:fe196028…` and v2 `sha256:d36765d4…`, both signed by the run's cosign key |

## What ran

1. `scripts/verify-tsa-policy/verify.sh` with `KEEP=1` set up the TSA policy service, its bundle
   sidecar and the guard's IF-05 evaluator. Its own 15 checks passed, none failed (`tsa-policy-setup-verdict.txt`).
   The Docker VM on this machine had no container egress, so a local copy carried two setup-only
   changes (`local-setup.patch`). The upstream images were copied by digest into the run's registry
   and mirrored to the node. The bootstrap `git daemon` sidecar used a Debian git image in place of
   the Alpine build, which needs a package download. Neither change touches the bundle, policy or
   decision path.
2. `scripts/governed-config/proof.sh` ran the journey. Every command goes through
   `scripts/governed-config/command.cjs`, which binds the IF-06 workflow
   (`flows/demonstrator/governed-config.js`) to the new adapter
   (`flows/demonstrator/governed-publisher.cjs`). It uses the UI's own validator and the durable
   journal, with a fresh process per command.
   `scripts/governed-config/reconcile.mjs` merges approved PRs, deploys them and writes receipts.

```sh
KEEP=1 BIN=<cosign, istio-crds> bash <patched verify.sh> --out <dir>
GITHUB_TOKEN=<fork writer> REVIEWER_TOKEN=<second identity> KUBECONFIG=<kind> V1=<ref> V2=<ref> \
  scripts/governed-config/proof.sh --out <dir>      # exit 0, failures: 0
```

## Observed

| Check | Result |
| --- | --- |
| Baseline: entitled summary request | allowed, `m3-report-summary`, v1 |
| Observer `config-submit` | 403 `CFG-NOT-AUTHORISED`, no GitHub call |
| Unknown revision `v9` | 422 `CFG-REGISTRY-INVALID`, no PR |
| Operator submits bundle v2 | PR #5, progress `review` |
| Provider retry with the same change_id | same PR #5; one PR for that head |
| Unapproved PR at the reconciler | stays open, running policy unchanged (v1) |
| After approval, merge, deploy | `read-back-mismatch` while the sidecar had not switched, then `verified` with matching read-back |
| Same request after the change | denied, `m3-scope-withdrawn`, v2 |
| Revert (PR #6) | `rolled-back`; same request allowed, `m3-report-summary`, v1 |
| Second change to v2 (PR #7) | `verified` |
| Revert of PR #7 after an out-of-band commit to the config branch | 422 `CFG-BASELINE-CHANGED`, no PR |
| Restore by a new reviewed change (PR #8) | `verified`; request allowed under v1 |

Files: `change-to-PR.tsv`, `pull-requests.json`, `approvals.jsonl`, `reconciler.jsonl`,
`revision-receipts.json`, `independent-readbacks.json`, `journey-before-after-revert.tsv`,
`denied.json`, `drift.txt`, `tsa-bundle-activations.jsonl`, `commands.jsonl`, `verdict.txt`.
`reviews.json` and `mergers.json` give each approval's time and reviewer, and each merge's time
and merger, as GitHub records them.

The run stopped at the stale-baseline step. The script's out-of-band commit reused a file the
earlier run had created, and GitHub refused it. The script now writes a new file for each drift
(`204da172`). The remaining steps resumed from the same journal and config branch, appending to
the same records. `verdict.txt` holds both parts: 18 checks passed, none failed. The first invocation itself exited non-zero at that step.

Read-back comes from the running services: the evaluator's decision for a fixed probe gives
the revision, and the TSA sidecar's last `bundle activated` record gives the bundle. A receipt
alone did not reach `verified` in any of the four changes. Each passed through
`read-back-mismatch` first.

## Limits

- **TRAIN zone not demonstrated.** No running consumer reads a `trust-zone` selection. Candidates
  are the verification service's `--trust-scheme-pointers` and the gateway's `train.pointers`.
  Each needs a TRAIN stack and a TCR in the cluster. The adapter supports the kind; the local
  binding refuses it (`CFG-UNSUPPORTED-KIND`).
- **Approver.** Every PR was approved by the GitHub account `Fune5ti`, Daniel Pires's second
  identity, operated by the agent under his instruction for this local proof. This is not an
  independent human review. The PR author and merger was `Fune5tiAtlas`. The two roles share
  the developer machine, so they are not separately controlled credentials.
- **Interface.** The run called the documented `command(type,data,session)` boundary with fixed
  operator and observer sessions. The ORCE HTTP route, OIDC session and browser were not part
  of this run. `tests/demonstrator/governed-identity.test.cjs` exercises the ORCE handler's
  role, username and CSRF checks with fixture requests and sessions; no browser or live OIDC run.
- The decision was taken at the guard's IF-05 evaluator, as the guard sends it. The guard's
  token path was not exercised.
- After this run, small reconciler and approval tightenings followed (review page size, strict merge-time ordering, any reopen refused, value checked before merge); unit tests only, not re-run live.
- Receipts are ConfigMap entries written by the reconciler under cluster RBAC. They are not
  signed.
- IONOS publication unverified. FACIS merge and target rollout pending.
