# The delivery pipeline's own controls, read on 16 December 2026

Read on 2026-12-16 between 20:26 and 20:35 UTC, for ZT-56. The workflows are those of this repository at
`f473707a`; the settings, the merges and the runs were read through GitHub's public API, without
changing anything. "Upstream" is the client's repository, "the release repository" the project lead's
fork, where the release candidates have been built and signed so far.

The row stays `pending`: see [What is missing](#what-is-missing).

## What was read

| Clause of ZT-56 | Reading | Evidence |
|---|---|---|
| Every third-party action is pinned to a commit | 178 of the 179 external references in the 24 workflows name a full commit SHA. The other one is the organisation's own shared workflow, kept on `@main` ([the reason](../../ci-cd.md#action-pinning)) | [workflows.tsv](workflows.tsv) |
| A run holds only the permissions it needs | All 24 workflows declare their permissions, none of them with a write scope at the top, and none uses `write-all`. Nine jobs, in eight workflows, hold a named write scope | [workflows.tsv](workflows.tsv) |
| No secret in a log | The run that built `v0.1.0-rc.5` scanned the logs of its two jobs that hold the signing key, 550 020 bytes, for private keys, passwords and tokens in five shapes: no hit. The baseline's canary, a secret printed on purpose, was masked | [log-audit.txt](log-audit.txt) |
| Artefacts are signed before use | `v0.1.0-rc.5` as published: the manifest, the repository SBOM and 28 images verify against the interim key, and a set with one byte added is refused | [record of 11 December](../release-verified-2026-12-11/README.md) |
| Every run is logged | GitHub records every run and lists them publicly: 5256 upstream and 324 in the release repository at this reading | the Actions page of each repository |
| `main` takes nothing without a review | Upstream only; the release repository's rule is weaker ([below](#the-rule-on-main-in-the-release-repository)). The upstream rule has been active since 2026-11-30 14:43 UTC. `main` has received 21 commits since then: each is the merge of a pull request that someone other than its author had approved at the commit that was merged, and no author merged their own | [settings-upstream.json](settings-upstream.json), [merges.tsv](merges.tsv) |
| A merge without the review is refused | All 19 open pull requests lack the review, and GitHub reports every one as `BLOCKED` | [open-pull-requests.tsv](open-pull-requests.tsv) |

The log audit looks for known shapes. It says that none of them is in those logs, not that no secret
of any other form could be.

At `f473707a` two workflows that sign, `policy-publish.yml` and `tsa-policy.yml`, did not run that audit.
They do since `c50aad82`, and neither has been run since
([what the rehearsal found](../client-key-rehearsal-2026-12-16/README.md#what-it-found)).
The log of the one run that has published the policy package, on 15 December, was searched by hand with
the audit's own patterns: 25 706 bytes, no hit.

The audit did not look for every password a signing job holds: the ones named `REGISTRY_PASSWORD`,
`POLICY_REGISTRY_PASSWORD`, `CHART_REGISTRY_PASSWORD` and `IMAGEVERIFY_PASSWORD` were missing. It does since
`d0897e3e`. The three logs were searched again with the wider patterns: no hit, and a made-up password in
clear is found ([log-audit-wider.txt](log-audit-wider.txt)).

## The tags and the two environments

| Control | Upstream | Release repository |
|---|---|---|
| Environment `release`: the refs it admits | `main`, `candidate/*`, `fixtures/*` and tags `v*`, as [required](../../ci-cd.md#release-tags-and-the-release-environment) | the same |
| Rule on the tags `v*` | **none** | **none** |
| Rule on the branches `candidate/*` and `fixtures/*`, or a reviewer on `release` | **none** | **none** |
| The registries' robot accounts, on the environments whose jobs use them | not readable without an administrator | **all six secrets are on the repository** |
| Variables that say where a secret is sent, on the environment `release` | not readable without an administrator | **`POLICY_REGISTRY` is on the repository** |
| Environment `admission-evidence` | **does not exist** | **does not exist** |

Without a rule on the tags, every account that can write to the repository can create a tag `v*`. The
environment `release` admits such a tag, so the run it starts reaches the job that holds the signing
key. The same holds for a branch `candidate/*` or `fixtures/*`: the environment admits both, no rule
says who may push them, and the environment has no reviewer. A run uses the workflow files of its own
branch, so whoever pushes one also decides what the job does with the key. Reaching that job should be
left to the release maintainers, and today it is not. Upstream, the last run
that needed the key, `policy-publish.yml` on 14 December (run 49257427897), stopped with `COSIGN_INTERIM_KEY
is not set in the release environment`. That is as far as this reading goes: what the environment holds now
was not readable, and the list below is of the release repository and says nothing about upstream. The
rules have to be there before the client's key is.

In the release repository the signing key is in the environment `release`, but the users and passwords of
the registries' robot accounts (`HARBOR_PUSH_*`, `HARBOR_READ_*`, `POLICY_REGISTRY_*`) are secrets of the
repository. A workflow on any branch can read those, without passing the environment, so every account
that can write can use them. The variable `POLICY_REGISTRY`, which says where the robot's password is sent,
is on the repository too, and the same accounts can change it. Both belong in the environment, together:
moving the variable alone leaves the password readable.

| List, read on 2026-12-16 at 23:13 UTC | What it holds |
|---|---|
| [secrets-and-variables-release-repository.tsv](secrets-and-variables-release-repository.tsv) | every secret and variable of the repository and of its two environments: level, name and date of the last change. GitHub shows nobody the values of the secrets, and those of the variables were left out |
| [access-release-repository.tsv](access-release-repository.tsv) | the four accounts that can write, by role: one administrator and three with write access |

Both were read through GitHub's API by the author of this record, with one of the three accounts that have
write access and are not administrators. That account cannot see deploy keys or pending invitations, and
upstream it can read none of this.

Since `14f70bb5` each signing workflow refuses to sign while a variable that it reads for this is set on the
repository ([required settings](../../ci-cd.md#release-tags-and-the-release-environment)). Only
`policy-publish.yml` reads `POLICY_REGISTRY`, so only that one would stop today. No run has used the check
yet, and it does not protect the secrets: they have to move.

`admission-evidence.yml` names an environment that does not exist. Until an administrator creates it
with its reviewers, the job has no kubeconfig and stops with a notice. GitHub creates a missing
environment, without any protection, the first time a job names it, so it has to be created before the
workflow is first started.

## The rule on `main` in the release repository

Active since 2026-12-15 15:32 UTC. It asks for a pull request with one approval, as upstream, but it
requires no check and keeps an approval when new commits arrive
([settings-release-repository.json](settings-release-repository.json)). The admission policy package was
published from that branch an hour earlier, at 14:28 UTC, when no rule protected it yet. The workflow
that publishes it has been disabled by hand there since 15:26 UTC that day, so nothing has been published
since. The rule upstream is the one that counts for the delivery.

## Exceptions

| Exception | Why, and what bounds it |
|---|---|
| `eclipse-xfsc/dev-ops` on `@main` | The requirements ask for the shared workflow to be referenced. It is inside the client's organisation, and it is the only reference that is not pinned |
| Administrators can bypass the environments | GitHub's setting, on in both repositories (`can_admins_bypass`). Turning it off is for an administrator |
| `fixtures/*` in the environment `release` | Needed while the admission fixtures are published; to be removed afterwards |

## What is missing

1. **The rules on the tags and on the branches that reach the key, and the environment
   `admission-evidence`**, in the repository the release is published from. Only an administrator can
   create them, and only an administrator can move the robot accounts' secrets and `POLICY_REGISTRY` to
   the environment `release`.
2. **A refusal that only the missing review explains.** None of the 19 pull requests had all six
   required checks green (counted at 21:58 UTC, the last column of the table), so the checks alone would
   also have blocked them.
3. **An unauthorised start, refused.** The
   [signing environment audit](../../ci-cd.md#signing-environment-audit) has not been run in either
   repository.
4. **Four settings that this reading could not see**, because only an administrator can: who may bypass
   the rules, the default permission of the workflow token, whether Actions is limited to pinned
   actions, and whose pull requests need approval before their workflows run. The last one matters most
   once a self-hosted runner is registered: the repository is public
   ([Signing runner](../../ci-cd.md#signing-runner)).

## Reproduce

With `gh` signed in, jq and `<repository>` the repository to read:

```
bash scripts/check-workflow-hygiene.sh
gh api repos/<repository>/rulesets --jq '.[] | "\(.id) \(.name) \(.target) \(.enforcement)"'
gh api repos/<repository>/environments --jq '.environments[] | "\(.name) \(.can_admins_bypass)"'
gh api repos/<repository>/environments/release/deployment-branch-policies --jq '.branch_policies[] | "\(.type) \(.name)"'
gh api repos/<repository>/environments/admission-evidence
gh pr list -R <repository> --state open --json number,reviewDecision,mergeStateStatus
```

The fifth command answers 404 as long as the environment does not exist.
