# The admission policy package published to the client's registry, read back and verified

On 2026-12-15 at 14:28 UTC the [policy package](../../ci-cd.md#policy-package) was built, pushed to the
client's registry and signed by `policy-publish.yml`, its first run against that registry to succeed.
The run was on the `main` of the project lead's fork, not on the upstream repository. This record reads
the package back without credentials, compares it with the commit, and verifies its signature, with a
control.

It is partial proof for ZT-12, whose row stays `pending`: see [Not shown here](#not-shown-here).

## What was published

| What | Value |
|---|---|
| Package | `<registry>/zt/policy/admission@sha256:a140097fcb80a1a1169d69f4d7a82972cc7f29aecd4e3e74d2b835db622b1dd3` ([manifest.json](manifest.json), the bytes the digest names) |
| Tags | `main`, the one a zone's puller follows, and `0.0.0-fdb424203b02`; both at that digest at 16:01:18 UTC |
| Commit | `fdb424203b027a2a883b2225326a1554cefb7b7d`, a merge of upstream `main` (`ce1af3c8`) into the fork's `main`. It differs from upstream in one file, `.github/workflows/deploy-ionos.yml`; the catalogue and the publish scripts are upstream's |
| Run | 49563181598, started by the push of that commit, attempt 1: the catalogue's `gator` suite, the key check, the package, the push, the signature and its verification all passed ([run.json](run.json)) |

`<registry>` stands for the registry's host, which is the first part of the repository variable
`POLICY_REGISTRY`.

The same registry repository still holds the tag of a rehearsal of 31 October 2026,
`0.0.0-rehearsal-20261031-2003`. The interim key does not verify its signature, and `main` does not
point at it.

## What was verified afterwards

| Check | Result |
|---|---|
| The package built again from the commit is the published one | the same bytes, sha256 `5eb3e0fa…3bcab` ([package.txt](package.txt)) |
| The signature verifies against the committed interim key | exit status 0 ([verify.txt](verify.txt)) |
| Control: the same verification with another key, made for this | refused, `no matching signatures`, exit status 12 ([control.txt](control.txt)) |

Reproduce on Ubuntu 24.04 for linux/amd64, from a checkout of the commit, with the pinned cosign and ORAS
(`scripts/tools/install.sh .tools/bin cosign oras`) and the registry's host in `REGISTRY`:

```
(
  set -euo pipefail
  package="$REGISTRY/zt/policy/admission@sha256:a140097fcb80a1a1169d69f4d7a82972cc7f29aecd4e3e74d2b835db622b1dd3"
  work="$(mktemp -d)"
  scripts/supplychain/policy-package.sh deployment/admission "$work/built.tar.gz"
  .tools/bin/oras pull --output "$work/published" "$package"
  cmp "$work/built.tar.gz" "$work/published/admission.tar.gz"
  .tools/bin/cosign verify --key docs/contracts/keys/interim-cosign.pub --insecure-ignore-tlog=true "$package"
  echo "reproduced: the same bytes, and the signature verifies"
)
```

The block stops at the first command that fails. Only its last line, `reproduced: …`, says that the
comparison and the signature both passed.

## Who could change the source

| When | State of the fork's `main` |
|---|---|
| At the publication, 14:28 UTC | No branch rule. Four accounts could write to the repository, one as admin and three with write; the commit arrived by a direct push |
| From 15:32:32 UTC | A rule on `main`, active: a pull request with one approval, no force push, no deletion ([rule.json](rule.json)) |

**The package is older than the rule**, by about one hour: the rule did not protect this publication.
Both were read after the publication: the accounts and the missing rule at 15:23 UTC, the accounts again
at 16:03 UTC, with the same result.

The workflow was disabled in the fork at 15:26:43 UTC, by decision of the project lead, so that the
tag `main` does not move before the freeze of 18 December 2026, 14:00 CET.

## The environment that holds the signing key

The signing key is a secret of the fork's `release` environment, so the refs that environment admits, and
whether it asks for an approval, decide which runs reach the key. Its settings changed twice after the
publication, on the same day:

| When (UTC) | Refs admitted | Approval |
|---|---|---|
| At the publication, 14:28 | `main`, `candidate/*`, `fixtures/*`, `feat/m2-bdd-pack`, `v*` tags | none |
| From about 16:30, the project lead's time; read at 16:44:22 | `main` only | one required reviewer |
| The final state: approval removed at 16:50:57, whole list read at 16:58:51 | `main`, `candidate/*`, `fixtures/*`, `v*` tags | none |

The final state is the list that
[Release tags and the release environment](../../ci-cd.md#release-tags-and-the-release-environment)
requires, with `fixtures/*` only while the admission fixtures are published.

The environment's settings carry no time of their change, so two runs of the candidate, which use the same
environment, give what is known of it ([environment.json](environment.json)). A job of `sbom.yml` waited
for the approval from 16:49:04 until GitHub cancelled it at 16:50:57, with the note "Required reviewers
protection rule deleted". The job of `release.yml`, on the same branch, was running at 16:52:32 with no
approval: by then `candidate/*` was admitted, and that run says nothing of the other refs. The whole list,
with `fixtures/*` and the `v*` tags, is confirmed by the reading at 16:58:51. The first row was read after
the publication, at 16:03.

## Not shown here

- A publication from the upstream repository's `main`. Its last run before this one, on 2026-12-14,
  failed and published nothing.
- An approval of the publication. The environment asked for none at the publication, and asks for none
  in its final state. That only `main` publishes is held by the workflow's own first job, not by the
  environment.
- Gatekeeper using the package on a zone, and a zone refusing an unavailable or invalid package.
- The client's key. The signature is by the interim key, with no transparency log.
- Who may bypass the rule: the list is visible to the repository's admin only.

## Files

| File | What |
|---|---|
| `inputs.txt` | the commit, the package, the times, the host, the tool and the key |
| `manifest.json` | the package's manifest, as read from the registry |
| `run.json` | the publication run: its jobs, steps and times |
| `package.txt` | the package built again, compared with the published layer |
| `verify.txt`, `control.txt` | the signature's verification, and the same with another key |
| `rule.json` | the rule on the fork's `main`, as read at 15:56:49 UTC |
| `environment.json` | the `release` environment as read at 16:58:51 UTC, its final state, and the two runs that place the change |
