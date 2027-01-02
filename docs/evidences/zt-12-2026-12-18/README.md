# ZT-12: zone A loads its admission policy from the client's registry

On 2026-12-18, between 05:15 and 05:34 UTC, the admission policy package was published again from a
protected branch to a new versioned reference in the client's registry. Zone A's Argo CD was then switched
from reading the policy from Git to reading this signed package by its digest, after the zone's policy puller
had verified the package. Gatekeeper enforces what the package holds. An invalid package and a missing
package were then presented to the puller. It refused both, and the zone kept the package it had verified.

Decision of the project lead (18 December 2026): the zone's admission policy comes from a verified OCI
package in the client's registry, published from the reviewed upstream path. Git is kept as the rollback.

`<registry>` below is `node-654e3bca7fbeeed18f81d7c7.ps-xaas.io`.

## The chain

| Step | Value | Evidence |
|---|---|---|
| Reviewed source | upstream `eclipse-xfsc/facis-zero-trust-demonstrator` `main` at `40965cd1f220690c757e242d0f3368e62268ae7a`, merged 2026-12-17 22:12 UTC (pull request #73); `deployment/admission` there is identical to the catalogue that was published | [source-access.json](source-access.json), [package.txt](package.txt) |
| Build and publication | `policy-publish.yml`, run 50230799748, `workflow_dispatch` on the fork's `main` (`fdb42420`), in the `release` environment. Steps: the gator suite, the key check, the package, push, sign and verify | [run.json](run.json) |
| Package | `<registry>/zt/policy-18dec/admission@sha256:3bf52f967b0878c79f3205add70ca48757a9213bf9584974a2a958d615644f3c`, tags `0.0.1-fdb424203b02` and `main` (of that repository). Layer `sha256:5eb3e0fa…3bcab`, signed with the interim key | [manifest.json](manifest.json) |
| Same bytes as upstream | the package rebuilt in CI (job "ZT-12 package against the upstream commit" of [zt-harbor-evidence.yml](../zt-71-2026-12-18/zt-harbor-evidence.yml), run 50238392100) from the upstream commit's `deployment/admission` with the upstream commit's `policy-package.sh` gives the published layer byte for byte. The signature verifies against the upstream commit's interim public key. A control key is refused | [package.txt](package.txt), [verify.json](verify.json), [control.txt](control.txt) |
| Zone puller | CronJob `argocd/ztd-policy-puller` (chart `deployment/helm/policy-puller` of the upstream commit, signed puller image, interim public key, egress to the registry host only, every 5 minutes). First run 05:32:02 UTC: `applied …@sha256:3bf52f96… (created 2026-12-15T13:27:04-01:00) to argocd/ztd-admission` | [zone-a-puller.json](zone-a-puller.json), [zone-a-puller-events.json](zone-a-puller-events.json) |
| Argo CD | parent `ztd-admission` rendered from the upstream commit's `deployment/helm/admission-gitops`. Its children `admission-templates`, `admission-constraints` and `admission-exemptions` have source `oci://<registry>/zt/policy-18dec/admission` at revision `sha256:3bf52f96…` and are Synced and Healthy | [zone-a-applications.json](zone-a-applications.json) |
| Gatekeeper | the four ConstraintTemplates and four constraints are tracked by those children. The live `k8sztdallowedrepositories` Rego and the `ztd-allowed-repositories` parameters carry `allowedDigests`, which the package has and the Git branch the zone read before does not. All constraints are `deny` and enforced by every Gatekeeper pod, in namespaces labelled `facis.ztd/admission-proof=true` | [zone-a-policy-objects.json](zone-a-policy-objects.json) |

## Admission in zone A

The checks ran in `ztd-adm-001`, a test namespace labelled `facis.ztd/admission-proof=true`. They used
server-side dry runs, so admission ran and nothing was stored ([admission-tests.txt](admission-tests.txt)):

| Request | Result |
|---|---|
| `ztd-zt12-compliant`, the signed guard image by digest | admitted |
| `zt12-bad-name`, the same image | denied `[ztd-naming] ADM-NAME-INVALID` |
| image from another registry | denied `[ztd-allowed-repositories] ADM-REGISTRY-DENIED` |
| image by tag | denied `[ztd-image-digest] ADM-NOT-DIGEST` |

## An invalid or unavailable package is not taken

The zone's own puller, given other references for one run each, produced these results
([refusals.txt](refusals.txt), [zone-a-puller-events.json](zone-a-puller-events.json)):

| Presented | Puller | Zone afterwards |
|---|---|---|
| a package signed by a key the zone does not trust (`<registry>/zt/policy/admission:0.0.0-rehearsal-20261031-2003`) | `REFUSED … ADM-UNSIGNED`, Event `PolicyPackageRefused` | digest still `sha256:3bf52f96…`, children Synced on it |
| a tag with nothing published at it | `REFUSED … no-package`, Event `PolicyPackageRefused` | unchanged |

After both refusals, the violating request was still denied `[ztd-naming] ADM-NAME-INVALID` and the compliant
one was still admitted. The next regular run reported `current … already followed` and cleared the refusal.

## Who can change the source

Read on 2026-12-18 ([source-access.json](source-access.json)):

- Upstream `main` is protected. Changes go through a pull request with one approval, stale approvals are
  dismissed, the required checks must pass, force pushes and deletion are blocked.
- The fork's `main`, from which the package was built, has an active rule: a pull request with one
  approval, no force push, no deletion. No actor may bypass it. Four accounts can write to the fork, all of
  them project team members: one admin and three with write access.
- The four accounts are the project's own team: the project lead (admin) and three developers. Each has
  pull requests merged into upstream `main` by the upstream maintainers ([writers.txt](writers.txt)). The
  15 December record also counts four writers (one admin, three with write) but does not name them; the
  names here are read on 18 December ([source-access.json](source-access.json)).
- Project lead authorisation, 18 December 2026: the project lead confirms that the four accounts that
  can write to the fork (`Fune5tiAtlas`, `lfortes-dev`, `rgomes-ui`, `blopes-atals`) were the project's
  authorised policy committers when the package was published. FACIS confirmed the three developers as
  members of the development team and onboarded XFSC contributors on 16 December.
- The signing key is a secret of the `release` environment. That environment admits `main`, `candidate/*`,
  `fixtures/*` and the `v*` tags. The workflow itself refuses every ref other than `main`.

The fork's `main` (`fdb42420`) arrived on 15 December by a direct push, before the rule existed. What was
packaged is upstream's reviewed catalogue: the CI rebuild from the upstream commit shows the same bytes.

## Not shown here, and limits

- The run was on the fork. FACIS's own repository has no run of this workflow against the client's
  registry that succeeded.
- The signature is by the interim key, with no transparency log, not by the client's key.
- The previously published reference `<registry>/zt/policy/admission:main` (`sha256:a140097f…`) was
  left unchanged. The `policy-publish.yml` workflow was enabled for this one run and then disabled again.
  The repository variable `POLICY_REGISTRY` was pointed at `<registry>/zt/policy-18dec` for this run and
  then restored.
- Zone B was not changed. It still reads its admission policy from Git.

## Rollback (zone A, back to Git)

```
kubectl -n argocd patch application ztd-admission --type merge -p '{"spec":{"source":{"repoURL":"https://github.com/rgomes-ui/facis-zero-trust-demonstrator.git","targetRevision":"feat/admission-gitops","helm":{"valuesObject":{"package":null}}}}}'
helm uninstall policy-puller -n argocd
kubectl -n argocd patch appproject ztd-bootstrap --type json -p '[{"op":"remove","path":"/spec/sourceRepos/1"}]'
```

The children then read the Git branch they read before 05:31 UTC; at the switch it was at `1c9eea7cd24f10b1504ffc7f27646050f5217cac`. The rollback was not exercised.
