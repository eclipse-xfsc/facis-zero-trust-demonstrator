# ORCE image rebuild and rescan

## Target and ownership

The upstream release owner rebuilds and rescans the ORCE lifecycle image.
Collect the release commit, immutable image digest and matching scan report
from that owner. The application installer updates flows and UI assets
separately. Its results cannot establish which image passed the release gate.

## Check the selected source

From the repository root, use Node.js 20.19 or later. The preflight reads the
working tree and checks local tools without building or scanning anything.
An optional checkout path after `--check` selects another source tree for
comparison. Repeat the check on the actual merged revision.

```sh
node scripts/application/image-review.mjs --check
node --test tests/demonstrator/image-review.test.cjs
```

Check the runtime digest in `base` and the complete scanner reference in
`scanner`. The helper reads either the inline invocation in
`.github/workflows/ci.yml` or the digest in `scripts/ci/scan-image.sh` when
the workflow calls that script. It rejects ambiguous or unknown forms.
The archive includes the recipe's literal local COPY sources. Investigate
any entries in `missing` before proceeding.

Read `exceptionExpiry` from the output for the reviewed revision. It reflects
`deployment/docker/orce/scan-exception.json` and includes the stated day in
UTC. A null value means the file is absent. An expired exception blocks the
official gate. A candidate policy cannot establish an approved extension.
Only the release workflow evaluates the full policy.

## Release owner's local reproduction

Use an isolated Linux amd64 runner with Git, a local Docker daemon on the
default context and Buildx. Set `ORCE_REVIEW_BUILDER` to an existing local
builder if a specific one is required. The default is `default`. The
runner needs access to the pinned image and source repositories, package
mirrors, scanner image and vulnerability databases. Check out the reviewed
commit. Set `REVIEWED_COMMIT` to its full 40-character ID. Set
`NEW_PRIVATE_OUTPUT` to a new directory under a private location with
enough space for the image archive and report.

```sh
node scripts/application/image-review.mjs --run "$REVIEWED_COMMIT" "$NEW_PRIVATE_OUTPUT"
```

The command reads committed inputs at that exact revision. Before building
ORCE it tests the selected builder with a small network-disabled scratch
build. The builder must export a Docker tar archive and report both the
configuration and manifest digests. If this fails, use a release builder
that supports this export and retry with a new directory.

The helper builds ORCE for linux/amd64 without using the build cache. It
writes a local Docker archive and runs the scanner version referenced in
the repository CI workflow against that archive. The scanner receives
only a read-only archive mount. There is
no registry push, deployment, release signing or change to the exception.

This focused vulnerability rescan covers HIGH and CRITICAL severities without
path exclusions, VEX statements or an ignore-unfixed flag. The official CI
workflow remains the release gate. It may have a different scope and
outcome. Record both results.
The source input is reproducible. Package upgrades, source mirrors and scanner
database updates can change subsequent build and scan results.

## Interpreting the evidence

The following exit codes apply to `--run`. A successful `--check` means the
source inputs were identified and found. Check `linuxHost`, `git` and
`buildx` separately. The offline check always reports
`dockerExportVerified: false`.

| Exit | Meaning | Next action |
|---|---|---|
| 0 | Scan completed for the matching image and platform with no HIGH or CRITICAL vulnerability entries | Review the summary and compare the official CI result. |
| 1 | At least one HIGH or CRITICAL entry was reported | Route the result to the image owner for disposition. |
| 2 | Incomplete run, mismatched build identity, missing OS package result or other execution error | Investigate the failed step and rerun into a new directory. No pass can be inferred. |

Keep `export-probe.json`, `export-probe.tar`, `inputs.json`, `build.json`,
`image.tar` and `scan.json` in the restricted runner output. Review
`summary.json` before sharing it with the
release owner. It binds the commit and source archive to the build manifest
digest, image configuration ID, scanner image ID, platform, time and counts.
An image configuration ID differs from a registry manifest digest. Confirm
the actual release digest after publication through the official workflow.

Collect the release CI run link, disposition and reviewer separately. An
offline preflight or a test of the report parser supplies no build or scan
result. No rollout forms part of this procedure.

## Repository references

- Lifecycle image recipe in `deployment/docker/orce/Dockerfile`
- Lifecycle installation mapping in `deployment/orce-minimal/README.md`
- Application installation guide in `ui/demonstrator/INSTALL.md`
