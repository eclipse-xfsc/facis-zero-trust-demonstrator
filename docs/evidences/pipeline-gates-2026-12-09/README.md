# The pipeline's refusals, made to happen

Run of 2026-12-09 on a workstation (Docker 28.5.1, linux/arm64; the images built for linux/amd64),
from 20:54:31 to 20:55:14 UTC: `scripts/verify-pipeline-gates/verify.sh` from commit `cc199067`,
with no uncommitted change ([`run.txt`](run.txt)). 20 cases, all passed
([`verdict.txt`](verdict.txt)). The CI job `Pipeline gates` runs the same script on every pull
request ([CI/CD](../../ci-cd.md#pipeline-gates)).

The two gates are the scripts the pipelines run, called as they are called there:
`scripts/ci/scan-image.sh` in the `Image build and scan` job of `ci.yml`, and
`scripts/supplychain/verify-image.sh` in the step "Verify the release and the ORCE image" of
`deploy-ionos.yml`, before `Deploy`. Tools: Trivy 0.74.0 (the image the gate names, digest in
[`run.txt`](run.txt), [`trivy-version.txt`](trivy-version.txt)), cosign v2.6.2 (the pinned
version), `registry:2.8.3` by digest on the loopback. The scan's vulnerability database was taken
from `ghcr.io/aquasecurity/trivy-db:2` (`TRIVY_DB_REPOSITORY`), Trivy's second official repository,
because its default one was too slow from the workstation that evening; the database is the one of
2026-12-09 19:19 UTC.

## What it shows

| Group | Cases | Shown |
|---|---|---|
| Wiring | `wiring-scan`, `wiring-deploy` | `ci.yml`'s images job calls the scan gate on every built image, and `deploy-ionos.yml` calls the signature check in its verify step, before the `Deploy` step; neither holds anything that lets a failure through (`continue-on-error`, a shell or defaults of its own, `set +e`, `set +o`, `\|\| true`, a trap), and the images job has no condition. |
| A HIGH finding | `scan-no-exception`, `scan-outside-exception` | The fixture (`scripts/verify-pipeline-gates/fixture`: lodash 4.17.4 under `/opt/vulnerable`) is refused, with and without a valid exception for another path: Trivy exits 1, `Total: 5 (HIGH: 4, CRITICAL: 1)`, the HIGH `CVE-2021-23337` listed ([`scan-no-exception.txt`](scan-no-exception.txt), [`scan-outside-exception.txt`](scan-outside-exception.txt)). |
| A valid exception | `scan-inside-exception`, `scan-expires-today` | With an exception for `/opt/vulnerable`, valid for years or on its last day (today), the image is scanned and accepted; the exception is printed into the run summary ([`scan-inside-exception.summary.md`](scan-inside-exception.summary.md)). These are the controls: the refusals are the gate's, not a scan that fails anyway. |
| An expired or malformed exception | `scan-expired`, `scan-no-expiry`, `scan-malformed-expiry`, `scan-impossible-expiry`, `scan-no-reason` | The same exception expired yesterday, without `expires`, with `31-12-2099`, with `2099-02-30`, or without a reason: refused before the scan, with the reason as an error annotation, Trivy never run. |
| An exception that widens | `scan-entry-injection`, `scan-entry-whole-image`, `scan-entry-comma`, `scan-entry-top-level` | An excluded path carrying `--exit-code 0` on new lines, the wildcard `**`, a path with a comma (which Trivy splits in two), or an excluded file `/opt`: refused before the scan. |
| An unsigned image | `sig-unsigned` | The fixture pushed by digest, unsigned, checked with the committed interim key: refused, cosign having found no signature ([`sig-unsigned.txt`](sig-unsigned.txt)). |
| Another key | `sig-other-key`, `sig-signed` | The same digest in another repository, signed with a key made for the run ([`run-key.pub`](run-key.pub)): refused with the interim key (no matching signature), accepted with the run's key (the control). |
| References and keys | `sig-by-tag`, `sig-missing-key` | A reference by tag, or a key file that does not exist: refused, and a stand-in for cosign that marks any call shows cosign was never called. |

A refusal counts only when the gate exits non-zero with its own reason in the output (and, for the
scan, a HIGH finding listed), an acceptance only when Trivy or cosign really ran, and a run that
does not reach all 20 verdicts fails. Before this record, the proof was run against copies of the
change with one regression each: the scan limited to CRITICAL, the path check removed, commas or
top-level paths allowed, the deploy step back to an inline cosign call, the digest check removed,
cosign's verification skipped, `continue-on-error` or `shell: bash {0}` on the images step, a trap
in the verify step, and the `Deploy` step renamed. Each made the cases it concerns fail.

Each case's output is `<case>.txt`, its exception `<case>.exception.json`, and the summary a valid
exception writes `<case>.summary.md`. `trivy-db.txt` is empty: the database download is quiet when
it succeeds. The registry's address (`127.0.0.1:<port>`) was the run's own.

## What it does not show

- The signature refusals are those of the deploy pipeline's check. The release's own signing and
  verification, and admission's, are proven where they are described
  ([Image signing](../../ci-cd.md#image-signing), [Admission reconciler](../../ci-cd.md#admission-reconciler)).
- How long an exception may run: an expiry is required and enforced, but no upper limit is set,
  so the length of the time box is left to the review of the file. The same holds for what a path
  at least two levels deep hides.
- `Pipeline gates` as a required check: the job fails a pull request that weakens a gate, and
  `Release charts` waits for it, but branch protection does not list it
  ([Branch protection](../../ci-cd.md#branch-protection)).
- The scanner by digest: the gate names Trivy by tag (`aquasec/trivy:0.74.0`); the digest it ran
  is recorded here, not pinned.

In `sig-by-tag.txt` and in the `sig-by-tag` line of `verdict.txt` the loopback address of the run's registry is
written `localhost`: the address check of CI reads the `::` that ends the `::error::` prefix, together with the
address after it, as one IPv6 address. The port and the reason for the refusal are unchanged, and so is
everything else in the record.
