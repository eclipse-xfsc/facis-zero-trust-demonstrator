# ZT-48, least privilege: run again on 17 December

Run of 2026-12-17, 13:19:33 to 13:23:19 UTC, on a macOS arm64 workstation, at the integration candidate
`714b48ca56ff7aadd723f8ecb8ff44ba6b405c32` with a clean tree before and after. The row passed: its three
steps, none skipped ([report](cucumber-report.json), [decision](decision.txt)).

| Part | Where | Result |
|---|---|---|
| Privileged operations, `scripts/verify-access-runner/verify.sh` | a throwaway kind cluster (Kubernetes 1.35.8) with Keycloak 26.7.4 and the realm the chart imports | the 7 parts passed ([output](access-runner.log)) |
| The row, `go test ./internal/bdd -godog.tags='@ZT-48'` | this machine, with PostgreSQL 16.10 and OpenBao 2.7.0 in containers and the real connector | passed, given the output above |

## Privileged access: who, for how long, approved by whom

An administrator holds no credential for these operations. They ask the
[privileged-operations runner](../../privileged-access.md), which acts only on an approval signed by
someone else. What the run showed:

| Question | Observed |
|---|---|
| Does each role do its own operations? | `cluster-operator` restarted a deployment, changing only its annotation, and read a pod's log; `user-admin` listed, disabled and enabled a plain user |
| Is the approval explicit? | no caller token, another caller's approval, one the caller signed, a tampered one: refused, and nothing changed |
| Is it limited to what was approved? | an operation outside the approval, a namespace outside the plane, a parameter too many, a privileged user as the target: refused, and nothing changed |
| Does it end? | an approval of a few seconds worked, then stopped at its end with the caller's token still valid; none may last over eight hours (`TestGrantTimesAreBounded`) |
| Can it be taken back? | a revoked approval is refused, and so is every call while the revocation list cannot be read |
| Does the runner itself hold more? | its ServiceAccount is allowed its operations and refused the other namespaces, verbs and resources the test names |

## Participants: each role its own data

From [participants.txt](participants.txt): the reader got the full report and the viewer the summary
only; a token of no permitted role was refused (`APP-RESOURCE-SCOPE-INSUFFICIENT`). At the guard, the
allowed request was forwarded; one beyond the token's scope got `403 POL-RULE-DENY` and did not reach
the Resource.

## Limits

The same as the [run of 7 December](../bdd-quality-rows-2026-12-07/README.md#limits), accepted in review
that day:

- nothing ran on a zone, and the runner's pod did not run: its binary ran outside the cluster with the
  chart's ServiceAccount and configuration;
- the runner does not bound what its page lists as
  [not covered](../../privileged-access.md#what-it-does-not-cover): its own credentials and whoever can
  change it, Keycloak's bootstrap administrator, and the administrative kubeconfigs of the clusters;
- the operators' half is decided from the names of the parts that passed; the statuses are asserted by
  the test itself.

```bash
scripts/verify-access-runner/verify.sh > <log>
BDD_ACCESS_RUNNER_LOG=<log> TOKEN_STORE_TEST_DATABASE_URL=… TRANSIT_TEST_ADDR=… TRANSIT_TEST_TOKEN=… \
  BDD_TARGET=local-services BDD_RUN_ID=<run> BDD_MODE=cluster GODOG_CUCUMBER_OUT=<report> \
  go test -count=1 -timeout 30m -v ./internal/bdd -godog.tags='@ZT-48'
```
