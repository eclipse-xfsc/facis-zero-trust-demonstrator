# ZT-48, least privilege: cluster administration and Keycloak bootstrap behind approved, expiring grants

| | |
|---|---|
| Branch | `claude/zt48-2026-12-17` (fork), base `merge/candidate-9dec` at `f2b2be42` |
| Tested SHA | `eeafa59772836ce88cba7870b0a9916a9feea68e`, clean tree |
| Proof run | 2026-12-17 16:39:52 to 16:47:09 UTC (17:39 to 17:47 CET), exit 0 |
| Row run | 2026-12-17 16:47:54 UTC, run id `zt48-20261217T164754Z`, `-run TestFeatures`, exit 0 |
| Environment | macOS arm64 workstation; one kind cluster `claude-zt48` (kindest/node v1.35.8, kind v0.33.0), deleted by the script; Keycloak 26.7.4 and keycloak-config-cli 6.5.1-26 containers (digests in `deployment/helm/facis-ztd-keycloak/values.yaml`); PostgreSQL 16.10 and OpenBao 2.7.0 containers for the row run |
| Images built | none: the runner binary is built from the tested SHA and run out of the cluster as the chart's ServiceAccount, as in the previous ZT-48 proofs |

## What changed

- `services/accessrunner`: a new role `cluster-admin` with operation `cluster-admin-credential`. Under an
  approved grant, the runner creates a ServiceAccount `ztd-admin-<hash of grant id>` in its own namespace
  and a ClusterRoleBinding of it to `cluster-admin`, and returns a TokenRequest token for it. Every 5 s
  a sweep deletes both objects for every grant that has ended, been revoked or cannot be read, which
  makes the API server reject the token. An existing object of the grant's name that the runner did not
  make for this grant refuses the issue.
- `deployment/helm/access`: the RBAC the runner needs for that, and no more.
- `scripts/access/close-bootstrap.sh`: the closing of the bootstrap. It removes the Keycloak bootstrap
  administrator's credentials and disables the account, which is also the realm import's credential.
  It then deletes the ClusterRoleBinding `kubeadm:cluster-admins`, which the kind/kubeadm admin
  kubeconfig depends on.
- `docs/privileged-access.md`: the procedure, recovery and break-glass, and the limits.
- `internal/bdd`: the row's decider now requires the four new parts as well.

## Commands

```bash
CLUSTER=claude-zt48 OUT=<private dir> scripts/verify-access-runner/verify.sh   # exit 0
BDD_ACCESS_RUNNER_LOG=docs/evidences/zt-48-2026-12-17/access-runner.log TOKEN_STORE_TEST_DATABASE_URL=… \
  TRANSIT_TEST_ADDR=… TRANSIT_TEST_TOKEN=… BDD_TARGET=local-services BDD_MODE=cluster BDD_RUN_ID=<run> \
  GODOG_CUCUMBER_OUT=<report> go test -count=1 -v -run TestFeatures ./internal/bdd -godog.tags='@ZT-48'
go test ./services/accessrunner ./internal/bdd -run 'Sweep|IssueAdmin|ClusterAdmin|RunnerLogDecider'
```

Local workaround: this workstation's kind nodes had no route to Docker Hub. The pinned whoami image
(same digest) was therefore imported into the node from the host before the deployments were created.
The script itself was not changed for this.

## Observed

| Question | Expected | Observed ([access-runner.log](access-runner.log), [after-close.txt](after-close.txt)) |
|---|---|---|
| Standing cluster-admin after bootstrap? | none for people or automation | the kind admin kubeconfig gets `Forbidden`; the only `cluster-admin` binding left is `cluster-admin=Group:system:masters` (node break-glass) |
| Standing Keycloak admin after bootstrap? | none | bootstrap admin token request `400 invalid_grant`, also after a Keycloak restart with the same environment (no new temporary admin); `realm-management` held only by the runner's service account |
| Import credential after bootstrap? | refused | the realm import exits non-zero, `HTTP 400 Bad Request` at login |
| Cluster-admin without approval | refused, nothing created | no grant `grant_signature_invalid`; self-approved `grant_self_approved`; another caller's `grant_subject_mismatch`; cluster-operator or user-admin grant `grant_operation_not_granted`; no admin ServiceAccount or binding created |
| During the grant | full admin | `can-i * *` yes; a namespace created |
| After the end / after revocation | old credential rejected, grant refused | sweep 1.6 s after the end and within 2 s of revocation; old token `Forbidden`, then `Unauthorized`, while the API server answered a control request; grant `grant_expired` / `grant_revoked`; objects gone |
| User administration after closing | with grant only | grant 200; no grant `grant_signature_invalid` |
| Runner operations, participants and viewer | as before | the 7 earlier parts passed; the row's participant half passed ([decision.txt](decision.txt), [report](cucumber-report.json)) |

Files: [privilege-inventory.tsv](privilege-inventory.tsv),
[redacted-grant-decisions.jsonl](redacted-grant-decisions.jsonl) (runner audit lines: operation,
outcome, reason, caller and approver subjects, grant id; no token or grant),
[expiry-and-revocation.tsv](expiry-and-revocation.tsv),
[import-and-recovery.txt](import-and-recovery.txt). The test refuses a run whose runner log contains a
caller token, a grant or an issued credential.

## Limits

- Local only: kind and a Keycloak container, with the runner binary out of the cluster. Nothing ran on a
  zone, and the zones are not closed. FACIS merge and target rollout are pending.
- Managed clusters (OSC/IONOS): the provider issues the administrator kubeconfig and keeps it as its own
  break-glass. The closing does not cover it. On kind, the node's `super-admin.conf` (`system:masters`)
  stays as the infrastructure root of trust.
- The runner is itself a root of trust: its ServiceAccount can bind `cluster-admin` without a grant.
- A grant bounds the credential, not its effects. `cluster-admin` is node-equivalent, so within the
  grant its holder can create other entitlements (bindings, tokens, node files). Those stay after the
  end. They are recorded only where the API server's audit log is enabled, and this kind proof does
  not enable it.
- The end relies on the runner's sweep, which runs every 5 s. Its duration depends on the API server
  and the number of grants. In this run the rights went within 5 s, and the token was rejected about
  10 s later (the API server's token cache). Kubernetes tokens last at least 10 minutes, so with
  the runner stopped a token outlives a shorter or revoked grant until it expires.
- The Keycloak recovery administrator used for a re-import lasts until the closing is run again; the
  procedure requires it but nothing enforces it.
- Keycloak recovery (`kc.sh bootstrap-admin`) and Kubernetes break-glass recovery were not exercised in
  this run. They were on [1 January 2027](../access-recovery-kind-2027-01-01/README.md).
