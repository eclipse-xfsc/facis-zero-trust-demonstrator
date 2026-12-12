# The token store's failure catalogue, on kind

Run of 2026-12-11, 15:14:00 to 15:19:40 UTC, on a workstation (kind v0.33.0, Helm v4.3.1):
`scripts/verify-token-store-failures/verify.sh` from commit `2da4ae41`, merged onto the integration candidate as `02b6f612`,
with no uncommitted change (`"tree": "clean"` in [`environment.json`](environment.json), which also
holds the images' digests). `2da4ae41` changes one line of that script from `31ec265d`, the commit of
the other fail-closed records of the day: the response body is read with a `sed` pattern BSD `sed`
understands. Between the two commits no Go file, no chart and no pin changed; the other changes are
documents and the SPIRE upgrade proof. The start and end times are known from the
workstation's run log, not from this record's files. From `2da4ae41` to `0aac0975`, the commit this record was added on, the services, charts, policies, pins and this proof's script are unchanged. A disposable kind cluster (`kindest/node`
v1.35.8) with the pinned Cilium enforcing NetworkPolicy, the namespace's default deny, PostgreSQL and
OpenBao (dev mode) from the pinned images, the real connector as the peer zone's issuer, no mesh.
67 checks, none failed ([`verdict.txt`](verdict.txt): `verdict: PASS`).

`scripts/verify-token-store-failures/README.md` says how each row is induced, what it expects and
which files it writes. The files are kept here as the run wrote them; the script replaces each
`Authorization` and `DPoP` value by its length (`"<redacted: 753 characters>"`) and scans every record
for this run's OpenBao tokens, client secrets, database password and private key
([`credential-scan.txt`](credential-scan.txt): none found).

```
scripts/verify-token-store-failures/verify.sh --out <dir>
```

## The dependencies away

Each row's status and reason code, expected and observed, is in [`matrix.tsv`](matrix.tsv).

| Row | Away | While away | Back |
|---|---|---|---|
| 4 | PostgreSQL scaled to zero | the pod leaves Ready; substitution and the replay check 503 `TOK-STORE-UNAVAILABLE` ([`postgres-down-substitute.json`](postgres-down-substitute.json), [`postgres-down-replay.json`](postgres-down-replay.json)); `/readyz` 503 with `postgres` and `signing_key` unreachable, `openbao` ok ([`postgres-down-readyz.json`](postgres-down-readyz.json)); `/healthz` 200 | `/readyz` 200 with no step in between; substitution 200 |
| 6 | OpenBao unreachable | `/readyz` 503 with `openbao` and `signing_key` unreachable, `postgres` ok ([`openbao-down-readyz.json`](openbao-down-readyz.json)); substitution 503 `TOK-STORE-UNAVAILABLE`, no credential in the refusal ([`openbao-down-substitute.json`](openbao-down-substitute.json)); `/healthz` 200 | `/readyz` 200, the same key resolved; substitution 200 |
| 7 | the issuer (the connector) refusing every connection | substitution 200 while the token is valid; at renewal three `upstream.failed ACQ-CHALLENGE-FAILED`, then `renewal.failed`; substitution 409 `TOK-NO-UPSTREAM` | substitution 200 on a new token acquired on demand; the failed row kept as history |
| 8 | every token expired (induced), the issuer refusing | 409 `TOK-NO-UPSTREAM`, no credential in the refusal | substitution 200; the expired row failed by the store itself, a new row live |
| 8b | every token expired, the issuer silent | 503 `TOK-STORE-UNAVAILABLE` at the caller's deadline (10 s), audited `upstream.failed ACQ-CHALLENGE-FAILED` | as row 8 |

Through every row the store's container never restarted ([`pod-status.txt`](pod-status.txt)), and at
the end `/readyz` answered 200 with every check ok ([`final-readyz.json`](final-readyz.json)). Two
statements induced a state (rows 8 and 9) and none repaired one ([`statements.txt`](statements.txt)).

**The bounded exposure (row 5), documented degradation.** A proof recorded before a PostgreSQL crash is
accepted once more inside its window after the crash (200), then refused `409 TOK-REPLAY` once recorded
again: the replay record is an unlogged table, emptied by crash recovery. The store stayed up and logged
it once more after the crash, naming the window, `2m0s` ([`postgres-crash-store-logs.txt`](postgres-crash-store-logs.txt)).
This is the behaviour [the token store page](../../token-store.md) documents.

## The other rows

Row 0, the baseline: a cold route acquires on demand, and each substitution carries a DPoP
authorization and a fresh proof for exactly the upstream request. Row 1: a caller the routes do not
list, with another identity's certificate or none, 403 `TOK-CALLER-DENIED`. Row 2: a target or a method
outside the route, 403 `TOK-ROUTE-DENIED`. Row 3: of 100 concurrent presentations of one proof exactly
one fresh and 99 `409 TOK-REPLAY` ([`replay-storm-codes.txt`](replay-storm-codes.txt)); a proof outside
the window 422 `TOK-PROOF-INVALID`. Row 9: a renewer that died holding its claim, released within a
cycle, audited `renewal.released REN-CLAIM-STALE`.

## What it does not show

- The verification service away: the route here uses the fixture outcome signer in place of the
  verifier. That case is in the [scenario-hook record of the same day](../scenario-hooks-kind-2026-12-11/README.md).
- The guard: the script plays it, calling the store's internal paths with the header its sidecar would
  set; no mesh.
- An alert, or a zone.

## Earlier run

A first run the same day, from `31ec265d`, stopped before the catalogue: the script did not read the
registrar's answer with the workstation's `sed`, so the route was not registered and the store's
release did not become ready. `2da4ae41` is that one-line fix. That run is not recorded here.
