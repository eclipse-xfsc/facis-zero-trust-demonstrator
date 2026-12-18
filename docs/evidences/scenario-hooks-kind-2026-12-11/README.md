# Live revocation and the verification service away, on kind

Run of 2026-12-11, 14:47:12 to 14:56:42 UTC, on a workstation: `scripts/verify-scenario-hooks/verify.sh`
from commit `31ec265d` of the integration candidate. Its [`environment.json`](environment.json) has no
`tree` field: `"dirty_paths": 0` is the number of uncommitted paths of the repository, outside the
run's output folder, which the script counts before it builds the images
(`scripts/verify-scenario-hooks/verify.sh:54`), so the images are of the commit as committed. The start
and end times are known from the workstation's run log, not from this record's files. From `31ec265d` to `0aac0975`, the commit this record was added on, the services, charts, policies, pins and this proof's script are unchanged. A disposable kind
cluster (`kindest/node` v1.35.8, Istio 1.31.5 with istiod's own CA), deleted after the run; image
digests in `environment.json` and [`images.txt`](images.txt). 84 checks passed and one behaviour was
recorded as found, not judged ([`verdict.txt`](verdict.txt): `verdict: all checks passed`).

`scripts/verify-scenario-hooks/README.md` says what each group does, the layout, the files and the
limits. The files are kept here as the run wrote them.

```
scripts/verify-scenario-hooks/verify.sh --out <dir>
```

## The verification service away (group 5)

The token store's route `participant-reader` acquires through the verification service
(`verification_outcomes`, with the seeded holder). Before each outage the route's live token is
retired, so the next acquisition must present; the runner then asks for it (`acquire-route`). Each
row is read from the runner's answers ([`calls.txt`](calls.txt)), the store's `upstream.*` audit rows
([`store_acquisitions.txt`](store_acquisitions.txt)), the verification service's requests
([`verification_request.txt`](verification_request.txt)), the connector's token and outcome rows, and
the resource's request count (both in `verdict.txt`).

| Outage | The acquisition | The store's audit | The connector | The resource | Restored |
|---|---|---|---|---|---|
| the verification service scaled to zero | not activated: the store answered 503, the runner's step `502 HOOK-STEP-FAILED` (`v1`) | `upstream.failed ACQ-OUTCOME-UNAVAILABLE` (row 9) and nothing else | no token issued to the route, no outcome consumed | 1 request record before and after | `v2` activated; the connector's rows moved by exactly one token and its outcome (row 10 `upstream.acquired`) |
| its PostgreSQL scaled to zero (the pod left Ready) | not activated, as above (`v4`) | `upstream.failed ACQ-OUTCOME-UNAVAILABLE` (row 12) | none, as above | 1 before and after | the same verification-service pod Ready again with no restart; `v5` activated (row 13) |
| its OpenBao cut off: the Service `verification-openbao` selecting no pod, `ztd-openbao` still serving the others | not activated, as above (`v7`) | `upstream.failed ACQ-OUTCOME-UNAVAILABLE` (row 15) | none, as above | 1 before and after | the Service's own selector back; `v8` activated (row 16) |

With its OpenBao cut off the verification service recorded the presentation it could not sign:
request `dc671b26…`, consumed, no status, detail `signer-failed` (`verification_request.txt`).

**Found, recorded.** `NOTE found behaviour, recorded: with its OpenBao cut off the verification
service's Ready condition is True (its readiness does not ask OpenBao)`. The refusal downstream, the
store's 503 with nothing issued and nothing reached, is the fail-closed result for that case.

## The rest of the run

- **Revoke**: the status list published with the credential revoked, the 60 s cache waited out,
  `verify-revocation` answered `"revoked"`, the acquisition refused `CRED-OUTCOME-NOT-VERIFIED` with
  cause `CRED-REVOKED`, no request at the resource. **Reset**: the list restored, both services reset,
  the acquisition activated.
- **Refusals**: no or a wrong bearer 401, TLS 1.2 refused ([`tls12.txt`](tls12.txt)), a pod outside
  the source range gets no connection, an ordinary caller's `POST /reset` refused 403 on both services,
  another identity refused 403 at the status list's `PUT` and the store's internal paths, a replayed
  request id answered from the ledger, an older generation `409 HOOK-STALE-GENERATION`.
- **The status list away** (group 4): scaled to zero with its cache expired, then serving a list that
  does not verify: each time the acquisition refused `CRED-OUTCOME-NOT-VERIFIED` with cause
  `CRED-STATUS-UNAVAILABLE` and the resource not reached.

## What it does not show

- The verification service's own answers: without its pods, or with its pod out of Ready, it has no
  endpoint in the mesh, so the first two outages reach the store the same way. Its own 503 and 500 are
  in the [verification service's record of the same day](../verification-service-kind-2026-12-11/README.md).
- A reason code from the runner for these refusals: it reports a step failure, and the store's
  `ACQ-OUTCOME-UNAVAILABLE` is read in the store's audit rows.
- An alert: none is wired for the verification service
  ([BDD, fail-secure behaviour](../../bdd.md#fail-secure-behaviour-zt-52)).
- A guard on the path: the explicit acquisition never calls the resource; the resource's log is the
  evidence that nothing reached it.
- A zone: kind, istiod's own CA, no Cilium or SPIRE, FIXTURE trust instead of TRAIN, OpenBao in dev
  mode (`scripts/verify-scenario-hooks/README.md`, "Limits").

The `LAST DEPLOYED` times in the `*-install.txt` files are the workstation's local time, one hour behind
UTC; the times above are UTC.
