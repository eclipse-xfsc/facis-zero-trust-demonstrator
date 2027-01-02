# The verification service without OpenBao and without PostgreSQL, on kind

Run of 2026-12-11, 14:56:42 to 14:59:37 UTC, on a workstation:
`scripts/verify-verification-service/verify.sh` from commit `31ec265d` of the integration candidate
(the heading of [`verdict.txt`](verdict.txt), written at the end of the run). The script does not
record the tree's state. The runs just before and just after it, from the same checkout by the
workstation's run log, recorded the same commit with no uncommitted change: the scenario-hook proof (to 14:56:42,
[record](../scenario-hooks-kind-2026-12-11/README.md)) and the connector's (from 14:59:37,
[record](../connector-kind-2026-12-11/README.md)). The start and end times are known from the
workstation's run log, not from this record's files. From `31ec265d` to `0aac0975`, the commit this record was added on, the services, charts, policies, pins and this proof's script are unchanged. A disposable kind cluster with no mesh (the Istio
CRDs installed inert, the script setting the forwarded client certificate through the API server's
pod proxy), PostgreSQL and OpenBao in dev mode from the pinned images, the image built from the
working tree and deployed by digest ([`image.txt`](image.txt)). 23 checks passed and one behaviour was
recorded as found, not judged (`verdict.txt`: `verdict: PASS`).

The header of `scripts/verify-verification-service/verify.sh` says what the run checks. The files are
kept here as the run wrote them: [`run.txt`](run.txt) is the list of checks, which `verdict.txt` repeats
under its heading and above the verdict.

```
scripts/verify-verification-service/verify.sh --out <dir>
```

## What it shows

| Step | Shown |
|---|---|
| Install | `helm install --wait` ready: database reachable, outcome key in transit, trust set loaded ([`service-log.json`](service-log.json)); the chart's `PeerAuthentication` `STRICT` and `DestinationRule` `ISTIO_MUTUAL` pinned to the service's SPIFFE ID applied ([`mesh-resources.json`](mesh-resources.json)); `trust-set` prints the outcome key's public JWK and no private member ([`trust-set.json`](trust-set.json)) |
| Callers | no forwarded identity, another workload's, or two certificates: 403 each; the declared caller opens a request (201), the same challenge again 400, a non-credential answered with a signed `failed` / `CRED-INVALID` outcome (200), the request answered again 404, the request recorded consumed with its outcome ([`calls.txt`](calls.txt), [`requests.txt`](requests.txt)) |
| OpenBao cut off | its Service selecting no pod. A request is still opened (201: no signature needed); a presentation, whose outcome must be signed, is answered 500 with the body `signer` and no outcome; the request is recorded consumed with no status and detail `signer-failed` ([`unsigned-request.txt`](unsigned-request.txt)); the service logged `outcome not signed`, `jose: signer failed`. With the Service's own selector back, a presentation is answered 200 with a signed outcome again |
| PostgreSQL gone | the pod leaves Ready; opening a request is refused 503, body `not ready`; the service logged `request not stored` with the refused connection; with PostgreSQL back the pod is Ready again |
| Records | no record carries the OpenBao token |

**Found, recorded.** `NOTE found behaviour, recorded: with OpenBao cut off for over 95 s the pod's Ready
condition is True (its readiness does not ask OpenBao)`. Readiness is PostgreSQL and a trusted issuer
only ([Verification service](../../verification-service.md)). Downstream, the token store refuses the
acquisition and the connector issues nothing
([scenario-hook record](../scenario-hooks-kind-2026-12-11/README.md)).

The two outcomes in `calls.txt` are the run's signed `failed` / `CRED-INVALID` outcomes for a
non-credential, under the run's own outcome key; they carry no credential.

## What it does not show

- A reason code on these two refusals: the 500 and the 503 are plain text (`signer`, `not ready`),
  while its 400 and 404 here carry a reason code in a JSON body (`calls.txt`).
- A mesh: the DestinationRule and the `STRICT` PeerAuthentication are applied but not exercised.
- An alert: none is wired for the verification service
  ([BDD, fail-secure behaviour](../../bdd.md#fail-secure-behaviour-zt-52)).
- The service itself scaled to zero: that outage is seen by its caller, in the scenario-hook record.

The addresses of the cluster and the zone in this record are replaced by documentation addresses (RFC 5737,
`203.0.113.0/24`), the same address always by the same one; nothing else is changed.
