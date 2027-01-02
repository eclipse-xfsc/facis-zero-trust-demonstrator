# The connector with PostgreSQL and then OpenBao lost after the start, on kind

Run of 2026-12-11, 14:59:37 to 15:01:47 UTC, on a workstation (kind v0.33.0, Helm v4.3.1):
`scripts/verify-connector/verify.sh` from commit `31ec265d` of the integration candidate, with no
uncommitted change (`"tree": "clean"` in [`environment.json`](environment.json), which also holds the
images' digests). The start and end times are known from the workstation's run log, not from this
record's files. From `31ec265d` to `0aac0975`, the commit this record was added on, the services, charts, policies, pins and this proof's script are unchanged. A disposable kind cluster (`kindest/node` v1.35.8) with PostgreSQL and OpenBao (dev
mode) from the pinned images and the Istio CRDs the chart needs, no mesh; the connector and the
token store's image (for the schema hook) built from the working tree. 45 checks, none failed
([`verdict.txt`](verdict.txt): `verdict: PASS`).

The header of `scripts/verify-connector/verify.sh` says what the run checks. The files are kept here
as the run wrote them; the script replaces every access token in them by its length
(`"<redacted: 672 characters>"`).

```
scripts/verify-connector/verify.sh --out <dir>
```

## The outages

A token issued to the registrar before any outage ([`baseline-token.json`](baseline-token.json))
shows the client pod's path works. Then PostgreSQL, and after it OpenBao, are taken away while the
connector runs; the requests go from a client pod to the connector's pod itself, not through its
Service, which would leave out a pod that is not ready, so the answers are the connector's own
(`scripts/verify-connector/verify.sh:560-564`).

| | PostgreSQL scaled to zero | OpenBao cut off: its Service selecting no pod, the nodes' tracked connections to it deleted (`verify.sh:159-173`) |
|---|---|---|
| `/readyz` | 503, `postgres` unreachable; `openbao`, `signing_key`, `registrar` ok ([`postgres-down-readyz.json`](postgres-down-readyz.json)) | 503, `openbao` and `signing_key` unreachable; `postgres`, `registrar` ok ([`openbao-down-readyz.json`](openbao-down-readyz.json)) |
| `/healthz` | 200 | 200 |
| a `client_credentials` token request | 401 `invalid_client`, no token ([`postgres-down-token.json`](postgres-down-token.json)) | 500 `server_error`, no token ([`openbao-down-token.json`](openbao-down-token.json)) |
| `connector register` | refused at its registrar token, exit 1 ([`postgres-down-register.txt`](postgres-down-register.txt)) | refused at its registrar token, exit 3 ([`openbao-down-register.txt`](openbao-down-register.txt)) |
| written while it was away | no token row, no client row | no token row, no client row |
| back | `/readyz` 200 with every check ok, with no step in between; the same pod, same UID, no restart ([`postgres-pod.txt`](postgres-pod.txt)); a token issued again, one token row | the Service's selector restored exactly; then as for PostgreSQL ([`openbao-pod.txt`](openbao-pod.txt)) |

No secret and no token is in the outage records (checked by the script). In the connector's log
([`connector-logs.txt`](connector-logs.txt)) each refused token request is a request line with its
status (401 after about 5 s without PostgreSQL, 500 after about 5 s without OpenBao) and its
correlation id, and no reason code.

**Found, recorded.** Without PostgreSQL the token request is answered 401 `invalid_client`: the
client cannot be read, which the OAuth2 library answers as a failed client authentication
(`scripts/verify-connector/verify.sh:686`). The caller cannot tell it from wrong credentials. No token
is issued.

## The rest of the run

The chart's hook applies the schema to version 6 on an empty database and replaces the schema account
made by hand; `/readyz` 200 with PostgreSQL, OpenBao, the signing key and the registrar ok, audience isolation ok and no conflicting client ([`readyz.json`](readyz.json)), the caller's
`x-request-id` echoed; with migrations 5 to 6 reverted `/readyz` 503 `schema_behind`, and the
upgrade's hook applies them. A participant registers through the registrar with `connector register`
from the connector's image ([`register-ok.txt`](register-ok.txt)); a registration the policy refuses
exits 1 with the specific error ([`register-refused.txt`](register-refused.txt)); both decisions are
in the audit trail ([`audit-events.txt`](audit-events.txt)) and on the security-state feed
([`if01-events.jsonl`](if01-events.jsonl)). The pod runs as its own ServiceAccount with the identity
label and never restarted ([`identity.txt`](identity.txt)); it drained on scale to zero
([`drain.txt`](drain.txt)), and the uninstall left the schema at version 6.

## What it does not show

- The registration endpoint and the challenge during either outage: `connector register` stops at its
  registrar token, so no registration request reached the connector while a dependency was away, and
  no registration with a registrar token obtained before the outage was sent.
- A request through the connector's Service while its pod is not ready.
- A mesh, an alert, or a zone.
- TRAIN at the zone entry (`admit-peers`): that is the entry's own check, recorded elsewhere
  ([Fail-closed behaviour](../../fail-closed.md#train-at-the-zone-entry)).
