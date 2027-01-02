# Status-list service

The status-list service (`services/status-list`, chart `deployment/helm/status-list`) serves the
demonstrator issuer's Token Status Lists on zone A, in the management plane (`ztd-mgmt`). A credential
of that issuer names one list and one index in its `status` claim; the verification service reads the
list there (`internal/statuslist`, cache at most 60 s) and refuses a credential whose entry is not 0.
The scenario-hook runner sets the entry when an operator revokes the seeded credential, and clears it on
reset ([Scenario-hook runner](scenario-hooks.md)).

Status (1 January 2027): built, and proven on kind against a real OpenBao with the Kubernetes-auth login
(`scripts/verify-openbao-kubernetes-auth/verify.sh`); not installed on any zone.

## API

| Method and path | Who | Answer |
|---|---|---|
| `GET /lists/{name}.jwt` | the readers (mesh rule): the verification service, the runner and, on zone A, the zone gateway (its availability probe) | `200 application/statuslist+jwt`, `Cache-Control: no-store`; signed per request, ES256, `iss` the issuer, `sub` the list's canonical URI, `ttl` 30 s, `exp` 5 minutes after `iat`, 1 bit per entry |
| `PUT /lists/{name}/entries/{idx}`, body `0` or `1` | the writers only: the mesh rule and the service's own check of the forwarded identity | `200 {"index", "value", "version"}` once the state is written |
| `GET /healthz`, `GET /readyz` (ops port 9090) | the kubelet | ready while OpenBao answers with the pinned signing key |

Refusals: a writer not listed `403`; a body other than `0`/`1`, an index out of range or not in
canonical form `400`; an unknown list `404`; a list whose state is absent `503 STATUS-LIST-UNINITIALISED`
(the service never recreates it); state that keeps changing under check-and-set after 5 attempts `409`.

The canonical URI of a list is `http://status-list.<namespace>.svc.cluster.local:8080/lists/<name>.jwt`:
plain HTTP inside the mesh, which carries it as mutual TLS. It is what the seeded credential's `status`
names and what the verification service's `statusPrefixes` admits.

## Keys and state

- The signing key is a transit key (`openbao.signingKey`, default `demonstrator-issuer`); its version is
  pinned (`openbao.keyVersion`, 0 = the latest when the server first finds it), and the `kid` is
  `<name>-v<version>`. Pin the same version in the seed credential's chart. The server resolves the key on
  first use: until it exists it is not ready and answers 503, it does not exit.
  `status-list issuer-key` prints `{"<issuer>": {"keys": [<JWK>]}}` for the verifier's issuer-keys file.
- With `openbao.headerJWK: true` (`--header-jwk true`) each list's JWT header also carries the public key
  as a `jwk` beside the `kid`, read once from OpenBao and kept: the W-Stack's sd-jwt-service takes the key
  from the header only ([W-Stack second check](verification-service.md#w-stack-second-check)). Set it as
  the seed credential's `openbao.headerJWK`; the zone file's `demonstrator.headerJWK` sets both. The
  W-Stack's sd-jwt-service is then a reader too: its identity,
  `<trustDomain>/ns/<namespace>/sa/<wallet release>-sdjwt`, goes in `readers`, its pods in
  `networkPolicy.ingressFrom` (labels `app.kubernetes.io/name: ocm-wallet`,
  `app.kubernetes.io/instance: <wallet release>`, `app.kubernetes.io/component: sdjwt`), and the wallet
  release's `presentationVerify.statusListEgress` opens its egress to the list.
- Each list's entries are kept in OpenBao KV v2 at `status-list/<name>` and written check-and-set, so
  replicas and restarts agree. A write is acknowledged only after OpenBao accepted it.
- `status-list init --list NAME --size N` creates a list's state, every entry 0, with a create-only write;
  it refuses an existing list. The chart's `pre-install,pre-upgrade` hook runs it with `--keep-existing`,
  before the server, which cannot become ready without the key: an existing list of the same size is kept
  (its entries are the scenario's state), one of another size fails the hook. The hook also creates the
  signing key if missing (where its OpenBao policy allows it: the zones' do not, and create the key with the
  roles) and prints the issuer key to its log. The Job runs as its own account,
  `<serviceAccount.name>-init`; that account, its network policy and its rule to OpenBao are hooks one
  weight earlier, since the release's own resources do not exist yet. The server's account and its rule to
  OpenBao are ordinary release resources, so an upgrade never recreates the account the running pods hold.

## Configuration

Flags or `STATUS_LIST_*`: `--addr` (`:8080`), `--ops-addr` (`:9090`), `--public-base-url`, `--issuer`,
`--signing-key`, `--key-version`, `--header-jwk` (`false`), `--openbao-url`,
`--openbao-token-file` or `--openbao-auth-role` (with `--openbao-auth-mount`, `--openbao-jwt-file`), `--lists` (`name:size,…`, sizes
1..65536), `--writers` (SPIFFE IDs). Chart values: `issuer`, `lists`, `writers`, `readers`, `openbao.*`,
`mesh.trustDomain`, `networkPolicy.*`; the chart refuses an empty issuer, writer or reader list, a wildcard
identity and a list larger than 65536 entries.

**OpenBao authentication.** Exactly one of a token file (read on every call) and a Kubernetes auth role
(log in with the projected service-account token, reread at every login), refused otherwise, for every
command; the same settings as the [verification service](verification-service.md). In the chart,
`openbao.auth.method: token` (the default) mounts the token from `openbao.existingSecret`; `kubernetes`
with `openbao.auth.role` mounts a token for `openbao.auth.audience` instead, and no Secret. The init Job
runs as its own account, so the role admits both: `<serviceAccount.name>` and `<serviceAccount.name>-init`.
Both zone files use `kubernetes` with the role `ztd-status-list`: an OpenBao token would be stored and
would expire ([Secrets, Kubernetes auth](secrets.md#kubernetes-auth)).

## Setting an entry by hand

Zone B runs no scenario-hook runner. Its list has one writer, the ServiceAccount
`ztd-mgmt/status-list-writer`, used by a Job that sets one entry and ends
(`deployment/zone-b/status-list-writer/`): nothing listens, and nothing runs between uses. The account is
created once, in the window that installs the list; then, for each change, with the entry's index (the
seeded credential's is `demonstrator.statusList.index`, 0) and `1` to revoke or `0` to reinstate:

```bash
CTX=<zone B's context>
kubectl --context "$CTX" apply -f deployment/zone-b/status-list-writer/serviceaccount.yaml
JOB=$(kubectl set env --local -f deployment/zone-b/status-list-writer/job.yaml INDEX=0 VALUE=1 -o yaml \
  | kubectl --context "$CTX" create -f - -o name)
kubectl --context "$CTX" -n ztd-mgmt wait --for=condition=Complete "$JOB" --timeout=150s
kubectl --context "$CTX" -n ztd-mgmt logs "$JOB" -c set   # {"index":0,"value":1,"version":N}
```

The Job does not retry: one that failed changed nothing, or its answer was lost; read the list, then run
it again (setting the same value twice is harmless). The list's log names the writer, the index and the
value. A verifier may use a list it holds for up to 60 s. Whoever may create Jobs in `ztd-mgmt` may run
this one, and could run any pod under that account: that permission is the control.
