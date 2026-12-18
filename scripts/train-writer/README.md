# train-writer

The single writer of a framework's TRAIN trust list ([TRAIN trust lists](../../docs/train-trust-lists.md),
decisions D1 to D9 of the IF-06 issuer work).

## The loop (D1, D3)

`writer.py run` makes a pass every `TRAIN_WRITER_POLL` seconds; `writer.py once` makes one. A pass:

1. reads the checkpoint, the ConfigMap `train-writer-<framework>` (key `state.json`: the last upstream
   commit processed, whether the framework is blocked, the outbox of undelivered receipts). Without a
   state it **bootstraps**: refused (exit 2, nothing written) unless the framework file exists at the
   upstream head, the trust list exists in the TSPA and `reconcile.sh verify` finds the list follows
   the file; the checkpoint then starts at that head;
2. walks the upstream branch's first-parent history back to the checkpoint and takes, oldest first,
   every commit that changed `deployment/train/trust-lists/<framework>.json` or a measurement record
   (below). Each is **pinned**: the file is read from that commit's archive and applied with
   `reconcile.sh apply` (validation, writes, read-back), then the commit's records are published or
   pruned. The checkpoint advances to the commit and its receipt enters the outbox in one update.
   An add and a remove merged between two passes are two commits, two receipts;
3. a **refused** commit gets a `failure` receipt naming the step (`file-refused` for a file the
   contract refuses, otherwise the reconciler's outcome: `write-rejected`, `conflict`, `not-converged`,
   ...) and **blocks** the framework: the checkpoint stays on it and nothing is applied until a later
   commit changes the file or a record. A refusal is an answer: the file, a 4xx other than 429, a read-back that
   differs. A **transport failure** is not (D13): no answer, a timeout, a 5xx or a 429 from the TSPA,
   the token endpoint or GitHub. It is asked again inside the pass, the reconciler run again as a
   whole (it plans from what it reads, so a second run is safe), with exponential backoff: at most 5
   attempts, 2, 4, 8 then 16 seconds apart, and no new attempt once 120 seconds would be passed
   (`TRAIN_WRITER_RETRY_ATTEMPTS`, `TRAIN_WRITER_RETRY_BASE`, `TRAIN_WRITER_RETRY_BUDGET`; each
   attempt is bounded by its own call timeout, 60 s for the writer's calls and 30 s per call of the
   reconciler). Still failing, the commit stays **pending**, not blocked: no receipt, the checkpoint
   does not move, and the next pass takes the commit again (event `pending`);
4. delivers the outbox: each mapped receipt becomes a check run `train-writer / <framework>` on the
   mirror commit, through the receipt App; it leaves the outbox only once GitHub accepted it, so a
   receipt survives a crash and a failed delivery and is delivered by the next pass.

5. with `TRAIN_WRITER_RESIGN=1`, **re-signs** (D4) when the VC is older than
   `TRAIN_WRITER_RESIGN_AFTER` seconds (six days), whether or not a commit came: a placeholder entry
   (id `train-writer-resign`, the reconciler's marker, so one left by a crash is cleaned up) is put
   and deleted, two publications that leave the list as it was, an empty list included; proven when
   every entry reads back as before and the VC's `expirationDate` moved later (`resigned`, else
   `resign-failed` and another try next pass).

**Measurement records (D2, D17, D18, D19): Git mirrors TRAIN.** The pipeline commits one record per
attested component and zone, `deployment/train/measurements/<framework>/<zone>/<component>.json`,
each the [measurement-record.v1](../../docs/contracts/measurement-record.v1.schema.json) record that
`attestation-provision record` prints (for example `serviceTypeIdentifier`
`spiffe://zone-b.trust.facis.cloud/gateway`); `<zone>` and `<component>` must be the record's own
`zone` and `component`. Beside it, during a rollout only, `<component>.previous.json` holds the
record of the image being replaced. The component's entry accepts **exactly** the values (and image
digests) of those two files, and the writer makes it so for every component a commit touches,
reading the entry back:

| In the commit | The files then | The entry |
|---|---|---|
| a component measured | `gateway.json` | its value alone (`publish.sh publish`) |
| a rollout: the old record moved to `gateway.previous.json` and the new one written, in one commit | both | both values, added without withdrawing the old one |
| the rollout converged: `gateway.previous.json` deleted | `gateway.json` | the current value alone (`publish.sh prune`) |
| both deleted: the component no longer runs in the zone | none | removed (`publish.sh remove`, the entry named by the record of the parent commit) |

A current record that names its `publication` is published again whenever the entry does not hold that publication,
its id with the record's image and measurement, once, also with the same value and digest: that commit is the publication
one deployment is held to
([one publication, one deployment](../../docs/train-publish.md#one-publication-one-deployment)). The previous
record's publication stays out of the entry, and a record without one leaves the entry's as it is. A record of another
version under the id the entry holds is refused (`publication-of-another-version`) and blocks like any other: the
next commit gives it an id of its own.

So `.previous.json` is deleted **only once the rollout of the new digest has converged**. A
`.previous.json` without a current file, a record the contract refuses, or one whose path disagrees
with its zone or component is a refusal (`record-refused`) that blocks like any other; a component
whose files were all invalid has no entry to remove and its deletion is `skipped`. The writer reads
only its own framework's directory. At **bootstrap** (D19) every component's entry must already carry
exactly its records' values, digests and lookup key, or the bootstrap is refused
(`measurement-drift`, `record-refused`), as for the trust-list file.

A receipt is **mapped** when the upstream pull request that merged the commit carries, one per line,

```
change_id: <IF-06 change_id>
operation: <add|update|suspend|remove|revert>
issuer_id: <issuer id>
mirror_pr: <number of the merged mirror pull request>
mirror_commit: <its merge commit>
```

and that mirror pull request is merged as `mirror_commit` with the same `change_id` in its body. Each
value is bounded at the source: `change_id` and `issuer_id` at most 128 bytes, `operation` one of the
five above, `mirror_pr` at most ten digits, `mirror_commit` a full 40-character commit; anything else
makes the receipt unmapped.
Otherwise the receipt is recorded with `mapped: false` and the reason, and no check run is posted.
Every receipt is printed as `RECEIPT_JSON=`: `framework`, `commit`, `outcome` (`success`/`failure`),
`step`, `change_id`, `operation`, `issuer_id`, `uuid`, `mirror_pr`, `mirror_commit`, `writes`,
`list_sha256`, `vc_hash`, `measurements` (per component: `zone`, `component`, the `actions` run
(`publish`, `prune`, `remove`), `outcome` — the last action's (`published`, `pruned`, `removed`),
`skipped`, or why not: `record-refused`, `not-converged`, or publish.sh's failure —, `uuid`, `values`,
`ok`), `observed_at`, `mapped`, `unmapped_reason`; a field not observed
is null.

`writer_test.sh` proves it on kind against our patched TSPA (`kind/tspa-up.sh`; the image built from
`deployment/docker/tspa`, default `ztd-tspa:patched`), with the checkpoint a real ConfigMap and GitHub
played by `fake_github.py` over two local repositories: bootstrap refused without the list and on
drift; add, update, suspend, remove and the revert of each, read back, each receipt a check run on
the mirror commit with every field; an add then a remove in one pass, two receipts; a failed
delivery kept in the outbox and delivered by the next start; an unmapped commit; a refused commit
blocking the framework until the file changes again; re-signing not before it is due, then the VC's
expiry moving later with every entry as before, on a list with entries and on an empty one;
measurement records through a rollout (current, previous + current, current, none: published,
both values, pruned, removed), a previous without a current refused and blocking, a misplaced record
refused, another framework's record ignored, and a bootstrap refused on measurement drift;
transport failures (a proxy in front of the TSPA answering 503, GitHub answering 503) asked again
inside the pass, and, outlasting the five attempts, the commit pending, not blocked, then applied by
the next pass; a checkpoint 201 commits back failing with exit 3; the entry without the marker
untouched; no secret in any output.

```sh
OPENSSL=/path/to/openssl3 scripts/train-writer/writer_test.sh
```

## One writer: the Lease (P1-5)

This is **lease-based mutual exclusion, not fencing**: the TSPA accepts no fencing token, so a write is
safe only because the writer stops writing before anyone else may start. `Recreate` alone does not do
it (a pod the cluster believes gone may still run on a partitioned node).

The writer holds the Lease `train-writer-<framework>` (coordination.k8s.io; the chart creates it
without a holder; the ServiceAccount may only `get` and `update` it). It takes or renews it by a
compare-and-swap on its `resourceVersion`:

- at the start of every pass, and only there may it take the Lease; the pass then loads the checkpoint;
- immediately before every `reconcile.sh` and `publish.sh` run and every retry of one, before every
  re-signing write, and immediately before every checkpoint write. Each of these renewals also checks
  that the Lease is exactly as this pass last wrote it: if anyone else wrote it in between, the pass
  ends (`not-leader`) and its in-memory state is discarded; the next pass starts from the checkpoint as
  the API serves it.

Each renewal at local time *r* sets a **write deadline** *r* + `L` − `S` − `T` − `P`: `L` the lease
duration (`TRAIN_WRITER_LEASE_SECONDS`, 120), `S` the clock-skew margin (`TRAIN_WRITER_SKEW_SECONDS`,
30), `T` the request timeout (`TRAIN_WRITER_REQUEST_TIMEOUT`, 15) and `P` the pause margin
(`TRAIN_WRITER_PAUSE_SECONDS`, 5): 70 s by default. The deadline is checked immediately before every
TSPA send, with nothing slow in between: in `reconcile.sh` and `publish.sh` (`TRAIN_WRITE_DEADLINE`,
epoch seconds; the check is the last thing before `curl`, outcome `lease-deadline`, which ends the
pass) and in the writer's own requests (inside its one HTTP call, right before the request leaves). Each
request, connection, sending and the whole answer included, is abandoned at `T` (`curl --max-time`;
the writer's call bounds the request as a whole, a server answering drop by drop included). A writer
refuses to start unless `L` > `S` + `T` + `P`.

**The guarantee, exactly.** This is **mutual exclusion by lease, not fencing**. A renewal at local time
*r* (stamped into the Lease as its renewal time) lets the writer check the deadline until
*r* + `L` − `S` − `T` − `P`; with a stall of at most `P` after the check, every request is sent by
*r* + `L` − `S` − `T`, and with (3) it is executed or discarded at the TSPA by *r* + `L` − `S`, all on
this writer's clock. Another writer takes the Lease only when its own clock reads at least *r* + `L`;
with (1), that is not before *r* + `L` − `S` on this writer's clock. So the TSPA never executes two
writers' requests in overlap, **provided**:

1. no two nodes' clocks differ by more than `S`;
2. the writer process is not suspended for longer than `P` between a deadline check and the send it
   guards;
3. the TSPA executes or discards every request within `T` of the writer **sending** it, network
   transit included. A request held in transit, or queued at the server, past `T` is outside the
   guarantee: a client that gives up at `T` cancels nothing at the server.

A clock that jumps, a longer stall, or a TSPA that holds a request longer than `T` falls outside the
guarantee. **The only complete fix is fencing at the TSPA** (a version or precondition on its writes,
which it does not have): recorded as an open item for the TSPA's owner. Checkpoint writes are
protected twice: by the renewal immediately before them and by the ConfigMap's own `resourceVersion`.

## Limits (D15)

- **One framework per release.** A release writes one framework's list; a second framework is a
  second release, with its own checkpoint `train-writer-<framework>`.
- **200 commits of walk-back.** A pass walks the branch's first-parent history back from its head
  to the checkpoint, at most 200 commits. A checkpoint further back (the writer was stopped while
  more than 200 commits were merged), or no longer on that history (a force push), is a history the
  writer cannot follow: it logs `history-lost` and exits 3, in `once` and in `run`, so the pod
  restarts into the same failure (CrashLoopBackOff) instead of passing quietly. Nothing is written.
  Recovery is an operator's: note the outbox (`state.json` in the checkpoint) for any receipt still
  undelivered, apply the file at the head with `reconcile.sh apply`, empty the checkpoint
  (`kubectl -n ztd-train-writer patch configmap train-writer-<framework> --type json -p '[{"op": "remove", "path": "/data"}]'`),
  and the writer bootstraps at the head, which refuses until the measurement entries follow the
  records there too (`publish.sh`, by hand). The skipped commits get no receipt.

- **The checkpoint's size, by counts.** It is one ConfigMap (1 MiB at most). A measurement record over
  16 KiB (as a file, and serialised as the checkpoint stores it) and a framework file over 256 KiB are
  refused. At most 24 components may be outstanding (`TRAIN_WRITER_OUTSTANDING_LIMIT`), each keeping
  one record, under a key of at most 256 bytes (a component's is at most 127; a misplaced file's is
  its path, or past 256 bytes a hash of it); at most 40 receipts may wait for delivery
  (`TRAIN_WRITER_OUTBOX_LIMIT`; a resolved outstanding item may add one more), each stored in at most
  8 KiB serialised (past that every string is cut to 256 bytes, UTF-8 and escapes counted, and its
  measurements keep only zone, component and outcome, as many as fit; the full receipt is in the log).
  All sizes are serialised bytes. So the checkpoint is at most
  24 × (16 KiB + 256 B) + 41 × 8 KiB + the rest (< 2 KiB) < 720 KiB, under the 900 KiB above which
  it is never written. A commit is processed only if, were every component it brings to fail, the
  outstanding components would stay within 24 (one already outstanding does not count again), and only
  while fewer than 40 receipts wait; otherwise it is not processed, gets a failure receipt
  `checkpoint-full`, and the writer logs an error on every pass.
- **A refused commit holds back the later ones.** Commits are applied strictly in order, so a commit
  refused for capacity holds back every later one, even one that would have cleared outstanding work:
  applying commits around it would be riskier for a trust list. While it waits, the outstanding work is
  still retried on every pass. To clear it: fix what makes the TSPA refuse the outstanding writes (the
  retries then empty the list and the waiting commits go through in order), or deliberately raise
  `TRAIN_WRITER_OUTSTANDING_LIMIT` (keeping the sum above under 900 KiB), or let the outbox drain.

## OpenBao access (D7)

The writer reads two secrets from the management plane's OpenBao (KV version 2 at `secret/`), and
nothing else:

| Path | Fields | Put by |
|---|---|---|
| `secret/train/receipt-app` | `app_id`, `private_key` (the receipt App's PEM key; the installation is looked up per repository; the App holds Checks: write and Pull requests: read, the latter to read the private mirror's pull request, D11) | the administrator; rotated by Daniel |
| `secret/train/tspa-client` | `client_id`, `client_secret` (OIDC confidential client with realm role `enrolltf`) | the administrator |

It logs in with the Kubernetes auth method, role `train-writer`: ServiceAccount `train-writer` of the
namespace `ztd-train-writer`, a projected token of audience `openbao`, an OpenBao token of 10 minutes with
the policy [`openbao/train-writer.hcl`](openbao/train-writer.hcl) alone (read on those two paths). No
Helm release changes for it; an administrator adds it once:

```sh
kubectl apply -f scripts/train-writer/openbao/reviewer.yaml     # the token reviewer, auth-delegator only
kubectl -n ztd-mgmt get secret openbao-token-reviewer -o jsonpath='{.data.token}' | base64 -d > reviewer.jwt
kubectl -n ztd-mgmt get secret openbao-token-reviewer -o jsonpath='{.data.ca\.crt}' | base64 -d > ca.crt
BAO_ADDR=<OpenBao address> BAO_TOKEN=<administrator token> \
  REVIEWER_JWT_FILE=reviewer.jwt KUBERNETES_CA_FILE=ca.crt scripts/train-writer/openbao/role.sh
rm reviewer.jwt ca.crt
```

`role.sh` enables the Kubernetes auth method if it is not enabled, configures it with the reviewer's
token (the OpenBao server's own account keeps no `auth-delegator` binding), writes the policy and the
role, and prints the role. Then the secrets, from files, never on a command line:

```sh
bao kv put -mount=secret train/receipt-app app_id=<App ID> private_key=@receipt-app.pem
bao kv put -mount=secret train/tspa-client client_id=<client id> client_secret=@tspa-client.secret
```

**Rotation.** Generate a new key for the App on GitHub, `bao kv put` it as above (a new version; the
writer reads the current version on every pass), then delete the old key on GitHub.
**Revocation.** Delete the key on GitHub; `bao kv metadata delete -mount=secret train/receipt-app`
removes every version; `bao delete auth/kubernetes/role/train-writer` stops the writer's logins.

`openbao/role_test.sh` runs the procedure on kind against OpenBao in dev mode and proves the refusals:
another ServiceAccount, another namespace, another audience and the API server's default audience are
refused at login; a forbidden KV path, the metadata, a list and a write are refused; the receipt key
is read by the role and by no other role's token nor without a token; a rotated key is read at its
new version; a revoked token and a removed role read nothing.

```sh
BAO=/path/to/bao scripts/train-writer/openbao/role_test.sh
```
