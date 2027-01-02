# Token-store KV cleanup (one-off)

Before the orphan sweep took the values of `retired` and `failed` rows, every renewal left its
upstream token value in OpenBao KV for good: each value is two files of OpenBao's file storage (its
metadata and its version), so a route renewed every 75 s adds about 2,300 files a day. On zone B the
mount reached 30,694 values, the 65,536 inodes of the storage volume ran out and every OpenBao write
failed. The sweep itself could not help: listing 30,694 ids is a 1.2 MB answer, above the 1 MiB the
client reads, so each run failed at once (`orphan sweep failed`, logged without its cause).

A store built with the fix drains the backlog itself, a part every 5 minutes. `cleanup.sh` removes
it at once, and works whatever build the store runs.

## What it deletes

Exactly what the store's own sweep deletes, by the same rule:

- it looks twice, `--wait` apart (600 s, the store's orphan age, and no less) by its own timer; a
  value goes only if both looks found it unused in the same way: both times with its row `retired`
  or `failed` (both terminal), or both times without a row. A value without a row at the first look
  and retired at the second was live in between and is left for a later run;
- immediately before each deletion it takes the token's advisory lock, the one an activation holds
  until it commits, in a read-only READ COMMITTED transaction (explicit: under a REPEATABLE READ
  default the snapshot would predate the wait), checks in a later statement that the row is still
  as both looks found it and deletes while the lock is held. An activation that commits meanwhile
  keeps its value. If the database session ends before the check has answered, no answer is taken
  from it: the script deletes nothing more, prints the counts so far and exits non-zero.

OpenBao's DELETE is unconditional: nothing ties it to the lock, so a session the database ends
between the check and the DELETE has already let the lock go. The cleanup therefore runs with the
store's acquisitions and renewals stopped, and those in progress already finished. Every OpenBao
request is bounded to 30 s; a DELETE that times out counts as failed and is not repeated, since it
is not known whether the value went, and a later run checks it again.

No timestamp is compared: not the rows' `updated_at`, not OpenBao's `created_time`, not this
machine's clock against either, so clock skew between the operator's machine, the database and
OpenBao changes nothing. Deletion is of the metadata path, so every version and the metadata go.
The rows stay: they are history. Anything under the prefix that is not a token id is left alone.
The script writes nothing to `audit_event`. The store's own sweep records `upstream.orphan_deleted`
only for a value without a row; for a retired or failed token the row itself keeps the history.

It never reads a `data/` path, so no token value is read, and it prints counts only, never an id or
a value. The OpenBao token is read from a file per request and passed to curl in a header file,
never on a command line. The database is only read, in read-only transactions, and psql runs with
`-X`: an operator's `psqlrc` (`ON_ERROR_ROLLBACK=on`, for one) cannot let the check answer after a
lock wait that failed.

## Running it on zone B

Dry run first; it changes nothing. You need `kubectl` for the zone, `curl`, `jq`, and an OpenBao
token limited to the store's prefix, for example from this policy (applied by the OpenBao owner,
the token short-lived, revoked afterwards):

```hcl
path "secret/metadata/ztd/m3/zone-b/upstream"   { capabilities = ["list"] }
path "secret/metadata/ztd/m3/zone-b/upstream/*" { capabilities = ["read", "list", "delete"] }
```

```bash
export KUBECONFIG=<zone B kubeconfig>
# The store's kv_prefix, from its acquisition configuration:
kubectl -n ztd-m3-b get configmap ztd-token-store-acquisition -o jsonpath='{.data.acquisition\.json}' | jq -r .kv_prefix
kubectl -n ztd-mgmt port-forward svc/ztd-openbao 8200:8200 &

scripts/cleanup-token-store-kv/cleanup.sh \
  --openbao-url http://127.0.0.1:8200 \
  --token-file ~/.ztd/kv-cleanup.token \
  --kv-prefix ztd/m3/zone-b/upstream \
  --psql "kubectl -n ztd-m3-b exec -i deploy/ztd-postgres -c postgres -- psql -U postgres -d requester"
```

Check the counts, then, with the store's acquisitions and renewals stopped, run the same command
with `--apply`. The dry run prints one JSON line:

```json
{"prefix":"ztd/m3/zone-b/upstream","apply":false,"first_look":{"values":3007,"live":1,"retired_or_failed":3001,"without_row":5}}
```

With `--apply` it adds the second look, how many were unused in both, `deleted`,
`kept_changed_at_recheck` and `failed`, and exits non-zero if anything failed; a rerun picks up what is
left. Deletions run one at a time, a lock, a check and a delete each: about 55 ms against local
containers, more through a port-forward and `kubectl exec`, so 30,000 values take roughly an hour
after the 10-minute wait. A dry run afterwards shows what stays. Then check the storage, read-only:

```bash
kubectl -n ztd-mgmt exec ztd-openbao-0 -c openbao -- df -i /openbao/data
```

## Verified locally

Against OpenBao 2.5.4 with file storage and PostgreSQL in containers, the database's default
isolation set to REPEATABLE READ, with a token limited to the prefix: 3,000 `retired` rows, one
`failed`, one `active`, a value for each and six values without a row. `--apply` ran with an
8-second wait (`CLEANUP_MIN_WAIT=1`, test runs only) while three of the values without a row
changed: one got an active row during the wait, one a retired row during the wait, and the third,
the first in sort order, was locked by another session from before the deletion phase for 15 s,
which then committed an active row. The run printed

```json
{"prefix":"ztd/m3/demo/upstream","apply":true,"first_look":{"values":3008,"live":1,"retired_or_failed":3001,"without_row":6},"second_look":{"values":3008,"live":2,"retired_or_failed":3002,"without_row":4},"unused_in_both":3005,"deleted":3004,"kept_changed_at_recheck":1,"failed":0}
```

All three values were still readable; a dry run afterwards found 4 values, 3 live and the one
retired during the run, left for a later run. The same race against a copy of the script whose
locked check began with a plain `BEGIN READ ONLY` deleted the locked value although its row had
gone active: that is why the isolation level is explicit.
