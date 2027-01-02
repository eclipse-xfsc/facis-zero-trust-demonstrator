# TSPA signing-key rotation on zone B: 29 Dec 2026

The TSPA on zone B (`zerotrust-b`) signs the trust list's credential and the did-configuration with an
Ed25519 key that its `did.json` publishes. On 29 Dec 2026, between 08:36:54 and 09:31:03 UTC, that key,
`trust-list-1`, was replaced by a new key, `trust-list-2`; at every check in the record both zones'
TCRs still verified the list. The operator ran seven steps, a to g, one at a time. The team was told
before the start and after the end, and the lead had asked that nobody else change `ztd-train`,
`ztd-train-writer` or the two zones' `ztd-tcr` in that time (in the team's chat, not in this record).

The step scripts were rehearsed beforehand on a disposable one-zone kind cluster in zone B's shape
(local arm64 builds of the TSPA and the TCR jar, made-up names, throw-away keys, a stand-in for the
writer, no mesh or gateways), a rollback halfway included; the last rehearsal ended with 0 checks off
expectation. The step scripts are the operator's working scripts and are not in the repository. This
folder keeps their output ([`steps/`](steps/)), the state saved before the changes
([`before/`](before/)) and the six `scripts/train-resolve/zone-read.sh` records the steps ran
([`zone-read/`](zone-read/)).

## The sequence

| Step | UTC | What changed | Result |
|---|---|---|---|
| a | 08:36:54–08:37:41 | nothing: snapshot | both zones 3 nodes Ready, 0 pods not Running; `tspa-did` with `trust-list-1` only; `tspa` revision 8; the list's 4 entries saved, in summary and in full; writer at `TRAIN_WRITER_RESIGN_AFTER=518400` (revision 5); both TCRs accept; `zone-read.sh` 8/8 in both zones; a request from A to B answered 200 over a new channel (`mutual_attestation`) |
| b | 08:38:55–08:40:19 | Secret `tspa-signing-key-2` created; `trust-list-2` added to the `tspa-did` ConfigMap | the Secret created; the operator states that the new key was made in memory and passed to `kubectl create -f -` on standard input; `tspa-did` named both keys from 08:38:59, served by TRAIN's public entry 17 s later; both TCRs restarted and accept |
| c | 08:51:27–08:53:48 | `helm upgrade` of `tspa`, revision 8 → 9 | the gate found exactly the 5 expected paths (the four settings that name the signing key, `*.signer.key` and `*.jwt.kid`, and the Secret of the `signing-key` volume) and no drift; the server-side dry run showed the one expected conflict (`secretName`, also managed by `kubectl-patch`), so the upgrade ran at 08:51:58 with `--force-conflicts` ([`c-upgrade-values.txt`](c-upgrade-values.txt)); the new pod mounts `tspa-signing-key-2`; during the restart the did-configuration answered 502 and both TCRs kept answering `didVerified` and `vcVerified` true ([`tcr-reads-during-restart.log`](tcr-reads-during-restart.log)); the did-configuration re-issued signed with `trust-list-2` |
| d | 08:59:39–09:07:32 | the trust list's credential re-signed with `trust-list-2` | the operator confirmed the 4 entries to be signed; the writer was upgraded to re-sign a list credential older than 60 s (revision 6), logged `resigned` at 09:03:44 (4 entries; expiry 2027-01-26T10:46:26+01:00 → 2027-01-28T10:03:44+01:00) and was rolled back at 09:03:49 to 518400 (revision 7, the Deployment as before); its new pod made a full pass; the four entries, in full, equal to step a's, no temporary entry |
| e | 09:11:17–09:11:55 | nothing: verification | 0 failures: the three documents name `trust-list-2`, the four entries, in full, are step a's, both TCRs accept with `didVerified` and `vcVerified`, `zone-read.sh` 8/8 in both zones, A to B 200 over a new channel |
| f | 09:13:17–09:21:04, again 09:28:23–09:29:03 | `trust-list-1` removed from `tspa-did` | `tspa-did` named only `trust-list-2` from 09:13:31, served 34 s later; the public `did.json` names `trust-list-1` nowhere; both TCRs restarted and accept; after a wait of 330 s for the gateways' 300 s cache, the verification gave 0 failures, and so did its repeat |
| g | 09:30:58–09:31:03 | Secret `tspa-signing-key` deleted | the API server confirms it no longer exists; the TSPA pod runs on `tspa-signing-key-2` |

The `tspa-did` ConfigMap named both keys from 08:38:59 to 09:13:31 UTC; the public `did.json` served
both from about 08:39:16 to about 09:14:05.

## The new channel from A to B after step f

The request from A to B of the first verification of step f (09:20:58) answered 200, but the step
printed no handshake from zone A's egress log after it
([`steps/f-remove-old-key.txt`](steps/f-remove-old-key.txt)). The zone gateway keeps its connections
to the attested egress in a pool and closes each after 14 minutes, before the channel under it is cut
at 15 (`deployment/helm/connector-gateway/templates/config.yaml`, lines 94 to 132, and `_helpers.tpl`,
line 163), so the request most likely reused a connection opened before the old key was removed. The
verification was therefore repeated at 09:28:23, more than 14 minutes after the request of step e
(09:11:49, [`steps/e-verify.txt`](steps/e-verify.txt)): the request at 09:28:57 opened a new channel,
`established` with `mutual_attestation`, while only `trust-list-2` was published
([`steps/f-verify-again.txt`](steps/f-verify-again.txt)).

## How the record was prepared

- The step scripts print in Portuguese. The files under `steps/` and `tcr-reads-during-restart.log` are
  an English translation, phrase by phrase, of what they printed, including the keys and values of the
  JSON lines the scripts wrote themselves (for example `zone`, `when`, `results`, `entries`). Every
  time, revision, hash, count, status code and identifier is as printed: a check compared the tokens
  that carry a digit in each file before and after the translation. Two things stay in Portuguese: the
  request ids `facis-chave-HHMMSS`, as they were sent, and the answer step d asks for, `sim` (yes).
- Two local paths were replaced: the zone B kubeconfig in step d's rollback command
  (`<zone B kubeconfig>`), and the path of the TCR read log in step c (now the file name in this
  folder).
- Nothing else needed masking. The record holds no internal network address; the contact email and
  postal address in one of the four entries (`7d3c1e2a`; the other three say `n/a`) are the ones the
  public trust list publishes. The names in it are the demonstrator's public names. The only key
  material is public: the `x` of each Ed25519 key in the `did.json` documents. No private key is in
  the record, and the operator states that none was left in a file on the operator's machine.
- `c-upgrade-values.txt`, the files under `before/` and the `zone-read/` records are as written.
- Where the steps print "full list", they mean the list's four entries with all their fields, as in
  `before/trust-list-before.json`, not the list's header.

## Not in this folder

- The step scripts, and the rehearsal's records.
- The egress log lines themselves: only the counted decisions the steps printed.
- The `zone-read.sh` records of step f's first verification (09:20): its repeat wrote over them, so
  `zone-read/step-f-*` are those of 09:28; the 8/8 counts of the first run are in
  [`steps/f-remove-old-key.txt`](steps/f-remove-old-key.txt).
- The lead's own read-only check of the end state at 09:40 UTC, which the lead reported to the team:
  the `did.json` with only `trust-list-2`, the four entries equal field by field to a copy taken
  before the start, `zone-read.sh` 8/8 in both zones, and the revisions.

## Files

| File | What it holds |
|---|---|
| [`steps/a-snapshot.txt`](steps/a-snapshot.txt) | step a: the state before any change |
| [`steps/b-new-key.txt`](steps/b-new-key.txt) | step b: the new Secret, both keys in `tspa-did`, TCR restarts |
| [`steps/c-upgrade.txt`](steps/c-upgrade.txt) | step c: the gate, the dry runs, the upgrade, the TCR reads during the restart |
| [`steps/d-resign.txt`](steps/d-resign.txt) | step d: the writer's re-sign and rollback |
| [`steps/e-verify.txt`](steps/e-verify.txt) | step e: the verification with both keys published |
| [`steps/f-remove-old-key.txt`](steps/f-remove-old-key.txt) | step f: the old key removed, the cache wait, the first verification |
| [`steps/f-verify-again.txt`](steps/f-verify-again.txt) | step f: the repeated verification with a new channel |
| [`steps/g-delete-old-key.txt`](steps/g-delete-old-key.txt) | step g: the old Secret deleted |
| [`tcr-reads-during-restart.log`](tcr-reads-during-restart.log) | the TCR reads every 20 s while the TSPA restarted in step c |
| [`c-upgrade-values.txt`](c-upgrade-values.txt) | the values step c set on the `tspa` release |
| [`before/did-before-b.json`](before/did-before-b.json) | the `tspa-did` document before step b |
| [`before/did-before-f.json`](before/did-before-f.json) | the `tspa-did` document before step f |
| [`before/trust-list-before.json`](before/trust-list-before.json) | the list's 4 entries in full at step a, without the list's header (`FrameworkInformation`) |
| [`before/entries-before.json`](before/entries-before.json) | the list's 4 entries of step a in summary: `UUID`, `sti` and `teem` |
| `zone-read/step-{a,e,f}-zone-{a,b}/` | `zone-read.sh` in each zone at steps a, e and f (the repeated verification of f): `verdict.txt`, `probe.jsonl`, `environment.json` |
