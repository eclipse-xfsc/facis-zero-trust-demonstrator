# The IF-01 feed read by the demonstrator's ORCE, on kind: 4 Dec 2026

A run of `scripts/verify-if01-central-feed/kind.sh` on a workstation (Docker 28.5.1 on arm64) after
the feed's reader became the ORCE this repository deploys: release `orce` in namespace `ztd-orce`,
admitted by its two pod labels, `app.kubernetes.io/name: orce` and `app.kubernetes.io/instance: orce`
([`values.yaml`](values.yaml)). The records of 3 Dec
([first](../if01-central-feed-kind-2026-12-03/README.md),
[with the stamp](../if01-central-feed-kind-2026-12-03-stamp/README.md)) used a stand-in reader in a
namespace named `xfsc-orce-dev` with the first label only; what they show of the route is unchanged.

Verdict: **11 of 11** ([`verdict.txt`](verdict.txt)). The run's commit and versions are in
[`run.txt`](run.txt), and the readers' pods with their labels at the end of [`objects.txt`](objects.txt).

## What is new in this run

| Check | Result |
|---|---|
| `reader-reads-snapshot` | the reader with both labels in `ztd-orce` reads the snapshot and the events 0, 1, 2 over TLS 1.3 |
| `partial-refused` (new) | a pod of `ztd-orce` with `app.kubernetes.io/name: orce` only gets no connection: both labels are required |
| `unlabelled-refused`, `outsider-refused` | a pod of `ztd-orce` without labels, and a pod with both labels in another namespace, get no connection |

The other seven checks are those of 3 Dec.

## What changed in the proof itself

- The entry's files are written with their lines as an argument, and each write is checked by the
  file's growth. Before, the lines went over the stdin of `kubectl exec`, and with kubectl 1.37.2
  some files arrived empty without an error (four runs out of four on this workstation, a different
  file each time, the unchanged script of the day before included); the run then failed later, on
  checks that have nothing to do with the cause.
- A refusal counts only when it is curl's own error (60 for the certificate, 35 for the handshake,
  28 with "Failed to connect" for no connection). Before, any failure of the `kubectl exec` counted, so a check aimed at
  a pod that does not exist would have passed.
- The three checks on refused sources compare each status with 404. Before, 400, 440 or 000 passed
  too.
- An event stream without an `id:` line, or a failed read of the forwarder's counters, ends in a
  FAIL verdict. Before, either stopped the run without one.

## What this record does not show

- The route on the IONOS cluster: nothing of it is installed there.
- The ORCE reading the feed. The reader here is a curl pod with the ORCE's labels; the ORCE chart
  (`deployment/helm/orce`) has no value yet for the feed's address or for mounting the feed's CA, and
  no flow of the image reads the feed.
