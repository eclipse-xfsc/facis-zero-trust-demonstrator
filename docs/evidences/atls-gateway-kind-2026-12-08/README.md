# The two-zone attested channel on kind with the dialer that owns its connection

Run of 2026-12-08, 19:12:25 to 19:28:27 UTC, on a Linux amd64 workstation: two kind clusters
(`kindest/node` v1.35.8, one control-plane and one worker each, Cilium 1.20.2), each installed as a
participant zone with the enrolment server, the attester and the gateway, CMC v0.9.15, images built
from the working tree. Commit `d4a681d2` (tree clean), with the gateway's dialer closing its own
connection in the mutual mode (`internal/atls/conn.go`, `dialOwned`, since `e43f29e2`). Go 1.27.0 in a
container.

```
scripts/verify-atls-gateway/verify.sh --kind --out .dev/verify-atls-gateway
```

## Result

All 49 checks passed (`verdict.txt`), the same steps as the
[run of 30 November](../attestation-provisioning-kind-2026-11-30/README.md) plus the TRAIN negatives and,
per zone and role, the check that the gateway's pods run under the shared account `atls-gateway`.
With the changed dialer:

- each zone's egress gateway dialled the other zone's ingress: both ends recorded one channel with
  mutual attestation, TLS 1.3, the same binding and the peer identity each expected, and the caller's
  request was answered by the peer's echo, both ways;
- the refusals the dialing end takes part in still refuse and pass nothing: its own attester away
  (`atls: local attester unavailable`), a measurement that does not match, is not published, or has no
  trust list or resolver behind it (`CHAN-MEASUREMENT-MISMATCH`, `CHAN-MEASUREMENT-UNPUBLISHED`,
  `CHAN-ZONE-UNKNOWN`, `CHAN-TRUST-UNREACHABLE`), each recorded with no channel, no answer to the
  caller and no request at the echo;
- after each refusal the next call went through.

The measurements in this run are those of the images it built, published by the run in its own trust
lists; the measurements published for the delivered images are not changed by it.

## A first run on the same commit failed one check

A first run on the same commit, 2026-12-08 18:55:46 to 19:11:34 UTC, passed 48 of the 49 checks and
failed one: `zone b: the enrolment server logged no fetch of the signed metadata`. Every other check
passed, the four shared-account checks included. The run above is the one retry, with nothing
changed.

Zone B's enrolment server log, saved by that first run at its end, holds the fetch:
`19:06:07Z ... Received request: GET /metadata-signed/manifest.json` (and again at 19:06:09Z). The pod
had not restarted (`RESTARTS 0`, its log starting at 19:05:52Z). The check ran after zone B's gateway
had passed its startup check, which needs the attester's metadata, so the line was most likely already
in the log when the check read it. The check pipes `kubectl logs` into `grep -q` under
`set -o pipefail` (`scripts/verify-atls-gateway/verify.sh:47` and `:440`): when `grep -q` stops at the
first match, `kubectl` can be ended by a broken pipe and the pipeline then counts as failed although
the line was found. That is the likely cause; the log does not prove it, and a failed `kubectl` call
(its errors are discarded) is not ruled out. The check is not one the final base added: it passed in
the run before the rebase and in the run above. `verify.sh` was not changed by this branch.

## Files

`verdict.txt` and `environment.json` (commit, image digests, node image) as written by the proof;
`calls.txt` and the four gateway roles' decision records (`decisions-*.jsonl`).
The clusters, the registry and the images were deleted after each run.
