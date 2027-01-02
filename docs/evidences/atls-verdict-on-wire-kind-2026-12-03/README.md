# The verification result on the wire, on kind

Run of 2026-12-03, 22:40 to 22:58 UTC, on a workstation (Apple silicon): the two kind zones of
`KEEP=1 scripts/verify-atls-gateway/verify.sh --kind` (`kindest/node` v1.35.8, CMC v0.9.15, Go 1.27.0,
images built from the working tree for `linux/arm64`), whose own 27 checks passed (22:40:15 to
22:56:24 UTC, `gateway/`, `atls-gateway-verdict.txt`, `atls-gateway-environment.json`), then
`scripts/verify-atls-gateway/train-tamper.sh` on the kept clusters (22:56:27 to 22:58:27 UTC,
`environment.json`). Commit `d4446517` (tree clean): the wrapper decides on the peer before CMC sends
its handshake-complete message (`5bb70055`, [the verification result on the
wire](../../attested-channel.md#the-verification-result-on-the-wire)), and the tamper script records
zone B's side of each refused handshake (`d4446517`). The clusters and the registry were removed
after the run.

Reproduce:

```
KEEP=1 scripts/verify-atls-gateway/verify.sh --kind --out <dir>
scripts/verify-atls-gateway/train-tamper.sh --out <dir>
kind delete cluster --name ztd-atls-a; kind delete cluster --name ztd-atls-b; docker rm -f kind-registry-atls
```

The set-up is that of [the earlier tamper run](../atls-train-tamper-kind-2026-12-04/README.md): the
TSPA and TCR stand-ins in zone A, zone A's gateway with the `train` block (`ttlSeconds: 10`), zone B's
gateway measurement published from `deployment/attestation/zone-b.json`
(`227cbcb7807d…`, `record-b-baseline.json`), then replaced by a random digest
(`d41b01feac66…`, `record-b-tampered.json`) and restored.

## Result

`verdict.txt`: `verdict: all checks passed`, eight checks (the six of the earlier run and two new).

| Check | Result |
|---|---|
| two-zone proof | PASS, 27 of 27 (`gateway/verdict.txt`): channels both ways, mutual attestation, TLS 1.3, one binding at both ends; the stranger, the attester away and the tampered start refused |
| `accepted` (A → B, B → A) | PASS: 200 both ways (`accepted-1752909416aa`, `control-a9bccb2626c9`), zone A's egress and ingress recorded `established` with the TRAIN entry |
| `tamper`: set replaced | PASS: the public list read back holds `["d41b01feac66…"]` alone |
| `tamper`: A → B refused | PASS: no answer (curl exit 56); zone A's egress recorded `refused`, `atls: peer rejected by verifier`, `CHAN-MEASUREMENT-MISMATCH`, detail `the peer presented 1 measurement(s) [227cbcb7807d...], TRAIN expects 1 value(s) [d41b01feac66...]` (`refused-tampered.json`); zone B's echo has no line of the call |
| `tamper`: zone B's ingress told (new) | PASS: zone B's ingress recorded `{"role":"ingress","decision":"refused","reason":"atls: peer not attested"}` and no `established` for that call (`refused-tampered-b-ingress.json`) |
| `tamper`: B → A refused | PASS: no answer (curl exit 56); zone A's ingress recorded the same `CHAN-MEASUREMENT-MISMATCH` refusal (`refused-tampered-ingress.json`); zone A's echo has no line of it |
| `tamper`: zone B's egress told (new) | PASS: zone B's egress recorded `{"role":"egress","decision":"refused","reason":"atls: peer not attested"}` and no `established` (`refused-tampered-b-egress.json`) |
| `restore` | PASS: the baseline back, the next A → B call answered 200 (`restored-eb5e3806871e`) over a channel recorded with the TRAIN entry |

**What zone B received.** Zone B's gateway verified zone A's genuine gateway with verdict success in
both handshakes; it refused them as not attested only because zone A's handshake-complete message
carried `success: false`. That is the only failure CMC reports to it after its own verification
passed (`attestedtls/attestation.go`, `aTlsHandshakeComplete`, "peer … reports failed attestation"),
and the wrapper reports it as `ErrNotAttested`. Before `5bb70055` zone A sent `success: true` here,
and zone B's end could record a channel that zone A then closed (the earlier run did not record zone
B's side). The gateway's decision record keeps the
sentinel, not the message text; the message itself is read on the wire by
`TestListenerVerdictOnTheWire` and `TestDialerVerdictOnTheWire` (`internal/atls`), which show
`{"version":"1.2.0","success":false,"error":"verifier …: failed to attest …: attestation report
verification failed"}` for a warn verdict, evidence past its validity and a refusal by the
`PeerVerifier`, and `success: true` for an accepted peer.

The resolver was asked five times (`tcr.jsonl`, besides its health probes), each for
`spiffe://zone-b/gateway`, as in the earlier run.

The records: `verdict.txt`, `environment.json`, `calls.txt`, the two measurement records,
`publications.jsonl`, `tcr.jsonl`, `decisions-{a,b}-{egress,ingress}.jsonl` (the four roles' decisions
from the scenario's start), `established-*.json` and `refused-*.json` (the decisive records),
`echo-a.log`, `echo-b.log`, the two-zone proof's `atls-gateway-verdict.txt` and
`atls-gateway-environment.json`, and in `gateway/` the two-zone proof's record as the BDD rows read it
(`verdict.txt`, `environment.json`, `calls.txt`, its four decision logs, `tampered-ingress-a.log`). No
secret is in any of them; the kubeconfigs and the zone values were not copied.

## BDD

ZT-68 is decided from this record (`BDD_ATLS_TAMPER_RECORD` this directory, `BDD_ATLS_GATEWAY_RECORD`
`gateway/`), with the wire tests above; ZT-32 from the wire tests alone (strict). Both passed, as did
ZT-29, ZT-30, ZT-63, ZT-65, ZT-66, ZT-69 and ZT-70 against the same records. `TestToldRecordDecider`
accepts this record and refuses the earlier tamper record, which has no record of zone B's side.

## What it does not show

The limits of the earlier run hold: the TCR and TSPA are the repository's stand-ins, the scenario's
operator hook and 300 s window are not exercised, zone B's gateway has no `train` block, the evidence
is CMC's software driver, the images are `linux/arm64`, and the zones are kind clusters on one
workstation, not the demonstrator's zones.
