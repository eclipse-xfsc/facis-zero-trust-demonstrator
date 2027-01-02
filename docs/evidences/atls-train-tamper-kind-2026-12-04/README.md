# A tampered measurement refused inside the attested channel, on kind

Run of 2026-12-03, 19:46 to 20:03 UTC, on a workstation (Apple silicon): the two kind zones of
`KEEP=1 scripts/verify-atls-gateway/verify.sh --kind` (`kindest/node` v1.35.8, Cilium 1.20.2, participant
zones through `scripts/install-zone`, CMC v0.9.15, Go 1.27.0, Helm 4.1.3, kind v0.33.0, images built from the
working tree for `linux/arm64`), whose own 27 checks passed first (19:46:14 to 20:01:29 UTC,
`atls-gateway-verdict.txt`, `atls-gateway-environment.json`), then
`scripts/verify-atls-gateway/train-tamper.sh` on the kept clusters (20:01:30 to 20:03:20 UTC,
`environment.json`). Commit `be418863` (tree clean). The clusters and the registry were removed after the
run.

Reproduce:

```
KEEP=1 scripts/verify-atls-gateway/verify.sh --kind --out <dir>
scripts/verify-atls-gateway/train-tamper.sh --out <dir>
kind delete cluster --name ztd-atls-a; kind delete cluster --name ztd-atls-b; docker rm -f kind-registry-atls
```

This is the scenario tamper of [docs/scenarios.md](../../scenarios.md) (Tampered measurement): the
published expected measurement is changed and the next handshake is refused with
`CHAN-MEASUREMENT-MISMATCH`. It is not the startup tamper of `verify-atls-gateway` (step 11, zone A's own
configuration changed, the gateway refusing to start), which ran and passed as part of the 27 checks.

## What the run set up

| Zone | Where | What |
|---|---|---|
| A | `ztd-mgmt/tcr` | one pod under the lane `atls-gateway-to-tcr`'s label (`app.kubernetes.io/name: tcr`) and account (`tcr`): `scripts/train-publish/fake_tspa.py` on `127.0.0.1:16003` and `scripts/train-resolve/fake_tcr.py` on 8087 (`--pointer zone-b=train-tamper.kind.local`), both on `PYTHON_IMAGE` (`python:3.13-slim` by index digest, `scripts/tools/pins.env`); Service `tcr` |
| A | `ztd-data` | `ztd-atls-gateway` upgraded through `scripts/install-zone` with `train: {enabled: true, tcr: http://tcr.ztd-mgmt.svc.cluster.local:8087, ttlSeconds: 10}` (both roles; the rendered egress configuration was read back) |
| host | port-forward | `scripts/train-publish/publish.sh` writing the entry for `spiffe://zone-b/gateway` into the stand-in TSPA's list |

The published baseline is `attestation-provision record --zone deployment/attestation/zone-b.json
--component atls-gateway` (`record-b-baseline.json`): the component's `TemplateHash`,
`227cbcb7807d7f2088d20b8f4e7e8a6b45c17814431951d3a693e262c1b5f556`, the same value as
`deployment/train/measurements/trust.facis.cloud/zone-b/atls-gateway.json`. The tampered value is a
random SHA-256 digest outside the set, `2046cf3f09b5…` (`record-b-tampered.json`).

## Result

| Check | Result |
|---|---|
| `accepted` (A → B) | PASS: 200, `accepted-24432a5d83d4` echoed and logged by zone B's echo (`echo-b.log`); zone A's egress recorded `established`, peer `spiffe://zone-b/gateway`, `train` with the publisher's entry `4989e45c-…`, `expectedCount` 1, not from the cache (`established-accepted.json`) |
| `accepted` (B → A) | PASS: 200, `control-0f8a8f6d66cd` (`echo-a.log`); zone A's ingress, which checks the same peer, recorded `established` with the same entry |
| `tamper`: the set replaced | PASS: `publish.sh prune` with the tampered record; the public list read back holds `["2046cf3f…"]` alone (`publications.jsonl`, `calls.txt`) |
| `tamper`: A → B refused | PASS: after the 10 s cache window the call got no answer (curl exit 56, status `000`); zone A's egress recorded `{"decision":"refused","reason":"atls: peer rejected by verifier","peer":"spiffe://zone-b/gateway","code":"CHAN-MEASUREMENT-MISMATCH","detail":"the peer presented 1 measurement(s) [227cbcb7807d...], TRAIN expects 1 value(s) [2046cf3f09b5...]"}` and no `established`; zone B's echo has no line of the call (`refused-tampered.json`, `echo-b.log`) |
| `tamper`: B → A refused | PASS: no answer (curl exit 52); zone A's ingress recorded the same refusal for `spiffe://zone-b/gateway`; zone A's echo has no line of the call (`refused-tampered-ingress.json`, `echo-a.log`) |
| `restore` | PASS: `prune` with the baseline record, the list read back as `["227cbcb7…"]`; after the window the next A → B call was answered 200 (`restored-5be28bee7c89`, logged by zone B's echo) over a channel recorded with the TRAIN entry (`established-restored.json`) |

`verdict.txt`: `verdict: all checks passed`, six checks. Exit status 0.

**The value published equals the value presented.** The refusal's `detail` names the digest zone B's
gateway presented, `227cbcb7807d…`: the `TemplateHash` that `attestation-provision record` computed from
`deployment/attestation/zone-b.json`. With that value published, both of zone A's roles accepted zone B's
gateway. The gateway extracts every successful artifact of the verified attestation result
(`internal/atls/peer.go`, `measurements`); CMC's software verifier reports a verified container event
with the event's own hash (`verifier/sw.go` in CMC v0.9.15), which the measurement log rendered by
`internal/atls/provision` sets to the `TemplateHash`. Before this run that equality had not been
observed end to end: the gateway's unit tests use attesters that present no container measurement.

The resolver was asked five times (`tcr.jsonl`), each for `{"issuer":"spiffe://zone-b/gateway",
"trustSchemePointers":["zone-b"]}`, one per call: the egress and the ingress hold their own caches, and
every call after a change came after the 10 s window.

The records here: `verdict.txt`, `environment.json`, `calls.txt`, the two measurement records,
`publications.jsonl` (the publisher's three runs: publish, prune to the tampered value, prune to the
baseline), `tcr.jsonl` (the resolver's requests), `decisions-a-egress.jsonl` and
`decisions-a-ingress.jsonl` (zone A's gateway pods with the `train` block, from their start),
`established-*.json` and `refused-*.json` (the decisive records), `echo-a.log` and `echo-b.log` (the echo
lines of the script's calls), and the two-zone proof's `atls-gateway-verdict.txt` and
`atls-gateway-environment.json`. No secret is in any of them: the publisher's client secret was generated
for the run and handed to the stand-in through a Secret.

## Earlier attempt

The first run of the script, on the kept zones of an earlier two-zone run at `91e8cf9d` (19:28 to 19:45
UTC), passed the A → B checks (accepted, tampered and refused with `CHAN-MEASUREMENT-MISMATCH`, restored)
and failed two: the script expected zone A's ingress to check zone A's own published value on a B → A
call, but the ingress checks its peer, zone B's gateway, so the B → A call was accepted with zone B's
entry and refused once zone B's value was tampered. The script was wrong, not the gateway; `be418863`
corrects the two expectations and publishes zone B's record only. That two-zone run also failed one of
its own 27 checks, `zone a: the enrolment server logged no fetch of the signed metadata`, with every
other check passing (the attester did start with the metadata, and the gateway's startup check
verified the zone's evidence); the pod whose log was read was replaced later in that run, so the cause
was not established. The same check passed in this run and in the B → A composition run before it.

## What it does not show

- The real Trust Content Resolver and TSPA: the resolver and the list are the repository's stand-ins
  (`scripts/train-resolve/README.md` lists what the stand-in does not do: DID resolution, the
  credential's signature, DNSSEC). The real TCR's path is in
  [docs/train-resolve.md](../../train-resolve.md).
- The scenario's operator hook (`POST /scenario/tamper`, the lock, the reset through ORCE) and IF-01
  `channel_state` events: the gateway records its JSON decision, which is what is shown here.
- The scenario's 300 s trust-list window: the run uses `ttlSeconds: 10`.
- "No `guard-b` decision": this composition has no guard; zone B's echo, the entry's upstream here,
  stands in for it.
- The mutual direction, zone B's gateway checking zone A's: zone B has no `train` block.
- Mock evidence: CMC's software driver over a measurement log rendered from Git, as in the two-zone
  proof; nothing measures the running container.
- The images were built for `linux/arm64`, not `linux/amd64` as the release pipeline builds them.
