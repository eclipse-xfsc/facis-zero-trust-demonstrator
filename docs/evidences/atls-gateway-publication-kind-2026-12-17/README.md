# The two-zone attested channel on kind, each gateway publishing its own measurement before it is deployed

Run of 2026-12-17, 20:55:28 to 21:24:43 UTC, on a macOS arm64 workstation: two kind clusters
(`kindest/node` v1.35.8, one control-plane and one worker each, Cilium 1.20.2), each installed as a
participant zone with the enrolment server, the attester and the gateway, CMC v0.9.15, images built
from commit `c3905655f5aa51add161ba4239e3a335231e4cbd` (tree clean), Go 1.27.0.

```bash
ATLS_CLUSTER_PREFIX=ztd-two-zones ATLS_REGISTRY_NAME=kind-registry-two-zones ATLS_HOST_REGISTRY=127.0.0.1:5017 \
  scripts/verify-atls-gateway/verify.sh --kind --out <dir>
```

The three variables only name the clusters and the registry, so that the run can stand beside others.

## Result

All 49 checks passed (`verdict.txt`): 47 are those of the
[run of 8 December](../atls-gateway-kind-2026-12-08/README.md), and two say who publishes. What is different from that run:

- There a publisher wrote each gateway's measurement into the other zone's list before the gateways were installed. Here
  the deployment of each gateway does, with the installer's publication step, and reads it back before it rolls out.
- Each gateway now asks TRAIN for its own measurement when it starts, and these found it; that one does not serve without
  it is in the [other record](../atls-train-publication-kind-2026-12-17/README.md) of the row. One TRAIN answers
  both zones in the framework; here each zone has a stand-in of its own, so the script also writes each gateway into
  its own zone's list, which is the one that answers this question.
- Both zones' gateways run one image and one configuration, so they have one measurement. What tells them apart is the
  identity, and the TRAIN entry behind it: each end recorded the other zone's entry, which is the one the peer itself
  started on.

What it shows:

- **The deployment**: each zone's gateway published its measurement into the other zone's list, under the identity in
  its own certificate, before its pods were created, and each role verified its own evidence before serving.
- **The channel, both ways**: the caller's request was answered by the peer zone's echo, and both ends recorded one
  channel: mutual attestation, TLS 1.3, the same binding, the peer identity each expected, and the TRAIN entry that
  vouched for the peer.
- **The refusals, in both roles of zone B's gateway**: zone A's measurement is another one in the list
  (`CHAN-MEASUREMENT-MISMATCH`), is not in it (`CHAN-MEASUREMENT-UNPUBLISHED`), the zone has no trust list
  (`CHAN-ZONE-UNKNOWN`), or TRAIN does not answer (`CHAN-TRUST-UNREACHABLE`). Each time nothing was established, the
  caller got no answer and the echo no request. With the measurement published again the calls went through.

## Limits

- A gateway keeps what TRAIN answered for a while, so an entry that is deleted is honoured until that window ends: the
  run shows a call inside it being served, and the refusal after it. The window is 20 seconds in this proof, to keep it
  short; the gateway's own is 300 seconds.
- The trust lists and the resolvers are the stand-ins of the proof, on kind. This run says nothing of the zones.
- The four refusals are of zone A's measurement as zone B sees it; zone A's own lookups are only shown accepting.

## Files

`verdict.txt` and `environment.json` (commit, image digests, node image) as written by the proof; `calls.txt` and the
four gateway roles' decision records (`decisions-*.jsonl`); and `train-publish-*.txt`, what the publisher answered for
its writes of the other zone's gateway in each zone's list, the first by that gateway's own deployment. The clusters and
the registry were deleted after the run.
