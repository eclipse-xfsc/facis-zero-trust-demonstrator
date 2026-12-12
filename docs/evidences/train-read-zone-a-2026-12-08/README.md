# The read side of TRAIN on zone A: 8 Dec 2026

Zone A's own Trust Content Resolver (release `ztd-tcr` in `ztd-mgmt`, revision 1, chart `tcr-0.1.0`,
TCR 1.0.5, image `ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator/tcr@sha256:2b98fe1a…`, 1/1 ready)
was asked for zone B's attested gateway through the gateway's own verifier
(`cmd/train-resolve-probe`, `internal/trainresolve`), with the resolver's DID configuration check
required, as both zone files set it. Run of `scripts/train-resolve/zone-read.sh` with `ZONE=a`, commit
`ba0181ae` (tree clean), finished 2026-12-08 11:50:11 UTC. The run changed nothing in the zone: the
script reads the Deployment and opens a port-forward to it.

Reproduce, with zone A's kubectl context:

```
KUBE_CONTEXT=<zone A> ZONE=a scripts/train-resolve/zone-read.sh --out <dir>
```

## Result: 6 checks, all passed

| Case | Presented | Outcome | Code | From the cache | Time |
|---|---|---|---|---|---|
| accepted | `spiffe://zone-b.trust.facis.cloud/gateway` with `227cbcb7…`, the value of `deployment/train/measurements/trust.facis.cloud/zone-b/atls-gateway.json` | accepted, one expected value, the entry's UUID recorded | | no | 3326 ms |
| accepted, again | the same, same verifier | accepted | | yes | 0 ms |
| mismatch | the same identity with `c410ce59…`, zone A's own gateway value (published, for the other gateway) | refused | `CHAN-MEASUREMENT-MISMATCH` | no | 589 ms |
| no-digest | the same identity without a measurement | refused before the resolver is asked | `CHAN-MEASUREMENT-MISMATCH` | no | 0 ms |
| unpublished | `spiffe://zone-b.trust.facis.cloud/not-published` | refused: the pointer resolves, no value under the key | `CHAN-MEASUREMENT-UNPUBLISHED` | no | 544 ms |
| unknown-zone | `spiffe://zone-unknown.trust.facis.cloud/gateway` | refused: no trust list behind the pointer | `CHAN-ZONE-UNKNOWN` | no | 502 ms |

The first case ran about a minute after the resolver's first start (below).

Files: [`verdict.txt`](verdict.txt) (the checks), [`probe.jsonl`](probe.jsonl) (every verification
record, with its reason), [`environment.json`](environment.json).

What this shows: from inside zone A, the resolver walks `zone-b.trust.facis.cloud`'s TRAIN pointer
(DNSSEC-validated), resolves `did:web:tspa.facis.cloud`, verifies the trust-list credential, and
returns for zone B's gateway exactly the measurement the repository records as published for it; the
verifier the gateway runs accepts it and refuses each of the four other cases with its code. The
TRAIN public entry, `tspa.facis.cloud`, is served from zone B: unlike zone B's resolver, zone A's
reads it from another cluster, by its public name, through the HTTPS names its egress policy opens
(`tcr.values.egress.httpsHosts` of the zone file).

## The resolver's answer, asked directly

After the run the resolver was asked once without the verifier: `POST /tcr/v1/resolve` with the issuer
`spiffe://zone-b.trust.facis.cloud/gateway` and the pointer `zone-b.trust.facis.cloud`, through a
port-forward, at 2026-12-08 11:50:35 UTC. It answered 200 with:

| Field | Value |
|---|---|
| the pointer's DID | `did:web:tspa.facis.cloud` |
| `didVerified` | `true` |
| `vcVerified` | `true` |
| the entry | UUID `4989e45c-b9d1-56bd-8794-1a77faaba939`, `spiffe://zone-b.trust.facis.cloud/gateway`, active |
| `TEEM-sha256` | `227cbcb7…`, the value of the measurement record |
| `image-digest` | `sha256:a23205b9…`, the value of the measurement record |

File: [`resolve.json`](resolve.json), the answer as received, indented.

## The install

Zone A ran no resolver before this day. It was installed from zone A's zone file at the commit above,
with the installer and nothing by hand (`scripts/install-zone/install.sh install ztd-tcr`, the
installer's step 12 of 14): release revision 1, deployed 2026-12-08 11:48:51 UTC, with the 8 objects of
`install.sh render ztd-tcr`. The image is the one zone B's resolver runs.

## Not shown here

- **The lane through the mesh.** The verifier ran on the operator's workstation and reached the
  resolver by port-forward, not from the gateway's pod over `atls-gateway-to-tcr`. The resolution
  itself (DNS, DID, credential) ran in the zone; the lane is exercised when the gateways are rolled out.
- **Inside a handshake.** No attested gateway runs on the zones yet; the handshake with the TRAIN
  check is proven on kind (`docs/train-resolve.md`, "What the proofs show").
