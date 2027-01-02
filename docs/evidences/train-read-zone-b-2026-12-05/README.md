# The read side of TRAIN on zone B: 5 Dec 2026

Zone B's own Trust Content Resolver (release `ztd-tcr` in `ztd-mgmt`, revision 10, chart `tcr-0.1.0`,
TCR 1.0.5, image `ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator/tcr@sha256:2b98fe1a…`, 1/1 ready)
was asked for zone A's attested gateway through the gateway's own verifier
(`cmd/train-resolve-probe`, `internal/trainresolve`), with the resolver's DID configuration check
required, as both zone files set it. Run of `scripts/train-resolve/zone-read.sh` with `ZONE=b`, commit
`1e44367e` (tree clean), finished 2026-12-05 21:39:49 UTC. Nothing in the zone was changed: the
script reads the Deployment and opens a port-forward to it.

Reproduce, with zone B's kubectl context:

```
KUBE_CONTEXT=<zone B> ZONE=b scripts/train-resolve/zone-read.sh --out <dir>
```

## Result: 6 checks, all passed

| Case | Presented | Outcome | Code | From the cache | Time |
|---|---|---|---|---|---|
| accepted | `spiffe://zone-a.trust.facis.cloud/gateway` with `c410ce59…`, the value of `deployment/train/measurements/trust.facis.cloud/zone-a/atls-gateway.json` | accepted, one expected value, the entry's UUID recorded | | no | 504 ms |
| accepted, again | the same, same verifier | accepted | | yes | 0 ms |
| mismatch | the same identity with `227cbcb7…`, zone B's own gateway value (published, for the other gateway) | refused | `CHAN-MEASUREMENT-MISMATCH` | no | 500 ms |
| no-digest | the same identity without a measurement | refused before the resolver is asked | `CHAN-MEASUREMENT-MISMATCH` | no | 0 ms |
| unpublished | `spiffe://zone-a.trust.facis.cloud/not-published` | refused: the pointer resolves, no value under the key | `CHAN-MEASUREMENT-UNPUBLISHED` | no | 523 ms |
| unknown-zone | `spiffe://zone-unknown.trust.facis.cloud/gateway` | refused: no trust list behind the pointer | `CHAN-ZONE-UNKNOWN` | no | 511 ms |

Files: [`verdict.txt`](verdict.txt) (the checks), [`probe.jsonl`](probe.jsonl) (every verification
record, with its reason), [`environment.json`](environment.json).

What this shows: from inside zone B, the resolver walks `zone-a.trust.facis.cloud`'s TRAIN pointer
(DNSSEC-validated), resolves `did:web:tspa.facis.cloud`, verifies the trust-list credential, and
returns for zone A's gateway exactly the measurement the repository records as published for it; the
verifier the gateway runs accepts it and refuses each of the four other cases with its code.

## The zone file reproduces the running resolver

Zone B's resolver was installed by hand on 2 Dec 2026. With the commit above, zone B's zone file
declares it (`tcr`), and the installer renders it from there (`install.sh render ztd-tcr`, the resolvers
read from the cluster DNS Service). That render was compared with `helm get manifest ztd-tcr` on the
zone: the same 8 objects, identical once comments and blank lines are set aside. Installing from the
zone file therefore changes nothing on zone B.

## Not shown here

- **The lane through the mesh.** The verifier ran on the operator's workstation and reached the
  resolver by port-forward, not from the gateway's pod over `atls-gateway-to-tcr`. The resolution
  itself (DNS, DID, credential) ran in the zone; the lane is exercised when the gateways are rolled out.
- **Zone A.** Zone A runs no resolver yet. Its zone file now installs one; the same script with
  `ZONE=a` is its proof, after the install.
- **Inside a handshake.** No attested gateway runs on the zones yet; the handshake with the TRAIN
  check is proven on kind (`docs/train-resolve.md`, "What the proofs show").
