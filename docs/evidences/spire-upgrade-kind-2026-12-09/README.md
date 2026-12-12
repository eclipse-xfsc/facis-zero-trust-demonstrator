# A zone's SPIRE upgraded to the pin and rolled back, with the same CA, on kind

Run of 2026-12-09, 11:48 to 11:58 UTC, on a workstation, on commit `f293df66` (tree clean), this record's
parent. The run used a disposable kind cluster with one control plane and one worker (`kindest/node`
v1.35.8, Cilium 1.20.2 with `cni.exclusive=false`). The zone was installed from
`deployment/helm/ztd/ci/values.yaml` through `scripts/install-zone/install.sh`, with seven releases:
`ztd`, `spire-crds`, `spire`, `istio-base`, `istiod`, `istio-cni` and `zone-policy`. Result: **45 checks,
0 failed** (`evidence.md`, `environment.json`). Every sample is in `samples.tsv`.

Reproduce:

```
ZTD_EVIDENCE_DIR=<an empty directory outside the repository> scripts/verify-spire-upgrade/verify.sh
```

## What was upgraded

| | Chart `spire` | SPIRE server and agents | controller-manager | `spire-crds` |
|---|---|---|---|---|
| The zones' release (`scripts/verify-spire-upgrade/fixtures/spire-0.30.2.yaml`) | 0.30.2 | v1.15.3 | 0.7.0 | 0.6.1 |
| The pin (`scripts/install-zone/install.sh`, `deployment/helm/values/spire.yaml`) | 0.30.4 | v1.15.5 | 0.8.0 | 0.6.1 |

The upgrade ran this commit's installer: `install spire-crds`, then `install spire`. The rollback ran the
zones' installer, a copy of the same commit with the 0.30.2 pin and values: `install spire`, then
`install spire-crds`. The CRD step changed no CRD: the chart is 0.6.1 on both sides, and their
generations stayed the same after the upgrade and after the rollback.

## Results

| | Before | After the upgrade | After the rollback |
|---|---|---|---|
| X.509 roots of the trust bundle | one: `6B:DB:41:35:…:84:52:8D` | the same, no other | the same, no other |
| JWT keys of the bundle | one, `NyeeE4QD…` | the same | the same |
| Bundle ConfigMap `spire-bundle` | the server's roots | the same | the same |
| Active X.509 authority | `4b12f83d…` | the same | the same |
| Server volume (keys, datastore) | `spire-data-spire-server-0` | the same claim | the same claim |
| Registration entries | 3 SPIFFE IDs | the same | the same |
| Agents | attested | re-attested: a new agent SVID seen within 96 s of the start | re-attested again, seen within 66 s |
| Caller's SVID | chains to the bundle | renewed: first sample with the new serial 97 s after the phase's first sample | renewed: 51 s after the phase's first sample |
| Server listener (`cmd/tls-probe`) | TLS 1.3 and 1.2 accepted | TLS 1.3 only; 1.2, 1.1 and 1.0 refused with `protocol version not supported` | TLS 1.2 accepted again |
| Controller-manager | — | a recreated pod got its entry; the old pod's entry went | the same |

**No gap.** The sampler took 34 samples through the upgrade and 23 through the rollback, at most 5 s
apart. In every sample:
- the call of the lane `ztd-policy-evaluator` → `tsa-policy-engine` through both proxies answered 200;
- the caller proxy's SVID was valid at that moment and chained to the root recorded before the upgrade.

The server was not ready in 5 samples during the upgrade and in 3 during the rollback, and the agent in 17
and in 8. The caller's proxy kept its SVID through those windows; the new serial appeared after the agent
restarted (the proof does not check the new SVID's issuance time).

## Limits

- **One worker.** The cluster runs one agent, so the window in which an agent of one release faces a
  server of the other is short. The lane stayed up throughout, but the run does not isolate an agent of
  v1.15.3 talking to a server that requires a post-quantum key exchange.
- **A young CA.** The CA is minutes old and has no prepared or old authority. A zone's bundle may hold one
  from its own rotations, which the 24 h CA TTL drives, not the upgrade.
- **The server log.** The excerpt in `evidence.md` is the filtered log of the server container at the end
  of each phase (24 and 23 lines read, none matching). An empty excerpt does not show that no handshake
  failed: the probes' own refused handshakes do not appear in it either.
- **Expiry and handshakes.** With a 4 h SVID TTL nothing can expire within the run, so the validity part
  of the gap check cannot fail. A lane call may ride a connection between the proxies opened before the
  upgrade, and the callee's SVID is not sampled. The run therefore does not show a new mutual TLS
  handshake made with renewed SVIDs on both sides.
- **Not a zone.** kind proves neither the provider's storage nor its network. On a zone, the upgrade is
  followed by read-only checks, never by `scripts/verify-mesh-identity/verify.sh`, which uninstalls the
  zone first and so replaces its root CA. The checks: the bundle's roots and the active authority compared
  with those recorded before the upgrade, the agents ready on every node, and every meshed pod's
  certificate verified against the bundle, as the readback
  [`readback.sh`](../bdd-mesh-zones-2026-11-24/readback.sh) reads it.
