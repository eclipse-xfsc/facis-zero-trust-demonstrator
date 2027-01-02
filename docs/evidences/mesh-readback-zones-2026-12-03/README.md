# Mesh identity readback on both zones after the move to the final trust domains: 3 Dec 2026

Read-only readback of zone A (`zerotrust-a`, read 2026-12-03 18:47:18 UTC) and zone B (`zerotrust-b`,
18:47:37 UTC), after both zones were reinstalled on 2 December under `zone-a.trust.facis.cloud` and
`zone-b.trust.facis.cloud`. Script: [`../bdd-mesh-zones-2026-11-24/readback.sh`](../bdd-mesh-zones-2026-11-24/readback.sh),
unchanged, run with each zone's administrator kubeconfig. It reads the mesh daemons per node, the
`PeerAuthentication` modes, the SPIRE server's bundle, and, for each running meshed pod of the plane
namespaces, the certificate held by its proxy (`pilot-agent request GET config_dump`, through
`kubectl exec`). Nothing was installed, changed or restarted.

| | Zone A | Zone B |
|---|---|---|
| Nodes Ready | 3 of 3 | 3 of 3 |
| `istio-cni-node`, `spire-agent` ready | 3 of 3, 3 of 3 | 3 of 3, 3 of 3 |
| SPIRE bundle subject | `CN=zone-a.trust.facis.cloud` | `CN=zone-b.trust.facis.cloud` |
| `PeerAuthentication` | every one `STRICT` | every one `STRICT` |
| Meshed pods read | 6, on 3 nodes | 11, on 2 nodes |
| Own SPIFFE ID (`spiffe://<trust domain>/ns/<ns>/sa/<sa>`) and verifies against the bundle | 6 of 6 | 11 of 11 |
| Proxy is a native sidecar | 6 of 6 | 11 of 11 |

Records: [`zone-a-mesh-readback.txt`](zone-a-mesh-readback.txt), [`zone-b-mesh-readback.txt`](zone-b-mesh-readback.txt).
In both the names of the nodes are replaced by `node-<n>`: numbered per zone (zone A's `node-1` is not zone
B's), the same node always by the same number. Nothing else is changed.

## What this does not show

- It is a readback of identities and modes, not a traffic test. The per-node traffic-capture proof of
  ZT-01 and ZT-58 and the plaintext-denial probes were not run again; their limits in the
  [24 November record](../bdd-mesh-zones-2026-11-24/README.md) (no caller address in the denial line,
  one zone B probe's log not collected) still stand.
- On zone B the meshed pods sit on two of the three nodes; the third node runs the mesh daemons but no
  meshed pod of the plane namespaces.
