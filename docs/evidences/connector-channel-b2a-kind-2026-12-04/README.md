# The Connector's zone gateway inside the attested channel, B → A, on kind

Run of 2026-12-03, 18:55 to 19:28 UTC, on a workstation (Apple silicon): two kind clusters
(`kindest/node` v1.35.8, one control-plane and one worker each, Cilium 1.20.2 with
`cni.exclusive=false`), set up by `scripts/verify-connector-channel/kind.sh` with `DIRECTION=b-a` on top
of the two zones of `scripts/verify-atls-gateway/` (participant zones through `scripts/install-zone`:
umbrella, SPIRE, Istio sidecar mode, zone-policy, `ztd-estserver`, `ztd-cmcd` and `ztd-atls-gateway`);
CMC v0.9.15, Envoy v1.36.10, Helm 4.1.3, kind v0.33.0, Go 1.27.0; images built from the working tree for
`linux/arm64`, the platform of these nodes. Commit `86086231` (tree clean), which adds `DIRECTION` to
`kind.sh` and the caller and entry zones to `verify.sh`. Thirty-three minutes from two empty clusters to
the verdict: the two-zone proof of the attested gateway, whose own 27 checks passed first (18:55 to
19:14 UTC), and the composition's releases took most of them; the composition's six checks took under
two (19:26:53 to 19:28:16 UTC, `environment.json`).

Reproduce:

```
DIRECTION=b-a ZTD_EVIDENCE_DIR=<an empty directory outside the repository> scripts/verify-connector-channel/kind.sh
```

This is the mirror of [connector-channel-kind-2026-11-30](../connector-channel-kind-2026-11-30/README.md):
the same steps and the same six checks, with the zones swapped. That record's run (A → B) was not
repeated here.

## What the run set up

| Zone | Namespace | Releases and fixtures |
|---|---|---|
| B | `ztd-data` | the attested gateway reduced to its egress, admitting the two zone gateways; `ztd-connector-gateway` and `ztd-unlisted-gateway` (channel mode, `peer.name` `zone-a`, `peer.serverName` `ztd-edge.ztd-m3-a.svc.cluster.local`, a client certificate each under the same CA, `egress.channel.maxConnections` 60 each); the caller |
| A | `ztd-m3-a` | the attested gateway moved there, ingress only, `ingress.upstream` the entry on 8443 (`protocol: tls`); `ztd-edge` (`ingress.behindChannel`, `ingress.peerAllowList` on with `zone: a`, `ClusterIP`); the stand-in Participant |
| A | `ztd-train` | Keycloak's test realm, the TSPA image built from the working tree, the issuer's DID document over HTTPS under a CA of the run; the trust list names one counter-connector, `did:web:connector-b.facis-ztd.local` (the certificate of `ztd-connector-gateway`), not `did:web:connector-x.facis-ztd.local` (`ztd-unlisted-gateway`) |

## Result

| Check | Result |
|---|---|
| `request-through-channel`: zone B's caller → `ztd-connector-gateway` → attested egress → channel → attested ingress → `ztd-edge` → Participant | PASS: 200, body `through-channel-f9feea37a2f3` echoed |
| `records-per-hop` | PASS: the zone gateway recorded `peer` `ztd-edge.ztd-m3-a.svc.cluster.local`, role `egress:zone-a`, `upstream` the attested egress Service on 8080; both attested gateways recorded one channel, `mutual_attestation`, TLS 1.3 (772), binding `7fc703de04e52373…` at both ends (zone B's egress with peer `spiffe://zone-a/gateway`, zone A's ingress with peer `spiffe://zone-b/gateway`); the allow list recorded `allowed` for `did:web:connector-b.facis-ztd.local`; the entry recorded the request, 200, `upstream` the Participant's Service (`records-through-channel.jsonl`) |
| `allow-list-refuses` | PASS: through `ztd-unlisted-gateway`, 403 `CHAN-ZONE-UNKNOWN` (`{"error":"peer_not_listed",...}`); the allow list recorded `denied` for `did:web:connector-x.facis-ztd.local`, the entry a 403 with flag `UAEX` and no upstream (`records-allow-list.jsonl`) |
| `entry-not-reachable` | PASS: `ztd-edge` is `ClusterIP` with no node port, the one exposed Service of `ztd-m3-a` is `ztd-atls-gateway-ingress`; a probe pod of `ztd-m3-a` with its mesh proxy running (`istio-validation,istio-proxy,probe`), a lane to the entry at both ends and the client certificate of `ztd-connector-gateway` got no answer (curl exit 35 in the TLS handshake, status `000`), and the entry recorded no request from it |
| `no-lane-out` | PASS: no policy of the zone gateways names an address or selects their accounts; a pod with the account and labels of `ztd-connector-gateway` got no answer from zone A's attested ingress (status `000`), which recorded no new handshake |
| `channel-recovers` | PASS: zone B's attested egress pod replaced, the next request was answered 200, body `after-cut-33bee0e04163`, over a new channel: binding `450952b3e175a508…`, other than the first, `mutual_attestation` at both attested gateways (`records-channel-recovers.jsonl`) |

`verdict.txt`: `verdict: all checks passed`, six checks. Exit status 0.

The records here: `verdict.txt`, `environment.json` (commit, dirty flag, versions, image digests),
`calls.txt`, `records-through-channel.jsonl`, `records-allow-list.jsonl`, `records-channel-recovers.jsonl`,
`records-<release>.jsonl`, `decisions-b-egress.jsonl` (zone B's attested egress pod at the end of the run,
the one that replaced the first), `decisions-a-ingress.jsonl` (zone A's attested ingress) and
`decisions-allow-list.jsonl`. With `DIRECTION=b-a` the decision files are named after the zone that wrote
them. The installer logs, the zone files and release values and the two-zone proof's own run directory
stay in the run directory.

**Addresses.** `verify.sh` writes cluster addresses as their Service through `sed -E -i`, which is GNU
sed's form; on this workstation's BSD sed the in-place rewrite did not happen, and the run directory
kept the raw cluster addresses. The files committed here were rewritten after the run with the same
rules (`203.0.113.56:` as `<ztd-atls-gateway-egress>:`, `203.0.113.21:` as `<ztd-participant>:`); no
peer node address appeared in them. The script's `sed -i` is unchanged by this record.

## What it does not show

- The composition's A → B direction at this commit: it is the 30 Nov record's, and the change made
  for B → A leaves `kind.sh`'s default (`DIRECTION=a-b`) the same steps as before.
- Both directions at once: one attested gateway release per zone, in one namespace, so each direction
  is its own run.
- The other limits of the 30 Nov record hold here unchanged, with the zones swapped: two zones on one
  workstation over kind's Docker network, mock evidence, the run's own trust list and DID host, kind's
  `ztd-m3-a` without `mesh.namespaceProxyImages`, the retry and the 14-minute duration configured and
  not observed, the channel cut by replacing the egress pod, `ingress.perNode` not exercised, nothing
  installed on the zones.
- Zone A has no M3 namespace and no entry on the zones (`deployment/helm/ztd/zones/zone-a.yaml`): kind
  creates `ztd-m3-a` from the routing fixture; B → A on the zones would need both.
- The images were built for `linux/arm64`, not `linux/amd64` as the release pipeline builds them.

The addresses of the cluster and the zone in this record are replaced by documentation addresses (RFC 5737,
`203.0.113.0/24`), the same address always by the same one; nothing else is changed.
