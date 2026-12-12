# The OCM wallet lane on zone B

Installed on zone B (context `zerotrust-b`) on 2026-12-08 with the values of
`deployment/helm/values/ocm-wallet/zone-b`, from the tree at the commit
[`environment.json`](environment.json) names, by the steps of that directory's README (the steps
of [OCM wallet, installing on a zone](../../ocm-wallet.md#installing-on-a-zone), with the wallet's
token issued after the Service-first step and by the recovery, the zone installer not being run:
the zone's store was bootstrapped earlier). The zone's owner agreed each step and supplied the DNS
record and the certificate. Releases, chart versions, revisions and image digests as deployed are
in `environment.json`; the answers read from outside and the two Jobs' lines in
[`probes.txt`](probes.txt). [`recovery.json`](recovery.json) is the recovery script's own record:
its `head` and `branch` name that script's branch, which is not part of this tree.

## What was done on the zone

| Time (UTC) | Step |
|---|---|
| 11:31 to 11:33 | `ocm-backbone`: Cassandra and NATS under the zone's mesh, the keyspace Job completed. |
| 12:23 | The namespace `ztd-wallet`, without a label, and the wallet's release with `edge.serviceOnly`: the edge's Service, of type LoadBalancer, and the three policies of its namespace; nothing in `ztd-mgmt`. The provider gave the Service its address at once. |
| 12:30 to 12:31 | The wallet's OpenBao token, by the recovery of [Secrets, service tokens](../../secrets.md#service-tokens) in its wallet mode ([`recovery.json`](recovery.json), every step): the engines `ocm/zone-b` and `ocm/zone-b-storage`, the policy `ztd-svc-ocm-wallet`, a periodic token and the Secret `ztd-openbao-ocm-wallet` with the policy hash `bf838cdcd64e280b`, the one zone B's `ztd-openbao` release renders for the entry. The temporary administrator was revoked and refused, the original configuration restored and verified. OpenBao restarted twice, 26 and 23 seconds; the zone's TRAIN writer, which logs in to that store every minute, missed no pass (its owner's reading). |
| 12:38 | The zone's owner: the DNS record of `wallet.zone-b.trust.facis.cloud` to the Service's address, and the certificate Secret `ocm-wallet-edge-tls` in `ztd-wallet`. |
| 14:08 to 14:09 | The wallet: the release's second revision. The key Job reports `ocm/zone-b/keys/wallet-zone-b`, ECDSA P-256, not exportable; the publisher Job checked both documents against the engine and published them, a first publication. |

## What was read afterwards, from outside the cluster

By the public name, over TLS with the system's trust store, at 14:10 UTC:

| Request | Answer |
|---|---|
| `GET /.well-known/did.json` | 200, id `did:web:wallet.zone-b.trust.facis.cloud`, one verification method, `#wallet-zone-b` ([`did.json`](did.json)) |
| `GET /.well-known/jwks.json` | 200, one key, `wallet-zone-b`, the same public key as the document's by its RFC 7638 thumbprint ([`jwks.json`](jwks.json)) |
| `GET /`, `/.well-known/openid-configuration`, `/v1/sign` | 404 |
| `POST /.well-known/did.json` with a body | 405 |
| A TLS 1.2 handshake | refused |
| Port 80 | no answer |

The certificate served is a public one for that name. The first six answers are those of the
probes the zone's declared entry for the edge lists
(`scripts/verify-connector-routing/declared/zone-b.txt`), sent by hand; `/v1/sign` and port 80 are
two more.

## The zone's public routes, afterwards

The zone's public-route proof (`scripts/verify-connector-routing/verify.sh`, role ingress, the entry
`ztd-m3-b/ztd-edge`, `declared/zone-b.txt`, the trust framework `trust.facis.cloud` and the five
services of `ztd-m3-b` as direct targets) first ran on 8 December, after the install, from a working
tree with changes (41 checks passed; that record is in this folder's history at `73ca187e`). It was
run again on 11 December from 11:28 to 11:34 UTC, with the zone's owner's agreement, from a clean
checkout of the published integration candidate `73ca187e`; this record is that run's: 41 checks
passed, none failed ([`route-check.md`](route-check.md), addresses masked). What is exposed outside
the cluster is exactly the entry and the three declared entries (TRAIN's DNS, `tspa-public`,
`ocm-wallet-edge`); the wallet's entry held its declared scope in its six probes; and the five
services were not reachable directly, each drop seen in Hubble.

The proof removed the seven objects it created (named at the end of its record): none of its pods
and service accounts is among the zone's pods, service accounts and network policies (Kubernetes and
Cilium) listed after it ([`route-check-objects-after.txt`](route-check-objects-after.txt), 339
names), and its Service in `ztd-mgmt` was read by name after it: not found. No list was taken before
this run. Against the list after the 8 December run, the only differences are Job pods: a run of the
wallet's renewal CronJob on 11 December, and the hook Jobs of an upgrade of the `ztd-openbao` release
on 8 December at 23:33 UTC, after this record's install; the proof reads neither.
That upgrade was the zone owner's administration window of that night: by the owner's account, the
server's pod did not change, the wallet's token was renewed, and the release's verify hook passed (its
pod, `ztd-verify-openbao`, created at 23:33:14 UTC, reads `Succeeded`).

The TRAIN writer's pod held its Lease when read before and after the run, and had held it without a
break since 8 December, so no tamper of the trust list held it while the proof read the list.
[`route-check-environment.json`](route-check-environment.json) names the commit and its tree, the
inputs, the clean working tree, the two Lease reads, and the blob ids of the proof's script,
fixtures and libraries, the declared file, the umbrella's values and the zone file at that commit.

## What it does not show

- A credential in the wallet, an issuer, or a presentation: the lane on the zone holds its key and
  serves its documents. The retrieval service has no way out of the zone (`issuerEgress` is empty).
- The `ztd-openbao` release's own check of the wallet's token: it comes with that release's next
  upgrade, from a zone file that lists the entry.
- The rollback of the wallet's install to the Service-only revision, which was not needed.
- Restarts, the renewal CronJob's first run, or a rotation of the key.
