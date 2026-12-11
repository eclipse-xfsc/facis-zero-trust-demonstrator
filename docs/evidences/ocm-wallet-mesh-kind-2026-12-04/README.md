# The OCM wallet lane under a zone's mesh, on kind

Superseded by the [record of 5 December](../ocm-wallet-mesh-kind-2026-12-05/README.md): the edge has
since left the management plane and the mesh, so cases 4d and 5c below describe a design that is
no longer the chart's.

Run of 2026-12-04 on a workstation (Docker 28.5.1 on arm64), ending 19:48 UTC:
`scripts/verify-ocm-wallet/mesh.sh`, from the working tree this record was committed with. 18 cases,
all passed ([`verdict.txt`](verdict.txt), [`cases.md`](cases.md)).

The cluster is a one-node kind cluster with Cilium 1.20.2, laid out by the zone installer
(`scripts/install-zone/install.sh install`) from the kind zone file: SPIRE, Istio 1.31.4 in sidecar
mode with native sidecars, mutual TLS STRICT, the mesh default deny, `ztd-openbao` (OpenBao 2.5.4).
The installer stops after those eight releases, before the telemetry releases, whose client
certificate a kind zone does not hold; the lane needs none of them. Versions and image digests are
in [`environment.json`](environment.json); the pods, allow rules and releases at the end of the run
in [`objects.txt`](objects.txt).

## What it shows

| Group | Shown |
|---|---|
| 1 zone | The zone is installed, with the mesh-wide PeerAuthentication STRICT and the default-deny AuthorizationPolicy, and OpenBao bootstrapped: state `configured`, no root token, no token for the wallet. |
| 2 recovery | The steps of [Secrets, service tokens](../../secrets.md#service-tokens) on a bootstrapped zone. As shipped, `bao operator generate-root -init` answers 405. With the listener option `disable_unauthed_generate_root_endpoints = false`, a restart and an unseal, the unseal key yields a root token, written to the bootstrap Secret on standard input. An install with the hand-edited ConfigMap still in place is refused on a field-manager conflict, for the upgrade and again for its rollback, and leaves the release failed with a bootstrap Job that has not succeeded. With the ConfigMap put back and that Job deleted, the bootstrap Job of the next install logs the wallet's token issued and the root token revoked and removed. The running server still starts a root generation until one more restart and unseal, after which it answers 405 again. |
| 3 lane | `ocm-backbone` and `ocm-wallet` install with `mesh.enabled`: the keyspace Job and the key Job complete, and the lane's six running pods and the key Job's completed pod each carry the proxy as a native sidecar. |
| 4 identity | [`did.json`](did.json) and [`jwks.json`](jwks.json), fetched over TLS by the tenant's host name from the cluster's node, a caller without a sidecar or a mesh identity: 200, the DID as id, the wallet's one key, the same in both. A path other than the two documents (`/v1/sign`) answers 404. A caller that presents a mesh identity, the retrieval service's, through the edge's Service and behind the lane's network rule, is refused by the edge's sidecar, which logs the denial during the call. |
| 5 calls | The renewal Job completes under the mesh and renews the token. A credential published on the storage subject by the retrieval service's identity is in Cassandra, which takes NATS, the storage service, its engine, OpenBao and Cassandra, each call admitted by an allow rule. The edge's identity, behind the same network rule, is refused by NATS's sidecar, which logs the denial during the call. |
| 6 `LIST` | With the key Job's identity and no token: the HTTP method `LIST` on the OpenBao port is answered `400 Bad Request` by a sidecar and never reaches OpenBao; `GET ?list=true` reaches OpenBao, which answers `403 permission denied` for the missing token. This is why the signer reaches OpenBao through its translator; with it, case 4a's document lists the key. |

## What it does not show

- The lane on a participant zone: its load balancer, public DNS and certificate are stood in by the
  node, the tenant's host name given to the client, and a test CA.
- The plane-separation proof with the wallet installed: the edge's TLS port is reached from outside
  the zone and lives in the management-plane namespace, which that proof does not know yet.
- The issuer side of OID4VCI: the credential is published on the storage subject directly.
- A pod that reaches the edge's TLS port by the pod's address, outside mutual TLS: it presents no
  mesh identity, so the edge's rule cannot refuse it; the network layer decides which pods can.

In `objects.txt` the storage service shows restarts: it exits until the signer's engine answers,
and is restarted until then.
