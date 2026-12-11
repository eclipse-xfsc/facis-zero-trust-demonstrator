# The OCM wallet lane under a zone's mesh, with the edge outside it, on kind

Run of 2026-12-07 on a workstation (Docker 28.5.1 on arm64), from 10:56 to 11:09 UTC:
`scripts/verify-ocm-wallet/mesh.sh`, from the working tree this record was committed with. 19 cases,
all passed ([`verdict.txt`](verdict.txt), [`cases.md`](cases.md)). It replaces the
[record of 5 December](../ocm-wallet-mesh-kind-2026-12-05/README.md): the same cases, run again
after the Cilium rules to the API server (the publisher's, the OpenBao bootstrap's) took ports, 443
and the zone's API port, 6443 on kind. No case reads those rules; the run shows that the bootstrap
and the publisher still reach the API server through them.

The cluster is a one-node kind cluster with Cilium 1.20.2, laid out by the zone installer
(`scripts/install-zone/install.sh install`) from the kind zone file: SPIRE, Istio 1.31.4 in sidecar
mode with native sidecars, mutual TLS STRICT, the mesh default deny, `ztd-openbao` (OpenBao 2.5.4).
The installer stops after those eight releases, before the telemetry releases, whose client
certificate a kind zone does not hold; the lane needs none of them. Versions and image digests are
in [`environment.json`](environment.json); the pods of both namespaces, the edge's objects, the
allow rules and the releases at the end of the run in [`objects.txt`](objects.txt).

## What it shows

| Group | Shown |
|---|---|
| 1 zone | The zone is installed, with the mesh-wide PeerAuthentication STRICT and the default-deny AuthorizationPolicy, and OpenBao bootstrapped: state `configured`, no root token, no token for the wallet. |
| 2 recovery | The five hand steps of [Secrets, service tokens](../../secrets.md#service-tokens) on a bootstrapped zone, unchanged from the earlier record: 405 as shipped, a root token with the listener option, the install refused while the hand edit is in the ConfigMap, the token issued and the root token removed once it is put back, 405 again after one more restart. |
| 3 lane | `ocm-backbone` installs with `mesh.enabled`. The wallet's first step, `edge.serviceOnly`, leaves the edge's Service in `ztd-wallet` and runs nothing in `ztd-mgmt`, with no certificate in place. The certificate Secret is then created in `ztd-wallet` and the wallet installs: the key Job and the publisher Job complete, and the lane's five running pods in `ztd-mgmt` and the two Jobs' completed pods each carry the proxy as a native sidecar. The publisher's last log line is in case 3b: one key, a first publication. |
| 4 identity | [`did.json`](did.json) and [`jwks.json`](jwks.json), fetched over TLS by the tenant's host name from the cluster's node: 200, the DID as id, the wallet's one key, the same in both. They were published by the meshed publisher Job, which reached the signer and OpenBao through the mesh and the Kubernetes API beside it. A path other than the two documents (`/v1/sign`) answers 404. The edge is outside the mesh: its namespace carries only `kubernetes.io/metadata.name`, its pod is the one nginx container without a proxy, an identity label or an account token, and no AuthorizationPolicy or PeerAuthentication is in its namespace or names it. |
| 5 calls | The renewal Job completes under the mesh and renews the token. A credential published on the storage subject by the retrieval service's identity is in Cassandra, which takes NATS, the storage service, its engine, OpenBao and Cassandra, each call admitted by an allow rule. The key Job's identity, which is not a caller of NATS, behind the same network rule, is refused by NATS's sidecar, which logs the denial during the call. |
| 6 `LIST` | With the key Job's identity and no token: the HTTP method `LIST` on the OpenBao port is answered `400 Bad Request` by a sidecar and never reaches OpenBao; `GET ?list=true` reaches OpenBao, which answers `403 permission denied` for the missing token. This is why the signer reaches OpenBao through its translator; the publisher lists the engine's keys with `GET ?list=true` itself. |

## What it does not show

- The lane on a participant zone: its load balancer, public DNS and certificate are stood in by the
  node, the tenant's host name given to the client, and a test CA.
- The recovery script's wallet mode (`openbao_recover.py run --wallet-service-token`), which issues
  the token on a participant zone: group 2 runs the hand steps. That mode has its own self-test
  against the OpenBao image.
- The edge's refusals at the network layer, who may write its documents, and what a failed
  publication leaves: those are in the lane's proof without the mesh
  ([record of the same day](../ocm-wallet-kind-2026-12-07/README.md)).
- The issuer side of OID4VCI: the credential is published on the storage subject directly.

In `objects.txt` the storage service shows restarts: it exits until the signer's engine answers,
and is restarted until then.
