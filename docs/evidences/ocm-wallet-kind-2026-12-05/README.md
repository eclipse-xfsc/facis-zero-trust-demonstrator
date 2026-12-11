# The OCM wallet lane with the static edge, on kind

Superseded by the [record of 7 December](../ocm-wallet-kind-2026-12-07/README.md): the same cases,
run again after the Cilium rules to the API server took ports.

Run of 2026-12-05 on a workstation (Docker 28.5.1 on arm64), from 21:43 to 21:57 UTC:
`scripts/verify-ocm-wallet/verify.sh`, from the working tree this record was committed with. 39
cases, all passed ([`verdict.txt`](verdict.txt), [`cases.md`](cases.md)).

A one-node kind cluster with Cilium 1.20.2 and no mesh: the umbrella with its default deny,
`ztd-openbao` with two service tokens, `ocm-backbone`, and two `ocm-wallet` releases on one
backbone, their edges in the namespace `ztd-wallet`, created without a label before the installs.
Versions, image digests, DIDs and key thumbprints are in [`environment.json`](environment.json).
The documents as served are [`did-a.json`](did-a.json), [`jwks-a.json`](jwks-a.json),
[`did-b.json`](did-b.json) and [`jwks-b.json`](jwks-b.json);
[`did-b-resolved-in-cluster.json`](did-b-resolved-in-cluster.json) is wallet b's document as a pod
of the management plane resolved it.

## What it shows about the edge and its documents

| Case | Shown |
|---|---|
| 3j | With `edge.serviceOnly` the release holds the edge's Service and the three policies of its namespace and nothing in `ztd-mgmt`; no certificate exists yet. |
| 3a | Each wallet installs; the publisher's last log line names the DID, one key of the tenant's engine and a first publication of both files. |
| 3b to 3f | Each document answers 200 over TLS by its host name with the DID as id and exactly one key, whose RFC 7638 thumbprint equals the one computed from the transit public key with openssl; the JWKS has that key; any other path is 404; the two wallets' keys differ. |
| 3g | A management-plane pod with the retrieval service's labels resolves the other wallet's DID by name (on kind through the edge's Service, admitted by `edgeIngress.inCluster`). |
| 3k | The edge runs outside the planes: its namespace carries only `kubernetes.io/metadata.name`; its pod is one container without a sidecar, an identity label or an account token; from inside it the resolver and the signer, both by address, are refused, while its own port answers the same probe. |
| 3l | Wallet a's publisher account may `get` and `update` its documents ConfigMap and nothing else: not the edge's configuration, wallet b's documents, a delete, a create, the certificate, or anything in `ztd-mgmt`. The edge's, the signer's and wallet b's publisher accounts may not update it. |
| 3h | An upgrade with the same values leaves the document byte-identical: the publisher finds the pair unchanged and the ConfigMap's resourceVersion does not move. |
| 5a | After every pod of the lane, the edges included, and the Cassandra pod restarted, the document is byte-identical. |
| 5c, 5e | With OpenBao sealed after its restart the edge serves the pair published before, byte-identical. A publication run in that state fails with `publish: refused` and the ConfigMap's resourceVersion does not move. |
| 5d | Once unsealed, a publication checks the signer's documents against the engine again and finds the pair unchanged. |
| 6c | After an uninstall and a reinstall from the same values the same document is served, published again from the same key. |
| 7b | The mesh variant renders with the edge in `ztd-wallet`, no sidecar annotation, no identity label and no mesh rule, the publisher and the retrieval service as the signer's only callers, and the signer, the key Job and the publisher as OpenBao's. |

The other cases are the lane's own: the tokens and their boundaries (1), the backbone (2), a
data-plane pod refused by the stores (3i), a credential stored and kept across restarts and a
reinstall (4, 5b, 6), and the chart gate (7).

## What it does not show

- The lane on a participant zone: public DNS, the certificate and the load balancer are stood in by
  a CoreDNS rewrite, a test CA and a port-forward from the host.
- A publication refused because the documents disagree with the engine while OpenBao is open (a key
  the engine does not hold, another DID, a JWKS that differs): those cases are in
  `scripts/verify-ocm-wallet/publish_test.py`, against the publisher's code with stand-in services.
- A first install whose publication fails: by the chart's hook it fails the install; not run here.
- The lane under the mesh ([record of the same day](../ocm-wallet-mesh-kind-2026-12-05/README.md)).

Two earlier runs the same evening are not recorded here. The first passed every case of this table
and failed 4a, 5b and 6b: the `nats-box` image could not be pulled (the name lookup for the registry
failed), so the credential was never published. The second passed all 39 cases; the publisher's
checks and cases 3d, 3j and 7b were tightened after it, and this run is of the tree as committed.
