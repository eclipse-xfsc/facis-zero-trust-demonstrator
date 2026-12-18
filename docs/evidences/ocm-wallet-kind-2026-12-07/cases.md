# OCM wallet lane: 2026-12-07T10:46:14Z
== Cluster: kind with Cilium (cni.exclusive=false)
      cluster ztd-ocm-wallet: Kubernetes v1.35.8, Cilium 1.20.2
== 1 umbrella and ztd-openbao: one service token per wallet
PASS  1a the umbrella and ztd-openbao installed, OpenBao bootstrapped and verified
PASS  1b both service-token Secrets exist and the bootstrap Secret holds no root token
== 2 backbone: Cassandra and NATS
PASS  2a ocm-backbone installed: Cassandra and NATS ready, keyspace Job done
PASS  2b Cassandra answers CQL and holds the ocm keyspace
PASS  2c the Cassandra claim data-ocm-cassandra-0 is Bound to pvc-1ae80df6-477d-44de-870b-4526b0f36ad8
== Test CA, certificates and in-cluster names for the two hosts (test infrastructure, not chart)
      certificates for wallet-a.ztd.test and wallet-b.ztd.test from a test CA; CoreDNS rewrites both names to the edges
== 3 wallets: two tenants on one backbone
PASS  3j with edge.serviceOnly the release holds the edge's Service (10.96.149.179) and its namespace's three policies, and nothing in ztd-mgmt: no certificate is needed yet
PASS  3a ocm-wallet-a installed and ready; key: ocm/zone-a/keys/wallet-zone-a is ecdsa-p256, not exportable, latest version 1; publish: did:web:wallet-a.ztd.test: 1 key(s), each one of ocm/zone-a; first (did.json 605 bytes, jwks.json 174 bytes)
PASS  3a ocm-wallet-b installed and ready; key: ocm/zone-b/keys/wallet-zone-b is ecdsa-p256, not exportable, latest version 1; publish: did:web:wallet-b.ztd.test: 1 key(s), each one of ocm/zone-b; first (did.json 605 bytes, jwks.json 174 bytes)
PASS  3b wallet a: https://wallet-a.ztd.test/.well-known/did.json answers 200 over TLS with id did:web:wallet-a.ztd.test
PASS  3c wallet a: the document lists exactly one key, did:web:wallet-a.ztd.test#wallet-zone-a, whose RFC 7638 thumbprint KgRzPCwM4fZaq8PoUV37ZiJJ9FpFDWKzTXEDolxjiSM equals the transit key's (openssl)
PASS  3d wallet a: jwks.json answers 200 with 1 key, the same public key as the document's
PASS  3e wallet a: the edge answers 404 for anything but the two documents (/v1/sign)
PASS  3b wallet b: https://wallet-b.ztd.test/.well-known/did.json answers 200 over TLS with id did:web:wallet-b.ztd.test
PASS  3c wallet b: the document lists exactly one key, did:web:wallet-b.ztd.test#wallet-zone-b, whose RFC 7638 thumbprint gQws95JqU02Um0oP8kxosTgDNjZfss93XLJLhVZeGt4 equals the transit key's (openssl)
PASS  3d wallet b: jwks.json answers 200 with 1 key, the same public key as the document's
PASS  3e wallet b: the edge answers 404 for anything but the two documents (/v1/sign)
PASS  3f the two wallets' keys differ (KgRzPCwM4fZaq8PoUV37ZiJJ9FpFDWKzTXEDolxjiSM / gQws95JqU02Um0oP8kxosTgDNjZfss93XLJLhVZeGt4)
PASS  3g a management-plane pod with the retrieval service's labels resolves did:web:wallet-b.ztd.test by name over TLS
PASS  3k the edge runs outside the planes: namespace ztd-wallet has the labels [kubernetes.io/metadata.name] only, the pod is one container without a sidecar, an identity label or an account token, and from inside it the resolver and the signer are refused (its own port answers the same probe)
PASS  3l wallet a's publisher account may get and update its documents ConfigMap and nothing else (not the edge's configuration, wallet b's documents, a delete, a create, the certificate, or anything in ztd-mgmt); the edge's, the signer's and wallet b's publisher accounts may not update it
PASS  3i a data-plane pod is refused by Cassandra, NATS, the signer's engine and the storage API
PASS  3h an upgrade with the same values leaves the document byte-identical (1acb3a4aa04541c1): the publisher finds the pair unchanged and the ConfigMap is not written (resourceVersion 1667)
PASS  1c wallet a's token signs with its own key (vault:v1:MEU...)
PASS  1e the wallet's renewal CronJob renews its own token (renew: token renewed)
PASS  1d wallet a's token is refused, with 403, the KV store, the shared engine, wallet b's key (sign, read) and mount config, key export in both engines, the identity key's configuration and rotation, and child tokens
== 4 credential stored through the storage subject
PASS  4a the credential urn:uuid:bd517099-df9a-4916-94ed-9a1a8a2b09b7 (payload sha256 552a70c3c4879446) published on zone-a.storage is in ocm.credentials (tenant zone-a, account participant-reader)
== 5 restarts
PASS  5a after every wallet pod and the Cassandra pod restarted, wallet a's document is byte-identical
PASS  5b the credential is still in Cassandra after the restarts
PASS  5c with OpenBao sealed after its restart the edge serves the pair published before, byte-identical (HTTP 200, 1acb3a4aa04541c1): the public document does not depend on the store being open
PASS  5e a publication run while OpenBao is sealed fails and writes nothing (ConfigMap resourceVersion 1667 before and after): publish: refused: listing ocm/zone-a/keys: HTTP 503; the published pair, if any, is left as it is
PASS  5d once unsealed, a publication checks the signer's documents against the engine again and finds the published pair unchanged; the edge serves it byte-identical
== 6 uninstall and reinstall from the same values
PASS  6a helm uninstall of the wallets and the backbone left the Cassandra claim behind, still bound to pvc-1ae80df6-477d-44de-870b-4526b0f36ad8
PASS  6b reinstalled from the same values: the credential is in Cassandra
PASS  6c reinstalled: wallet a serves the same document (same key in OpenBao, published again)
== 7 gates
PASS  7a the chart gate (lint, render, every variant and refused case) passes both charts
PASS  7b the wallet's mesh variant renders three PeerAuthentications, its five allow rules (the publisher and the retrieval service the signer's only callers; the signer, the key Job and the publisher OpenBao's), native sidecars on the six pod templates of the release namespace, the LIST translator, and the edge in ztd-wallet with a LoadBalancer, no sidecar, no identity label and no mesh rule
PASS  7c the backbone's mesh variant renders its one allow rule, a native sidecar on the keyspace Job and the identity label on its three pods
PASS  7d the mesh variants carry no address in a policy and one L7 owner on each of their 6 allow rules
PASS  7e the LIST translator's configuration is accepted by nginx in the pinned image (20 lines)
# result: all cases passed
