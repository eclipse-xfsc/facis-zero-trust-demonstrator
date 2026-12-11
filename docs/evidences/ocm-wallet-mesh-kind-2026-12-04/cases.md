# OCM wallet lane under the mesh: 2026-12-04T19:27:23Z
== 1 zone: kind with Cilium, installed by the zone installer
PASS  1a the installer's eight releases are in (trust domain kind.facis-ztd.local), with the mesh-wide PeerAuthentication STRICT and the AuthorizationPolicy default-deny, an ALLOW without a rule
PASS  1b OpenBao is bootstrapped: state configured, no root token in the bootstrap Secret, no token for the wallet
== 2 recovery: the wallet's service token added to the bootstrapped zone
PASS  2a as shipped, root generation with the unseal key is refused (405, unsupported operation)
PASS  2b with the listener option, a restart and an unseal, the unseal key yields a root token (26 bytes), written to the bootstrap Secret on standard input; the Secret lists root-token
PASS  2c with the hand edit still in the ConfigMap the install is refused: field-manager conflict on ztd-openbao-config for the upgrade and again for its rollback, and the release is left failed
      deleted the bootstrap Job the refused install left behind, not succeeded: ztd-openbao-bootstrap-d8bdd213
PASS  2d with the ConfigMap put back, the install's bootstrap Job logs the wallet's token issued and the root token revoked and removed; the Secret ztd-openbao-ocm-wallet exists and the bootstrap Secret no longer lists root-token
PASS  2e the running server still starts a root generation (cancelled at once) until it restarts; after one more restart and unseal it is refused again (405)
== 3 lane: ocm-backbone and ocm-wallet with mesh.enabled
PASS  3a ocm-backbone installed under the mesh: Cassandra and NATS ready, the keyspace Job completed
PASS  3b ocm-wallet installed under the mesh; key: ocm/zone-b/keys/wallet-zone-b is ecdsa-p256, not exportable, latest version 1
PASS  3c the lane's six running pods and the key Job's completed pod each carry the mesh proxy as a native sidecar
== 4 identity: the document from outside the mesh
PASS  4a https://wallet.kind.facis-ztd.local/.well-known/did.json answers 200 over TLS to a caller without a mesh identity, id did:web:wallet.kind.facis-ztd.local, one key (wallet-zone-b)
PASS  4b the JWKS answers 200 with one key, the same public key as the document's
PASS  4c the edge answers 404 for anything but the two documents (/v1/sign)
PASS  4d a caller that presents a mesh identity (the retrieval service's, through the edge's Service) is refused by the edge's sidecar, which logs the denial during the call
== 5 calls between the lane's identities
PASS  5a the renewal Job completes under the mesh and renews the token (renew: token renewed)
PASS  5b the credential urn:uuid:343181df-0b55-4a87-8461-19de91cd217c, published on zone-b.storage by the retrieval service's identity, is in ocm.credentials (NATS, the storage service, its engine, OpenBao and Cassandra, each call through the mesh)
PASS  5c the edge's identity, behind the same network rule, is refused by NATS's sidecar, which logs the denial during the call (the client reports: nats: error: EOF)
== 6 the HTTP method LIST through the mesh
PASS  6a with the key Job's identity and no token: LIST is answered 400 Bad Request by a sidecar and never reaches OpenBao; GET ?list=true reaches OpenBao, which answers 403 permission denied for the missing token
# result: all cases passed
