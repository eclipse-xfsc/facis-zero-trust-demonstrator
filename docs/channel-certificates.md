# The channel's certificates and their two CAs

The inter-zone channel uses two CAs, by the project lead's decision of 8 Dec 2026:

- the **entry CA**, for the Connector's entries and their clients: the server certificates of both entries
  (`ztd-edge` in zone A and in zone B) and the client certificates of both zone gateways
  (`ztd-connector-gateway`);
- the **attested-gateway CA**, for the attested gateways of both zones (`deployment/helm/atls-gateway`,
  both roles).

Neither CA is trusted where the other one is: each value below takes one CA's certificate alone, and no
value or rendered object holds both. Nothing of either CA is committed: their certificates are given at
install, as the values below, and their keys stay with the project lead and never enter the repository, a
log or any output. The real CAs, keys and certificates are generated in a separate step, by the profiles
below; the swap from today's certificates is a runbook step
([OSC, B → A on the zones](environments/osc.md#b-a-on-the-zones)). The trust-list reader of each entry
takes neither CA: it verifies the public entry of TRAIN against the image's public roots, its own `caCert`
empty in both zones.

## The profiles

The algorithms follow the
[crypto baseline](crypto-baseline.md) (ECDSA P-256 or P-384, SHA-256 or stronger); the attested gateway
accepts a peer certificate key of ECDSA P-256 or P-384 or RSA of 4096 bits or more
(`internal/atls/config.go`, `checkKeyAlgorithm`).

| | Entry CA | Attested-gateway CA |
|---|---|---|
| Name (subject) | `CN=FACIS ZTD entry CA` | `CN=FACIS ZTD attested-gateway CA` |
| Key, signature | ECDSA P-384, SHA-384 | ECDSA P-384, SHA-384 |
| Kind | self-signed root | self-signed root |
| Validity | 1 year | 1 year |
| `basicConstraints` | critical, CA, path length 0 (it issues leaves only) | critical, CA, path length 0 |
| `keyUsage` | critical, certificate signing and CRL signing only | critical, certificate signing and CRL signing only |
| Name constraints | none: its client names are `did:web` URIs, which have no host part to constrain (Go's verifier refuses a URI without a host under any URI constraint), and a DNS-only constraint would leave those URIs unconstrained | critical, permitted URI `.trust.facis.cloud` (the zones' trust domains, the hosts of the gateways' `spiffe://` names) |
| May issue | the four certificates of the entries and the zone gateways below, nothing else | the attested gateways' certificates below, nothing else |

Leaves of both CAs: ECDSA P-256, signed with SHA-384, `basicConstraints` CA false, `keyUsage` critical,
digital signature only, the extended key usage of their role, valid until their CA's end at the latest.
No certificate outlives its CA: each leaf ends no later than its CA does, whenever it is issued, so a leaf
is never valid for longer than the year of its CA, and the CAs and their leaves are therefore renewed
together within the year. The subject alternative names
are those the charts check, so they are of the kind each verifier reads: a DNS name for an entry (the zone
gateway matches the entry's DNS name), a URI for a zone gateway's client certificate (the allow list reads
its URI or DNS names) and for an attested gateway (the peer checks its `spiffe://` URI).

## The certificates each CA issues

Read from the charts and the zone files; every Secret is a `kubernetes.io/tls` Secret applied beside its
release at install.

| CA | Certificate | Zone, namespace | Secret (value) | Subject alternative names | Extended key usage | Where it is checked |
|---|---|---|---|---|---|---|
| entry | zone B's entry `ztd-edge` | B, `ztd-m3-b` | `ztd-edge-tls` (`ingress.tlsSecret`, the release's running values; [OSC](environments/osc.md#the-attested-channel-between-the-zones)) | DNS `ztd-edge.ztd-m3-b.svc.cluster.local` (and, while zone A's zone gateway is still direct, until the A → B cutover, the IP address of the entry's public address, which that mode checks; given at issue, never committed) | server | zone A's zone gateway: `egress.peer.caCert`, DNS name `egress.peer.serverName` |
| entry | zone A's entry `ztd-edge` | A, `ztd-data` | `ztd-edge-tls` (`ingress.tlsSecret`, `zones/zone-a.ztd-edge.yaml`) | DNS `ztd-edge.ztd-data.svc.cluster.local` | server | zone B's zone gateway: `egress.peer.caCert`, `serverName` of `zones/zone-b.ztd-connector-gateway.yaml` |
| entry | zone A's zone gateway's client certificate | A, `ztd-data` | the Secret of `egress.peer.clientTlsSecret`, named at install | URI `did:web:connector-a.trust.facis.cloud` | client | zone B's entry: `ingress.peerAllowList.clientCaCert`, then the allow list on that name |
| entry | zone B's zone gateway's client certificate | B, `ztd-m3-b` | `ztd-connector-gateway-client-tls` (`egress.peer.clientTlsSecret`, `zones/zone-b.ztd-connector-gateway.yaml`) | URI `did:web:connector-b.trust.facis.cloud` | client | zone A's entry: `ingress.peerAllowList.clientCaCert`, then the allow list |
| attested-gateway | zone A's attested gateway (ingress and egress role, one Secret) | A, `ztd-data` | the Secret of `tlsSecret`, named at install | URI `spiffe://zone-a.trust.facis.cloud/gateway` | server and client (the ingress serves with it, the egress presents it as a client) | zone B's attested gateway: `trustCaCert`, identity `ingress.peerIdentity` and `egress.peer.identity` of `zones/zone-b.yaml` |
| attested-gateway | zone B's attested gateway (ingress and egress role, one Secret) | B, `ztd-m3-b` | the Secret of `tlsSecret`, named at install | URI `spiffe://zone-b.trust.facis.cloud/gateway` | server and client | zone A's attested gateway: `trustCaCert`, identity of `zones/zone-a.yaml` |

The attested gateway requires the server's leaf to carry the server usage (`internal/atls/config.go`) and
asks the client for a verified certificate, which Go checks for the client usage; one certificate serves
both roles, so it carries both. The entry's and the zone gateway's Envoys verify the chain and the name;
the server and client usages are the profile's.

## The values that receive a CA certificate

| Zone | Release, namespace | Value | Rendered as | CA |
|---|---|---|---|---|
| A | `ztd-connector-gateway`, `ztd-data` | `egress.peer.caCert` | ConfigMap `ztd-connector-gateway`, `peer-ca.crt` | entry CA (validates zone B's entry) |
| B | `ztd-connector-gateway`, `ztd-m3-b` | `egress.peer.caCert` | ConfigMap `ztd-connector-gateway`, `peer-ca.crt` | entry CA (validates zone A's entry) |
| A | `ztd-edge`, `ztd-data` | `ingress.peerAllowList.clientCaCert` | ConfigMap `ztd-edge`, `peers-ca.crt` | entry CA (zone B's zone gateway's client certificate) |
| B | `ztd-edge`, `ztd-m3-b` | `ingress.peerAllowList.clientCaCert` | ConfigMap `ztd-edge`, `peers-ca.crt` | entry CA (zone A's zone gateway's client certificate) |
| A | `ztd-atls-gateway`, `ztd-data` | `trustCaCert` | ConfigMap `ztd-atls-gateway-trust`, `ca.pem` | attested-gateway CA |
| B | `ztd-atls-gateway`, `ztd-m3-b` | `trustCaCert` | ConfigMap `ztd-atls-gateway-trust`, `ca.pem` | attested-gateway CA |

Unchanged and outside both CAs: the readers' `ingress.peerAllowList.caCert`, empty in both zones'
files (the image's public roots for TRAIN's public entry); the attested gateways' `train.caCert`, empty
(the zone files do not set `train`); and `attestation.metadataCaCert`, the CA of the zones' reference
metadata ([Attestation provisioning](attestation-provisioning.md)), which is neither of the two.

## On kind

The kind proofs make their own throwaway CAs per run and already keep the two sides apart:
`scripts/verify-connector-channel/kind.sh` issues the entries' server certificates under one CA per entry
(`edge-ca`, `edge-a-ca`) and the zone gateways' client certificates under another (`peers-ca`), and the
attested gateways' certificates come from the zone PKI of `scripts/verify-atls-gateway/verify.sh`
(`zone-ca`). So on kind no CA is trusted for both the entries and the attested gateways, but the entries'
server and client certificates come from separate CAs, not from one entry CA as on the zones.

## The check

`scripts/verify-channel-certificates/verify.sh` (its README) creates throwaway CAs by these profiles and
the leaves of the list above in a temporary folder it deletes, checks each leaf against its own CA for its
name and usage and against the other CA (refused), checks that no leaf ends after its CA (the CAs valid
1 year), checks a leaf of a third CA (refused by both), and
renders the two charts with the throwaway CA certificates in the values above: each lands only where the
table says, no object holds both, and the reader's CA value stays empty.
