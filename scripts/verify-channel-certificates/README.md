# verify-channel-certificates

The check of [The channel's certificates](../../docs/channel-certificates.md): the channel's two CAs, the
entry CA and the attested-gateway CA, on throwaway material only.

```bash
scripts/verify-channel-certificates/verify.sh                   # every check must pass
scripts/verify-channel-certificates/verify.sh --swap-value      # values-rendered must fail
scripts/verify-channel-certificates/verify.sh --outliving-leaf  # leaves-within-ca must fail
```

It creates, in a temporary folder it deletes on exit, three throwaway CAs by the page's profile (ECDSA
P-384, SHA-384, path length 0, certificate and CRL signing only, valid 1 year; the attested-gateway CA
constrained to URIs under `.trust.facis.cloud`): the entry CA, the attested-gateway CA and a third one
standing for the old CA; and, by the page's list, the leaves (ECDSA P-256): both entries' server
certificates and both zone gateways' client certificates under the entry CA, both zones' attested gateway
certificates under the attested-gateway CA, and two under the third CA. No leaf outlives its CA: each is
issued with its CA's own end as its end, to the second (`openssl ca -enddate`), so it ends when its CA does. It needs `openssl`, `helm` and `python3` with PyYAML, as
the other chart checks do, and no cluster.

| Check | Passes when |
|---|---|
| `leaves-own-ca` | each leaf verifies against its own CA alone (`openssl verify -x509_strict`) for its usage (`sslserver`, `sslclient`, or both for an attested gateway), an entry also for its DNS name, and carries exactly the page's subject alternative name |
| `leaves-within-ca` | the end of each leaf (`openssl x509 -noout -enddate`) is not after its CA's; an end date that cannot be read fails it |
| `leaves-other-ca` | each leaf is refused by the other CA |
| `old-ca-refused` | a leaf of the third CA is refused by both CAs |
| `values-rendered` | rendered with the throwaway CA certificates, the entry CA lands only in `peer-ca.crt` of the zone gateway's ConfigMap (`egress.peer.caCert`) and `peers-ca.crt` of the entry's (`ingress.peerAllowList.clientCaCert`), the attested-gateway CA only in `ca.pem` of `ztd-atls-gateway-trust` (`trustCaCert`); no rendered object holds both; the entry's reader takes no CA file and its `trust-ca.crt` is empty |

`--swap-value` gives the zone gateway's `egress.peer.caCert` the attested-gateway CA: `values-rendered` then
fails, naming the value. `--outliving-leaf` issues zone B's entry certificate to end 35 days after
its CA: `leaves-within-ca` then fails, naming the leaf and its CA. Exit status: the number of failed checks, 2 on a usage error. It prints no key and
no certificate and writes nothing outside its temporary folder.

What it adds to the existing checks: the charts already refuse a `caCert` or `clientCaCert` that holds no
PEM certificate (`templates/_helpers.tpl`), and `scripts/ci/check-channel-route.sh` holds the hop to the
entry to TLS 1.3; none of them knows which CA a value takes, or that the
two CAs are kept apart. The kind proofs (`scripts/verify-connector-channel/`, `scripts/verify-atls-gateway/`)
run the channel with their own per-run CAs, not by this profile.
