# Dependency reachability from `zerotrust-a`

Run `dep-223005-21884`, started 2026-12-03T22:30:05Z; commit `9f86caee`, dirty: false.
Zone file `deployment/helm/ztd/zones/zone-a.yaml`, trust domain `zone-a.trust.facis.cloud`. Every address is written as `<address>`.

## Probe pod in ztd-network-check

- PASS: probe pod ztd-network-check/probe-dep-223005-21884 Running (image `docker.io/curlimages/curl:8.10.1@sha256:d9b4541e214bcd85196d6e92e2753ac6d0ea699f0af5741f8c6cccbfcf00ef4b`, no proxy)

## Keycloak

- PASS: Keycloak OIDC discovery `https://keycloak.203.0.113.22.sslip.io/realms/facis-ztd/.well-known/openid-configuration`: HTTP 200 over verified TLS, issuer equal to the configured realm, authorization, token and JWKS endpoints under it
  status and curl exit: 200 0
- PASS: Keycloak JWKS `https://keycloak.203.0.113.22.sslip.io/realms/facis-ztd/protocol/openid-connect/certs`: HTTP 200, at least one signing key
  status and curl exit: 200 0; keys: [{"kid":"vRri4G1Eyzw_LM-BEb-u2fjxYq4T6Orc_8fb_bQ2ZhY","kty":"RSA","alg":"RS256","use":"sig"},{"kid":"CMOD-GaBuzj6ALyEC1cZd7no_dCVMxKMWBJxorzsej4","kty":"RSA","alg":"RSA-OAEP","use":"enc"}]

## TSPA (TRAIN trust list)

- PASS: TSPA DID document `https://tspa.facis.cloud/.well-known/did.json`: HTTP 200, id `did:web:tspa.facis.cloud`, a verification method and a gx-trust-list-issuer service
  status and curl exit: 200 0
- PASS: TSPA trust-list credential `https://tspa.facis.cloud/tspa-service/tspa/v1/trust.facis.cloud/vc/trust-list`: HTTP 200, issued by `did:web:tspa.facis.cloud`, a proof by one of its keys, a trustlistURI
  status and curl exit: 200 0
- PASS: TSPA trust list `https://tspa.facis.cloud/tspa-service/tspa/v1/trust.facis.cloud/trust-list`: HTTP 200, at least one trust service provider entry
  status and curl exit: 200 0; entries: ["ZT Connector B (IONOS)","atls-gateway (zone-a)","atls-gateway (zone-b)"]

## TCR

- n/a: the zone runs no TCR (no Service `tcr` in `ztd-mgmt`).

## Cleanup

- PASS: every object labelled app.kubernetes.io/part-of=verify-dependencies removed
  none left

The addresses of the cluster and the zone in this record are replaced by documentation addresses (RFC 5737,
`203.0.113.0/24`), the same address always by the same one; nothing else is changed.
