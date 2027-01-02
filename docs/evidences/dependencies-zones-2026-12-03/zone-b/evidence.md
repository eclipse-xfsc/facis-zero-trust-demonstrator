# Dependency reachability from `zerotrust-b`

Run `dep-223005-30363`, started 2026-12-03T22:30:05Z; commit `9f86caee`, dirty: false.
Zone file `deployment/helm/ztd/zones/zone-b.yaml`, trust domain `zone-b.trust.facis.cloud`. Every address is written as `<address>`.

## Probe pod in ztd-network-check

- PASS: probe pod ztd-network-check/probe-dep-223005-30363 Running (image `docker.io/curlimages/curl:8.10.1@sha256:d9b4541e214bcd85196d6e92e2753ac6d0ea699f0af5741f8c6cccbfcf00ef4b`, no proxy)

## Keycloak

- PASS: Keycloak OIDC discovery `https://keycloak.203.0.113.22.sslip.io/realms/facis-ztd/.well-known/openid-configuration`: HTTP 200 over verified TLS, issuer equal to the configured realm, authorization, token and JWKS endpoints under it
  status and curl exit: 200 0
- PASS: Keycloak JWKS `https://keycloak.203.0.113.22.sslip.io/realms/facis-ztd/protocol/openid-connect/certs`: HTTP 200, at least one signing key
  status and curl exit: 200 0; keys: [{"kid":"vRri4G1Eyzw_LM-BEb-u2fjxYq4T6Orc_8fb_bQ2ZhY","kty":"RSA","alg":"RS256","use":"sig"},{"kid":"CMOD-GaBuzj6ALyEC1cZd7no_dCVMxKMWBJxorzsej4","kty":"RSA","alg":"RSA-OAEP","use":"enc"}]

## TSPA (TRAIN trust list)

- recorded, not counted (this zone hosts the TSPA behind ztd-train/tspa-public): TSPA DID document `https://tspa.facis.cloud/.well-known/did.json`: HTTP 200, id `did:web:tspa.facis.cloud`, a verification method and a gx-trust-list-issuer service
  status and curl exit: error: curl: (28) Connection timed out after 20002 milliseconds
000 28command terminated with exit code 28
- recorded, not counted (this zone hosts the TSPA behind ztd-train/tspa-public): TSPA trust-list credential `none`: HTTP 200, issued by `did:web:tspa.facis.cloud`, a proof by one of its keys, a trustlistURI
  status and curl exit: error: curl: (28) Connection timed out after 20002 milliseconds
000 28command terminated with exit code 28
- recorded, not counted (this zone hosts the TSPA behind ztd-train/tspa-public): TSPA trust list `none`: HTTP 200, at least one trust service provider entry
  status and curl exit: error: 000 28curl: (28) Connection timed out after 20002 milliseconds
command terminated with exit code 28; entries: 

## TCR

- The zone's lane atls-gateway-to-tcr: mesh rule principal `zone-b.trust.facis.cloud/ns/ztd-data/sa/atls-gateway`; network ingress from namespace `ztd-m3-b`.
- The two layers of the lane name different namespaces: no caller passes both of them as deployed.
- The stand-in takes the mesh rule's principal; a probe-scoped NetworkPolicy pair admits it, and nothing else, to the TCR on 8087 for this run.
- PASS: meshed stand-in ztd-data/tcr-caller-dep-223005-30363 Running with service account `atls-gateway` (created by this run: 1)
  containers: app istio-validation istio-proxy
- Request: `POST http://tcr.ztd-mgmt.svc.cluster.local:8087/tcr/v1/resolve` `{"issuer":"spiffe://zone-b.trust.facis.cloud/gateway","trustSchemePointers":["zone-b.trust.facis.cloud"],"endpointTypes":["gx-trust-list-issuer"]}`
- PASS: TCR resolve: HTTP 200 through the mesh; pointer `zone-b.trust.facis.cloud` resolved in DNS to `did:web:tspa.facis.cloud`; its DID document verified; an endpoint with the trust-list credential verified and the trust list read
  status and curl exit: 200 0; {"pointers":[{"pointer":"zone-b.trust.facis.cloud","dids":["did:web:tspa.facis.cloud"],"error":null}],"results":[{"did":"did:web:tspa.facis.cloud","didVerified":true,"endpoints":[{"vcUri":"https://tspa.facis.cloud/tspa-service/tspa/v1/trust.facis.cloud/vc/trust-list","tlUri":"https://tspa.facis.cloud/tspa-service/tspa/v1/trust.facis.cloud/trust-list","vcVerified":true,"entry":"atls-gateway (zone-b)"}]}]}

## Cleanup

- PASS: every object labelled app.kubernetes.io/part-of=verify-dependencies removed
  none left

The addresses of the cluster and the zone in this record are replaced by documentation addresses (RFC 5737,
`203.0.113.0/24`), the same address always by the same one; nothing else is changed.
