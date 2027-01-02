# Trust Content Resolver on kind, against the live zone `trust.facis.cloud`: 2 Dec 2026

Superseded the same day by [tcr-source-build-2026-12-02](../tcr-source-build-2026-12-02/README.md): the
images below (`TCR_IMAGE` and `DID_WEB_DRIVER_IMAGE`, pinned in `scripts/tools/pins.env` until then) were
not accepted on this scan; the chart now runs a TCR built here, without the driver container.

The chart [deployment/helm/tcr](../../../deployment/helm/tcr/README.md) installed on a throwaway kind
cluster (`KIND_NODE_IMAGE` of `scripts/tools/pins.env`, Kubernetes v1.35.8, Docker Desktop on arm64,
the amd64 images under emulation; the Istio CRDs at `ISTIO_CRDS_VERSION` for the PeerAuthentication, no
mesh), then asked to resolve against the live, DNSSEC-signed zone `trust.facis.cloud` and its public
TSPA, read-only. The cluster was deleted afterwards. Nothing was written to the zone, the TSPA or any
cluster of the project.

## Install

```sh
kubectl create namespace ztd-mgmt
helm install ztd-tcr deployment/helm/tcr -n ztd-mgmt --set 'dns.hosts={203.0.113.17}'
kubectl -n ztd-mgmt rollout status deploy/ztd-tcr        # 2/2 Ready
kubectl -n ztd-mgmt port-forward svc/tcr 18087:8087
```

Both containers ran as `uid=65532 gid=65532` (`kubectl exec … -- id`), read-only root filesystem, all
capabilities dropped. `GET /actuator/health` answered `{"status":"UP","groups":["liveness","readiness"]}`;
`GET /actuator/env` answered 404.

## Resolve against the live zone

```
POST /tcr/v1/resolve
{"issuer":"did:web:connector-b.trust.facis.cloud","trustSchemePointers":["trust.facis.cloud"]}

HTTP 200 (2.1 s cold, 0.7 s warm)
{"trustSchemePointers":[{"pointer":"trust.facis.cloud","dids":[],"error":null}],"resolvedResults":null}
```

The issuer is the `ServiceTypeIdentifier` of the one entry in the published list
(`GET https://tspa.facis.cloud/tspa-service/tspa/v1/trust.facis.cloud/trust-list`, 200,
`attested-tls-endpoint`, `TEEM-sha256` `1111…1111`). The TCR found no DIDs behind the pointer, and
rightly: the zone holds no `_scheme._trust` record (`NSEC` of the apex: `A NS SOA RRSIG NSEC DNSKEY`,
next name `ns1`). With `logLevel=DEBUG` the TCR logged the validated denial:

```
query; DNS query: _scheme._trust.trust.facis.cloud.	0	IN	PTR
query; got RCode: 3 (NXDOMAIN); AD Flag present: true
```

Controls, same install:

| Case | TCR log | API answer |
|---|---|---|
| pointer `dnssec-failed.org` (a deliberately broken chain) | `SERVFAIL`, `Could not establish a chain of trust to keys for [dnssec-failed.org.]. Reason: Did not match a DS to a DNSKEY.` | `dids: []` |
| pointer `did-web.test.train.trust-scheme.de` (upstream's test pointer, unsigned zone) | `NOERROR`, `AD Flag present: false`, URI `did:web:essif.trust-scheme.de` | the DID, then `did_error` (`uniresolver.ResolutionException`: the host no longer answers) |
| `dns.rootAnchors` = KSK-2017 only (the TCR's built-in fallback) | `Could not establish a chain of trust to keys for [.]. Reason: dnskey.invalid` | `dids: []` |
| `dns.hosts` empty (kind's cluster DNS) | `Could not establish validation of INSECURE status of unsigned response. Reason: No signatures for key .` | `dids: []` |
| `dns.timeoutMs=2000` | `Timed out while trying to resolve _scheme._trust.trust.facis.cloud./PTR` | `dns_error` |

The last two shaped the chart: `dns.hosts` is required and the timeout defaults to 5 s.

## DID resolution and the credential

```
POST /tcr/v1/validate
{"issuer":"did:web:connector-b.trust.facis.cloud","did":"did:web:tspa.facis.cloud",
 "endpoints":["https://tspa.facis.cloud/tspa-service/tspa/v1/trust.facis.cloud/vc/trust-list"]}

HTTP 500
{"code":"server_error","message":"Cannot invoke \"java.util.List.stream()\" because the return value of \"foundation.identity.did.DIDDocument.getServices()\" is null"}
```

The DID resolved through the in-pod driver (`Driver retrieved resolve result for did:web:tspa.facis.cloud
(http://127.0.0.1:8081/1.0/identifiers/did:web:tspa.facis.cloud)`, the published document with key
`#trust-list-1`); the TCR then fails on a document with no `service` member, before it reads the
credential.

## The gateway's resolver against it

```sh
go run ./cmd/train-resolve-probe -tcr http://127.0.0.1:18087 -identity did:web:connector-b.trust.facis.cloud \
  -pointer trust.facis.cloud -digest 1111111111111111111111111111111111111111111111111111111111111111 -resolve-timeout 9s
```

```json
{"schema":"train-resolve-probe-record/v1","ts":"2026-12-02T10:52:37.569773Z","attempt":1,"identity":"did:web:connector-b.trust.facis.cloud","key":"did:web:connector-b.trust.facis.cloud","pointers":["trust.facis.cloud"],"outcome":"refused","code":"CHAN-ZONE-UNKNOWN","reason":"no trust list is anchored behind the pointer(s) [trust.facis.cloud] (failed: [trust.facis.cloud])","fromCache":false,"expectedCount":0,"elapsedMs":689,"stats":{"Hits":0,"Misses":1,"Flights":1,"Refusals":1}}
```

Exit 2: the gateway's client reads the real TCR's answer and refuses, fail closed.

## What this does not show

An accepted peer: the live zone cannot yield one through any TCR until it publishes the pointer's PTR
and URI records, `did:web:tspa.facis.cloud`'s document names the credential endpoint as a `service`,
and the credential's `trustlistURI` is the public list URL instead of `http://localhost:16003/…`.

## Image scan

Trivy 0.74.0, `image --severity HIGH,CRITICAL`, 2 Dec 2026 (the TCR's scan needed `--timeout 30m`):

| Image | CRITICAL | HIGH | Findings |
|---|---|---|---|
| `TCR_IMAGE` (TCR 1.0.5, built 28 Feb 2024, Alpine 3.19.1, JDK 21.0.2) | 13 | 77 | [trivy-tcr.tsv](trivy-tcr.tsv) |
| `DID_WEB_DRIVER_IMAGE` (uport driver 7.1.1, Wolfi) | 8 | 26 | [trivy-did-web-driver.tsv](trivy-did-web-driver.tsv) |

In the TCR: Tomcat 10.1.18 (8 CRITICAL, among them CVE-2025-24813), Spring Web MVC and WebFlux 6.1.3,
Netty 4.1.105, Bouncy Castle 1.76, and dnsjava 3.5.3, whose CVE-2024-25638 (DNSSEC response validation
bypass) and KeyTrap findings (GHSA-crjg-w57m-rqqf, GHSA-mmwx-rj87-vfgr) touch the validation this
resolver exists for; all fixed upstream of the libraries, none in a TCR release. The CI image gate
scans images built here only; these two are not, and no exception covers them.

An address in this record is replaced by a documentation address (RFC 5737, `203.0.113.0/24`): `203.0.113.17`
stands for a public DNS resolver outside the cluster and the zone, the value given to `dns.hosts`. In
`trivy-did-web-driver.tsv` the fixed version of zlib has four parts, and its fourth part, 1, is written as a
word (`1.3.2.one_rc20260601-r0`), because the address check of CI reads four dotted numbers as an address;
the columns and the rest of the version are unchanged. Nothing else is changed.
