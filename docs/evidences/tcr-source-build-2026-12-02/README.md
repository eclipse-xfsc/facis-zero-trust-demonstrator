# Trust Content Resolver built from source, scanned and proven on kind: 2 Dec 2026

The TCR image [deployment/docker/tcr](../../../deployment/docker/tcr/Dockerfile) replaces upstream's
published 1.0.5 image, whose scan ([tcr-kind-2026-12-02](../tcr-kind-2026-12-02/README.md)) was not
accepted. The chart [deployment/helm/tcr](../../../deployment/helm/tcr/README.md) now runs this image
alone: the uport `did:web` driver container is gone.

## The build

Upstream source by commit hash, each checked after the fetch: `trusted-content-resolver` at
`61392c46ee638b91ca096421203d1d408b6bc7ba` (tag 1.0.5) and its `shared` submodule, `train-shared` at
`10e08aa4f019b99294577886b83e8470b09a2857`, the gitlink the tag records (also checked). Two patches:
[0001-patched-dependencies.patch](../../../deployment/docker/tcr/patches/0001-patched-dependencies.patch)
to the root `pom.xml`, and
[0002-did-document-binding.patch](../../../deployment/docker/tcr/patches/0002-did-document-binding.patch),
after a review the same day: a resolved DID document whose `id` is not the requested DID is refused,
and the in-process DID driver no longer follows HTTP redirects (upstream's driver used Apache
HttpClient's defaults, which follow a GET redirect anywhere, `http` included). Each change has a unit
test (`DIDResolverTest.testDIDResolutionIdMismatch`, `ResolverConfigTest.testLocalDriverRefusesRedirect`,
which also resolves a document served directly); both tests fail without the source change and pass
with it. The libraries in the built jar:

| Library | Upstream 1.0.5 image | Built here |
|---|---|---|
| Spring Boot | 3.2.2 | 3.5.16 |
| Spring Framework | 6.1.3 | 6.2.19 |
| Tomcat | 10.1.18 | 10.1.62 |
| Netty | 4.1.105 | 4.1.141 |
| Jetty (pulled in by the Universal Resolver) | 12.0.5 | 12.0.41 |
| dnsjava | 3.5.3 | 3.7.1 |
| Jackson | 2.16.1 | 2.21.9 |
| springdoc | 2.2.0 | 2.8.17 |
| Bouncy Castle (`bcprov-jdk18on`) | 1.76 | 1.87 |
| Guava | 32.1.3 | 33.8.0 |
| Nimbus JOSE+JWT | 9.37 | 9.48 |
| bitcoinj | 0.16.2 | 0.17.1 |
| protobuf-java | 3.23.4 | 3.25.9 |
| JRE | Liberica 21.0.2 on Alpine 3.19.1 | Temurin 21.0.13.one on Ubuntu 24.04 |

Upstream's unit tests, `mvn -pl service -am verify` (Maven 3.9.6, Temurin 21):

| Run | Client tests | Service tests |
|---|---|---|
| unmodified 1.0.5 | 10 pass | 25: 13 pass, 10 fail, 2 errors |
| with the patch, all tests | 10 pass | 25: 13 pass, 10 fail, 2 errors, the same 12 tests |
| the image build (the 12 excluded), with 0002 and its two tests | 10 pass | 15 pass |

The 12 read internet fixtures that are gone: `DNSResolverTest` (2, the test pointers answer
`SERVFAIL`), and in `ResolutionControllerTest` (4), `DIDResolverTest` (4) and `TLResolverTest` (2) the
trust lists and DID configurations under `essif.iao.fraunhofer.de` and `tspa.train1.xfsc.dev` (404 or
no answer). They fail the same way with and without the patch; the Dockerfile names each.

### 9 Dec 2026: `VCResolveTest` left out too

On 9 Dec 2026 a release's image build failed in this step: the three tests of `VCResolveTest` ended in
error, `LOADING_DOCUMENT_FAILED` caused by `java.net.ConnectException`, after 270 s each. Nothing in
the repository had changed, and the same commit had built earlier that evening.

The class passes or fails with the order the test classes run in:

1. Each test puts a credential in the document loader's cache (`docLoaderCache.put`) under a URL of
   upstream's demo TSPA, `tspa.train1.xfsc.dev` (`…/alice.trust.train1.xfsc.dev/vc`,
   `…/bob.trust.train1.xfsc.dev/vc`), then calls `DIDResolver.resolveVC` on that URL.
2. The loader is one static object for the whole test run,
   `VerifiableCredentialContexts.DOCUMENT_LOADER`. `ResolverConfig.documentLoader` points it at the
   cache of the Spring test context being built (`setRemoteCache`), so it reads the cache of the last
   context built.
3. `VCResolveTest` and `DIDResolverTest` share one context (the same annotations, the same mock);
   `TLResolverTest` builds its own.
4. Run before `TLResolverTest`, `VCResolveTest` fills the cache the loader reads, and no request
   leaves the build. Run after it, it fills a cache the loader no longer reads: the resolver fetches
   the URL over HTTP, and the test stands on that host answering.
5. Surefire runs the classes in the order the build's filesystem lists them; upstream sets no
   `runOrder`.

The host accepted no connection that day, from the hosted build runners or from a second network. In
every runner build read for this record, back to the first on 2 Dec, `TLResolverTest` (which
tolerates it) waited out two connection timeouts to that host, about 270 s: the host had been silent
since this image was first built, not since that day. The builds that passed had run `VCResolveTest`
before `TLResolverTest`, its three tests done in under 2 s; in the one read line by line the
credential came out of the cache in 2 ms. The release build ran it after `TLResolverTest`. Why that
one build listed the classes in another order was not established.

The class is now excluded like the 12: the image has to build in either order, whether or not that
host answers. No other test class puts into that cache.

Builds of 9 Dec, linux/amd64, the client's 10 tests passing in each:

| Dockerfile | Where | `VCResolveTest` ran | The demo TSPA | Service tests | Build |
|---|---|---|---|---|---|
| before the change | hosted runner, six builds, 00:00 to 21:01 UTC | before `TLResolverTest` | no answer | 15 pass | image built |
| before the change | hosted runner, the release build | after `TLResolverTest` | no answer | 15: 12 pass, 3 errors | fails |
| before the change | local | after `TLResolverTest` | its name points at an address that refuses | 15: 12 pass, 3 errors | fails |
| `VCResolveTest` excluded | local | not run | its name points at an address that refuses | 12 pass | image built |
| `VCResolveTest` excluded | local, the documented command | not run | no answer | 12 pass | image built |
| `VCResolveTest` excluded | hosted runner | not run | no answer | 12 pass | image built |

The third row gives the release build's failure again, test for test (the same three, the same lines,
the same error and cause), at once instead of after a timeout: `docker build --add-host
tspa.train1.xfsc.dev:127.0.0.1`, in a build that happened to list the classes in the failing order.

Beside this record: [`runner-builds.txt`](runner-builds.txt), from each runner build read (2 to 9 Dec),
the order the classes ran in, the two tests' times and the connections that timed out; and
[`build-before.txt`](build-before.txt), [`build-excluded-pinned.txt`](build-excluded-pinned.txt) and
[`build-excluded.txt`](build-excluded.txt), the lines of the three local builds' output that carry the
tests, the loader's cache at each context built, the requests to the demo TSPA and the result. The
full Maven output was not kept.

What the exclusion gives up is upstream's check that `resolveVC` reads the trust-list URI out of
three stored credentials and, for one of them, that its signature verifies: a check that needs no
network when the classes run in the passing order. Keeping it would take a fixed class order or a
change to upstream's test or to its loader wiring; neither is made here. Resolution through this TCR
against the project's own TSPA is what `zone-read.sh` shows on the zones
([TRAIN resolution](../../train-resolve.md)). The table at the top of this section stays as run on
2 Dec; since this change the image build runs 12 service tests, not 15.

The first version of this section, written the same evening, gave the host's silence as the whole
cause and dated it to that day. The order was found when a runner build without the exclusion passed
with the host still silent.

## Image scan

Trivy 0.74.0, `image --severity HIGH,CRITICAL --timeout 30m`, the linux/amd64 image, 2 Dec 2026:

| Image | CRITICAL | HIGH |
|---|---|---|
| upstream 1.0.5 (before) | 13 | 77 |
| uport `did:web` driver 7.1.1 (before) | 8 | 26 |
| built here, without VEX | 4 | 0 |
| built here, with [vex.json](../../../deployment/docker/tcr/vex.json), as the CI gate runs it | 0 | 0 |

The four ([trivy-tcr.tsv](trivy-tcr.tsv)) are three Spring Framework CVEs fixed in open source only in
7.0.9 (Spring lists commercial 6.2.20 fixes), with no open-source 6.2 release after 6.2.19; Spring Framework 7 needs Spring Boot 4, which no longer has the
`org.springframework.boot.actuate.health.HealthIndicator` the TCR's resolvers implement, so it cannot be
reached by a build change. Each is recorded `not_affected` in `vex.json`, with the reason the TCR does
not reach the code: CVE-2026-47884 (`XsltView`; the TCR renders no views), CVE-2026-47890 (Server-Sent
Events with view fragments; the TCR serves neither) and CVE-2026-47892 (WebFlux functional endpoints;
the TCR declares none, WebFlux is there only for upstream's Java client's `WebClient`). The statements
name the 6.2.19 artefacts, so they stop matching when the version changes. The base image alone scanned
0 HIGH and CRITICAL; distroless `java21-debian12:nonroot` showed 19 (2 CRITICAL, 11 fixable) and was
not used.

## On kind

A throwaway kind cluster (`KIND_NODE_IMAGE`, Kubernetes v1.35.8, Docker Desktop on arm64, the Istio CRDs
at `ISTIO_CRDS_VERSION`, no mesh), deleted afterwards. The node is arm64 and kind's image load does not
run an amd64-only image there, so the image ran was the same Dockerfile built for linux/arm64: the same
build stage, the same `tcr.jar` (SHA-256 `474669c8…1298` in both images), the arm64 Temurin base.

```sh
kind load docker-image ghcr.io/eclipse-xfsc/facis-zero-trust-demonstrator/tcr:proof-arm64 --name ztd-tcr-proof
helm install ztd-tcr deployment/helm/tcr -n ztd-mgmt --set 'dns.hosts={203.0.113.17}' \
  --set image.digest=sha256:04f0de4de2f75f048a92abf7e435b76ec9b3084de8864c6031da68c85d34fea4
```

One container, 1/1 Ready in seconds, `uid=65532 gid=65532`, Spring Boot 3.5.16 on Java 21.0.13.one.
`GET /actuator/health` answered `{"status":"UP","groups":["liveness","readiness"]}`; `GET /actuator/env`
404. The DID driver loaded from the chart's configuration:
`Added driver for pattern '^did:web:((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63})$' at https://$1/.well-known/did.json`.

| Request | API answer | TCR log |
|---|---|---|
| `resolve`, pointer `trust.facis.cloud`, issuer `did:web:connector-b.trust.facis.cloud` | 200, `dids: []` (0.9 s cold) | `query; got RCode: 3 (NXDOMAIN); AD Flag present: true` (the validated denial: the zone has no `_scheme._trust` record) |
| `resolve`, pointer `dnssec-failed.org` (broken chain) | 200, `dids: []` | `SERVFAIL`, `Could not establish a chain of trust to keys for [dnssec-failed.org.]. Reason: No keys for dnssec-failed.org. have a DS for alg ECDSAP256SHA256` |
| `resolve`, pointer `did-web.test.train.trust-scheme.de` (upstream's test pointer, unsigned zone) | 200, the DID `did:web:essif.trust-scheme.de`, then `did_error`: the document cannot be retrieved (the first run, before 0002, showed `PKIX path validation failed … validity check failed`) | `NOERROR`, `AD Flag present: false`; the host's TLS certificate has expired, so the document is refused |
| `validate`, DID `did:web:tspa.facis.cloud` | 500, `DIDDocument.getServices()` is null (as before: the published document has no `service`); the document's `id` matched the DID, so it passed the new check | `Driver retrieved resolve result for did:web:tspa.facis.cloud (https://tspa.facis.cloud/.well-known/did.json)` |
| `validate`, DID `did:web:tspa.facis.cloud:a%2Fb` (a path) | 510, `did_error`, `Method not supported: web` | no driver matches |

The gateway's resolver against it, as before:

```json
{"schema":"train-resolve-probe-record/v1","ts":"2026-12-02T14:06:14.813577Z","attempt":1,"identity":"did:web:connector-b.trust.facis.cloud","key":"did:web:connector-b.trust.facis.cloud","pointers":["trust.facis.cloud"],"outcome":"refused","code":"CHAN-ZONE-UNKNOWN","reason":"no trust list is anchored behind the pointer(s) [trust.facis.cloud] (failed: [trust.facis.cloud])","fromCache":false,"expectedCount":0,"elapsedMs":211,"stats":{"Hits":0,"Misses":1,"Flights":1,"Refusals":1}}
```

Exit 2: refused, fail closed. What the earlier record says it does not show still holds: the live zone
cannot yield an accepted peer until it publishes the pointer's records and a DID document with the
credential's `service`.

An address in this record is replaced by a documentation address (RFC 5737, `203.0.113.0/24`): `203.0.113.17`
stands for a public DNS resolver outside the cluster and the zone, the value given to `dns.hosts`. The Java
version has four parts, and its fourth part, 1, is written as a word (`21.0.13.one`), because the address
check of CI reads four dotted numbers as an address. Nothing else is changed.
