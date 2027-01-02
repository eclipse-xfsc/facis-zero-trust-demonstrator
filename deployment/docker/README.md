# Container builds

Build contexts and Dockerfiles for the services in `services/` and for the policy package puller
(`cmd/policypuller`, deployed by `deployment/helm/policy-puller`).

Images are built in CI, signed by digest, and admitted only if that signature and the accompanying
attestations verify.

Runtime dependencies are packaged separately from application binaries. `envoy-runtime` retains
Envoy 1.39.6 and updates its pinned OpenSSL and glibc packages. `postgres-runtime` uses PostgreSQL
16.16 and rebuilds the same upstream gosu source with the patched Go toolchain. `proxy-runtime`
retains the upstream Istio 1.31.5 binaries, keeps the APT packages pinned and updates its pinned
glibc and D-Bus packages; selecting it for a workload does not update its control plane.

The Ubuntu-based images (`envoy-runtime`, `proxy-runtime`, `tcr` and `tspa`) take a distribution
security update by naming the package and its fixed version, never by a general upgrade: a new
advisory against a package of the base is answered by a new pin here. `tcr` and `tspa` pin their
glibc packages that way, and `tcr` its shadow packages (`login`, `passwd`).

The Envoy binary of `envoy-runtime` and `proxy-runtime` belongs to no package, so the image scan
does not see it. `envoy-advisories.json` beside each Dockerfile records it instead: the version and
revision `envoy --version` prints in the image, read against the security advisories that
`envoyproxy/envoy` publishes, with a statement for each advisory the binary does not carry. A new
base for either image needs a new reading; nothing checks that automatically yet.

The proxy's `vex.json` attributes nine alerts to their actual fixed release: four historical ones
and five of the seven advisories of the security bulletin that 1.31.5 answers, the High ones, whose
fixes reached the main branch after the release was cut (the two Medium ones are below the scan's
threshold). It matches only the exact upstream Go module pseudo-version for release 1.31.5, not all
Istio versions or any image directory. The source revision matches the upstream release tag and
`pilot-agent version`.
Each statement links the upstream fixed-version advisory. These are packaging-project statements, not
upstream signatures. CI displays suppressed findings; other HIGH/CRITICAL findings still fail.
Until 28 February 2027 that does not hold for `/usr/local/bin/pilot-agent`: the proxy's
`scan-exception.json` leaves the whole file out of the scan, so a new finding in this binary does not
fail it either, and the nine alerts above, all in the same file, are not displayed. Every other file
of the image stays under the gate.

`atls-gateway/` builds the attested-channel gateway (`cmd/connector-gateway`), the binary at
`/atls-gateway` under user 65532 as the zone attestation files measure it, with CMC's `nodefaults,grpc`
tags since CGO is off; `cmcd/` builds CMC's `cmcd` at the version `go.mod` pins, in a scratch module
whose shared dependencies are raised to the repository's pinned versions, with the
`nodefaults,grpc,socket,sw` tags ([docs/atls-gateway.md](../../docs/atls-gateway.md)).

`estserver/` builds CMC's `estserver` at the same pinned version, the same way: a scratch module whose
shared dependencies are raised to this repository's versions, CGO off. The one dependency that wants
cgo, the SQLite driver of the TPM endorsement-key database, is never opened here (`verifyEkCert` is
off) and builds as a stub.

`log-redact/` builds `cmd/log-redact`, a static binary on `scratch` under user 65532. The wallet
chart copies it into the signer's pod and runs the signer under it, so that the presentations the
signer prints never reach its log ([OCM wallet chart](../helm/ocm-wallet/README.md#presentation-verification)).

`trace-echo/` builds the observability proof's instrumented echo (`tools/trace-echo`), which is never
part of a zone; it is built, scanned and signed with the others.

`train-zone-manager/` is the one context that is not a service in `services/`: the upstream TRAIN DNS
zone manager, built from a pinned commit of `eclipse-xfsc/train-dns-trust-zone-manager` with the
patches in its `patches/` directory applied on top, because the image as shipped neither starts nor
serves its zone after a restart. Its cases, positive and negative, run in
`scripts/train-zone-manager/image_test.sh`.
