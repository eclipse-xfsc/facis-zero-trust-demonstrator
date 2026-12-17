# Container builds

Build contexts and Dockerfiles for the services in `services/` and for the policy package puller
(`cmd/policypuller`, deployed by `deployment/helm/policy-puller`).

Images are built in CI, signed by digest, and admitted only if that signature and the accompanying
attestations verify.

Runtime dependencies are packaged separately from application binaries. `envoy-runtime` retains
Envoy 1.36.10 and updates its pinned OpenSSL and glibc packages. `postgres-runtime` uses PostgreSQL
16.15 and rebuilds the same upstream gosu source with the patched Go toolchain. `proxy-runtime`
retains the upstream Istio 1.31.5 binaries, keeps the APT packages pinned and updates its pinned
glibc and D-Bus packages; selecting it for a workload does not update its control plane.

The two Ubuntu-based images take a distribution security update by naming the package and its fixed
version, never by a general upgrade: a new advisory against a package of the base is answered by a new
pin here.

The proxy's `vex.json` attributes nine alerts to their actual fixed release: four historical ones and
the five of the security bulletin that 1.31.5 answers, whose fixes reached the main branch after the
release was cut. It matches only the exact upstream Go module pseudo-version for release 1.31.5, not
all Istio versions or any image directory. The source revision matches the upstream release tag and
`pilot-agent version`.
Each statement links the upstream fixed-version advisory. These are packaging-project statements, not
upstream signatures. CI displays suppressed findings; other HIGH/CRITICAL findings still fail.
Until 31 December 2026 that does not hold for `/usr/local/bin/pilot-agent`: the proxy's
`scan-exception.json` leaves the whole file out of the scan, so a new finding in this binary does not
fail it either, and the nine alerts above, all in the same file, are not displayed. Every other file
of the image stays under the gate.

`trace-echo/` builds the observability proof's instrumented echo (`tools/trace-echo`), which is never
part of a zone; it is built, scanned and signed with the others.

`train-zone-manager/` is the one context that is not a service in `services/`: the upstream TRAIN DNS
zone manager, built from a pinned commit of `eclipse-xfsc/train-dns-trust-zone-manager` with the
patches in its `patches/` directory applied on top, because the image as shipped neither starts nor
serves its zone after a restart. Its cases, positive and negative, run in
`scripts/train-zone-manager/image_test.sh`.
