# CI/CD

Continuous integration for this repository **references the shared Eclipse XFSC workflows** in
[`eclipse-xfsc/dev-ops`](https://github.com/eclipse-xfsc/dev-ops/tree/main/.github/workflows)
rather than copying them. Keeping the bodies upstream is what the Technical Development
Requirements ask for, and it means a fix to a shared workflow reaches this repository without a
pull request here.

Two workflows are the exception, and run in this repository instead: the licence scan and the SBOM.
The shared versions cannot process this module — see [Go version](#go-version) for why and for what
would let them be referenced again. This is a departure from the Technical Development Requirements
and is declared as such in [Specification changes](specifications.md#readings-and-additions).

## Workflows in this repository

| Workflow | Triggers | What it does |
|---|---|---|
| `.github/workflows/eclipse-dash.yml` | every pull request, schedule, release, manual | Runs the Eclipse Dash licence scanner on `go.sum` and files IP review requests for dependencies |
| `.github/workflows/sbom.yml` | schedule, release, manual, `candidate/**` push | Generates, checks and signs a CycloneDX SBOM for every release that lacks a verifying one, and attaches both |
| `.github/workflows/docs.yml` | push to `main` affecting `docs/`, manual | Builds the MkDocs site and publishes it to the `gh-pages` branch |
| `.github/workflows/workflow-hygiene.yml` | every pull request, manual | Fails the pull request when an action is not pinned to a commit or a token scope is too wide |
| `.github/workflows/ci.yml` | every pull request, push to `main`, published release, manual | Go lint and tests, image build with the Linux assertion and a Trivy scan, the TRAIN publication step's cases against a TSPA stand-in (`scripts/train-publish/publish_test.sh`), the trust-list reconciliation's cases against the same stand-in (`scripts/train-trust-list/reconcile_test.sh`), the TRAIN resolution's cases against both stand-ins (`scripts/train-resolve/resolve_test.sh`), chart lint and dry-run render, the admission catalogue and the admission reconciler each on a kind cluster (see [Admission reconciler](#admission-reconciler)), the policy package against a local registry (see [Policy package](#policy-package)), the release set check; on a release published by hand, the chart gate once more and the chart packaging and publication (see [Chart release](#chart-release)) |
| `.github/workflows/policy-publish.yml` | push to `main` touching the admission catalogue, manual | Packages the admission policy catalogue as one OCI artefact, pushes it to the policy registry, signs it by digest with the interim key and verifies the signature (see [Policy package](#policy-package)) |
| `.github/workflows/release.yml` | manual, push to a `candidate/**` branch, push of a tag `v*` | Release candidate: the chart gate (see [Chart gate](#chart-gate)), then builds, pushes, signs and attests every image by digest and verifies each one (see [Image signing](#image-signing)); beside it the secrets baseline (see [Secrets](secrets.md#the-baseline-proof-tdr-bdd-08)). On a tag, the release: the charts packaged at the tag's version, the repository SBOM signed, the BDD suite run, and the GitHub release created with every artefact and the notes that list each one with its digest (see [Release](#release)) |
| `.github/workflows/measurement-determinism.yml` | pull request and push to `main` touching the check, manual | Measures one fixture on a hosted runner, in a container, and on a deliberately divergent checkout, and requires the normalised measurement to be the same on all three |
| `.github/workflows/train-publish.yml` | pull requests touching the publisher, the trust-list reconciler, the TRAIN resolver, their proofs, the TSPA kit, the lifecycle script, the measurement check or the pins; manual | The lifecycle step's publication gate against stubs (`scripts/lifecycle_test.sh`) and the proofs against upstream's real TSPA on kind: the publication step (`scripts/verify-train-publish/verify.sh`), the trust-list reconciliation (`scripts/verify-train-trust-list/verify.sh`) and the TRAIN resolution at the handshake (`scripts/verify-train-resolve/verify.sh`), the TSPA image cached per verified upstream commit and shared by the three; evidence and records as artefacts, the summaries in the job summary (see [TRAIN publication step](train-publish.md), [TRAIN trust lists](train-trust-lists.md) and [TRAIN resolution at the handshake](train-resolve.md)) |
| `.github/workflows/token-store.yml` | pull requests touching the token store, the connector, the Participant, the Protected Resource (their services and their `cmd/` entry points), the shared `internal/` packages, the images of the token store, the connector, the Participant and the Protected Resource, the chart or the pinned images; pushes to `main`; manual | Runs the whole token path against a PostgreSQL and an OpenBao from the pinned images, once with opaque and once with signed access tokens, and fails on any skipped test: the schema migrations and queries, the store (replay check, acquisition and its recovery, substitution, renewal) with the real connector binary as the peer zone, the connector's conformance suite on the database stores, the shared packages, and the Participant and Protected Resource end to end through the real connector, their `cmd/` entry points included; then the chart's lifecycle (install, upgrade, uninstall) and the service's readiness against PostgreSQL and OpenBao on kind; the records are the run's artefact and the verdict goes to the job summary |
| `.github/workflows/ocm-wallet.yml` | pull request and push to `main` touching the OCM wallet lane (the `ocm-*` charts, the umbrella, `ztd-openbao`, the proof, the pins, the scripts and checks it calls), manual | Installs the umbrella, `ztd-openbao` with two service tokens, `ocm-backbone` and two `ocm-wallet` releases on kind and runs `scripts/verify-ocm-wallet/verify.sh`, which also checks the charts' mesh variants as rendered (the mesh itself is not run in CI); publishes the records as the artifact `ocm-wallet-lane` |
| `.github/workflows/policy-hook.yml` | pull requests touching the policy-hook probe, its script, the pinned Envoy image or the policy fixtures; manual | Runs the guard policy-hook proofs (`scripts/verify-policy-hook/verify.sh`) against Envoy from the pinned image, uploads the records as an artefact and writes the verdict and the latency numbers to the job summary |
| `.github/workflows/connector.yml` | pull requests touching the connector service, the shared client and DPoP packages, the images of the connector and the token store, either chart, the proof or the pinned images; pushes to `main`; manual | Installs the token-store and connector charts on kind against a PostgreSQL and an OpenBao from the pinned images, waits for the connector to be ready on all four checks, registers a client through the registrar with the connector's own image, has the policy refuse a registration with its specific error, and reads both decisions back from the audit trail and the security-state feed; the records are the run's artefact and the verdict goes to the job summary |

## The service pipeline

`ci.yml` is one pipeline shape that every service in the monorepo reuses, so quality is consistent
and nobody hand-rolls their own:

| Job | What it does | Blocking |
|---|---|---|
| `Go tests` | Calls the shared `go-test.yml`, which runs the tests of every Go module it finds | yes |
| `Go lint` | `golangci-lint run ./...`, with a pinned golangci-lint built by the Go version `go.mod` names | yes |
| `Image build and scan` | Builds each context under `deployment/docker/` for `linux/amd64`, asserts the built image's OS, then scans it with Trivy for HIGH and CRITICAL vulnerabilities | yes |
| `Chart lint and render` | `scripts/ci/check-charts.sh`: `helm lint` and a `helm template` render of every chart under `deployment/helm/` and `features/fixtures/charts/`, dependencies built from `Chart.lock` and their archives checked against the sha256 committed in the chart's `dependencies.sha256` (`scripts/ci/verify-chart-dependencies.sh`); then `scripts/ci/check-charts_test.sh`, the cases that hold the script to refusing a package when a chart fails. Two checks then read the policies the umbrella, `zone-policy` and `ztd-openbao` render with every shipped zone file and the CI zone file (render path `scripts/ci/render-zones.sh`), each with its test: `scripts/ci/check-policy-addresses.sh`, no IP address in a policy (ZT-25), and `scripts/ci/check-policy-l7-owner.sh`, no Cilium policy with a port field that sends traffic to Cilium's L7 proxy (an `http`, `kafka`, `l7` or `l7proto` rule, `listener`, `serverNames`, `terminatingTLS`, `originatingTLS`), no Cilium Envoy configuration, and every rendered allow-matrix policy carrying its single L7 owner `ztd.facis.io/l7-owner` (SRS 2.3.3, Table 4; ADR-0009) | yes |
| `Release set` | `scripts/supplychain/release-set_test.sh`: the cases that hold the release's set check to refusing a set with a piece missing or at another version, and to listing every artefact with its digest — see [Release](#release) | yes |
| `Release charts` | On a release published by hand only, once every other gate job of the workflow has passed: runs the chart gate with its server dry-run on a disposable cluster, packages the charts under `deployment/helm/` at the release version, attaches them to the release with their checksums and, when a registry is configured, pushes them as OCI chart artefacts — see [Chart release](#chart-release). A release the release workflow creates carries its charts already | yes — a release whose gates fail ships no chart |
| `TRAIN zone manager image` | `scripts/train-zone-manager/image_test.sh`, through the `@image` regression feature: the zone manager image is built from its pinned upstream commit with its patches and driven in Docker through first start, restart and re-sign, each case with its negative half (see `deployment/docker/train-zone-manager/`) | yes |
| `TRAIN zone manager chart (kind)` | `scripts/train-zone-manager/chart_test.sh`, through the `@chart` regression feature: the chart is installed on a throwaway kind cluster laid out like a zone and driven through install, reinstall on kept volumes, restore from backup, re-sign, ports and planes, each case with its negative half (see `deployment/helm/train-zone-manager/`) | yes |

ZT-13 requires Linux images. The pipeline reads the OS back off the built image with
`docker image inspect` and fails if it is anything but `linux/amd64`, rather than trusting the
Dockerfile to be right. The platform it read is printed in the job output either way.

Each job passes quietly while the thing it checks does not exist yet — no Go module, no build
context, no chart — so the pipeline is green on an empty skeleton and starts enforcing the moment
the first service lands.

### Go module layout

The demonstrator is **one Go module at the repository root**, with each service a package under
`services/` and shared code in `internal/`. This is not a style preference: the Eclipse Dash
scanner and the shared SBOM generator both read the root `go.sum`, and a module per service would
leave the licence gate and the release SBOM with nothing to read.

### Go version

`go.mod` declares **Go 1.27**. The version is not chosen freely: a module cannot declare a lower Go
version than its dependencies, and `authelia.com/provider/oauth2` v0.3.2, which the connector's
OAuth2 provider is built on, requires Go 1.27.

Nothing in the shared org workflows reads `go.mod`. Each sets up its own fixed Go version, and
`actions/setup-go` disables automatic toolchain download, so an older Go stops with
`go.mod requires go >= 1.27` before it does any work. How each job gets its Go version:

| Job | How it gets Go | Consequence |
|---|---|---|
| `Go tests` (shared `go-test.yml`) | `go-version` input, default 1.24 | `ci.yml` passes `1.27`; keep it in step with `go.mod` by hand |
| `Go lint`, BDD suite, `sbom.yml` | `go-version-file: go.mod` | follow `go.mod` by themselves |
| Licence scan in `eclipse-dash.yml` | none | the Eclipse Dash tool reads `go.sum` and needs no Go toolchain |
| shared `eclipse-dash-licence-go.yml` | hard-coded 1.21, no input | cannot run on this module — not used |
| shared `sbom-golang.yml` | hard-coded 1.23.8, no input | cannot run on this module — not used |

The last two are why the licence scan and the SBOM run locally. The licence job does what the shared
one does — the same Eclipse Dash tool with the same review arguments — and the SBOM job keeps the
shared rule of attaching an SBOM to every release that lacks one, with the pinned actions and declared
permissions this repository requires of its own workflows. The SBOM job goes further than the shared
one: it uses the pinned Syft, the same tool as the image SBOMs, checks the result and signs it (see
[Release SBOM](#release-sbom)). They can go back to
being references once the shared workflows accept a Go version or read `go.mod`; that is a change to
propose in `eclipse-xfsc/dev-ops`.

## Chart gate

No release candidate is built unless every chart passes (TDR-BDD-11). The `chart-gate` job of
`release.yml` creates a disposable kind cluster, installs the CRDs the charts render against (Cilium's
network policies, Gatekeeper's external-data `Provider` and Argo CD's `Application` and `AppProject`,
each from a chart or manifest pinned in `scripts/tools/pins.env`), and
runs the row in cluster mode: `scripts/ci/check-charts.sh --server-dry-run` lints, renders and
dry-runs every chart against that API server, and two deliberately broken charts under
`features/fixtures/broken-charts/` must be refused by the check each targets — one by `helm lint`,
one only by the server dry-run (it ships a resource whose API the cluster does not serve). The step
also checks that the `candidate` job needs the gate. The `candidate` job has `needs: [chart-gate]`,
and so has the `release` job; any later job that publishes charts or creates a release must need it
too, or run it again. On a release tag the gate job itself packages the charts, on the cluster it
just ran on (see [Release](#release)); the `Release charts` job of `ci.yml` runs on a release
published by hand, which no gate run is tied to, so it creates the same disposable cluster and runs
the same script with `--server-dry-run` before it packages anything (see [Chart release](#chart-release)).

A server dry-run renders the chart, discovers the API and its schemas and checks existing resources.
It does not run admission webhooks or hooks, and proves nothing about the release at runtime: that is
what the lifecycle scenarios and the secrets baseline install for real. Without `--server-dry-run`,
as in the pull-request job, the script records the server dry-run as not run, never as passed.

The gate and the secrets baseline (TDR-BDD-08) run on a disposable cluster in `release.yml`, which
decides both rows with a sheet of its own; the pull-request sheet and the client-target sheets list
them as not run.

## Admission reconciler

The `admission-gitops` job proves the path from Git to the cluster that
[deployment/argocd](../deployment/argocd/README.md) builds: a kind cluster with Gatekeeper and the
pinned Argo CD, handed the admission policy of the revision under test by `scripts/argocd/install.sh`,
fetched from the repository the revision came from (the pull request's head repository and commit, or
the pushed commit). The job checks out that same commit, not the merge commit, so the catalogue the
cluster converged to can be compared file by file with the checkout. It then proves what the zones
rely on: every Application `Synced/Healthy`, the zone's repository prefix patched into the
allowed-repositories constraint, a hand-edited constraint put back (`scripts/argocd/drift-check.sh`),
a hand-edited child Application put back by its parent, and one `argocd_app_info` series with
`sync_status="Synced"` per Application in the controller's metrics. What it cannot prove on a
disposable cluster is a change *merged* after the install reaching the cluster: that is the same
reconciliation the self-heal exercises, and it is observed on the zones after a merge.

The same job then proves the path from the registry ([Policy package](#policy-package), consumed as
[Policy from the registry](../deployment/argocd/README.md#policy-from-the-registry)): the catalogue
is published with the release scripts and an ephemeral key to a registry on the kind network, the
zone is re-installed with `POLICY_REPOSITORY`, and every child reads the package by digest with the
same content as the checkout; the lane the puller read it through goes to the registry's address and
port only. Then what the puller must refuse and must apply: a tampered package
published to the channel tag with another key is refused and the zone is unchanged; a release signed
with the trusted key is applied and its change is in the cluster; the channel tag moved back to the
older release is refused as a rollback; a stopped registry changes nothing. Each refusal is checked
on the parent Application's annotations and Events, where a zone's operator reads it. Last, the zone
is re-installed without `POLICY_REPOSITORY`: the puller, the repository and its lane are gone, and
every child reads Git again with the checkout's catalogue.

## Cilium upgrades

The mesh relies on the Istio CNI plugin chained after Cilium on every node, and ADR-0001 and ADR-0009
require that order to be checked again after every Cilium upgrade. The pipeline only renders, so the
check is a proof run on a disposable kind cluster: `scripts/verify-cni-chaining-upgrade/verify.sh`
installs the zone over Cilium at the zones' version, upgrades Cilium with `helm upgrade --reset-then-reuse-values` (the release's own values over the new chart's defaults),
and checks before and after the upgrade the chain on every node, `cni-exclusive=false`, an allow-matrix
lane served through the proxies and the default deny; after the upgrade also a pod created after it,
which must hold a SPIRE-issued certificate for its own SPIFFE ID and be served on its lane
([the proof](https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/tree/main/scripts/verify-cni-chaining-upgrade)).
Run it, and keep its run directory with the change, whenever the pinned Cilium version
(`CILIUM_CRDS_VERSION` in `scripts/tools/pins.env`, the default of `scripts/dev/kind-cilium-up.sh`) or
the zones' version changes. On the participant clusters the provider upgrades Cilium; there the mesh
identity proof detects the upgrade at its next run, failing when the running Cilium differs from the
zone file's `cni.cilium.version`, and its chain section is the re-check after the recorded version is
updated
([OSC environment](environments/osc.md#1-cni-verify-the-providers-cilium)).

## Image signing

The candidate job of `release.yml` builds every image under `deployment/docker/` for `linux/amd64`,
labels it `eu.facis.ztd.signing-key=interim` and pushes it to `ghcr.io/<owner>/<repository>/<name>`.
Then, for each image digest:

1. `scripts/supplychain/sbom.sh` — the Syft SBOM of the image, scanned by digest, enriched by Grype with
   the known vulnerabilities (CycloneDX JSON);
2. `go run ./cmd/mockattest` — the mock attestation (ZT-71), checked against the schema admission
   enforces;
3. `scripts/supplychain/sign-attest.sh` — the cosign signature and both attestations, the same commands
   the CI interop and kind tests use;
4. verification of every digest against the committed public key
   (`docs/contracts/keys/interim-cosign.pub`), with the admission provider's own code
   (`cmd/imageverify`) and with `cosign verify` / `verify-attestation`.

The private key is the `COSIGN_INTERIM_KEY` secret (with `COSIGN_INTERIM_PASSWORD`) of the protected
`release` environment; without it, or without the public key, the job fails before anything is
signed. The interim key is not the client trust chain; it is replaced by the client key and Harbor.
The job creates no tag and no release.

It checks the key before it builds anything: the secret must be set and must be the private half of
the committed public key, so a missing environment, secret or key file stops the job before an image
is pushed. GHCR creates new packages as private; the job verifies them with its own token, but a
cluster pulls and verifies anonymously, so the candidate packages must be made public in the package
settings (once per package) before a cluster can admit them.

## Release SBOM

`sbom.yml` gives every published release two assets: `sbom.json`, the CycloneDX inventory of the Go
module at the release tag, and `sbom.json.sig`, its signature. For each release, `scripts/supplychain/repo-sbom.sh`:

1. scans the tag's checkout with the pinned Syft, Go module only (the images have their own SBOMs);
2. checks it with `go run ./cmd/sbomcheck`: valid CycloneDX against the schemas admission uses, and every
   module the tag's tidy `go.mod` requires present at the required version, replacements resolved. With
   module graph pruning a tidy `go.mod` lists every module that supplies a package to any build or test, on
   any platform and build tag, so transitive dependencies are included;
3. signs it with `cosign sign-blob` and the interim key, in the profile the images use (key-based, no
   transparency log), and verifies the signature before anything is uploaded.

A release counts as done only when both assets are attached and the signature verifies. A release with
no SBOM, an unsigned one, a half-finished upload or a pair that does not verify is regenerated from its
tag on the next run; the monthly run, or one started by hand, covers every release. A release the
[release workflow](#release) creates carries the pair from the start, written by the same script with
the same key, so this workflow finds it verifying and leaves it.

To verify a release's SBOM:

```bash
gh release download <tag> --pattern 'sbom.json*'
cosign verify-blob --key docs/contracts/keys/interim-cosign.pub --insecure-ignore-tlog=true \
  --signature sbom.json.sig sbom.json
```

The interim key is replaced by the client key with the rest of the signing chain. The key lives in the
`release` environment; for the run that a published release starts — which runs on the tag — to reach
it, the environment must admit the release tags (`v*`) as well as `main` and `candidate/*`. That is a
repository setting; until it is applied, the monthly or a manual run signs new releases.

## Policy package

ZT-12 and ZT-37 want the admission policy distributed through a registry, as tarball packages over
OCI, published by a GitHub Action from a repository only authorised maintainers write to. Git stays
where the policy is authored and reviewed; the registry becomes where a zone is meant to read it
from. `policy-publish.yml` is that action; the zone's side is the puller of
[Policy from the registry](../deployment/argocd/README.md#policy-from-the-registry), which verifies
the signature before Argo CD applies anything, and a zone installed without a package repository
keeps reading Git ([Admission reconciler](#admission-reconciler)).

The package is the catalogue's cluster objects at their Git paths — `templates/`, `constraints/`
(with its kustomization) and `exemptions.yaml`, nothing else — so an Application that reads the
package names the path it names in Git, and the zone's repository prefix is still patched in by the
consumer, never written into the package. `scripts/supplychain/policy-package.sh` builds it
reproducibly: the same files give the same bytes, whatever the checkout's owner, times and modes, so
the same commit publishes the same digest and the registry can be compared with Git.
`scripts/supplychain/policy-publish.sh` then pushes it with ORAS as one layer of media type
`application/vnd.oci.image.layer.v1.tar+gzip` — the one shape Argo CD reads from an `oci://` source,
so the consumer needs no unpacking of its own — with the version, the commit and the source
repository as manifest annotations, signs the manifest by digest with the profile of
[Image signing](#image-signing) (interim key, no transparency log) and verifies the signature against
the committed public key, and moves the channel tag `main` to the signed digest: the tag a zone's
puller follows, since version tags have no order a consumer could pick the newest by. The last line
it prints is the digest reference, the one thing a consumer pins: a tag can be moved to other
content, a digest cannot, and the puller verifies what the tag points at, never the tag. The
`created` annotation, the commit's time, is covered by the signature and orders the packages: a
channel tag moved back to an older release is refused by the puller as a rollback.

The workflow runs in the protected `release` environment, from `main` only — on a push that touches
the catalogue, or by hand with a version; a manual run on any other ref fails in a first job that has
no environment, so an unreviewed branch never reaches the key or the registry — and packages nothing
until `gator verify` has passed on the catalogue and the signing key has been checked against the
public key. The run is the log of the publication — who started it, who approved the environment,
the digest in the run summary — and the annotations tie the artefact to its commit. The registry is
the repository variable `POLICY_REGISTRY` (for example `harbor.example.org/facis/policy`) with the
`POLICY_REGISTRY_USER` and `POLICY_REGISTRY_PASSWORD` secrets of a robot account, as
`CHART_REGISTRY` is for the charts. The publish script hands that credential to ORAS and cosign
through a Docker config private to the run, with no `docker login`: a login first asks the registry
for a token with no scope, which a Harbor robot account granted its repositories by scope can be
refused while the push itself is not. While no registry is configured the package goes to
`ghcr.io/<owner>/<repository>/policy/admission` with the job token, where GHCR creates it private,
so it is made public once in the package settings before a cluster can read it anonymously. The
interim key is not the client trust chain; it is replaced by the client key and Harbor.

`scripts/supplychain/policy-package_test.sh` holds the two scripts to this in the `policy-package`
job, against a `registry:2` on the runner and ephemeral keys: the package holds the cluster objects
and nothing else, two checkouts give the same bytes, a catalogue missing a member is refused, the
artefact is one layer of the media type above, the same bytes published again are the same digest,
pulling the signed digest back gives the bytes that were packaged, a signature by another key is
refused, and a tampered package published to the same tag with another key moves the tag to a digest
the trusted key never signed while the signed digest still verifies. Each refusal is checked for its
reason, so a registry that cannot be reached is a failure, not a refusal. The registry asks for no
credential, so the suite proves that the credential file the script writes is one the tools read,
not that it authenticates; the first run against the policy registry proves that.

## Chart release

The Technical Development Requirements deliver the Helm charts with each release. The candidate
stage above creates no tag and no release; the charts are delivered by the [release](#release) stage
of `release.yml`, which the push of a release tag starts: its chart gate packages them, at the tag's
version, on the cluster it just proved them on, and the release job attaches them to the release it
creates. A release published by hand on GitHub gets its charts from the `Release charts` job of
`ci.yml` instead, and only after every gate job of that workflow has passed — the lifecycle jobs
included, which may be skipped while the repository variable is off but not failed or cancelled.
That job runs the [chart gate](#chart-gate) once more, on a disposable kind cluster of its own with
the same CRDs: no gate run is tied to a release published by hand, and a published chart must not
skip the server dry-run. Lint, render and the server dry-run are the gate in front of the package,
so a chart that fails any of them is never released, which is the rule of Annex A row TDR-BDD-11.
The pull-request job, the release gate and both release jobs run the same `scripts/ci/check-charts.sh`,
which checks every chart first and packages only when all of them pass, so the gate a pull request
clears is the gate the release is held to. Each package is then checked again as its source was,
with the chart's own values: the version now differs from `Chart.yaml`, and a template that reads
it renders differently. One failing package leaves no package at all.
`scripts/ci/check-charts_test.sh` holds the script to that in the chart job, against charts it
writes itself: a set that passes is packaged at the version with matching checksums, and one failing
chart leaves no package, at the source or once packaged.

A release is tagged `vX.Y.Z`, or `vX.Y.Z-prerelease`. The charts are packaged at that version — the
tag drives `--version` and `--app-version`, over the development version in each `Chart.yaml` — so
the release and every chart in it carry one version, and the documentation of a release describes
the charts it ships. A tag that is not semantic versioning stops the job before it names a package,
and so does build metadata (`+`): the charts put their version into the `helm.sh/chart` label, and
`+` is not allowed in a label value. The packages and a `SHA256SUMS` file are attached to the
release as assets.

Publication to a registry stays off until one exists. When the repository variable `CHART_REGISTRY`
names the OCI path for charts (for example `harbor.example.org/facis/charts`) and the secrets
`CHART_REGISTRY_USER` and `CHART_REGISTRY_PASSWORD` hold a robot account allowed to push there, both
release jobs also push every package with `helm push` and print the digest of each into the run
summary; the release job records it in the manifest as well. That digest is what a zone file pins:
the lifecycle workflow accepts a chart only as a local path or as an `oci://` reference pinned by
digest.

Locally, `scripts/ci/check-charts.sh` runs the same check, and
`scripts/ci/check-charts.sh --package dist --version 0.0.0-local` the same packaging, for a look at
what a release would ship; with a cluster in the current kube context, `--server-dry-run` adds the
gate's dry-run to both.

## Release

A release is one push of a tag `vX.Y.Z` (or `vX.Y.Z-prerelease`) by a maintainer. The tag starts
`release.yml` as a candidate branch does, and that run becomes the release: the [chart gate](#chart-gate),
the images and the [secrets baseline](secrets.md#the-baseline-proof-tdr-bdd-08) run as on a candidate,
with the tag's version as the image tag, and the `release` job then gathers everything the run
produced and creates the GitHub release from it. One version, the tag's, is carried by every
artefact: the charts are packaged at it (`--version` and `--app-version`), the images are tagged with
it, and the release job checks that each image's version tag still names the digest that was signed
before anything is listed.

The release job, in order:

1. `scripts/supplychain/repo-sbom.sh` — the [repository SBOM](#release-sbom), signed and verified, with
   the script and the key `sbom.yml` uses;
2. the BDD suite for the tag, as the `bdd` job of `ci.yml` runs it on a pull request, with one
   difference: the two rows this run proved on a cluster, TDR-BDD-08 and TDR-BDD-11, come from the
   audit's and the gate's reports instead of the dry-run listing — a listing beside a real report
   keeps a row from passing ([BDD acceptance](bdd.md#the-traceability-sheet)). `bddreport
   --require-complete` then merges every report of the run into one sheet;
3. the chart push, when `CHART_REGISTRY` is set ([Chart release](#chart-release)), each digest
   recorded;
4. `scripts/supplychain/release-set.sh` — the set, checked: every image reference is a digest and has
   the SBOM attested to it, bound to that digest as admission binds it; every chart package is at the
   version and in `SHA256SUMS`; the repository SBOM has its signature; the mock attestation and the
   cucumber-JSON are there, with the sheet merged from them. A piece missing or at another version
   refuses the set, and no release is created. The script writes `release-manifest.json` — every
   asset with its SHA-256, and the images and charts with what each digest belongs to — and
   `RELEASE_NOTES.md`, the same list for the release page with the commands that check it;
5. the manifest signed with the interim key (`cosign sign-blob`, the profile of the images) and
   verified;
6. `gh release create`, with the notes and every asset. A rerun completes or replaces the release
   with its own set: an asset of the same name is overwritten, one the set does not carry is removed.

The release carries: the chart packages and their `SHA256SUMS`; `sbom.json` and `sbom.json.sig`;
one `<image>.cdx.json` per image and `mock-attestation.json`; the cucumber-JSON of every run as
`bdd-*.json`, with `bdd-traceability.md` and `.csv`; `release-manifest.json` and its `.sig`. The
images themselves are in the registry, listed in the notes and the manifest by digest.
`scripts/supplychain/release-set_test.sh` holds the script to the refusals above, against sets it
writes itself; the `Release set` job of `ci.yml` runs it on every pull request.

To consume a release:

```bash
gh release download vX.Y.Z
sha256sum -c SHA256SUMS
cosign verify-blob --key docs/contracts/keys/interim-cosign.pub --insecure-ignore-tlog=true \
  --signature release-manifest.json.sig release-manifest.json
jq -r '.images[].reference' release-manifest.json   # what a zone file pins
```

Two rules of GitHub shape this. A release created with the workflow's own token starts no other
workflow (`workflow_dispatch` and `repository_dispatch` are the exceptions), so the `Release charts`
job of `ci.yml`, `sbom.yml` and the lifecycle jobs do not run for it: the charts and the SBOM are
delivered by the release job with the same scripts, and the lifecycle rows (TDR-BDD-01..04, 06) stay
with the runs on `main` and on demand. And the `release` environment, which holds the key, admits
only the refs it is configured for: for a tag run to reach it the environment must admit `v*`, the
same repository setting the [release SBOM](#release-sbom) needs; without it the run stops at the
images job, before an image is pushed.

A release published by hand on GitHub is not the set: `ci.yml` attaches its charts and `sbom.yml`
its SBOM, but no image is built for it and no notes list it.

## Lifecycle scenarios on the client targets

The `bdd` job runs on every pull request: `bddpack -check`, the strict and catalogue runs of both
runners and the cluster dry run, then `bddreport --require-complete` over the five reports, so a
row that is uncovered or failed fails the job (see [BDD acceptance](bdd.md#the-harness)). The dry
run exists only in this job: where a cluster run happens, its real report is used instead.

The `bdd-cluster` job runs the cluster scenarios (TDR-BDD-01..04 and TDR-BDD-06) against each client
target, and `bdd-cluster-report` merges every target into one traceability sheet in which a row is
proven only if it passed everywhere. They run on pushes to `main`, on every published release and
on demand — never on pull requests — and one run at a time per target. Evidence is published even
when the run fails, and the job keeps its failure. See [BDD acceptance](bdd.md) for what they prove. Each target's evidence and the cross-target
sheet also carry a `bdd-catalogue.md` rendered from that run (`bddpack -evidence`), whose evidence
basis column says what each row was proven with — for example the fixture release.

Both jobs stay off until the repository variable `BDD_CLUSTER_ENABLED` is `true`. A target
`<KEY>` (for example `IONOS`) then needs, as repository secrets, `BDD_<KEY>_OBSERVER_KUBECONFIG`
(the read-only observer identity — never an administrator credential), `BDD_<KEY>_ORCE_URL`,
`BDD_<KEY>_ORCE_READ_TOKEN`, `BDD_<KEY>_ORCE_HTTP_USER` and `BDD_<KEY>_ORCE_HTTP_PASS`, and as a
repository variable `BDD_<KEY>_ORCE_LOGS_CMD`, plus its entry in the job's matrix.

## Cluster reachability

The `cluster-reachability` job checks, for each client cluster (IONOS, OSC zone A, OSC zone B), that
the API server answers the pipeline and that the observer identity authenticates (`kubectl version`,
`kubectl auth whoami`). It runs on pushes to `main`, on releases and on demand, never on pull requests,
and does not depend on `BDD_CLUSTER_ENABLED`. A target is checked once its secret
`BDD_<KEY>_OBSERVER_KUBECONFIG` is set (`IONOS`, `ZONE_A`, `ZONE_B`); until then the run says it was
not checked, and never that it was reachable.

The OSC zones have no BDD pool, so their observer is the service account in
[deployment/ci/reachability-observer.yaml](https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/blob/main/deployment/ci/reachability-observer.yaml): the
manifest grants it nothing, so it holds only what every authenticated identity is bound to by default
(API discovery, the server version, a review of its own access). A cluster administrator applies it,
checks its effective rights (`kubectl auth can-i --list --as=system:serviceaccount:ztd-ci:ztd-ci-observer`),
builds the kubeconfig from the token in `ztd-ci/ztd-ci-observer-token` and hands it to a maintainer
for the secret. The token does not expire; deleting that Secret revokes it.

## Image scan exceptions

Every image is scanned and a HIGH or CRITICAL finding fails the build. When a finding sits in an
upstream component that this project cannot fix in its own layer, a `scan-exception.json` next to
the image's Dockerfile may exclude named paths from the gate, or, with `ignoreUnfixed`, the
findings a distribution base records no fix for (Trivy's `--ignore-unfixed`). It must carry an
expiry date, the reason and the tracking of the upstream fix; the job prints it into the run summary
and fails the build once it has expired. The ORCE image carries one for the upstream ORCE runtime and
kubectl, expiring 16 December 2026; the bundled Helm stays under the gate. The TRAIN zone manager
image carries one for the Debian packages of its base that Debian has no fix for, expiring
18 December 2026.

## Repository protection and least privilege

The demonstrator applies its own zero-trust posture to the delivery machine (ZT-56): nothing reaches
`main` unreviewed, and no pipeline holds a credential wider than the job in front of it needs.

### Branch protection

`main` is protected by a ruleset an organisation administrator applies — it is an Eclipse XFSC
organisation setting and cannot be declared from this repository's tree. The required ruleset:

| Rule | Setting |
|---|---|
| Direct pushes to `main` | Blocked; changes arrive by pull request |
| Approving reviews | At least one, from someone other than the author |
| Stale approvals | Dismissed when new commits are pushed |
| Required status checks | `Workflow hygiene`, `Licence gate`, `Go lint`, `Image build and scan`, `Chart lint and render` |
| Force pushes and branch deletion | Blocked |
| Enforcement | Applies to administrators |

### Token scopes

The repository's default workflow token is read-only — an administrator setting applied alongside the
ruleset above. Every workflow then declares its own top-level `permissions:` block rather than
relying on that default, and a job that needs more than read access grants it at the job level with
a comment naming the reason: `docs.yml` writes to `gh-pages`, `sbom.yml` uploads the SBOM onto a
release, the release candidate job pushes images and signatures to GHCR (`packages: write`), the
release job creates the release with its set (`contents: write`) and reads the image manifests back
(`packages: read`), and the `Release charts` job attaches the packaged charts to a release. Wildcard
scopes (`write-all`) are never used.

### Action pinning

Third-party actions are referenced by full commit SHA with the version in a trailing comment, so a
moved tag cannot change what runs in the pipeline:

```yaml
uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
```

The shared `eclipse-xfsc/dev-ops` workflows stay on `@main` on purpose: the Technical Development
Requirements ask for the shared bodies to be referenced rather than copied, and pinning them would
stop fixes reaching this repository. The residual risk is accepted for workflows inside the
project's own organisation and does not extend to anything outside it. Dependabot proposes the SHA
bumps weekly.

`scripts/check-workflow-hygiene.sh` enforces all three rules — pinning, a declared permissions block,
and no wildcard write scope — on every pull request. Run it locally before pushing:

```bash
scripts/check-workflow-hygiene.sh
```

## Licence scanning

Every third-party dependency must clear Eclipse Dash before it ships. The scan is a **blocking
pull-request gate**: a dependency Dash marks `restricted` fails the `Licence gate` job and the
merge is refused.

The scanner reads `go.sum`, so the gate skips itself while no Go module exists — a
preceding job looks for the file and the scan runs only when it is there. The workflow itself is
not filtered by path, so the required check is always reported: a skipped job counts as passing,
whereas a workflow that never starts leaves the pull request waiting forever.

On a run that can see the organisation's review token the scanner files IP review requests for
whatever it cannot clear. A pull request from a fork cannot see that secret, so there the same tool
runs check-only: it files nothing, but it still fails on a licence that is not approved. If the
licence services cannot be reached the job fails and asks to be rerun, rather than pass unverified.

Dependencies that Dash cannot clear automatically go to the Eclipse IP team for review. A dependency
under a licence that the project cannot accept is replaced, not waived — and where the requirements
prescribe the component and leave no alternative, it goes to the client as a written licence
exception before it is merged. The process and the OpenBao worked example are in
[OSS dependencies](dependencies.md#licence-exceptions).

## Documentation publication

`docs.yml` builds the MkDocs site and pushes it to the `gh-pages` branch, both at the branch root
and under `docs/`. GitHub Pages must be enabled on the repository with its source set to that
branch — a one-time repository setting a maintainer applies. The folder may be `/` (preferred) or
`/docs`; the site is identical in both.

## Adding a workflow

Reference the shared workflow rather than reimplementing it, unless it cannot run on this module
(see [Go version](#go-version)):

```yaml
jobs:
  call-remote-workflow:
    secrets: inherit
    uses: eclipse-xfsc/dev-ops/.github/workflows/<workflow>.yml@main
```
