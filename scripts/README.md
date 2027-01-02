# Scripts

Bash automation — environment bootstrap, evidence collection, reset hooks.

Bash is the language for scripts under `scripts/` per the Technical Development Requirements.

| Script | What |
|---|---|
| `lifecycle.sh` | deploy or uninstall one Helm release: server-side dry run, then upgrade with rollback; the ORCE lifecycle node runs it. A chart that is an attested endpoint is deployed only with its measurement record: with `LIFECYCLE_PUBLISH_RECORD` the TRAIN publication step gates the deploy (`publish` proven before the dry run, `prune` after the release is ready), with `LIFECYCLE_VERIFY_RECORD` it proves another writer's publication, and either way each publication serves one deployment of one version, and is marked as used in the namespace `ztd-publications`; `prove` is that gate alone; `lifecycle_test.sh` holds it to that against stubs |
| `install-zone/install.sh` | install, upgrade, render or uninstall a cluster from its zone file, each release through `lifecycle.sh`: a participant zone (ten releases on the sidecar path, the telemetry collectors last; six on the ambient path) or the demonstrator cluster (the observability backends, and on IONOS the ambient mesh's releases before them); `telemetry-client-certs` copies each zone's client certificate; `attestation-material` verifies a zone's signed attestation material and delivers it to the zone's attester (cases: `install-zone/attestation-material_test.sh`) |
| `install-zone/roll-proxies.sh` | after an in-place Istio upgrade on the sidecar path, with the zone's `ZONE_VALUES` and `KUBE_CONTEXT` (no defaults): reads the cluster only (`kubectl get`) and fails while any injected proxy (`istio-proxy`, `istio-validation`, any `proxyv2` container) differs from its expected image (the zone file's `mesh.namespaceProxyImages` entry, else the pin), while the zone file has such an entry, and when no proxy is found; prints on stdout alone (the report goes to stderr) a `kubectl rollout restart` for each Deployment, StatefulSet or DaemonSet, the pod's controller as the cluster reports it, of a namespace with the plane and injection labels, not a system namespace and without an entry, and says why for every other pod; it restarts nothing. A zone whose injector carries a hand patch (zone B) is outside it; `roll-proxies-test.sh` its offline cases (CI) |
| `install-zone/check-release-conflicts.sh` | before an `istiod` upgrade on a zone whose injector carries a manual change, with `KUBE_CONTEXT` (no default): dry-runs every object of the rendered release on the server under Helm's field manager and changes nothing; exits 0 without a conflict, 4 when the only one is the injector's `.data.config`, and any other exit stops the upgrade; `check-release-conflicts_test.sh` its offline cases (CI) |
| `dev/kind-cilium-up.sh` | the local kind cluster with Cilium chained (`cni.exclusive=false`) |
| `dev/kind-cert-manager-up.sh` | cert-manager on kind (pinned), for the demonstrator role that shares the cluster |
| `verify-umbrella/verify.sh` | evidence for the umbrella chart alone on kind |
| `verify-train-allow-list/verify.sh` | the TRAIN allow list of the zone entry (ZT-18) on local Docker services: our TSPA image publishes a trust list naming one counter-connector; the listed one is served, an unlisted or withdrawn one refused, and every one refused while the TSPA is stopped ([TRAIN allow list](../docs/connector.md#train-allow-list-of-the-zone-entry-zt-18)) |
| `verify-gateway-resumption/kind.sh` | the zone entry resumes no TLS session (Envoy advisory GHSA-cgpp-6xcr-2533), on one kind cluster: the entry sends no session ticket and refuses TLS 1.2, so every connection makes the full handshake, with and without the TRAIN allow list; `--allow-resumption` removes the two settings and must fail ([README](verify-gateway-resumption/README.md)) |
| `verify-tsa-policy/verify.sh` | the TSA policy proof on kind: allow under bundle v1, deny under v2 without restart, refused bundles, rollback, decision log ([TSA policy evaluation](../docs/tsa-policy.md#proof)) |
| `verify-tsa-policy/admission.sh` | Gatekeeper on the policy the TSA holds, on kind: violating workloads denied and the others admitted under two revisions, after a rollback, with the TSA gone and with bundles that must not be loaded; every selected workload refused while the loader has no confirmed policy of the TSA, also with a policy put in the template by hand, and a loader that starts writing its block over such a policy, with the TSA there or gone ([TSA policy evaluation](../docs/tsa-policy.md#gatekeeper)) |
| `supplychain/publish-tsa-bundle.sh` | pack, sign, push and sign a Rego bundle for the TSA; prints its digest reference |
| `supplychain/tsa-zone-data.sh` | the reviewed zone data that bundle may carry, by the zone's name (cases: `tsa-zone-data_test.sh`) |
| `supplychain/signing-target.sh` | refuses selectors and destinations set on the repository, shows the runner and hosts of a signing job and checks the runner (cases: `signing-target_test.sh`; that every job with a credential calls it: `signing-workflows_test.py`) |
| `verify-mesh-identity/verify.sh` | evidence that the mesh identities are SPIRE's, on kind or a participant cluster: installs the zone's eight mesh releases, not the telemetry releases `otel-node` and `otel-gateway` (`verify-observability`) |
| `verify-plane-separation/verify.sh` | executes the plane-separation allow matrix against an installed zone and attributes every refusal to its layer (network, mesh); `verify-plane-separation/plan.sh` the part that reads no cluster (rows, cross-check, probe plan, per-row decision), sourced; `verify-plane-separation/verify_test.sh` its offline cases |
| `verify-atls-gateway/verify.sh` | two kind zones, each a participant zone through `install-zone` with the enrolment server (`ztd-estserver`), the attester (`ztd-cmcd`) and the attested-channel gateway (`ztd-atls-gateway`) built from the working tree and provisioned as the pipeline does: a call each way over the mutually attested channel with both ends' records compared, a plain-TLS stranger refused at the entry, the attester away and back, the configuration tampered and restored, and the TRAIN check with the resolver stand-in: both ways accepted, then each refusal with its code at both of zone B's roles ([docs/atls-gateway.md](../docs/atls-gateway.md)). With `--publication`, one zone alone: the gateway's first install and its upgrade wait for its measurement in TRAIN ([docs/train-publish.md](../docs/train-publish.md)) |
| `verify-atls-gateway/zone-record.sh` | the record of the attested channel on the zones, run by hand against them: reads, with `kubectl get` and `kubectl logs` only and the contexts given in `ZONE_A_CONTEXT` and `ZONE_B_CONTEXT`, zone A's attested egress and zone B's attested ingress decision lines (an established one with the gateway event's fields only, a refusal without its peer and detail; a kept line with an address, a URL with credentials or a query, or a `tlsVersion` or TRAIN `expectedCount` that jq gives with a sign, a point or an exponent or above the script's bound, is a FAIL and is not written) and each zone's attested gateway image digest, with the namespaces and identities from the zone files; passes when both ends recorded one channel established after mutual attestation, TLS 1.3, with the same binding, the other zone's gateway and its TRAIN entry. Changes nothing in a zone. `zone-record_test.sh` runs it against a stand-in `kubectl` and keeps `internal/bdd/testdata/attested-channel-zones/` equal to its output |
| `verify-zone-dependencies/check.sh` | the dependency checks of a complete zone, run by hand against it, in the project's namespaces only (every namespace the zone should have must exist; a demonstrator image or chart release outside them fails): the images and Helm releases they run compared with a signed release's `release-manifest.json` (with known differences pinned per release and namespace), with the image its Helm release declares and its chart names for each container (or `chart-images` expects there, or `image-aliases` accepts in its place; a third-party image at the digest the chart pins for it) and with the digests the tree pins for a deployment (of `tools/pins.env`, the images a zone's installer installs), every demonstrator component's readiness endpoint with every dependency ok, and every container and workload ready. Changes nothing in a zone. `check_test.sh` runs its cases against a stand-in `kubectl` and `helm` |
| `lib/` | sourced by the cluster proofs, never run: `proof.sh` (CI refusal, context guard, run directory, check accounting, redaction), `probe.sh` (placement, probes and outcome classes, denial log, Cilium reads, capture-rule lift, routing check), `doc-table.sh` (the heading-based reader of the architecture document's tables, shared with `check-plane-separation.sh`) |
| `check-crypto-baseline.sh` | the cryptographic register (`docs/crypto-baseline.md`) against the repository: accepted mechanisms, the text each row quotes, and a scan of the Go code and the deployment configuration for the patterns the page lists; it cannot find a missing row |
| `verify-crypto-baseline/verify.sh` | the keys and certificates the configuration generates: the admission provider's certificates, the SPIRE server's rendered CA key type, and a Keycloak container upgraded from its default keys by the chart's realm |
| `verify-tls13/verify.sh` | the public-ingress TLS scenario (behind TDR-BDD-07) against a Traefik on kind: it fails on the controller as its chart installs it, which accepts TLS 1.2, and passes once `deployment/ingress/traefik-tls-options.yaml` is applied |
| `verify-tls-endpoints/verify.sh` | which TLS versions the endpoints listed in `endpoints.yaml` accept on an installed zone or the demonstrator cluster (behind TDR-BDD-07); creates nothing in the cluster; kind, a participant cluster, or the demonstrator cluster under a confirmed context |
| `verify-access-runner/verify.sh` | the privileged-operations runner on kind with a Keycloak over TLS: every operation, every refusal and real-time grant expiry (`docs/privileged-access.md`) |
| `verify-orce-errors/verify.sh` | a malformed lifecycle command against a container of the ORCE image (`ORCE_IMAGE`), with this checkout's flow and settings: a JSON refusal, the error object in the flow context, no log line that is not a JSON record, a compressed request body refused with `415` before it is read, the static file route off while the editor's theme still loads, and uibuilder's telemetry off |
| `verify-cni-chaining-upgrade/verify.sh` | evidence that the CNI chain (Istio after Cilium) survives a Cilium upgrade, from the zones' version to the pin, on a disposable kind cluster |
| `verify-spire-upgrade/verify.sh` | evidence that a zone's SPIRE upgrades from the zones' release to the pin and rolls back with the same CA, trust bundle and registrations, the SVIDs valid throughout and the server refusing TLS below 1.3 after the upgrade, on a disposable kind cluster |
| `verify-observability/verify.sh` | evidence that the observability stack collects, carries, stores and alerts within 30 s; kind, or a zone with the demonstrator cluster |
| `verify-observability/test-alert-rules.sh`, `check-rendered-images.sh` | the alert rules and the detection budget; the observability images pinned and licensed (no cluster, CI) |
| `verify-observability/test-restore.sh` | the probe URL's switch and restore, the refusals and the final result of `verify.sh` (`restore.sh`), with a stub kubectl (no cluster, CI) |
| `verify-ambient-mesh/verify.sh` | proof of the Istio ambient mesh on the demonstrator cluster (no SPIRE, ADR-0018), with stand-ins; writes its dated record under `docs/evidences/ambient-mesh-demonstrator/` |
| `verify-ambient-mesh/admission-kind.sh` | the admission cases of that proof against the rendered `no-sidecar-in-planes`, in a throwaway kind cluster (CI job "Ambient admission (kind)") |
| `mesh-mode/check-upstream-state.sh` | the upstream-state record behind ADR-0009 and its reopen check |
| `ci/check-charts.sh` | the chart quality gate: lint, render and (release) server dry-run of every chart; `ci/check-charts_test.sh` its cases |
| `ci/check-policy-addresses.sh` | no address in a policy: renders the umbrella, `zone-policy` and `ztd-openbao` with every shipped zone file and the CI zone file and fails on any `ipBlock`, CIDR rule or address literal in a NetworkPolicy, CiliumNetworkPolicy or AuthorizationPolicy, but an exact set of declared openings read against the zone's facts (the ZT-25 reading in `docs/specifications.md`); `ci/check-policy-addresses_test.sh` its cases |
| `ci/check-policy-l7-owner.sh` | one L7 owner per path: the same renderings, failing on any Cilium policy with a port field that sends traffic to Cilium's L7 proxy (an `http`, `kafka`, `l7` or `l7proto` rule, `listener`, `serverNames`, `terminatingTLS`, `originatingTLS`), on any Cilium Envoy configuration and on any allow-matrix policy without the `ztd.facis.io/l7-owner` its render's mesh mode allows for its row (`sidecar` in sidecar mode, `none` only on a row that says none; `none` in ambient mode); `ci/check-policy-l7-owner_test.sh` its cases (the shared render path is `ci/render-zones.sh`) |
| `train-publish/publish.sh` | publish an attested component's reference measurement into TRAIN through the TSPA before its rollout and prune it after; the read-back of the trust list is the proof, `publish_test.sh` the fast test |
| `train-trust-list/reconcile.sh` | make a trust framework's TRAIN trust list follow `deployment/train/trust-lists/<framework>.json`: `validate` and `diff` for the pull request, `plan`, `apply` (PUT, PATCH, DELETE of the entries it marks as its own, read-back as the proof) and `verify` for drift; `reconcile_test.sh` the fast test |
| `verify-train-trust-list/verify.sh` | evidence for the reconciliation against the real TSPA on kind: the repository's file applied, an issuer renamed and removed with the time to the read-back against the 300 s window, the publisher's entry untouched, conflict, tokens, zones refused without a zone manager |
| `verify-train-publish/verify.sh` | evidence for the publication step against the real TSPA on kind: real measurement records, the publisher gating a stand-in's rollouts through the induced days of `matrix.tsv`, pod imageID equal to the published digest; `.github/workflows/train-publish.yml` runs it with the TSPA image cached |
| `train-resolve/fake_tcr.py` | the Trust Content Resolver's resolve API as a stand-in over a real or stand-in trust list: pointers resolved through DNS or given, the entry whose lookup key equals the issuer returned as the TCR returns it; `--vc-unverified` and `--fail` induce what a verifier must refuse |
| `train-resolve/resolve_test.sh` | the TRAIN resolution's fast cases: the publisher's entries in the TSPA stand-in, the resolver stand-in over them, the probe `cmd/train-resolve-probe` verifying peers with `internal/trainresolve`; accepted, cache, mismatch, no measurement, unknown zone, not published, zero values, rolling update, removal within the TTL, unverified credential, resolver failing or down |
| `verify-train-resolve/verify.sh` | evidence for the TRAIN resolution against the real TSPA and name server on kind: the zones' PTR records, the publisher's entry under the peer's identity, every verdict with its reason code, the removal refused within the real 300 s window, the resolver down or failing; `.github/workflows/train-publish.yml` runs it with the TSPA image cached |
| `trust-anchor/serve.sh` | serve a release's `did.json`, the did:web document of the image-signing key, on TRAIN's public entry: one Helm release (`deployment/helm/tspa-public`) that takes over the entry created with `kubectl`, after reading the zone and stopping when a read fails or the entry's Caddyfile, Deployment, image, Service, claim or TSPA document is not what the chart expects, and after a dry run by the API server; `--dry-run` |
| `trust-anchor/check.sh` | the check of the image-signing trust anchor (ZT-11): the document served at the URL the DID resolves to, byte for byte, by an entry that itself refuses TLS 1.2; the document being the release key's (`cmd/didweb`); the release manifest naming it; the DID an active service, by name with `--service-name`, of the verified trust list of every framework the pointers lead to, each active entry for it with the document's URL as its supply point and each list's credential, read by the check, not past its `expirationDate` |
| `trust-anchor/check_test.sh` | the check's own cases, 56 against loopback stand-ins (an HTTPS server, a resolver that also serves the trust-list credentials): each way the document or the link can be wrong fails its stage, and no wrong answer passes (an entry that accepts TLS 1.2, a probe that failed for another reason, an answer right for one pointer and wrong for another, a verified list whose credential has expired, an entry whose supply point is not the document's URL); no cluster, a python3 with TLS 1.3 |
| `verify-trust-anchor/verify.sh` | evidence for the two on kind: the entry as found on zone B (`as-found.yaml`) adopted with its Service, claim and certificate untouched, a generated document served byte for byte, the link through the reconciler and the resolver stand-in, and each failure of the check; the step stopped over a Deployment changed by hand and over a read that fails; a rotated key, a refused Helm run, an uninstall and a change of the chart's Caddyfile |
| `verify-trust-anchor/cluster_test.sh` | the cases of how that run treats kind clusters, against a kind stand-in: it deletes only a cluster it created, and stops when the clusters cannot be listed; no cluster |
| `verify-key-custody/verify.sh` | evidence for the `openbao-transit` key source with Docker alone, against the OpenBao image the zones run: a transit key made not exportable, no plaintext backup, not deletable; a token that may only read it and sign with it; `key-source.sh`, `check-key.sh` and `sign-verify.sh` signing and verifying an image through OpenBao, with `cmd/imageverify` refusing an unsigned image and another key's; everything else refused to that token and export, backup and deletion refused to the root token; each signature in the audit log; no private key anywhere in the run; the did:web document written from the key OpenBao holds |

## Guard policy-hook proofs (`verify-policy-hook/`)

`verify-policy-hook/verify.sh` proves the behaviour of the guard's policy hook against a real
Envoy — the hook on `ext_authz`, with `ext_proc` as the config-only alternative. It builds and runs
`cmd/policy-hook-probe`: the echo upstream, the hook (deciding from the contract fixtures) and the
probe as plain processes, Envoy as one container from the image pinned in `tools/pins.env`. The
five proofs and what each passes on:

| Proof | Passes only when |
|---|---|
| On allow, header mutation substitutes the upstream credential | the upstream received the token store's `Authorization` and `DPoP` values and not the caller's, no `x-facis-*` or forwarding header, the trace context unchanged, and a request id the guard generated that the decision event carries as its correlation id |
| On deny, the caller gets the status, the headers and a JSON body with the reason code and the OID4VP link | each refusal carries the status the reason-code registry gives its code, `application/json`, `x-facis-reason-code`, a request id, and the fixture's error, reason code, rule and link |
| The same input set over `ext_proc` yields the same decisions; the switch is a change of the filter block only | status, headers, body and upstream headers are identical for every case, and the two bootstraps are identical outside the markers |
| The hook's added latency is measured | the three bootstraps — no hook, `ext_authz`, `ext_proc` — were measured at every concurrency with no error; the numbers are recorded, not judged |
| The filter fails closed and never hangs when the hook dies or stops answering under load | every request in the window ended; every request started after the strike was refused with 503 and `POL-PDP-UNAVAILABLE`; none outlived the timeout plus the margin; the restarted hook answered again with no manual step |

```sh
scripts/verify-policy-hook/verify.sh                 # writes .dev/policy-hook-evidence/ (about two minutes)
scripts/verify-policy-hook/verify.sh --out /tmp/run  # writes /tmp/run instead
scripts/verify-policy-hook/verify.sh --verify DIR    # runs nothing: checks the records already in DIR
```

It needs `go`, `git`, `jq`, `docker` and bash 5, and leaves the records, `verdict.txt` and
`environment.json` (commit, Go, the Envoy image and digest, the Envoy API and gRPC modules,
Docker, date, host kind) in the output folder, which git ignores; logs stay in a temporary
directory. On Linux the
container shares the host's network; elsewhere Envoy reaches the host processes through
`host.docker.internal` and its ports are published on `127.0.0.1`.

| Variable | Effect |
|---|---|
| `POLICY_HOOK_HOST_KIND` | what `environment.json` records the run as: `local` (default) or `ci` (default on GitHub Actions) |
| `POLICY_HOOK_ENVOY_IMAGE` | use this image instead of `ENVOY_IMAGE` from `tools/pins.env` |
| `POLICY_HOOK_PROBE_ARGS` | extra arguments for the probe, for example `--requests 500 --concurrency 1,8` |

No record is committed. The workflow `.github/workflows/policy-hook.yml` runs the script on every
pull request that touches the hook, uploads the records as an artefact and writes the verdict to
the job summary; those are the numbers of a Linux host. `envoy/` holds the three bootstrap
templates the probe renders.

## Attestation evidence provisioning (`attestation-provision/`)

`attestation-provision/prove.sh` provisions every zone's mock attestation evidence from its file in
`deployment/attestation/`, from zero: the pinned `cmcd`, `estserver` and `metatool`, a throwaway
PKI, one `estserver` and one `cmcd` per zone as plain processes, and the gateway's startup check
against each `cmcd`. It then changes one measurement and shows the evidence change, refuses
reference values signed outside the metadata CA, shows that reference values signed with the
`estserver`'s own key are refused by the other zone's `cmcd`, and that a `cmcd` started without its
`estserver`, or without trust in its certificate, has no evidence that verifies. Needs Linux (it
refuses to start elsewhere, exit status 125), go, jq and openssl; `--out DIR` keeps the records and
logs. See [docs/attestation-provisioning.md](../docs/attestation-provisioning.md).

`attestation-provision/sign.sh` is the signing step both that proof and the release pipeline run:
for each zone file it renders, signs the reference values with CMC's `metatool` and the key it is
given (`--key`, a file or `env://VAR`, an unencrypted ECDSA P-256 key that reaches `metatool` on
standard input; `--cert`, `--ca`), verifies the result as delivery does, and leaves the zone's
material under `--out DIR/<zone>/`. `sign.sh --build-tools DIR` builds the two tools it runs, which
the pipeline does before any step holds the key. `attestation-provision/sign_test.sh` runs the step
as the pipeline does and holds it to its refusals. The key's source in the pipeline, its check and
the ceremony that creates one are `supplychain/metadata-key-source.sh`, `metadata-check-key.sh` and
`metadata-key-ceremony.sh` (cases: `supplychain/metadata-keys_test.sh`).

`attestation-provision/check-measurement.sh` checks that each zone's gateway rootfs digest, its
TRAIN record and the image the zone pins agree; a value that is not the declared mock is measured
from the pinned image, copied from the registry by its digest with the pinned `oras` (not
`docker save`: from Docker's classic image store it names a manifest of its own, which the
measurement refuses) and measured as root; `--out DIR` keeps each stage's output.
`attestation-provision/check-measurement_test.sh` holds the check to its cases on zone files it
writes itself, with stand-ins for `oras`, `attestation-provision`, `sudo` and a docker that does not answer. See
[docs/attestation-provisioning.md](../docs/attestation-provisioning.md), "The rootfs digest and the
pinned image".

## Attested channel proofs (`atls-probe/`)

Three scripts prove the behaviour of the attested channel (`internal/atls`) between separate
processes and against real `cmcd` attesters. They run everything as plain processes on one machine
— no container, no cluster: two `cmcd` (one per zone, built from the CMC version `go.mod` pins) and
the probe `cmd/atls-probe`.

| Script | Proves | Passes only when |
|---|---|---|
| `atls-probe/prove-mutual-handshake.sh` | Two processes complete a mutually attested handshake and derive the same channel binding | both records show an established channel with verdict `success`, each end saw the expected peer, and both hold the same 32-byte binding |
| `atls-probe/prove-tampered-binding.sh` | A report bound to another TLS session is refused | a relay between client and server forwarded the attestation exchange, both ends refused with `ErrBindingMismatch`, and no application data crossed |
| `atls-probe/prove-session-loss.sh` | Session loss is recorded: server killed, client killed, `cmcd` killed with a channel open and during a handshake, server frozen (half-open) | every scenario ran from an established channel and left its findings, with one reconnect attempt each |

```sh
scripts/atls-probe/prove-mutual-handshake.sh                   # writes the git-ignored .dev/atls-evidence/mutual-handshake/
scripts/atls-probe/prove-tampered-binding.sh
scripts/atls-probe/prove-session-loss.sh                       # about one minute
scripts/atls-probe/prove-mutual-handshake.sh --out /tmp/run    # writes /tmp/run/mutual-handshake/ instead
scripts/atls-probe/prove-mutual-handshake.sh --summary         # also writes the summary the repository keeps
scripts/atls-probe/prove-mutual-handshake.sh --verify DIR      # runs nothing: checks what is already in DIR
scripts/atls-probe/summary.sh [DIR]                            # the verdicts under DIR as a Markdown table
```

They need `go`, `git`, `jq` and bash 5. Each run:

1. builds `cmcd` and the probe into a temporary directory;
2. generates fresh fixtures there, valid for one hour — a CA, a certificate and key, signed
   metadata and a `cmcd` configuration per zone — with the env-gated test
   `TestWriteFixtures` of `internal/atls/atlstest` (`ATLS_FIXTURE_DIR`);
3. starts one `cmcd` per zone on a free port and checks that each produces reports with metadata
   that both verify (`TestCmcdReports`, `ATLS_FIXTURE_CMCD_CHECK`);
4. runs the probe processes and checks the proof on their JSON records;
5. writes the records, the logs, `environment.json` (commit, Go and CMC versions, date, host kind)
   and `verdict.txt` to the output folder, and removes the temporary directory with its keys.

The full output of a run never goes into the repository. With `--summary` a passing run also
writes its summary to `docs/evidences/cmc-atls-channel-binding/<proof>/`: `verdict.txt` and
`environment.json`, and `reconnect-findings.md` for the session-loss proof. `--verify DIR` checks
the records when `DIR` is the full output of a run; on a folder that holds only the summary, such
as the committed one, it checks the recorded verdict and says so.

The scripts stop every process they started, also when interrupted. In the copied logs the
temporary directory appears as `<work>` and the host name as `<host>`; private keys never leave the
temporary directory.

| Variable | Effect |
|---|---|
| `ATLS_HOST_KIND` | what `environment.json` records the run as: `local` (default), `ci` (default on GitHub Actions) or `target-cluster` |
| `ATLS_CMCD_BIN` | use this `cmcd` binary instead of building one |
| `ATLS_SESSION_LOSS_LIMIT` | seconds a surviving end is given to observe an error in `prove-session-loss.sh` (default 15) |
| `ATLS_KEEP_WORK` | keep the temporary directory, keys included, for inspection |

The summaries in the repository are produced by running the scripts locally with `--summary` and
committing the result. The workflow `.github/workflows/atls-channel-binding.yml` re-runs them with
`--out` outside the checkout to verify that the proofs reproduce, and uploads the full output of
its run as the artefact `atls-channel-binding-evidence`; it never writes the committed evidence.

`atls-probe/prove-isolation.sh` is the fourth proof: it regenerates the three text files under
`docs/evidences/cmc-atls-channel-binding/wrapper-isolation/` (the import guard, the wrapper test
run and the freeze of the exported API), or writes them to `--out DIR`. It needs `go`, `git` and
`golangci-lint` (on `PATH`, or `GOLANGCI_LINT=`) and starts no `cmcd`.

`lib.sh` holds what the three channel proofs share and is not run on its own.
## Token-store chart lifecycle and readiness (`verify-token-store/`)

`verify.sh` proves the token-store chart's lifecycle and the service's readiness on a throwaway
kind cluster: the image built from the working tree, a registry on the kind network, PostgreSQL
and OpenBao from the pinned images inside the cluster with the connection URL in a Secret; then an
install that applies the schema to an empty database and brings the service up ready; the service
not ready and still alive while PostgreSQL, then OpenBao, is gone, and ready again when each is
back; a caller's `x-request-id` and trace context on the service's records, every request record
correlated, no credential among them, no restart; the pod as its own ServiceAccount with the
identity label; an upgrade that changes nothing, an uninstall with `schema.dropOnUninstall` that
leaves the schema empty, and a default uninstall that keeps it; then, in runtime mode with a
least-privilege service token, the store's key custody: the key created in transit by `token-store
keys ensure` and registered by reference and thumbprint only, the thumbprint recomputed with
openssl, export refused, `keys rotate` retiring the previous version with transit no longer signing
with it, and readiness failing closed with OpenBao gone while no key material or token reaches the
database or the records. Records and the verdict go to `--out` (default the git-ignored
`.dev/token-store-evidence/`). Needs docker, helm, kind, kubectl, curl, jq and openssl; `BIN=` names
the directory `scripts/tools/install.sh kind kubectl` installed to. The
`Token store` workflow runs it on every change to the store, its image, its chart or the pinned
images. Design: [Token store](../docs/token-store.md).

## Token-store failure catalogue (`verify-token-store-failures/`)

`verify.sh` proves the token store's failure matrix on a throwaway kind cluster: the store from the
chart in runtime mode on PostgreSQL and OpenBao from the pinned images, the real connector from the
working tree as the peer zone's issuer with one route registered through dynamic client
registration, and the script as the guard, substituting and replay-checking with the forwarded
client certificate the sidecar would set. One failure at a time: a caller and a target the routes
refuse, a replay storm, PostgreSQL unreachable and PostgreSQL crash-recovered, OpenBao unreachable,
the issuer down through a renewal, every token expired, a renewer that died holding its claim. Each
row is recorded with the status, the reason code, the readiness words and the audit rows the
design documents for it; recovery is the dependency coming back, and every statement the script
ran against the database is listed. Records, `matrix.tsv` and the verdict go to `--out` (default
the git-ignored `.dev/token-store-failures/`); the matrix is in its
[README](verify-token-store-failures/README.md). Needs docker, helm, kind, kubectl, curl, jq and
openssl. The `Token store` workflow runs it as its own job.

## Connector chart and registration path (`verify-connector/`)

`verify.sh` proves the connector chart and its registration path on a throwaway kind cluster: both
images built from the working tree, PostgreSQL and OpenBao from the pinned images with the
connector's Secrets and transit key prepared; the connector chart installed, its hook applying the
schema with the token-store image, and ready on all four checks; not ready (`schema_behind`) once
the newest migration is reverted, and ready again after an upgrade whose hook applies it; a client registered by a pod running
`connector register` out of the connector's image, with credentials of the right shape and the
secret in no record; a registration the policy refuses, exit 1 with its specific error; exactly the
two `registration.*` rows in `audit_event` and the two IF-01 events on the connector's stdout,
correlated with the two requests; no secret, token or header in any record; the pod as its own
ServiceAccount with the identity label and no restart; PostgreSQL scaled to zero, then OpenBao cut
off (its Service's selector pointed at no pod, the connections already open dropped, and the
selector restored exactly), each after the start: `/readyz` 503 naming the dependency, a token
request from a client pod refused (401 `invalid_client` without PostgreSQL, 500 `server_error`
without OpenBao), `connector register` refused at its registrar token, no token and no client row
written, and the same pod ready again without a restart and issuing a token once the dependency is
back; a clean drain; and an uninstall that leaves the schema in place. Records and the verdict go to
`--out` (default the git-ignored `.dev/connector-evidence/`). Needs docker, helm, kind, kubectl,
curl, jq and openssl, and the pinned Istio CRDs
for the chart's PeerAuthentication (`BIN=`'s `istio-crds/`, or fetched); `BIN=` as above. The
`Connector` workflow runs it on every change to the connector, its image, either chart, the proof
or the pinned images. Design: [Connector service](../docs/connector.md).
