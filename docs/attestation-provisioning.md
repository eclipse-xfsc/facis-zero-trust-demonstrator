# Attestation evidence provisioning

The demonstrator has no TEE hardware, so each zone's attestation evidence comes from CMC's software
driver ([ADR-0011](adr/0011-mock-tee-evidence-format-and-provisioning.md)). This page is how that
evidence is provisioned (ADR-0011's class 3, ZT-31, ZT-63): its measured values and its reference
values both come from one file per zone in Git, the reference values are signed in the pipeline and
given to the zone's `cmcd`, which signs evidence over the measured values. A measurement changes only
through a reviewed change to that file. In a zone, the zone's `estserver` serves the signed metadata
to the zone's `cmcd`, which fetches it over TLS when it starts; the installer delivers both their
inputs.

## The source in Git

`deployment/attestation/<zone>.json`, one file per zone:

| Field | Meaning |
|---|---|
| `zone` | the zone, a DNS label; it must match the file name |
| `validity_days` | how long signed metadata stays valid from its signing, 1 to 365 |
| `components[].name` | a measured container, a DNS label, unique in the zone |
| `components[].rootfs_sha256` | the digest of its root filesystem, 64 lower-case hex digits |
| `components[].oci_config` | its OCI runtime configuration (`ociVersion` and `process.args` required, unknown fields refused) |

The component in each file is the zone's attested-channel gateway. Its `rootfs_sha256` is the
digest of the root filesystem of the gateway image the zone pins, as `attestation-provision rootfs`
gives it ([The rootfs digest and the pinned image](#the-rootfs-digest-and-the-pinned-image)). It
replaced a mock value, the SHA-256 of the text `facis-ztd <zone> atls-gateway rootfs 1`. Both zones
pin the same image and declare the same configuration, so both files give the same template hash.

## The rootfs digest and the pinned image

Each zone pins its gateway image by digest (`atlsGateway.values.image` in
`deployment/helm/ztd/zones/<zone>.yaml`). Two tools tie the published rootfs digest to that image.

**The command.** `attestation-provision rootfs --image-archive FILE --digest sha256:HEX` prints the
root filesystem digest of the image named by the digest. The image is copied from the registry by
its digest with the pinned `oras` (`scripts/tools/install.sh DIR oras`) and the layout tarred:

```bash
oras copy --to-oci-layout <repository>@sha256:<hex> gateway
tar -C gateway -cf gateway.tar oci-layout index.json blobs
sudo attestation-provision rootfs --image-archive gateway.tar --digest sha256:<hex>
```

The archive must be an OCI image layout whose `index.json` names that digest. `oras copy` keeps the
registry's manifest and blobs byte for byte, so the layout's `index.json` names the pinned digest
whatever the image's manifest type (the gateway's is a Docker v2 manifest with gzip layers). An
archive whose `index.json` does not name the digest is refused, and the message names what it names
instead. `docker save` from Docker's containerd image store also names the digest (on Docker 29.8.2
the archive holds the registry's manifest and the same blobs as the `oras` copy, and both give the
same value), but `docker save` from Docker's classic image store does not: a Docker 28.0.4 daemon
with its default (classic) image store writes an `index.json` that names an OCI manifest it
generates for the uncompressed layers it keeps, under a digest of its own. That archive holds the
image's configuration but neither the registry's manifest nor its compressed layers, and the
registry's manifest covers the compressed layers, so the pinned digest cannot be recomputed from it:
it is refused, and the image is never measured from it. GitHub's `ubuntu-24.04` runner image
20261129.29 lists Docker 28.0.4; which store the runner's daemon uses is not in that list, and the
measurement check's facts line (below) shows it from the next run on. The command then checks each
link from the digest to the content: the manifest blob hashes to the digest, the configuration and
each layer blob hash to the digests the manifest gives, and each uncompressed layer hashes to its
`diff_id` in the configuration. An archive of another image, or with any blob that does not match,
is refused with exit status 2.

It applies the layers in order into a new directory, as root, with the owners, modes, extended
attributes and hard links each layer carries, and honours its whiteouts. The blobs and the tree are
kept under a private directory the command creates in the temporary directory (`$TMPDIR`, default
`/tmp`; `0700`, a name no one can guess) and then reaches only through an open handle, never by its
path again, so no other local user reaches the image's files. The handle is reached as
`/proc/self/fd/N`, so the command needs `/proc`: without it, it fails with a message that says so and
removes the directory. When it opens the directory, it refuses it unless it is owned by the running
user, gives no access to others, is empty and is still the entry at that name; it empties it
afterwards and removes it while the name still names it.
What is not checked: a different directory with those same properties (for example the empty
leftover of an earlier run) swapped in at the name before the open is used, emptied and removed.
This needs a temporary directory in which another user can rename entries (not the default `/tmp`,
which has the sticky bit). The outcome is a failed run or the right value, never a write outside a
directory only root can modify; the one exception, found by analysis, is two runs at once made to
share one directory, where one run's clean-up can cut short the other's tree and give a wrong value
that the other user cannot choose and that a re-measurement of the pinned image does not match. Run
the command with a `TMPDIR` that only root can modify. Then it hashes the tree
with CMC's own rootfs measurement (`measure.GetRootfsMeasurement`), unchanged: CMC sets the times to
the epoch. Nothing else is rewritten. It does not use `tools/measurement-determinism/normalise.sh`.
That script sets owners to `0:0`, takes modes from the Git index and strips the capability attribute,
because a Git checkout records none of them. An image records all three, and its digest covers
them. Most of an image's files, the gateway binary and the CA bundle among them, are not in the Git
index at all, and a rewrite would publish whatever owners, modes and attributes the script sets, not
those of the image. (The image pinned today owns all its files as `0:0`; the gateway runs as 65532,
which is the process's user, not a file owner.) So the value depends on the image alone, and the
package's tests show it: two unpackings of one image into
two directories under two umasks give one value, and the same tree with every owner set to `0:0`
gives another. They need root, and the workflow runs them with `sudo`.

The measurement runs on Linux only (owners, extended attributes and `/proc`). On macOS the command
builds (arm64 and amd64, cross-built and vetted from Linux, never run on a Mac) and its code there
refuses `rootfs` with exit status 1 and a message that says so; its other subcommands are not
affected. Other systems are not supported and were not checked.

**The check.** `scripts/attestation-provision/check-measurement.sh` reads, for each zone, the pinned
gateway image, `rootfs_sha256` and the TRAIN record
`deployment/train/measurements/trust.facis.cloud/<zone>/atls-gateway.json`. The record must name
the pinned image, carry the zone file's rootfs digest, and carry the configuration hash and template
hash that `record` and `render` compute from the zone file. The value is measured from the pinned
image (copied from the registry by digest, measured as root), and the check fails when it differs or when the
image cannot be measured. The mock value passes only with an image digest the script lists as pinned
before the image was measured, with a `MOCK: <zone> …` line; that list held two digests until the
zones pinned the first measured gateway image and is now empty, so the mock value fails in every
zone and with every digest. The provisioning workflow runs it whenever a zone
file, an attestation file or a TRAIN record changes. The image is copied from the registry by
its digest with `oras` (`ORAS`, default `oras` on the path; the workflow installs the pinned one) and
tarred, as above; it does not go through docker. Without `oras` a value that is not the mock fails,
with a message that says so. The gateway package is public, so the copy needs no credentials. Each
stage of a measurement (copy, archive, `rootfs`) keeps its standard error in the log, each line
prefixed with the zone and the stage, and its standard output too when it fails; the check also
prints the `oras` version, the docker client and server versions and the daemon's storage driver
and driver status when a daemon answers within a few seconds, or that it did not (`DOCKER`; only
described, not used, and never waited for longer), the size of each
archive, the manifests its `index.json` names and whether it names the pinned digest. With
`--out DIR` it writes the same lines to `DIR/check-measurement.log` and each stage's output to
`DIR/<zone>/<stage>.stdout` and `.stderr`; the workflow uploads them with the run's records.
`deployment/helm/atls-gateway/ci/values.yaml` is not checked: it renders the
chart alone with a placeholder image and is never installed.

**What this does not do.** It ties the published value to the image. Nothing measures the running
container: the measurement log `cmcd` signs is still rendered from Git, so the evidence stays a
mock, as ADR-0011 declares. Only the rootfs half of the template hash follows the image. The
configuration half stays the one declared in the zone file, and the caution below still holds: CMC
normalises a running container's configuration, so the template hash is not what a runtime
measurement would give. Taking the configuration from a runtime measurement is out of scope.

## From the file to the evidence

| Step | Tool | Output |
|---|---|---|
| 1. Render | `attestation-provision render --zone FILE --out DIR` | `unsigned/manifest.json` (reference values: each component's rootfs digest and OCI configuration, trust anchor `SW`), `unsigned/image-description.json`, `measurements.json` (the container measurement log), `expected.json` (each template hash and the aggregate) |
| 2. Sign | CMC's `metatool sign`, pinned with CMC, with the pipeline's metadata key ([the signing step](#the-signing-step)) | the signed manifest and image description, JWS with the signer's chain |
| 3. Serve | the zone's `estserver` (`deployment/helm/estserver`), its `httpFolder` the metadata the installer's step `attestation-material` delivers | the signed metadata over TLS at `https://estserver.<namespace>.svc.cluster.local:9000/metadata-signed/` |
| 4. Attest | the zone's `cmcd`: `metadata` the URL above, `ctr: true`, `ctrDriver: sw`, `ctrLog` the measurement log | evidence signing `sha256 = extend(…extend(0³², template₁)…, templateₙ)` |
| 5. Check at startup | `attestation-provision check --zone FILE --cmcd ADDR --ca FILE` (`provision.Check`) | a fresh report from the zone's `cmcd`, verified against the metadata CA; its verified template hashes and signed aggregate must be those the file gives |

A component's template hash is `sha256(configSha256 ‖ rootfsSha256)`, with `configSha256` computed
by CMC's own `verifier.CalculateSpecHash`; the render step uses CMC's types and hashing
(`internal/atls/provision`), so its output is what CMC's verifier recomputes. The template hash is
the value ADR-0011 § 4.1 publishes into TRAIN. CMC's runtime measurement of a real container
normalises its configuration first (it removes or rewrites fields such as `hostname` and `root`),
so the hash of a configuration in these files is not the hash a runtime would produce for the same
raw configuration; a real gateway image will need its reference configuration taken from such a
measurement.

Two components with the same measurement are refused when the file is loaded: CMC matches events to
reference values by measurement and names a verified event after the first reference that matches,
so the two could not be told apart.

Step 5 is what a zone's gateway does before it serves: it does not trust its own `cmcd` to verify
itself, it verifies the report against the metadata CA in process and requires the measured values
to be those in Git: every verified event, each template hash, and the aggregate the evidence
signs, read from the verified evidence with CMC's own JWS parser. The caller bounds the wait for
`cmcd` (the command defaults to 30 s). The command exits 0 on success, 2 when a report was obtained
and rejected, and 3 when no report could be obtained.

`cmcd` fetches the metadata once, when it starts, and falls back to its cached metadata when the
`estserver` cannot be reached. In a zone the cache lives as long as the pod (an `emptyDir`), and the
pod does not start until the `estserver` serves the metadata: an init container waits for it, so a
`cmcd` that comes up before its server after a node restart waits instead of running without
metadata. A running `cmcd` keeps what it fetched; new metadata reaches it through a restart, which
the installer starts (the pods carry the material's digest). The check establishes that the
metadata is valid and signed by the metadata CA, not that it is the newest the pipeline signed. The
proof clears the cache before every start, so its fetches come from the `estserver`.

## The signing step

`scripts/attestation-provision/sign.sh` is steps 1 and 2 for every zone file, with one key, followed
by the check delivery makes: `attestation-provision verify` requires both documents to be signed
under the metadata CA, at one signing time, to be valid now, and to carry exactly what the zone file
renders at that time; the measurement log to be the zone file's; and `expected.json` to be the file
`render` writes for the zone file, byte for byte. It leaves one directory per zone (`manifest.json`,
`image-description.json`, `measurements.json`, `expected.json`); the directories of every zone to be
signed are removed first, so a run that stops leaves only what it signed and verified itself, never
an earlier run's material. In a directory of zone files each file is named after its zone (`<zone>.json`), which is
where delivery and the release look it up, and no zone is given twice. The release pipeline runs it
with the pipeline's key; the proofs run the same script with a key they create, so a proof exercises
what the pipeline does. `verify` exits 2 for material it read and refused and 1 for material it
could not read, and each caller says which of the two happened.

The key reaches `metatool` on its standard input and is written nowhere. It must be an unencrypted
ECDSA P-256 key in one PEM block, and the script checks that itself before `metatool` sees it,
because `metatool`'s own error for another kind of key prints the key; for the same reason
`metatool`'s output is never shown. The two tools the step runs, `metatool` and
`attestation-provision`, are built by `sign.sh --build-tools DIR`: `metatool` at the CMC version
`go.mod` pins, with every module it shares with this repository at the version this repository pins.
`scripts/attestation-provision/sign_test.sh` runs the step as the pipeline does and holds it to its
refusals.

The key is chosen by the variable `METADATA_KEY_SOURCE` of the environment `release`
(`scripts/supplychain/metadata-key-source.sh`); its two certificates are to be committed, the way the
image signing key's public key is ([CI/CD, Key source](ci-cd.md#key-source)). The `interim` ceremony
was run on 2 December 2026: its two certificates are in `docs/contracts/keys/`, valid until
31 May 2027, so the pipeline stops signing with them 30 days earlier. No `client` ceremony has been
run: that source waits for a key the client holds. It is also refused on GitHub's hosted runner, so
`SIGNING_RUNNER` is set first ([CI/CD, Signing runner](ci-cd.md#signing-runner)).

| `METADATA_KEY_SOURCE` | Key | Certificates, in Git once its ceremony is run |
|---|---|---|
| unset | none: nothing is signed | none |
| `interim` | secret `METADATA_INTERIM_KEY` of the `release` environment | `docs/contracts/keys/interim-metadata-signer.crt`, `interim-metadata-ca.crt` |
| `client` | secret `METADATA_CLIENT_KEY` of the `release` environment | `docs/contracts/keys/client-metadata-signer.crt`, `client-metadata-ca.crt` |

A source is usable once its ceremony has been run: until its two certificates are committed and its
secret is set, selecting it stops the run at the key check, and a delivery that relies on the
default CA file stops for want of it.

The key is an unencrypted PEM private key (ECDSA P-256), because that is what `metatool` reads; a key
that cannot leave its store, such as one in a transit engine, is therefore not a source. Like the
interim image signing key, the interim key is not the client's trust chain: the variable is what
replaces it, with no change to the workflow.

`scripts/supplychain/metadata-key-ceremony.sh` creates a source's key: a metadata CA and one signer
under it, both valid for 180 days unless `--days` says otherwise. It prints where each file goes
(the two certificates into Git, the signer's key into the environment's secret), removes the CA's
private key before it ends, so no second signer can be issued under that CA, and replaces no file of
an earlier ceremony; a new signer is a new ceremony and a new CA.

In the release workflow (`.github/workflows/release.yml`, job *images*) the two tools are built
first, in a step that holds no key. Then the key is checked, before anything else is built
(`scripts/supplychain/metadata-check-key.sh`): it must be present, be an unencrypted ECDSA P-256
key, be the private half of the committed signer certificate, and that certificate must chain to
the committed CA, and to that CA alone, and outlive the metadata it is about to sign. With metadata
valid for 30 days, a signer of the default lifetime therefore stops being accepted 150 days after
its ceremony. Then the signing step runs, and its output is kept with the run; a run that cannot
sign every zone keeps none. On a tag each zone's directory becomes the release asset
`attestation-<zone>.tar.gz`, listed with its digest and its aggregate in the signed
`release-manifest.json`, and the last gate before publication verifies again: one archive for every
zone file of the commit, each holding that zone's four files and nothing else, signed under the
selected source's CA, and giving the aggregate the manifest publishes.

Without `METADATA_KEY_SOURCE` the run signs nothing and says so, in a warning, in the manifest
(`"attestation": null`) and in the release notes: such a release provisions no zone's attester.
That differs from the image signing key, which defaults to the interim key; here a repository
without the key still releases. A metadata key stored in the environment while the variable is
unset stops the run.

**Validity.** Signed metadata is valid for the zone file's `validity_days` (30) from its signing,
and the zone's evidence stops verifying when it ends: the attested channel of a zone provisioned
from a release closes at most 30 days after that release was signed (sooner when a signing certificate
ends first) unless newer material is delivered.
Until a scheduled re-signing exists, a new release, or a run of the release workflow on a
`candidate/*` branch, is how material is renewed.

### Re-signing before the end

The end of validity is on each zone's Secret. Read it on both zones, which need not end together:

```bash
kubectl --context <context> -n ztd-mgmt get secret cmcd-material \
  -o jsonpath='{.metadata.annotations.ztd\.facis\.io/metadata-not-after}{"\n"}'
```

1. **Sign.** A run of the release workflow on a `candidate/*` branch signs every zone's material afresh
   when the repository variable `METADATA_KEY_SOURCE` is set (without it the signing is skipped and the run
   still passes). It is valid for up to 30 days from that run, less if a certificate of the signing chain
   ends first. Take the newest run that passed and holds the material, or start one. Its zone
   configurations (`deployment/attestation/`) must be the ones in service; a changed measurement is a
   release of the gateway, not a re-signing ([below](#delivery-to-a-zone)).
2. **Rehearse** the delivery on kind when the installer or the attester changed since the last one.
3. **Deliver**, zone B then zone A, in an agreed window: the installer's step alone, since the
   measurements are the same. It verifies the material, refuses it when it is of another configuration
   than the gateway in service, writes it, and restarts the attester, which reads it once, at start:

   ```bash
   ZONE_VALUES=<zone file> KUBE_CONTEXT=<context> ATTESTATION_MATERIAL="$PWD/material" \
     scripts/install-zone/install.sh attestation-material
   ```
4. **Read back**: the annotation above gives the new end, and a request through the attested channel
   passes in each direction.

Deliver at least three days before the end. After it nothing degrades first: the evidence stops
verifying and the channel closes at once.

| Material in both zones | Signed | Ends |
|---|---|---|
| in service on 1 January 2027 | 11 December 2026, 18:17 UTC | 10 January 2027, 18:17 UTC |
| next delivery, planned for 5 January 2027 | by the run it is taken from | up to 30 days after that run (step 1) |

The one after it is due at least three days before the end the annotation then gives.

## Delivery to a zone

`scripts/install-zone/install.sh attestation-material` delivers a zone's material
([install-zone](../scripts/install-zone/README.md)): `ATTESTATION_MATERIAL` names the directory
holding the zones' material (a release's archives unpacked there, or the signing step's own
output). The step verifies the zone's directory with `attestation-provision verify` against
`ATTESTATION_CA`, by default the interim CA's certificate in the repository once its ceremony's
certificates are committed, and against the zone's
configuration in Git, and only then writes the Secret the zone's attester reads
(`cmcd.values.materialSecret`), labelled with the zone and annotated with the signing time, the end
of validity and the material's digest. Material signed under another CA, for another configuration,
expired or edited is refused, material that could not be verified at all is reported as that, and
in both cases nothing is written. The paths are taken from the directory the installer is called
from, and what is verified is what is delivered, byte for byte
(`scripts/install-zone/attestation-material_test.sh`).

`install` runs the step before the enrolment server's release when `ATTESTATION_MATERIAL` is set (in a run that
also installs the attested gateway, the step and the two releases go in from inside the gateway's own step,
[TRAIN publication](train-publish.md#the-attester-goes-in-with-the-gateway-not-before-it)), and
gives the server's and the attester's pods the material's digest as an annotation, so new material
starts new pods and the same material does not; it refuses to install one of the two releases with
new material without the other, which would leave one of them on the old. `cmcd` reads the signed metadata once, at start, and the measurement log on
every report, so a running attester must not be left with new material: run on its own, the step
restarts an attester that is already there. A change of measurements also changes what the gateway
checks at startup, which is part of the gateway's release, so the command for a new release is the
`install` below, not the step alone. On zones A and B the gateway's part of it is an install of
`ztd-atls-gateway` alone; the zone window's runbook uses an install-time values file over the
committed zone file, a window-only copy of the zone file being the fallback if that run fails
([OSC, the attested channel between the zones](environments/osc.md#the-attested-channel-between-the-zones),
"How the values given at install reach the installer").

Without `ATTESTATION_MATERIAL`, `install` takes the material already in the zone as it is and does
not verify it again. It says what the Secret records (zone, signing time, end of validity) and
stops before the attester's release when the Secret is missing, cannot be read, was delivered for
another zone, or has passed the end of its validity; a Secret that was not delivered through the
installer is named as such. The gateway's `attestation.metadataCaCert` defaults to the
`ATTESTATION_CA` file unless the zone file gives one, so a zone provisioned under another CA gives
the same `ATTESTATION_CA` on every later install of its gateway.

```bash
mkdir material && for a in attestation-*.tar.gz; do tar -xzf "$a" -C material; done
ZONE_VALUES=<zone file> KUBE_CONTEXT=<context> ATTESTATION_MATERIAL="$PWD/material" \
  LIFECYCLE_VERIFY_RECORD=<the gateway's measurement record> TSPA_URL=<the TSPA> TSPA_FRAMEWORK=<the framework> \
  scripts/install-zone/install.sh install ztd-estserver ztd-cmcd ztd-atls-gateway
```

The gateway goes ahead only with its measurement in TRAIN: the record is the one `attestation-provision
record` writes for the zone, and `LIFECYCLE_PUBLISH_RECORD` in its place has the install publish it
([TRAIN publication step](train-publish.md#the-gate-in-the-lifecycle-step)). Each record carries a
publication id of its own and serves one deployment
([one publication, one deployment](train-publish.md#one-publication-one-deployment)): to run the command again after
a deployment that went ahead or failed on it, write the record again, have it published, and give the new one
(`LIFECYCLE_PUBLISH_RECORD` makes a new one on every run). The publications used are marked in the namespace
`ztd-publications`, which the zone's operator has created once; without it the gateway is refused.

Zones A and B's committed zone files do not install the gateway (`atlsGateway.install: false`): there
the command names `ztd-estserver ztd-cmcd` only ([OSC, B → A on the zones](environments/osc.md#b-a-on-the-zones),
"S0's command"). That command is for a zone without a gateway in service, or for newer material of the
configuration its gateway was deployed with: the installer reads that configuration from the zone, whatever the
zone file says, and refuses material of another one. Material of a new configuration goes in with the gateway:
the command above, with the install-time values that turn the gateway on (`ZONE_VALUES_EXTRA`).

Verifying needs Go, with which the installer builds `attestation-provision` from the repository, or
`ATTESTATION_PROVISION` naming one already built.

## Proof, repeatable from zero

`scripts/attestation-provision/prove.sh` starts from an empty directory: it builds `cmcd`,
`estserver` and `metatool` at the CMC version `go.mod` pins, creates a throwaway PKI (metadata CA and
pipeline signer, and the `estserver`'s own self-signed TLS certificate, all ECDSA P-256), and for
every zone file runs steps 1 to 5, the first two through the signing step, with one `estserver` and
one `cmcd` per zone as plain processes. Then:

- the first zone's rootfs digest is changed as a commit would change it, the zone is provisioned
  again, and the signed aggregate differs; the new evidence passes the startup check against the
  changed file and fails it against the original;
- the zone's reference values are signed by a key outside the metadata CA, and the startup check
  obtains the report and rejects it as a failed verification; a fresh report over the same
  metadata passes when that signer's CA is trusted instead, so the refusal is the CA's doing;
- the zone's reference values are signed with the `estserver`'s own key, and the other zone's
  `cmcd`, asked to verify the zone's evidence as a peer gateway has it verified, refuses it,
  although it trusts that very certificate for its own fetch; the same `cmcd` verifies the zone's
  evidence when the metadata is signed under the metadata CA, so the refusal is the signer's doing;

- with correctly signed metadata served again, `cmcd` is started once without trust in the
  `estserver`'s certificate and once with the `estserver` gone: its log shows the fetch failing on
  the certificate and on the connection, it starts all the same, and the startup check obtains its
  report and rejects it.

Each refusal must come with a report (exit status 2) and the expected reason, so an unreachable
`cmcd` cannot pass for a refusal.

**The trust for the fetch.** CMC has one list of roots (`rootCas`) for both fetching the metadata
over HTTPS and verifying evidence, the peer's included, and it accepts any certificate under one of
those roots as a metadata signer. The `estserver`'s TLS certificate is therefore kept out of that
list: it chains to nothing, the metadata CA least of all, `rootCas` holds the metadata CA alone, and
`cmcd` is told to add the system pool (`allowSystemCerts`), a pool made of that one certificate
through `SSL_CERT_FILE` and `SSL_CERT_DIR`. CMC uses the system pool for its HTTPS clients, the
metadata fetch and, where they are configured, enrolment and endorsement, and its verifier is given
`rootCas` alone. The proof's case with the `estserver`'s key shows the result: a `cmcd` that trusts
that certificate for its fetch does not accept it as a metadata signer. Go reads those variables on
Linux only, so the proof runs on Linux (the workflow's runner, or a container) and refuses to start
elsewhere (exit status 125).

**The server's certificate in a zone.** The step creates the server's TLS Secret, a self-signed
certificate for its Service name valid for a year, when the zone has none. On every delivery it keeps
the certificate while it names the Service and has more than 30 days left, and replaces it otherwise,
so a zone that takes new material at least monthly never runs on an expired one. The certificate's
digest is part of both releases' pod annotations, so a new certificate starts new pods of the server
and the attester together. The installer also refuses a zone file whose server port
(`estserver.values.port`) is not a port the pair `cmcd-to-estserver` opens.

The `estserver` serves the metadata and accepts no enrolment: enrolment needs a token and the token
store is empty. The software driver needs none; it creates its own key. In a zone the same holds
(`deployment/helm/estserver`): the server runs in the attester's namespace, the mesh admits the
attester alone to it (the umbrella's pair `cmcd-to-estserver`), its TLS certificate is a
self-signed one the installer creates, and the attester runs with the same trust split as here.
Two behaviours of the upstream server are not this deployment's choice and cannot be configured:
it accepts TLS 1.2 as its lowest version ([declared deviation](specifications.md#tls-1-2-endpoints)), and it serves two endpoints that forward AMD SEV
certificate requests. Both reach only the attester, inside the mesh's own TLS 1.3.

The workflow `.github/workflows/attestation-provision.yml` runs the package's unit tests (those of
the image measurement as root), the signing step's cases, the proof and the measurement check with
its cases (`check-measurement_test.sh`) on every pull request that touches them, and uploads the run's records.

In two zones on kind, `scripts/verify-atls-gateway/verify.sh --kind` signs each zone's material with
`sign.sh`, delivers it through the installer and installs the enrolment server, the attester and the
gateway from the zone file; it checks the fetch, the trust split, the rollout annotation, that the
data plane cannot reach the server, and an attester started while its server is away. The committed
run is [docs/evidences/attestation-provisioning-kind-2026-11-30](evidences/attestation-provisioning-kind-2026-11-30/README.md)
(27 checks, all passed).

## Not covered here

- **The gateway's own check and its deployment** are on their page,
  [Attested-channel gateway](atls-gateway.md): the gateway calls `provision.Check` at startup with
  the configuration file the zone installer takes from Git; the attester (`deployment/helm/cmcd`)
  and its enrolment server (`deployment/helm/estserver`) run in the management plane over what the
  installer delivers.
- **Custody of the long-lived key.** The interim key is a secret of the release environment; where
  the key that replaces it is held is the project's decision, and `METADATA_KEY_SOURCE` is how it
  takes over. A metadata CA other than the committed one reaches a zone as `ATTESTATION_CA`.
- **TRAIN.** Publishing the template hash into the trust list (ADR-0011 § 4) is a separate step
  ([TRAIN publication step](train-publish.md)); `attestation-provision record` gives it the zone
  file's template hash as a measurement record.
- **Real measurement.** Nothing measures a running container: the measurement log is rendered from
  Git, which is what makes the evidence a mock. The rootfs digest is tied to the pinned image
  ([above](#the-rootfs-digest-and-the-pinned-image)); the configuration half is not.
