# TRAIN publication step

Before an attested component rolls out, its reference measurement is published into TRAIN; once
the rollout has converged, the entry is pruned back to that one value. ZT-35 makes this a pipeline
duty: a peer resolves the expected measurement from TRAIN the moment the new version serves
traffic, and a value it cannot find is a refused connection, not a degraded one. This page is the
step as it exists: what travels, where it is written, how a deployment is gated on it, what the
proofs show and what still waits on the client. The write API it rests on is
[TRAIN trust-list publishing](tspa-publish-api.md); what is published, in what form and under which
key is [ADR-0011](adr/0011-mock-tee-evidence-format-and-provisioning.md), 4.2 and 4.3.

## The chain

```text
measuring step            publisher (publish)         lifecycle step              publisher (prune)
measures the component    reads the record,           server dry-run,             writes the record's
as it will run, writes    writes {old, new} into      helm upgrade --wait         value alone, reads
a measurement record      the entry, reads it back    (both versions run)         it back
        │                        │                           │                          │
        ▼                        ▼                           ▼                          ▼
   record.json ──────────▶ TRAIN entry {old,new} ──────▶ new pods ready ──────▶ TRAIN entry {new}
                                                      a peer's TCR resolves the entry at any point
```

The TRAIN entry changes before the pods and again after them, and every change is read back
before it is believed. A publication that cannot be proven stops the deployment before Helm runs
anything, so TRAIN never lacks the value of a version that runs. The other direction, TRAIN
accepting a value that is not running yet or no longer, is the union every rollout passes through;
it outlives the rollout only when Helm fails after a proven publication or a prune is not proven,
both reported, and the next proven publication prunes it.

## The record

The publisher measures nothing. It consumes a
[measurement record](contracts/measurement-record.v1.schema.json) the measuring step writes:
component, zone, the connector's `serviceTypeIdentifier`, the image by digest, and the measurement
(`TEEM-sha256`, the CMC template hash with its `configSha256` and `rootfsSha256`), with the commit
and tool that produced it. Two values in one record are the same thing seen from two sides: the
image digest names the bytes admission admitted, the measurement is what the component reports in
its evidence, and only the pipeline that produces both ties them together (ADR-0011, open items).
`attestation-provision record` (`cmd/attestation-provision`) writes the record of a zone's component
from its file in `deployment/attestation/`, with the code that renders the reference values the
pipeline signs for `cmcd`, so TRAIN and `cmcd` hold one computation (ADR-0011, 4); the caller gives the
image by digest, the identity the peer's gateway resolves and the commit:

```bash
go run ./cmd/attestation-provision record --zone deployment/attestation/zone-b.json \
  --component atls-gateway --image <registry>/atls-gateway@sha256:<digest> \
  --identity <peer identity> --commit "$(git rev-parse HEAD)" > record.json
```

Every record it writes carries a `publication`, a new random UUID (`--publication` gives one instead): the one
publication the record is for. An attested endpoint is deployed only on a publication of its own
([below](#one-publication-one-deployment)).

Its value is the `template_hashes` entry of the zone's `expected.json`. Like that file it measures
nothing that runs: the zone files' `rootfs_sha256` are measured from the gateway image each zone pins,
the configuration half is declared, and the running container is not measured
(deployment/attestation/README.md).

## The entry

One entry per endpoint, under a UUID v5 derived from the zone and the component, so the first
publication is a `PUT` and every later one a `PATCH` of the same entry; the list never accumulates
stale entries and the verifier never has to guess which is current. The measurement rides in
`TSPInformation.TSPCertificationList.TSPCertification` as `{Type: TEEM-sha256, Value: <hex>}`, one
pair per value in force; `{Type: image-digest, Value: sha256:…}` pairs follow the same rule, so a
reader can tie the entry to the image a pod reports. `{Type: publication, Value:
<uuid>;image-digest=sha256:…;TEEM-sha256=…}` names the last publication made with a record that carries one, with
the image and the measurement it was made for; a single pair, replaced by the next such publication and kept
by `prune`. Readers of measurements ignore it. `ServiceTypeIdentifier` carries the
connector's identifier, the field the TCR matches. `publish` writes the union of the values already
there and the record's; `prune` writes the record's alone; `verify` only reads back. Details,
outcomes and configuration: [scripts/train-publish](../scripts/train-publish/README.md). The
other entries of the same list, the issuers the framework trusts, are governed by a file in this
repository and reconciled by another step, which never touches the publisher's entries
([TRAIN trust lists](train-trust-lists.md)).

## The gate in the lifecycle step

`scripts/lifecycle.sh` runs every release: server-side dry-run, then
`helm upgrade --install --rollback-on-failure --wait`.

For an attested endpoint the publication is compulsory. Its chart says it is one, with the annotation
`ztd.facis.io/attested-endpoint: <component>` (the attested-channel gateway's, `deployment/helm/atls-gateway`,
whose release runs both roles), and the step deploys such a chart, on a first install as on every upgrade, only
with a measurement record, in one of two forms:

| Variable | For | What the step does before the dry-run |
|---|---|---|
| `LIFECYCLE_PUBLISH_RECORD` | a pipeline that writes the list itself | `publish`: writes the measurement under a publication id made new for this run, and proves both by reading the list back |
| `LIFECYCLE_VERIFY_RECORD` | a framework whose list one writer keeps ([train-writer](../scripts/train-writer/README.md)), as the zones' | `verify`: writes nothing, holds no token, and proves that the list already holds the measurement and the publication the record names |

Neither: `publicationRequired`. Both, or a record that is not of what is about to run: `publishRefused`.
The record is held to the chart's own rendering: its component is the one the annotation names, its image
the only one the rendering holds, and its zone and measurement those of the attestation configuration the
release carries (`zone.json`), computed again from it, so an earlier image's or configuration's record
does not pass for the new one. The record is held to the identity the peers look up as well: the rendering
names the Secret of the certificate its pods present (annotation `ztd.facis.io/identity-secret`), the step
reads that certificate from the cluster (its identity needs `get` on that Secret), and a record whose `serviceTypeIdentifier` is not its URI is
refused, since a measurement published under another identity is one no peer finds. A certificate that cannot be
read is refused too. All of it is decided before TRAIN is asked and before Helm changes anything, whoever runs
the step: the zone installer, the ORCE node or a person.

`lifecycle.sh prove` runs this gate and the publication alone, and changes nothing on the cluster. The
zone installer runs it before the first release of a run that installs the gateway.

### One publication, one deployment

A measurement stays in the list after the deployment it was published for. The same image and configuration
deployed again would therefore find it there, whether or not anyone published it for this deployment. The
measurement alone cannot tell the two apart, so every deployment is held to a publication made for it:

1. The record names the publication (`publication`), and the entry holds that id together with the image digest and
   the measurement it was made for. The publisher computes that value from the record it publishes, and the step
   computes it again from the record it is given, whose image and measurement it has just held to the release's own
   rendering, and compares the two whole.
2. The list holds the measurement and not this id: `not-published-for-this-deployment`, and the deployment is
   refused (`publishNotProven`). That is a writer that never sent this record, and a write the list's server
   answered `200` and did not store. An entry with an id alone, without its version, counts as none, and so does one
   that holds the value in another form or twice.
3. The list holds this id for another image or another measurement: `publication-of-another-version`, refused too,
   and the message says which version that publication is for. During an upgrade the entry holds the previous and
   the new version, and one publication, the new one's: the previous version does not deploy on it, nothing is
   written, and the publication is still there for the new version. Going back to the previous version is a
   deployment like any other: its record again, with a publication of its own.
4. Once the publication is proven and the API server has accepted the dry-run, and before anything else is
   written, the step creates the ConfigMap `ztd-publication-<id>` in the namespace `ztd-publications`, whatever the
   release's namespace is. The API server creates it for one caller only. A publication that already has one is
   refused (`publishRefused`): before TRAIN is asked, by `prove` too, and at the creation when two runs meet there.

With `LIFECYCLE_PUBLISH_RECORD` each run makes its own id, whatever the record carries, so the same command can be
run again as it is. With `LIFECYCLE_VERIFY_RECORD` the id is the record's, and a record without one is refused. A
deployment that fails after step 4 has used its publication: the next attempt needs a record with a new id,
published by the writer, and the message says so. A refusal before step 4 uses nothing. The publisher does not give
an id from one version to another either: while the entry holds it for one, publishing a record of another version
under it is refused with the same outcome, and nothing is written.

One id therefore serves one deployment of one version in the whole cluster. The ConfigMap holds the release, its
namespace, the image and the measurement; `kubectl -n ztd-publications get configmap -l
ztd.facis.io/used-publication=true` lists them.

**The namespace `ztd-publications`** holds these marks and nothing else. It belongs to no release: an uninstall removes the
release, a zone's uninstall its releases, and an operator may delete the gateway's namespace with every object in it, and
none of them makes a publication usable again. The cluster's operator creates it once, before the first deployment
with a record, and nothing in this repository deletes it:

```bash
kubectl --context <context> create namespace ztd-publications
```

On a zone that is the step that also makes the gateway's own namespace
([the zone layout](environments/osc.md#2-the-zone-layout)); for ORCE, the step before the `bdd-pool`
chart ([IONOS](environments/ionos.md#4-the-bdd-pool); `scripts/dev/kind-up.sh` on a local cluster). The lifecycle step
never creates it: without it, a deployment with a record is refused (`publishRefused`) before TRAIN is asked, with
that command in the message. **Deleting it by hand forgets every mark**: once it is made again, a publication already
used passes once more if the list still holds it, so after such a deletion the next deployment of each attested
endpoint needs a new publication before the namespace is made again.

The identity that runs the step needs `get` on that namespace, and `get` and `create` on the ConfigMaps in it: a zone
installer's has them, and the `bdd-pool` chart gives them to the one ORCE deploys with. A pool installed before this
gets them when the namespace is made and the chart upgraded; until then a deployment by that identity with a record
is refused, and one without a record goes on as before.

What the mark does not cover: another cluster does not see it, so the same publication would pass there once. And
whoever may delete that namespace, or ConfigMaps in it, can make a used publication usable again.

Where one writer keeps the list, as on the zones, making a publication is a commit: the record written again by
`attestation-provision record`, with its new id, even when the image and the configuration are the same. The writer
publishes it, since the entry does not hold that publication, and only then can the install go ahead, once. Every install,
every upgrade and every retry needs that commit first.

A record is for one deployment, of any chart: the step marks its publication as used whatever chart it is given with
it. The zone installer hands the record to the gateway's step alone. The ORCE node hands its own environment to every
deployment, so a record left set there is spent by the first chart deployed, and the gateway is then refused.

**The records committed for the two zones today carry no `publication`**, so the next install of the gateway there
is refused with them. The order there:

1. the images that carry this version of the publisher and of the record's contract: the writer's, and ORCE's where
   it runs the publisher (the lifecycle step, the tamper hook). An earlier image refuses a record with the new
   field, so a record committed first is published by nobody;
2. the namespace `ztd-publications`, made once in each zone;
3. the record, written again with its id, committed and published by the writer;
4. the install or the upgrade.

### The attester goes in with the gateway, not before it

The attester reads its measurement log on every report, so new material changes at once what the gateway
already running presents. In a run that brings material and installs the gateway, the installer therefore
deploys the enrolment server and the attester from inside the gateway's own step (`LIFECYCLE_BEFORE_DEPLOY`):

1. before the first release, the record is checked and its measurement proven in TRAIN;
2. at the gateway's step it is proven again, and the API server accepts the gateway's dry-run;
3. only then the publication is marked as used, the material is written and the server and the attester are deployed;
4. Helm rolls the gateway out.

TRAIN failing the first or the second question leaves the gateway and its attester as they were: neither has
been written, and the gateway in service goes on presenting its own version's measurement. (Failing the second,
the other releases the same run installs before the gateway are in, and with `LIFECYCLE_PUBLISH_RECORD` the
list holds the new measurement beside the old one.) A failure later, the new gateway not
becoming ready for instance, is undone: Helm puts the gateway back, and the installer puts back the three
objects of the material and the two releases of the attester, which start new pods; interrupting the run there
(Ctrl-C) does the same. A step can also fail with the new gateway already in service, the old measurement not
proven pruned from TRAIN for instance: the installer asks the zone which version is in service, and then
leaves the attester on that version's material. Beside a gateway in service, what could not be put back is refused before
anything is written: an attester with a release that is not `deployed`, with one of its two releases only, or running on
objects of other names than the zone file's. Between steps 3 and 4,
and until it is undone, the gateway in service presents the new measurement, which is in TRAIN by then
beside its own; a peer whose cached answer is older than the publication refuses it for up to 300 s, as it
does any new version ([TRAIN resolution](train-resolve.md)). The installer says which of the two happened,
and says so too when the attester could not be put back (with its terminal closed it puts it back all the same,
and has nowhere to say it: look at the two releases then). Material alone (`install ztd-estserver ztd-cmcd`,
or `attestation-material`) is refused where a gateway is in service with another configuration than the
material's, or with a metadata CA that is not the one the material is signed under.

### The gateway asks for itself

The gate is in the deployment, and a pod can be started without it. So the gateway asks too: with the TRAIN
check on (`train.enabled`), each role, at every start, looks up its own measurement, the one its startup check
has just verified for the component `atls-gateway` (evidence that holds none of that name is refused, and another
component's measurement does not count, in TRAIN or not), under the identity of its own certificate, through the zone's resolver and with the same
rules it applies to a peer (`internal/connectorgateway`, `CheckOwn`; a certificate with a URI is looked up in the
list of that URI's own trust domain, where a peer looks unless it sets `train.pointers`). The check needs the startup check's
evidence, so a configuration with `train` and no `attestation` is refused. While TRAIN does not hold it there, or gives
no answer within `attestation.timeoutSeconds`, the role records `refused` with `own_measurement_refused` and the
reason code, exits and serves nothing. That holds for a release made with Helm directly, for a chart without
the annotation, for a measurement published under another identity or in another list than the one the zone's
resolver reads, and for any pod that starts again. A rollout keeps the pods in service until the new ones are
ready. The price: with TRAIN away, a gateway pod that starts again does not serve until TRAIN answers, as its
peers would refuse it.

What is not covered:

- an image of the gateway built before this check: it ignores it. The images the two zone files pin today are such
  images, so in the zones the check starts with the next image they pin; until then the gate, with its
  comparison with the certificate, is what holds there;
- a peer that sets `train.pointers` looks every identity up in the lists it names, which the gateway does not
  know; the zones set none;
- a script that deploys the chart with Helm directly, past the gate, with such an older image;
- a gateway with the TRAIN check off asks neither for its peers nor for itself;
- a run of the installer stopped by force (the machine off, `kill -9`) between steps 3 and 4: the attester
  stays on the new material. Run the install again; with `LIFECYCLE_VERIFY_RECORD` it needs a record with a new
  id first, published by the writer, since the one it was stopped on is used.

With a record, for an attested endpoint or for any other chart, these steps join the deployment:

| When | Step | On failure |
|---|---|---|
| after the dry-run, before anything else is written | the publication is marked as used, the ConfigMap `ztd-publication-<id>` | `publishRefused`: another deployment has it, or it could not be created |
| after that, before the upgrade, with `LIFECYCLE_BEFORE_DEPLOY` | the command it names | `deployFailed`: the release itself was not touched |
| after the parameters are validated, before the dry-run | `publish`, or `verify` with `LIFECYCLE_VERIFY_RECORD` | the deployment fails before Helm runs anything: `publishNotProven` (the read-back did not prove it, or the TSPA could not be reached), `publishRefused` (the publisher refused the record or its configuration, the record file does not exist, its publication is missing, already used, or could not be looked up, or the namespace of the marks does not exist), `systemError` (the publisher is not installed beside the script). No failure names a field: the record is the script's environment, not a field of the command |
| the dry-run or the upgrade fails after a proven `publish` | — | `dryRunRejected`, `valuesSchemaRejected` or `deployFailed` as before, the message adding that the TRAIN entry keeps the previous and the new measurement; the entry accepts both, as during a rollout, until the next proven publication prunes it or an operator does |
| after the release is ready, when it published | `prune` | `pruneNotProven`: the release stays deployed and ready and the result still carries its revision and inventory; the entry was not proven pruned (it may hold both values, or the read-back alone may have failed), and the step reports a failure so the leftover is seen and `prune` is run again |

An uninstall leaves the TRAIN entry as it is: removing a component's measurement from TRAIN is an
operator's decision, not a side effect of removing a release (`publish.sh remove` is the operator's). The
zone installer runs every release through the same script. In a run that installs the attested gateway
the record is the gateway's: the installer refuses the run, before it changes anything, when none is
named or its measurement is not proven in the list, gives it to that release alone and prints the
publisher's evidence (`TRAIN publish: …`, once before the first release and once at the gateway's step).
In a run without the gateway no release gets the record, and the installer says that it is not used.

The steps appear as `EVENT_JSON` progress (`publish`/`verify`/`prune`, `running`/`succeeded`/`failed`),
and the publisher's evidence line for each lands in `RESULT_JSON` under `publication.publish`,
`publication.verify` and `publication.prune`, on a failed result too, since a publication that was not proven is the reason
for it ([result schema](lifecycle-result.schema.json)). The `ztd-lifecycle` node relays the field.
The publisher's own variables (`TSPA_URL`, `TSPA_FRAMEWORK`, `OIDC_TOKEN_URL` with
`OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET`, or `TSPA_TOKEN_FILE`) come from the environment the
script runs in; the node passes its process environment through, so today the record and the TSPA
parameters are the lifecycle node's environment, not a field of the deploy command. A per-command
record is a later change of the node's contract. The ORCE image ships the publisher beside the
lifecycle script (`/opt/ztd/scripts/train-publish/`); a script installed without it reports
`systemError` rather than a publication that was not proven.

A prune that fails leaves the safe direction of error: the entry accepts the version that was
approved before as well as the new one, which is what it did during the rollout. The failure is
reported rather than swallowed because ADR-0011 does not want that union to become permanent.

## What the proofs show

| Proof | Runs | Holds the step to |
|---|---|---|
| `scripts/train-publish/publish_test.sh` | the `TRAIN publication step` job of the CI workflow, every pull request; seconds | every outcome of the publisher against a stand-in that copies the API's write semantics and validates entries against upstream's entry schema; each publication told from the others of the same measurement, and held to the one image and measurement it was made for; stable UUIDs; the union during a rollout; both race directions; no secret in any output |
| `scripts/lifecycle_test.sh` | `train-publish.yml`, when the step or its inputs change; seconds | without a record nothing changes for a chart that is no attested endpoint, and an attested endpoint is refused; so is one with another image's, component's, zone's, configuration's or identity's record, the identity held to the certificate the zone has; `prove` runs the same gate and never an upgrade; `publish` proven before the dry-run and `prune` after the release is ready, both evidence lines in the result; a publication not proven or refused stops the deployment before Helm; a prune not proven is `pruneNotProven` with the release deployed; a publication not made, without an id, made for another version (the previous one during an upgrade, the new one, another image of the same measurement) or already used, also by two runs at once, for another namespace or after the release's namespace was deleted, stops the deployment with nothing written, and so does a cluster without the namespace of the marks, and one that serves a deployment is marked before anything else; what goes in before the release (`LIFECYCLE_BEFORE_DEPLOY`) runs only after the proof and the dry-run, and its failure stops the release |
| `scripts/install-zone/attester-order_test.sh` | the CI workflow, every pull request; about two minutes | against a stub cluster kept in files: TRAIN lost between the run's two questions leaves nothing written; the order; a gateway release that fails, or a run interrupted there, also when that ends the reader of its output, puts the attester's three objects and two releases back, and leaves them where the new gateway is in service; a record under another identity than the certificate's, or a certificate that cannot be read, stops the run first; material alone is refused beside a gateway of another configuration |
| `scripts/verify-atls-gateway/verify.sh --kind --publication` | by hand on kind, one zone; [record](evidences/atls-train-publication-kind-2026-12-17/README.md) | the attester and the gateway in one run of the zone installer, both roles, a first install and an upgrade, in both forms, and back to the first version where another writer keeps the list: each goes ahead only once the measurement is confirmed in the list, and is refused, with the release, the pods of both roles and the attester as they were, without a record, with another's or under another identity, with a write the list refuses or ignores, before the writer has published, with the measurement in the list since an earlier publication and this deployment's never made, on a publication an earlier deployment used, also once the gateway is uninstalled and its namespace deleted, when the list read back is not the one written and when TRAIN is gone by the second question; new pods whose entry is under another identity do not serve, and the gateway in service goes back to presenting its own measurement. During the upgrade, with both versions in the list, the version in service is refused with the publication made for the new one, which then deploys on it, and the new one with a publication made for the version in service; so is the new one built again, another image with the same measurement, with the publication of its first build |
| `scripts/verify-train-publish/verify.sh` | `train-publish.yml` on kind (the TSPA image cached per upstream commit); locally, [`evidence.md`](../scripts/verify-train-publish/evidence.md) is the last run | against upstream's real TSPA: two real measurement records (same rootfs hash, another configuration hash), the publisher gating a stand-in's rollouts through the induced days of `matrix.tsv`; every ready pod's `imageID` equals the published digest and the `config.json` inside it is the file measured |

What the last row can claim, and no more: the value in TRAIN is the one computed for the image
and the configuration that are running. The running container is not measured; nothing in the
attestation component triggers that, and the ADR leaves it as an item to raise with the client.

## Status

| Done when | Proven where | Still needs |
|---|---|---|
| Each attested component publishes its expected measurement to TRAIN before it rolls out | on kind, with a stand-in component and real measurements of the fixture bundle (`verify-train-publish/evidence.md`) | measurement records for the real components (the measuring side); the client's TSPA |
| The pipeline step gates the rollout on the publication | `lifecycle.sh` with the stand-in (`lifecycle_test.sh`); the same two steps around real rollouts on kind | the record as a field of the lifecycle command in the ORCE node |
| The published digest matches the running image | on kind: pod `imageID` equals the published digest, the configuration inside the pod is the one measured | the same check on the components once they carry records |
| The read side resolves the entry and compares | [TRAIN resolution at the handshake](train-resolve.md): the gateway's resolver asks the TCR under the peer's identity, selects the `TEEM-sha256` values and compares them with the peer's verified measurements, on kind against the real list and name server through the resolver stand-in (`verify-train-resolve/evidence.md`) | the resolver behind the attested channel's peer verifier (the gateway work); the agreement on the lookup-key string (the identity verbatim, proposed there); a real TCR |

After the merge the ticket stays blocked, not done, until the client's instance confirms the
rows below.

## For the client

Nothing here is specific to kind: the TSPA base URL, the framework, the OIDC client and the
token endpoint are configuration. To run the step against the client's TRAIN, the following is
needed, in the order it blocks:

1. The TSPA base URL (up to its context path) and the trust framework whose list carries the
   demonstrator's entries; whether the list exists, or who runs `PUT /init/json/{fw}/trust-list`
   once (the publisher never does).
2. An OIDC issuer the TSPA trusts and a confidential client for the pipeline whose service account
   holds the realm role `enrolltf` (a client role is not read); the token endpoint's URL and the
   client's credentials delivered as secrets, never in a file of this repository.
3. Confirmation that the instance runs the TSPA version verified here (commit `ecd5fdc`), or the
   differences in paths and schema.
4. Reachability of the TSPA from where the lifecycle step runs, and of its Zone Manager, which
   `PUT /trustframework` and `/actuator/health` depend on.
