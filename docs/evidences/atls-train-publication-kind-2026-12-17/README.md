# The gateway's measurement in TRAIN before the gateway, on an install and on an upgrade

Run of 2026-12-17, 21:24:50 to 21:52:58 UTC, on a macOS arm64 workstation, on one kind cluster
(`kindest/node:v1.35.8`, one control-plane and one worker, Cilium) installed as a participant zone with the enrolment
server and the attester. The charts, the installer and the images are those of commit `6f147e63232aa8e99c9b9aee8070ad6f94fb10af`, with a
clean tree.

```bash
scripts/verify-atls-gateway/verify.sh --kind --publication --out <dir>
```

## What ZT-35 asks, and which half this is

An attested endpoint may serve only when its measurement is in TRAIN, and its peer must find it there.

- **Before the deployment**, this record: the run that installs or upgrades the gateway, which runs both
  roles (ingress and egress), changes nothing until the version's measurement is proven in TRAIN, under the
  identity in the gateway's certificate, which is the one its peers look up, by a publication made for that
  deployment, for that image and that measurement, and used by no other.
- **At every start of the gateway**, this record too: each role asks TRAIN for its own measurement under that
  identity, and does not serve without it.
- **At the connection**, the [two-zone run of the same day](../atls-gateway-publication-kind-2026-12-17/README.md): each
  gateway resolves its peer's measurement from TRAIN, and zone B's gateway, in both roles, refuses zone
  A's when it is missing or differs.

The row is decided from the two records together, and fails naming the one that is not given:

```bash
BDD_MODE=cluster BDD_TARGET=kind-records BDD_RUN_ID=<run> \
  BDD_ATLS_PUBLICATION_RECORD="$PWD/docs/evidences/atls-train-publication-kind-2026-12-17" \
  BDD_ATLS_GATEWAY_RECORD="$PWD/docs/evidences/atls-gateway-publication-kind-2026-12-17" \
  go test -count=1 ./internal/bdd -run TestFeatures -godog.tags='@ZT-35'
```

## How the run decides

Every attempt is the same command of the zone installer, for three releases in one run: the enrolment
server, the attester with the version's new attestation material, and the gateway. What changes between two
attempts is the measurement record it is given, or what TRAIN answers. Before and after each one the script
reads the revision of the gateway's release and of the attester's two, the pods of both roles, the attester's
pods, its material on the cluster with a digest of the content, the measurement the attester gives, and the
publications that deployments have used.

The attester is part of it because a running one reads its measurement log on every report: new material
alone already changes what the gateway in service presents. The measurement it gives is read as a gateway
reads it, a fresh report from the attester, verified against each version's configuration
(`attestation-provision check`).

- A **refusal** counts only when it gives the reason the case is about and leaves the three revisions, every pod,
  by its UID, the attester's material, the measurement it gives and the publications used as they were.
- A **deployment** counts only when the publisher proved the measurement at both of the run's questions, the
  publication it went ahead on is used now and was not before, the
  revision went up by one, the attester is on the new material and gives the new measurement, and both roles run
  on new, ready pods of the version's image, each of which recorded that it verified its evidence and found its own
  measurement in that entry of TRAIN, under the identity of its certificate.

The run asks TRAIN twice: before its first release, and again at the gateway's own step, after which the
attester's material goes in. Two cases lose TRAIN later than the first question:

- `second-question-lost`: the connection to TRAIN ends as soon as the first answer is in the log. This shows the
  order, since material written before the second answer would be found changed.
- `entry-under-another-identity`, on the upgrade: TRAIN proves the measurement twice, and as soon as the attester
  is on its new material the entry is published again under another identity. The new pods ask and do not
  serve, Helm rolls back, and the installer puts the attester back. Then, in `serving-version-starts-again`, a pod
  of the version in service is deleted: it serves again only if the attester gives its own version's measurement.

A measurement stays in TRAIN after the deployment it was published for, so finding it there does not say that
anyone published it for this one. Nor does an id alone: during an upgrade the entry holds the measurements of both
versions. Each record therefore names one publication by an id, the entry holds that id together with the image digest
and the measurement it was made for, and the installer compares the three with its own record. A deployment that goes
ahead marks the publication as used: a ConfigMap in the namespace `ztd-publications`, which the cluster's operator makes
once and which belongs to no release. These cases hold the installer to that, with the measurement in TRAIN in each
(for a publication already used the installer refuses before it asks TRAIN, so the line holds no answer of TRAIN):

- the publication of this deployment never happened. Where another writer publishes (`publication-omitted`), it sent
  nothing for it. Where the deployment publishes (`write-never-stored`), TRAIN answered its write 200, as stored, and
  stored nothing. In both, the entry read back holds the measurement under the id of an earlier publication.
- the publication is the other version's. Both cases are of the upgrade where another writer publishes, with both
  measurements in the list the whole time. In `publication-of-the-newer-version` the writer has published the new version
  and nobody has deployed it yet: the version in service, with its own image, configuration and measurement, is given
  the new version's id. It is refused, the id is still unused, and the very next attempt deploys the new version on
  it. In `publication-of-the-older-version` the new version is given the id of a publication made for the version in
  service.
- the publication is for this measurement and another image. In `publication-of-the-same-measurement`, between those two,
  the new version has been built again with another label: another image digest, with the same declared configuration and
  root file system digest, and so the same measurement in its record (`record-3.json`). It is given the id of the publication made for the new version
  as it was first built, and is refused, with that measurement in the list.
- `publication-used-before`: the writer publishes the measurement again under the id an earlier deployment
  of the gateway went ahead on. Only the form where another writer publishes has this case: in the other, each run makes
  an id of its own.
- The same at the very end (stage `namespace-deleted`), with more taken away: the gateway is uninstalled and its
  namespace deleted with every object in it, as the uninstall of a zone does, and made again with the gateway's
  certificate alone. The publication the last deployment used is given again.

`marks-namespace-missing` runs once, at the first install, before that namespace exists: the installer says who makes
it and with which command, for the cluster it works on, and does not make it. The script then does, as the operator would.

Going back is a deployment like any other (stage `rollback`, where another writer publishes): after the upgrade the
writer publishes the first version again, with an id of its own, and the gateway goes back to it.

Two versions are deployed, with different image digests and different attested configurations, the first
installed and the second as its upgrade. The measurement is of the configuration and the root file system,
so it is the configuration that makes the two measurements differ. All of it runs twice, once for
each form the lifecycle step has: the deployment publishes its own measurement (`LIFECYCLE_PUBLISH_RECORD`), or the framework's
one writer publishes and the deployment proves it, with no token of its own (`LIFECYCLE_VERIFY_RECORD`).

## Result

All 79 checks passed ([verdict.txt](verdict.txt)). One line per attempt, with the revision, the pods,
the material and the publisher's evidence, is in [publication.jsonl](publication.jsonl).

| Case | What is wrong | Both forms, install and upgrade |
|---|---|---|
| `no-record` | no measurement record is given | refused before TRAIN is asked |
| `record-of-another-image` | this version's measurement, the other version's image | refused before TRAIN is asked: not the image the release runs |
| `record-of-another-configuration` | this version's image, the other version's measurement | refused before TRAIN is asked: not the material the same run delivers |
| `record-of-another-identity` | this version's measurement, under an identity that is not the one of the gateway's certificate | refused before TRAIN is asked: not the identity its peers look up |
| `train-unreachable` | TRAIN does not answer | refused, `transport-failure` |
| `write-refused` (the deployment publishes) | TRAIN answers the write with 403 | refused, `write-rejected` |
| `write-ignored` (the deployment publishes) | TRAIN answers 200 with an empty body, as for a write it does not run, and stores nothing | refused, `write-unconfirmed` |
| `not-published-yet` (another writer publishes) | the writer has not published this version | refused, `not-published` |
| `read-diverges` | the write is stored, and readers are still given the list from before | refused, `not-published` |
| `second-question-lost` | TRAIN proves the measurement once, and is gone at the gateway's step | refused, `token-failed` where the deployment publishes (it asks for its token first) and `transport-failure` where it only reads; neither the gateway nor the attester was written |
| `write-never-stored` (the deployment publishes) | the measurement is in TRAIN since an earlier publication; TRAIN answers this deployment's write 200, as stored, and stores nothing | refused, `not-published-for-this-deployment` |
| `publication-omitted` (another writer publishes) | the measurement is in TRAIN since an earlier publication; the writer made none for this deployment | refused, `not-published-for-this-deployment` |
| `publication-of-the-newer-version` (the upgrade, another writer publishes) | the version in service, on the publication made for the new version, with both measurements in TRAIN | refused, `publication-of-another-version`; the message names the version it was made for, and the new version then deploys on it |
| `publication-of-the-older-version` (the upgrade, another writer publishes) | the new version, on a publication made for the version in service, with both measurements in TRAIN | refused, `publication-of-another-version` |
| `publication-of-the-same-measurement` (the upgrade, another writer publishes) | the new version built again, so another image with the same measurement, on the publication made for the new version | refused, `publication-of-another-version`; the message names both images |
| `marks-namespace-missing` (the first install) | the namespace of the used publications does not exist | refused before TRAIN is asked, and the namespace is not made |
| `publication-used-before` (another writer publishes) | the measurement is in TRAIN, published under the id an earlier deployment used | refused before TRAIN is asked: that publication has already served a deployment; and again once the gateway is uninstalled and its namespace deleted |
| `entry-under-another-identity` (the upgrade) | the measurement leaves the gateway's entry after both proofs | the new pods of both roles refuse to serve; Helm rolls back, the pods in service stay, and the attester's two releases and its material are put back, giving their measurement again |
| `serving-version-starts-again` (the upgrade) | a pod of the version in service is deleted after that | the new pod serves, on its own measurement and entry |
| `confirmed` | nothing | deployed: both roles on new, ready pods; and, where another writer publishes, back to the first version too |

In `write-refused` and `write-ignored` the publisher's `after` is what it meant the list to hold, not what
the list holds: that is read after the refusals, and is what it was before them.

After `read-diverges` the run reads the list both ways: what readers were given, without the
measurement, and what the list holds, with it. The refusal is therefore for the reading and not for a
write that never happened. `confirmed` is the last attempt of each install and upgrade, the same
command with TRAIN's answer the only difference; where another writer publishes, it is given the same record as
`publication-omitted`, and what changed in between is that the writer published it. On the upgrade there, the
attempt right before it is the version in service refused on that same publication. After each deployment the entry
holds the running version's measurement alone.

## Not shown here

- **The real TSPA.** TRAIN is the publisher's stand-in (`scripts/train-publish/fake_tspa.py`), which can
  refuse a write, drop one and answer stale reads on request. The real service's write path is in
  [TRAIN trust-list publishing](../../tspa-publish-api.md).
- **A zone.** Nothing was installed on one. There the framework has one writer, so the form that applies
  is `LIFECYCLE_VERIFY_RECORD`.
- **The running container's measurement.** The published value is the one the gateway's evidence reports;
  no part of this run measures the container as it runs
  ([attestation inputs](https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/blob/main/deployment/attestation/README.md)).
- **The moment between the two.** In a run that goes well, from the attester's new material until Helm has replaced
  the gateway's pods, the gateway in service presents the new measurement. It is in TRAIN by then, beside its own.
  A peer that resolved the entry before that publication goes on with its cached answer for up to 300 s, and refuses
  the new measurement until then, as for any new version ([TRAIN resolution](../../train-resolve.md)).
- **The images the zones run today.** They were built before the gateway asked for itself, and ignore that check
  ([what is not covered](../../train-publish.md#the-gateway-asks-for-itself)).
- **A channel.** One zone, no peer: the connection is the other half.
- **What happens when a run is interrupted, or fails with the new gateway already in service.** The installer then
  asks the zone which version it is on and leaves the attester on that one's material. That is shown against a stub
  cluster only (`scripts/install-zone/attester-order_test.sh`).
- **Two deployments that take the same publication at the same moment.** The API server creates the mark for one of
  them only; shown against a stub cluster (`scripts/lifecycle_test.sh`).
- **The image built again, deployed.** It is tried on the publication of the first build only, and never on one of its
  own.
- **A publication written in another form, or twice.** An entry that holds the id with anything else than one image digest
  and one measurement is refused too, shown against a stub cluster (`scripts/lifecycle_test.sh`) and by the publisher's own
  test (`scripts/train-publish/publish_test.sh`); so is the right value twice, shown by the publisher's own.
- **The same publication on another cluster.** The mark is on the cluster of the deployment, and another one does
  not see it. Nor is it tried here that someone deletes the mark, or the namespace `ztd-publications` with every mark
  in it, which makes a used publication usable again ([one publication, one deployment](../../train-publish.md#one-publication-one-deployment)).
- **The writer the zones have.** Here the publisher is called in its place (`scripts/train-publish/publish.sh`). That
  the writer itself publishes a record again when its id is new is shown by its own test, on another cluster and against
  the patched TSPA (`scripts/train-writer/writer_test.sh`), not by this record.
- **An installation that does not use the lifecycle step.** Not tried here as such: what holds it is the gateway's
  own question, which every pod asks, and which `entry-under-another-identity` shows being refused.

## Files

| File | What |
|---|---|
| `verdict.txt`, `environment.json` | the checks, and the commit, the times, the node image and the tools |
| `publication.jsonl` | one line per attempt: the form, the stage, the case, the exit status, the message, the publisher's evidence, the outcome of each question to TRAIN, the UID of the gateway's namespace, the gateway's revision, the attester's two, the pods, the attester, its material, the measurement it gives and the publications used before and after, the id of the publication the record named and the ids the run asked TRAIN for, and how the new pods started; in `entry-under-another-identity`, also the entry as the new pods found it, and whether the installer said it put the attester back. The run's temporary directory is written `<work>`; the rest is as the run wrote it |
| `record-1.json`, `record-2.json`, `record-3.json` | the measurement records of the two versions, and of the second built again, as first written; each attempt is given a copy with the id of the publication it is tried on |
