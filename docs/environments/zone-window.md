# The zone window — zone A and zone B

One maintenance window on the two OSC zones ([T-Systems OSC](osc.md)): SPIRE, Istio, Argo CD's
TLS 1.3 floor and a read of the new gateway measurements in TRAIN, and only then the gateways (S0 to
S6 of [B → A on the zones](osc.md#b-a-on-the-zones)). This page is a procedure. It records nothing as
done on the clusters, apart from the facts it marks as read from the zones on 9 or 10 December 2026,
what it marks as the team's findings of 9 December 2026, what it marks as stated on 10 December
2026, what it marks as read from zone B or stated on 11 December 2026, and what the passage
[Observed on the zones on 15 and 16 December 2026](#observed-on-the-zones-on-15-and-16-december-2026) gives.

The order of the five steps below is the order of this window (for steps 1 to 4, decision of
10 December 2026 by the project lead). Where `osc.md` or another page of the repository orders a
step differently, or gives no order, the step says so.

The window is planned for 14 December 2026, pending the client's confirmation (decision of
10 December 2026 by the project lead).

That date and everything else on this page, apart from the passage
[Observed on the zones on 15 and 16 December 2026](#observed-on-the-zones-on-15-and-16-december-2026),
belongs to the plan: the steps, their order, their decisions and the dated reads they rest on, kept
as the order to follow for what is left. What was observed on the zones on 15 and 16 December 2026 is
in that passage, and where a sentence cites it.

Some of the questions this page left open were settled as decisions for this window, taken on 9 December 2026,
and four on 10 December 2026: the workload that sends the tamper scenario's probe, the rerun of the
token path's proof on zone A, the order of that rerun before the provisioning of the revocation
scenario on zone A, and that the token path installer's read-only dry-runs may be run on zone A before
the window (`install --dry-run` runs the installer's preflight first, which fetches the Secret
`ztd-mgmt/ztd-openbao-bootstrap`, holding the unseal key, and the Secret `protected-resource-cloud-api`,
holding the cloud API token; see [the token path's rerun](#the-token-paths-proof-on-zone-a-after-the-tamper),
"Command"). Seven more were taken later on 10 December 2026 by the project lead: the restart of zone
A's zone gateway for the pooled channel; who runs the tamper scenario on the zones and when, and the
removal of its caller; the upgrade of zone A's `ztd-openbao` with the administrator's step, which
the project lead takes, instead of a reinstall on a new store; S9's replacement of the slice's
Participant and its rollback; the order of steps 1 to 4
and the order between the zones at step 4 and S0; the server-side dry run on the day for admission;
and the planned date of the window. Zone B's fixed attested-ingress address was asked then too;
of that question, who reserved the address stays open.
More were taken on 11 December 2026 by the project lead: the order after S6 (the probe
caller's checks, the reads for the Trust Zone row, the tamper scenario, and the token path's rerun
after the tamper); that "after the tamper" means after the scenario's restore, with the zone already
restored; that the probe's caller is removed when the owner of the tamper scenario announces the end
of the scenario, before the token path's rerun; who removes the probe's caller, the owner of the mesh;
that the reads for the Trust Zone row also cover the mutual resolution of the complete-zone checks of
15 December 2026; that the dependency checks of 15 December 2026 run after the token path's proof, on
both zones, and only read; where the token path's rerun goes after a restore of the tamper scenario
that failed; the place of the new TSPA
image and of the release trust anchor's `serve.sh`, right before step 4; and who runs those two, step
4 and the reads for the Trust Zone row, the owner of the TRAIN publication. One more was taken on
12 December 2026 by the project lead: after a restore of the tamper scenario that failed, the removal
of the probe's caller in two halves, the workload at once and the zone gateway's upgrade once the zone
is restored. Stated on 11 December 2026
by the project lead: the commit the window runs from ([Before the window](#before-the-window)). And,
as the owner of the token path stated it on 11 December 2026 from the project lead's decision of
10 December 2026, the token path's rerun runs once, in this window, and not again after S9.
A sentence that rests on one of them says so ("decision of 9 December 2026", "decision of 10 December
2026", for the later seven, "decision of 10 December 2026 by the project lead", "decision of
11 December 2026 by the project lead", "decision of 12 December 2026 by the project lead", and, for the single run of the token path, "decision of
10 December 2026 by the project lead, as the owner of the token path stated it on 11 December 2026");
it is the project's
decision for this window, not a statement of the repository, unless the sentence also cites the
repository. Facts read from the zones on that day are marked "read from the zones on 9 December 2026",
or, when read from one zone, "read from zone B on 9 December 2026" (with the UTC time, where one is
given). Facts the project read from both zones on 10 December 2026, at about 15:25 UTC, read-only
(`kubectl get` and `helm list`, no Secret read by name: Helm reads its own release records), are marked "read on the zones on 10 December 2026";
this page did not make that read, and the live reads it gives stay the rule on the day. What the
project stated on 10 December 2026, a statement and not a read or a decision, is marked "stated on
10 December 2026": that no phase of `scripts/install-zone/provision-revocation.sh` was run with
`--apply` on zone A and what a read of zone A found that day (no time or method given), that nothing
else uses zone A's OpenBao and no token was issued from it by hand, and that the tamper journey of
11 December 2026 runs on kind. What the owner of the TRAIN publication read from zone B on 11 December
2026, read-only, for the steps before step 4, is marked "read from zone B on 11 December 2026", and
what that owner or the owner of the tamper scenario stated that day "stated on 11 December 2026"; this
page did not make those reads either. The earlier statements and agreements that owner's text dates
("stated on 7 December 2026", "agreed on 9 December 2026") are given as that owner relayed them. Where the repository can show part of one, the sentence says so. What the
team reported on 9 December 2026 is marked "the team's findings of 9 December 2026": what
it read from the zones (at the UTC time given, where one is given), and also a local render, a
command and its run on zone B, the command of a check and a forecast; neither a statement of the
repository nor something this page ran.
The SPIRE step follows a kind proof prepared for this window and not in this page's tree at `cd082cda`;
what rests on it is marked "the kind proof", is shown on kind only, and cites its files, which are not
in this page's tree until it lands.
Every point that is still open is collected in [Not stated in the repository](#not-stated-in-the-repository).

Each step has four parts: **Precondition**, **Command**, **Check** and **Rollback**. A part that neither
the repository, a decision, the team's findings nor the kind proof gives reads "not stated in the
repository".

## Observed on the zones on 15 and 16 December 2026

Not a step of the plan, and it marks none as passed. On 15 December 2026 the release
`ztd-atls-gateway` was installed on both zones, each from the zone's committed file with an
install-time values file over it, and on 15 and 16 December 2026 the A → B channel was established
from zone A's attested egress to each of zone B's three attested ingress pods. The A → B cutover (S6)
had not been made on those two days. The facts per zone, what was not shown, and why the committed
`atlsGateway.install: false` does not describe what was installed are in
[osc.md](osc.md#observed-on-the-zones-on-15-and-16-december-2026); the runs and their limits are in the record
[attested-channel-zones-a-to-b-2026-12-16](../evidences/attested-channel-zones-a-to-b-2026-12-16/README.md).

Where it meets this page's plan:

- zone A: the upgrade that pins its ingress address right after S3 was not made. On 15 and
  16 December 2026 zone A's ingress Service had no address assigned;
- zone B: a second pass of the install, of 15 December 2026, pinned the address of its attested
  ingress. Of this page's **OPEN** item on that address, who reserved it remains: it is not among
  the observed facts;
- the committed zone files keep `atlsGateway.install: false`, their default and the chart's: the
  installs set it to `true` through the install-time values file.

## Before the window

You need:

- the client's confirmation of the date: the window is planned for 14 December 2026, pending it
  (decision of 10 December 2026 by the project lead);
- the merged commit the window runs from, checked out. Every pin on this page is read from it. Stated
  on 11 December 2026 by the project lead: the window runs from `v0.1.0-rc.5`, cut that day from the
  integration candidate at `0aac0975`. The digests for the zone files and for the rehearsals come from
  that release. What enters the candidate after the tag is not part of the window, except a fix that
  blocks it. The page was checked against `cd082cda`, and its steps before step 4 against `0aac0975`. The decision of 9 December 2026 asked for a commit that sets
  `estserver.install`, `cmcd.install` and `atlsGateway.install` to `true` in both zone files. At
  `cd082cda` both zone files set the first two: `estserver.install` and `cmcd.install` are `true`, with
  the names of the objects the installer's step `attestation-material` writes in `ztd-mgmt`
  (`metadataConfigMap: attestation-metadata`, `tlsSecret: estserver-tls`, `materialSecret:
  cmcd-material`; the comment on `estserver` in each file). `atlsGateway.install` stays `false` in
  both: "the gateway is installed in the zone window" from a copy of the file kept outside the
  repository (the comment on `atlsGateway` in each file). `false` is the committed default, in both
  zone files and in the chart's `deployment/helm/ztd/values.yaml`: the installs of 15 December 2026
  set it to `true` through an install-time values file, so the committed value does not describe what
  was installed on the zones ([observed](#observed-on-the-zones-on-15-and-16-december-2026)). The runbook uses an install-time values
  file over the committed file to install it, the copy being the fallback if that run fails (see the
  install values below). From a committed file alone the installer
  refuses `ztd-atls-gateway` as an unknown release (`install.sh`, `unknown release`);
- the tools of [Before you start](osc.md#before-you-start): Helm v4.3.0, kubectl, `jq`, `curl`,
  `openssl`, `python3` with PyYAML, istioctl 1.31.5 and the `cilium` CLI. `install.sh` also needs
  `sha256sum` or `shasum`, and Go to deliver attestation material (its header).
  `scripts/train-resolve/zone-read.sh` needs kubectl, go, jq, curl and openssl (its header);
- the kube contexts `zerotrust-a` and `zerotrust-b`. Decision of 9 December 2026: every run of
  `scripts/install-zone/install.sh` has `KUBE_CONTEXT` and `ZONE_VALUES` exported. Without them the
  installer targets the kind zone: `ZONE_VALUES` defaults to `deployment/helm/ztd/ci/values.yaml` ("the
  kind zone") and `KUBE_CONTEXT` to `kind-ztd` (the header of `install.sh` and its lines 223 and 224;
  the table in `scripts/install-zone/README.md`, "Usage"). The export does not reach
  `scripts/argocd/install.sh` or the bare `kubectl` lines of this page: they act on kubectl's current
  context. The gateway's installs (S2, S3, the upgrade that pins zone A's ingress address right after
  S3, and S10) cannot run from the committed zone file alone, which keeps `atlsGateway.install: false`:
  the runbook uses `ZONE_VALUES` for the committed file and `ZONE_VALUES_EXTRA` for an install-time
  values file (see the install values below); the window's copy of the zone file in
  `ZONE_VALUES` is the fallback if that run fails;
- each zone's signed attestation material, signed before S0 from a commit that carries the gateway's
  pinned digest and its measurements ([osc.md](osc.md#b-a-on-the-zones), the paragraph on the
  atls-gateway image; [Attestation provisioning](../attestation-provisioning.md#delivery-to-a-zone)),
  verified and delivered at S0 with `ATTESTATION_MATERIAL` and `ATTESTATION_CA` (decision of 9 December
  2026; both are variables of `install.sh`, whose `ATTESTATION_CA` defaults to
  `docs/contracts/keys/interim-metadata-ca.crt`). The same `ATTESTATION_CA` is given again at the
  gateway's installs, S2 and S3: unless the zone file gives `atlsGateway.values.attestation.metadataCaCert`,
  the installer gives the gateway that certificate too ("give the same value on every later install of
  the gateway", the header of `install.sh`);
- the signed proxy runtime for `ztd-m3-b`. At `cd082cda` `zone-b.yaml` pins it in
  `mesh.namespaceProxyImages.ztd-m3-b`: `proxy-runtime@sha256:7686c8cb78cf18fb0ddaacd5525aaa8bfda60db78dc42b34c59cdec31d2a2910`,
  "the candidate build of commit 01036c16 (its revision label), built and signed with the interim key
  by the Release workflow's run on that commit (tag candidate-01036c162fe7), a single linux/amd64 image
  on Istio proxyv2 1.31.5 with the glibc and D-Bus security updates of deployment/docker/proxy-runtime",
  which "replaces the 1.31.4 runtime of 4 December" (`proxy-runtime@sha256:9ea7d6ae…`). The decision of
  9 December 2026 named the Release run of `5ddffe84`; `01036c16` contains that commit. The pin is a
  statement of the file, not of the zone: "The pin does not make the injector write it: the injector's
  manual change and the namespace's restart are steps on the zone" (the comment on
  `mesh.namespaceProxyImages` in `zone-b.yaml`; step 2 below);
- the install values of S1 to S3: the gateways' TLS Secret, the CAs, the addresses and the source ranges
  (decision of 9 December 2026), with the certificates of the new channel CAs (see
  [The channel CAs swap](#the-channel-cas-swap)). The runbook uses the install-time values file
  `ZONE_VALUES_EXTRA` (`scripts/install-zone/README.md`, "Install-time values") to give them to the
  installer at every gateway install of the window (S2 on zone B, S3 on zone A, the
  upgrade that pins zone A's address right after S3, S10); the window-only copy of the zone file
  ([osc.md](osc.md#the-attested-channel-between-the-zones), "How the values given at install reach
  the installer") is the fallback if that run fails. The comment on `atlsGateway` in both zone files
  still calls the choice "not decided yet". Both are described at
  [step 5](#5-the-gateways-s0-to-s6);
- for step 1, the kubeconfig of each zone for `docs/evidences/bdd-mesh-zones-2026-11-24/readback.sh`,
  which reads `KUBECONFIG`, not `KUBE_CONTEXT`, and needs bash 4 or later and OpenSSL 3 (its header);
  and the kind proof of the SPIRE upgrade, prepared for this window and not in the tree at `cd082cda`
  ([Evidence: the kind proof, pending merge](#evidence-the-kind-proof-pending-merge));
- the read-only look at both zones and the server-side dry run that `osc.md` asks for before the
  gateways ([B → A on the zones](osc.md#b-a-on-the-zones), "Every step runs with the operator's
  go-ahead");
- for the rerun of the token path's proof on zone A
  ([its section](#the-token-paths-proof-on-zone-a-after-the-tamper)): the word of the owner of the Secret `protected-resource-cloud-api` that its token is current on the
  day (the expected `kube-system` UID is the 7 December record's `cluster_uid`);
- for the upgrade of zone A's `ztd-openbao` and the administrator's step, at the start of the window
  (decision of 10 December 2026 by the project lead, who takes the step;
  [step 2](#zone-a)): the bodies of the ConfigMap `ztd-openbao-bootstrap-kubernetes-auth` and the
  hash, from the offline render of the window's commit (`install.sh render ztd-openbao` with zone A's
  file), and a token that may write what [Kubernetes auth](../secrets.md#kubernetes-auth), "A store
  configured earlier", lists.

## The order

| # | Step | Zones | Order between the zones |
|---|---|---|---|
| — | The upgrade of zone A's `ztd-openbao` and the administrator's step ([step 2](#zone-a)) | A | at the start of the window, before the token path's rerun (decision of 10 December 2026 by the project lead, who takes the administrator's step); the sequence is the tree's: the upgrade fails and is rolled back, the administrator applies the bodies and records the hash of the offline render, the upgrade is run again. Its place here, before step 1, is this page's reading of "at the start of the window", which the decision does not tie to step 1 (see [Not stated in the repository](#not-stated-in-the-repository)) |
| 1 | [SPIRE, CRDs first](#1-spire-crds-first): the procedure of the kind proof, pending merge | A and B | zone A first (decision of 9 December 2026) |
| 2 | [Istio 1.31.5](#2-istio-1315) | A and B | zone A first (decision of 9 December 2026) |
| 3 | [Argo CD again, for the TLS 1.3 floor](#3-argo-cd-again-for-the-tls-13-floor) | A and B | zone A first (decision of 9 December 2026) |
| — | [The new TSPA image](#the-new-tspa-image-right-before-step-4) | B | right before step 4, run by the owner of the TRAIN publication (decision of 11 December 2026 by the project lead); `tspa.facis.cloud` does not answer while the new pod starts (one replica, `Recreate`, read from zone B on 11 December 2026) |
| — | [The release trust anchor served, before step 4](#the-release-trust-anchor-served-before-step-4): `scripts/trust-anchor/serve.sh`, then `check.sh` | B | right after the new TSPA image and before step 4, run by the owner of the TRAIN publication (decision of 11 December 2026 by the project lead); TRAIN's public entry does not answer while its new pod starts (the header of `serve.sh`) |
| 4 | [TRAIN: verify the new gateway measurements](#4-train-verify-the-new-gateway-measurements) | read on A and B | zone B first (decision of 10 December 2026 by the project lead), right after the two rows above; run on both zones by the owner of the TRAIN publication (decision of 11 December 2026 by the project lead) |
| 5 | [The gateways, S0 to S6](#5-the-gateways-s0-to-s6) | as `osc.md` orders them | zone B first where `osc.md` says so, and at S0 (decision of 10 December 2026 by the project lead) |
| — | [The tamper probe's caller, from S6](#the-tamper-probes-caller-from-s6): `probe-caller.yaml` and its `callers` entry at zone A's zone gateway | A | from S6 on, through the zone gateway, the tamper scenario only after S6 passes (decision of 10 December 2026); the scenario run by the owner of the tamper scenario right after S6 passes, in this window, and `ztd-caller` and its entry removed at the end of the scenario (decision of 10 December 2026 by the project lead); after the caller's checks 1 to 3 come the reads for the Trust Zone row, then the scenario up to its restore, then the caller's removal, and then the token path's proof (decisions of 10 and 11 December 2026 by the project lead); `ztd-caller` and its entry removed by the owner of the mesh, who installs them at S6, when the owner of the tamper scenario announces the end of the scenario, before the token path's proof (decision of 11 December 2026 by the project lead); after a restore of the scenario that failed, the two halves of the removal apart: the workload removed at once, and the zone gateway's upgrade with the kept list right after the restore by hand, before the token path's proof, or, if the zone is not restored within the window, on the morning of 15 December 2026, before the token path's proof (decision of 12 December 2026 by the project lead); with a restore that succeeded, the reverse order of the commands, unchanged; this page's choice: the manifest before S6's upgrade of the zone gateway, the entry given in that upgrade |
| — | [The reads for the Trust Zone row, after the caller's checks](#the-reads-for-the-trust-zone-row-after-the-callers-checks): `scripts/train-resolve/trust-zone-read.sh` and `scripts/verify-atls-gateway/zone-record.sh` | read on A and B | after the probe's caller's checks 1 to 3 and before the scenario's first restart, never between the tamper and its restore, run by the owner of the TRAIN publication; the A → B channel of S6 is enough (decision of 11 December 2026 by the project lead) |
| — | [The token path's proof on zone A, after the tamper](#the-token-paths-proof-on-zone-a-after-the-tamper): `install.sh prove` on the slice installed on 7 December 2026 | A | after the tamper and before S9 (decision of 11 December 2026 by the project lead), "after the tamper" meaning after the scenario's restore, with the zone already restored, and after the removal of `ztd-caller` and its entry (decision of 11 December 2026 by the project lead); after a restore of the scenario that failed, right after the restore by hand, or, if the zone is not restored within the window, on the morning of 15 December 2026, before the dependency checks (decision of 11 December 2026 by the project lead), in both cases after the zone gateway's upgrade with the kept list (decision of 12 December 2026 by the project lead), so after the probe's caller (decision of 10 December 2026) and the reads for the Trust Zone row; once, in this window, not repeated after S9 (decision of 10 December 2026 by the project lead, as the owner of the token path stated it on 11 December 2026); before the provisioning of the revocation scenario on zone A (decision of 10 December 2026); this page's rule: not while zone A's OpenBao is sealed, nor during the administrator's step on `ztd-openbao`. It installs nothing and restarts no OpenBao. After the upgrade of `ztd-openbao` and the administrator's step (decision of 10 December 2026 by the project lead). [A reinstall of the slice on a new store](#variant-the-slice-reinstalled-on-a-new-store) was not taken |
| — | [The channel CAs swap](#the-channel-cas-swap) | A and B | no swap at S5: the attested gateways take the new CAs at their first install, S2 (zone B) and S3 (zone A) (decision of 9 December 2026) |
| — | [The TSPA's `well-known.validity`](#the-tspas-well-knownvalidity) | B | the setting is in the release's values as well as the ConfigMap since the upgrade of 9 December 2026 (read from zone B on 9 December 2026), set before the new TSPA image (decision of 9 December 2026) in one upgrade with `request.get.mapping` (the team's findings of 9 December 2026); the window only starts the new TSPA image, with 0004, after the section's check (the row of the new TSPA image, above) |

Zone A goes first for steps 1 to 3 because zone B carries the partners' `ztd-m3-b`, TRAIN and the
TRAIN writer (decision of 9 December 2026). Steps 1 to 4 run in the order SPIRE, Istio 1.31.5, Argo
CD, TRAIN, the numbering of this page; at step 4 and at S0 zone B goes first, as at S1 and S2
(decision of 10 December 2026 by the project lead). The two decisions stand together: zone A first
for steps 1 to 3, zone B first for step 4 and S0. `osc.md` numbers its own steps 1 to 7 for a first install;
this window is not that sequence. It gives no order for steps 1 to 4 of this page relative to each
other.

## 1. SPIRE, CRDs first

Chart `spire` 0.30.4 (SPIRE v1.15.5, controller-manager 0.8.0), with chart `spire-crds` 0.6.1 first.
The pins: `scripts/install-zone/install.sh` (`SPIRE_CRDS_VERSION`, `SPIRE_VERSION`),
`deployment/helm/values/spire.yaml`, `deployment/helm/values/spire-crds.yaml`,
`deployment/helm/values/README.md` and [OSS dependencies](../dependencies.md#identity-and-service-mesh).
Zone A first, then zone B (decision of 9 December 2026).

**From which versions.** Read from the zones on 9 December 2026: on both zones chart `spire` 0.30.2,
server 1.15.3, controller-manager 0.7.0, the KeyManager `disk` on the PVC `spire-data`, a self-signed
CA, `ca_ttl` 24h. The pins of the tree at `cd082cda` no longer name those versions. Its history and
its zone records of 22 November 2026 do. The commit "Make the control planes of a zone refuse TLS below
1.3" (`9931aedf`) moved the pins from chart `spire` 0.30.2 (SPIRE v1.15.3) and controller-manager 0.7.0.
The zone records of 22 November 2026 name chart `spire` 0.30.2 or the server 1.15.3
(`docs/evidences/tenants-zone-a-2026-11-22/before/releases.json`,
`docs/evidences/guard-zone-a-2026-11-22/install.log`,
`docs/evidences/dcr-mtls-zone-b-2026-11-22/environment.json`). The reason for the move is in that
commit and in `spire.yaml`. The chart does not render SPIRE's plain TLS setting
(`tls_config.min_tls_version`). The option it does render, `requirePQKEM`, needs a post-quantum hybrid
key exchange, which exists only in TLS 1.3. Before v1.15.4 the server ignores that option on its listener.

**The procedure: the kind proof, pending merge.** The procedure below is the one of a kind proof
prepared for this window, not in the tree at `cd082cda`: the script `scripts/verify-spire-upgrade/`
(`verify.sh`, a README and the fixture `fixtures/spire-0.30.2.yaml`) and its record
`docs/evidences/spire-upgrade-kind-2026-12-09/`. Until it lands these paths do not exist in this
page's tree, and every citation of them on this page is to the proof's files, marked "the kind proof".
The proof ran on 9 December 2026 on a commit that does not contain `01036c16`; its
`scripts/lifecycle.sh`, the SPIRE values and `readback.sh` are the same as at `cd082cda`, and its
`install.sh` differs from the one at `cd082cda` only by the install-time values file
(`ZONE_VALUES_EXTRA`), which this step does not set. On kind it upgraded
chart `spire` 0.30.2 to 0.30.4 and rolled it back, with 45 checks and none failed: the same X.509
roots, no more and no fewer, the same JWT keys, the same roots in the ConfigMap `spire-bundle`, the same
active X.509 authority and server volume, and the same registration entries after the upgrade and
after the rollback; the server's listener refused TLS 1.2 after the upgrade and accepted it again after
the rollback. Its README states how the CA is kept: the server's PersistentVolumeClaim "holds the CA's
keys (the chart's disk key manager) and the datastore". That is shown on kind, not on a zone.

**What the check compares.** A decision of 9 December 2026: the trust domain and the continuity of
the roots, not serial numbers: with `ca_ttl` 24h the serial in the read-back records of 4 December 2026
is not a usable baseline. The kind proof's rule is stricter: on a zone the roots and the active
authority "equal those recorded before the upgrade"; "The comparison on a zone is the same: the same
roots before and after" (its README, "What it does not show"). By this page's reading, with a 24 h CA
TTL the server prepares and activates a new authority on its own schedule, so a
rotation between the two reads can change the active authority or add a root, with nothing wrong (a
zone's bundle "may also hold a prepared or an old authority", the kind proof's README, "What it does
not show"). So read 1 is taken immediately before the upgrade and read 3 immediately after it.

!!! warning "Never the mesh-identity proof on a zone in service"
    Do not run `scripts/verify-mesh-identity/verify.sh` on a zone in service as a check of this step.
    It uninstalls the zone first, which regenerates the SPIRE root CA and every SVID
    ([osc.md](osc.md#proving-steps-2-to-4-the-mesh-identity-proof)). The kind proof's README
    prescribes read-only checks on a zone instead. `scripts/install-zone/README.md` ("Pins") says an upgrade reruns the
    mesh-identity proof; on a zone in service this page does not.

**Precondition.** The commit checked out; `KUBE_CONTEXT` and `ZONE_VALUES` of the zone exported
(decision of 9 December 2026); the zone's kubeconfig for `readback.sh` (command step 4 below). Zone A:

```bash
export ZONE_VALUES=deployment/helm/ztd/zones/zone-a.yaml KUBE_CONTEXT=zerotrust-a
```

Then zone B: `zone-b.yaml` and `zerotrust-b`.

**Command.** Five steps per zone, the kind proof's (its README, "What it does not show", and
`verify.sh`), zone A first. This page calls them command steps 1 to 5, apart from the window's steps.

**Command step 1. Read 1, immediately before the upgrade.** The roots of the trust bundle as SHA-256
fingerprints, and the active X.509 authority. The proof reads them with
`spire-server bundle show -format pem` and `spire-server localauthority x509 show -output json`
(`verify.sh`, lines 184 and 193), splits the PEM into its certificates and takes the fingerprint of
each (`roots`, lines 176 to 180), and keeps the authority's `.active.authority_id` (line 194), each
read in a directory of its own (`snapshot`, lines 182 to 202). The lines below define the functions,
make a new directory for the zone's reads, print it and take read 1 into it:

```bash
ss() { [ -n "$KUBE_CONTEXT" ] || { echo "KUBE_CONTEXT is not set: export it as in the Precondition" >&2; return 1; }
  kubectl --context "$KUBE_CONTEXT" -n spire-system exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server "$@"; }
roots() { local d f rc=0; d=$(mktemp -d) || return 1
  awk -v d="$d" '/BEGIN CERTIFICATE/{n++} n{print > (d "/" n ".pem")}' "$1" || rc=1
  for f in "$d"/*.pem; do [ -s "$f" ] || continue; openssl x509 -noout -fingerprint -sha256 -in "$f" >>"$d/fingerprints" || rc=1; done
  [ "$(grep -c = "$d/fingerprints")" = "$(grep -c 'BEGIN CERTIFICATE' "$1")" ] || { echo "not every certificate of $1 was read" >&2; rc=1; }
  [ "$rc" -eq 0 ] && sed 's/.*=//' "$d/fingerprints" | sort; rm -rf "$d"; return "$rc"; }
filled() { grep -q '[^[:space:]]' "$1" 2>/dev/null; }
snapshot() { local d=$READS/$1 rc=0; [ -d "$READS" ] || { echo "READS is not a directory" >&2; return 1; }
  rm -f "$d/recorded" || return 1
  [ -n "$KUBE_CONTEXT" ] || { echo "KUBE_CONTEXT is not set: export it as in the Precondition" >&2; return 1; }
  mkdir -p "$d" && printf '%s\n' "$KUBE_CONTEXT" >"$d/context" || return 1
  ss bundle show -format pem >"$d/bundle.pem" 2>"$d/bundle.err" || rc=1
  roots "$d/bundle.pem" >"$d/roots.txt" 2>"$d/roots.err" || rc=1
  ss localauthority x509 show -output json >"$d/authority.json" 2>"$d/authority.err" || rc=1
  jq -r '.active.authority_id // .active.authorityId // empty' "$d/authority.json" >"$d/authority.txt" 2>"$d/jq.err" || rc=1
  if [ "$rc" -eq 0 ] && filled "$d/roots.txt" && filled "$d/authority.txt" && ! grep -qx null "$d/authority.txt"; then
    touch "$d/recorded"; echo "read $1 recorded in $d"
  else echo "read $1 failed or came back blank, see $d" >&2; return 1; fi; }
same() { local n f; for n in "$1" "$2"; do [ -e "$READS/$n/recorded" ] || { echo "read $n is not recorded" >&2; return 1; }
    for f in context roots.txt authority.txt; do filled "$READS/$n/$f" || { echo "$READS/$n/$f is blank" >&2; return 1; }; done; done
  cmp -s "$READS/$1/context" "$READS/$2/context" || { echo "reads $1 and $2 come from different contexts" >&2; return 1; }
  diff "$READS/$1/roots.txt" "$READS/$2/roots.txt" && diff "$READS/$1/authority.txt" "$READS/$2/authority.txt"; }
READS=$(mktemp -d "${TMPDIR:-/tmp}/spire-reads-$KUBE_CONTEXT.XXXXXX") && echo "the reads of this zone: $READS"
snapshot 1
```

`snapshot 1` fails, with a message, when `KUBE_CONTEXT` is not set (then `kubectl` is not called),
when either `spire-server` command or `jq` failed, when a certificate of the bundle cannot be read or
the fingerprints differ in number from its certificates, or when either read came back blank (empty, only
spaces or `null`); the proof checks the outputs before it goes on (lines 405 and 406, "the trust bundle
and the X.509 CA are recorded"). The errors of the commands are kept in the read's directory
(`bundle.err`, `roots.err`, `authority.err`, `jq.err`), which the message names. Every file of a read
is written again on every call, and the file `recorded` is removed first and written only when the
read passed, so a failed read never leaves an earlier one in its place. Each read also keeps the
context it was taken from, in the file `context`. `READS` is a new directory per zone and per run,
under `TMPDIR` or `/tmp`; nothing is written into the checkout. Keep the printed path: read 3 goes
into the same directory. In a new shell, export `KUBE_CONTEXT` and `ZONE_VALUES` of the zone again as
in the Precondition, paste the function lines again and set `READS` to that path, without the
`mktemp` line. Zone B starts again with all the lines, which make a new directory.

Where these lines differ from the proof's: `ss` is its function (line 152), with `KUBE_CONTEXT` for
the proof's own context, and refuses an unset `KUBE_CONTEXT`. `roots` is its function (lines 176 to
180), except that it takes its temporary directory from `mktemp -d` and removes it (the proof's is
under the run's own directory, line 177), and that it fails when `openssl` cannot read a certificate
or when the fingerprints differ in number from the `BEGIN CERTIFICATE` lines. `snapshot` keeps the proof's
lines 184, 185, 193 and 194 for these two reads, with the proof's file names in a directory per read
(the proof's is `$work/<name>`, line 183), and adds the exit codes of the commands, the files
`recorded`, `context`, `roots.err` and `jq.err`, and a test that a read holds more than blank space;
like the proof's lines, it has no `&&` between the bundle read and `roots`. On a blank authority id
these lines are stricter than the proof's: its line 194 writes a line break alone for an id `""`, and
the test of its lines 301 and 405 is `-s`, a file that is not empty. `same` compares two reads as the
proof's `compare` does for the roots and the authority (lines 295 and 301, in `compare`, lines 293 to
307), with `diff` instead of `cmp -s`, so a difference is printed, and refuses when a read has no
`recorded`, when its `context`, `roots.txt` or `authority.txt` is blank, or when the two reads come
from different contexts. The proof also records the JWT keys, the roots of the ConfigMap
`spire-bundle`, the server's volume, the agents and the entries; on a zone its README names the roots
and the active authority.

**Command step 2. The upgrade**, two installer runs, as the proof runs them (`verify.sh`, lines 428
and 433):

```bash
scripts/install-zone/install.sh install spire-crds
scripts/install-zone/install.sh install spire
```

On kind, every SPIRE pod was ready on the pinned images 95 s after the upgrade started and the
agent had re-attested at 96 s; a lane through two proxies, sampled at most 5 s apart, answered 200
in each of 34 samples, with a caller's SVID valid and chaining to the roots of before, while the
server was not ready in 5 samples and the agent in 17 (the kind proof's record). How long the
restart takes on a zone is not stated. `spire-crds` stays at 0.6.1 (`SPIRE_CRDS_VERSION` in
`install.sh`; the header of `spire-crds.yaml`: "spire-crds 0.6.1 (with spire 0.30.4, SPIRE
v1.15.5)"); on kind the CRDs kept their generation.

**Command step 3. Read 3, immediately after the upgrade**, with the functions of command step 1 and
the same `READS`. Read 3 must be equal to read 1 (the kind proof's rule, `verify.sh`, lines 293 to
307):

```bash
snapshot 3 && same 1 3
```

Then the agents: ready on every node (the `spire-agent` line of `readback.sh`, command step 4 of
this step), and `ss agent list`.

**Command step 4. A read-only check of the mesh**, with the zone's kubeconfig:
`KUBECONFIG=<zone A's kubeconfig> docs/evidences/bdd-mesh-zones-2026-11-24/readback.sh a`
(`b` for zone B). The script (its header and lines 6 to 33) needs `KUBECONFIG` and acts on that
kubeconfig's current context, which it prints on its first line; its argument is only the zone's label in its output; it needs bash 4
or later, OpenSSL 3, `jq` and `kubectl exec` into the proxies (`pilot-agent request GET`). It prints
the desired and ready counts of the DaemonSets `istio-cni-node` and `spire-agent`, then one row per
running pod with an `istio-proxy` container in the namespaces labelled `ztd.facis.io/plane`: its
SPIFFE ID, the one expected (`spiffe://<trust domain>/ns/<namespace>/sa/<service account>`) and
whether its certificate verifies against the bundle it reads from the ConfigMap `spire-bundle`. Its
last line counts the meshed pods read and those with their own SPIFFE ID and verified. It gives no
verdict of its own; by this page's reading the check passes when the two counts are equal and the
`spire-agent` counts are equal.

**Command step 5. Rollback**: see **Rollback** below.

**Check.** With release names the installer judges each named release only by its own resources:
"With release names it installs only those, in plan order, and judges each by its own release"
(`scripts/install-zone/README.md`, "Usage"), and "the rest of the zone is not judged here" (`install.sh`,
the end of `install`). It stops with a non-zero exit at the first release that does not reach a ready
state. The README gives the zone-wide judgement, every pod of the plane and control-plane namespaces
Ready, only for an `install` without release names, which both committed zone files refuse (see
[step 2](#zone-a)). For this step it is not stated in the repository.
The identity-band Jobs that check the server, the trust bundle and the entries belong to `zone-policy`
([the identity-band checks](../workload-identity.md#the-identity-band-checks)), so they run in step 2,
not here. The check of this step is reads 1 and 3 equal, the agents, and `readback.sh` (command steps
3 and 4).

If read 3 differs from read 1, stop. This page's reading, not the kind proof's, then judges whether
only a rotation of the CA happened between the reads. `openssl x509` reads only the first certificate
of a file, so each certificate of a read is taken on its own, as `roots` splits them, from
`$READS/1/bundle.pem` and `$READS/3/bundle.pem`: every root of read 1 whose end date
(`openssl x509 -noout -enddate`) has not passed is still in read 3, and the subject of every root added
(`openssl x509 -noout -subject`) names the zone's trust domain, `zone.trustDomain` of the zone file
(`zone-a.trust.facis.cloud`, `zone-b.trust.facis.cloud`), which the installer sets as the CA's common
name (`global.spire.caSubject.commonName=zone.trustDomain`, `install.sh plan`). The rule does not use
the authorities: the proof's files read only the active authority of
`spire-server localauthority x509 show` (`.active.authority_id`), and what else that command lists is
not stated in the repository or the proof (see [Not stated in the repository](#not-stated-in-the-repository)).

**Rollback.** A release that does not become Ready is rolled back by the installer's lifecycle step
([the zone layout](osc.md#2-the-zone-layout)). After a successful upgrade, the kind proof's rollback:
the two releases in reverse order, `install spire`, then `install spire-crds`, with "the zones'
installer" (`verify.sh`: the commands at lines 465 and 468 run `$FROM_INSTALL`, which the checks at
lines 466 and 469 call "the zones' installer", as do the comment at line 350 and the check at line
357). That installer is not a checkout of an earlier commit: it
is a copy of the proof's own commit (`git archive HEAD`) in which `SPIRE_VERSION` and `SPIRE_SHA256` of
`install.sh` are set back to 0.30.2 and its archive's digest, and `deployment/helm/values/spire.yaml` is
replaced by the fixture (lines 353 to 356). The fixture is `spire.yaml` as it was before `9931aedf`, the
commit that moved the pins from 0.30.2 to 0.30.4, and the two lines are the ones `9931aedf` replaced;
`spire-crds` is 0.6.1 on both sides. On kind the root, the JWT key and the active authority stayed, and
the server accepted TLS 1.2 again: the rollback goes back below the TLS 1.3 floor that `9931aedf` set
for the SPIRE server. An installer checked out at the commit before `9931aedf` was not run by the
proof; `install.sh` has changed since `9931aedf` in other lines too
(`git diff 9931aedf cd082cda -- scripts/install-zone/install.sh`).
In the window's tree the fixture's content is `git show 9931aedf^:deployment/helm/values/spire.yaml`, and
the two lines are `SPIRE_VERSION` and `SPIRE_SHA256` of `git show 9931aedf^:scripts/install-zone/install.sh`.
A command that builds that installer for a zone is not stated in the repository or the proof: the
proof builds its copy inside its own run (lines 353 to 356), with the umbrella's dependencies built in
the copy from its `Chart.lock` (lines 359 to 364).

### Evidence: the kind proof, pending merge

The kind proof of this upgrade (chart `spire` 0.30.2 with SPIRE 1.15.3 and controller-manager 0.7.0 to
0.30.4 with 1.15.5 and 0.8.0, and back): `scripts/verify-spire-upgrade/` and its record
`docs/evidences/spire-upgrade-kind-2026-12-09/` (`README.md`, `evidence.md`, `environment.json`,
`samples.tsv`), run on 9 December 2026 from 11:48 to 11:58 UTC. Not in the tree at `cd082cda`; linked here
once it lands. Its own limits (the record's README, "Limits"):

- **One worker.** The cluster runs one agent, so "the run does not isolate an agent of v1.15.3 talking
  to a server that requires a post-quantum key exchange".
- **A young CA.** The kind CA is minutes old and has no prepared or old authority; a zone's bundle may
  hold one from its own rotations, which the 24 h CA TTL drives.
- **The server log.** "An empty excerpt does not show that no handshake failed: the probes' own
  refused handshakes do not appear in it either."
- **Expiry and handshakes.** With a 4 h SVID TTL nothing can expire within the run, so the validity
  part of the gap check cannot fail. A lane call may ride a connection opened before the upgrade, and
  the callee's SVID is not sampled: the run does not show "a new mutual TLS handshake made with
  renewed SVIDs on both sides".
- **Not a zone.** "kind proves neither the provider's storage nor its network."

## 2. Istio 1.31.5

Charts `base`, `istiod` and `cni` 1.31.5 and the injected `proxyv2` at
`sha256:3a859d99…` (`deployment/helm/values/istiod.yaml`, `global.proxy.image` and
`global.proxy_init.image`, mirrored in `deployment/helm/zone-policy/values.yaml`,
`proxySocketPolicy.proxyImage`). The security floor is ISTIO-SECURITY-2026-010
([OSS dependencies](../dependencies.md#identity-and-service-mesh)). `osc.md` gives the versions only;
the procedure is in `scripts/install-zone/README.md`, "Upgrading a zone in place". Zone A first, then
zone B (decision of 9 December 2026).

Approved by the project lead on 9 December 2026: the zones stay on Istio 1.31.4 until this window,
with GHSA-r567-vfff-9c27 open on them until then. It is the advisory of ISTIO-SECURITY-2026-010 that
`docs/dependencies.md` ("Security floor") names as the one that applies to the zones: "Before 1.31.5,
any workload with a mesh identity could stop istiod through port 15012".

### Zone A

**Precondition.** Step 1 done on the zone.

**Command.** The installer, with the four Istio releases named, then `roll-proxies.sh`, which only reads
the cluster and prints the restarts of the workloads whose proxy is not on its expected image:

```bash
export ZONE_VALUES=deployment/helm/ztd/zones/zone-a.yaml KUBE_CONTEXT=zerotrust-a
scripts/install-zone/install.sh install istio-base istiod istio-cni zone-policy
scripts/install-zone/roll-proxies.sh
```

Read those commands and run them one workload at a time, each waited for before the next:

```bash
kubectl --context "$KUBE_CONTEXT" -n <namespace> rollout restart <kind>/<name>
kubectl --context "$KUBE_CONTEXT" -n <namespace> rollout status <kind>/<name> --timeout=10m
```

Go on to the next workload only when `rollout status` exits 0; when it does not, stop there. Then run
`roll-proxies.sh` again until it exits 0. Both are needed: the script compares images only, so it can
exit 0 while a pod with the right image is not Ready.

The README's own block ("Upgrading a zone in place") runs `scripts/install-zone/install.sh install`
with `ZONE_VALUES` and `KUBE_CONTEXT`, without release names. Without `ZONE_VALUES` the installer
reads the kind zone's file (see
[Before the window](#before-the-window)), so export it. Naming the releases is a choice of this page,
not of the README. Without names, from either committed zone file, `install` is refused before
anything is rendered or installed: it includes `otel-node` and `otel-gateway`, and both files leave
`telemetryExport.entry.address` empty, and zone B's also `telemetryExport.revocationStatusListUrl`
([the zone layout](osc.md#2-the-zone-layout); the comment on `estserver` in both zone files says that an
install naming no release is refused while that is so). The README's
own block is therefore refused on zone A and zone B. Once a file states those facts, an
`install` without names upgrades every release of the zone's plan, not only the four the README names
("The installer upgrades `istio-base`, `istiod`, `istio-cni` and `zone-policy` in order"), and stops at
the first release whose precondition is not in the zone (osc.md, the same section). `install.sh plan`,
with the same `ZONE_VALUES`, lists the plan without touching a cluster. At `cd082cda` it lists 16 for
zone A: `ztd`, `spire-crds`, `spire`, the four above, `ztd-openbao`, `otel-node`, `otel-gateway`,
`ztd-guard`, `ztd-estserver`, `ztd-cmcd`, `ztd-tcr`, `ztd-tenant-tenant-a` and `ztd-tenant-tenant-b`;
and 13 for zone B: the same without `ztd-guard` and the two tenants. A run that names its releases,
as every installer run of this page does, and names neither `otel-node` nor `otel-gateway`, skips
the telemetry check (osc.md, the same section).
Among the 16 of zone A is `ztd-guard`, of which the record of 4 December 2026 says: "`install.sh install ztd-guard`
with the repository's guard chart (which probes `/readyz`) is not a path to zone A's guard"
([rc2-zone-rollout-2026-12-04](../evidences/rc2-zone-rollout-2026-12-04/README.md), "Repository").
That is the reason for the narrower list. `zone-a.yaml` also says, of the verification service's
OpenBao role and key added on 9 December 2026, that "a change to the block stops the bootstrap until an
administrator has applied it" and that "the next upgrade of ztd-openbao waits for that step, taken in
zone A's window" (the comment on `openbaoKubernetesAuth`). The repository therefore places the step in
zone A's window. The order is the upgrade first: the upgrade of `ztd-openbao` runs, its bootstrap
Job exits with "the Kubernetes auth configuration is not applied to this store" (`templates/_helpers.tpl`
of `deployment/helm/ztd-openbao`, lines 467 and 468), and the upgrade fails: the zone installer waits
for the Job (`wait-for-jobs`, `scripts/install-zone/install.sh`, line 277) and deploys through
`scripts/lifecycle.sh`, which rolls a failed upgrade back (`--rollback-on-failure`, lines 42 and 221
to 227). The administrator's step comes next: [Kubernetes auth](../secrets.md#kubernetes-auth), "A
store configured earlier", has an administrator apply the bodies of "the ConfigMap
`ztd-openbao-bootstrap-kubernetes-auth` the release renders" and write "the hash the failed Job names"
into the Secret's `kubernetes-auth` key, once all of it is applied
([Verification service, Zone A](../verification-service.md#zone-a), "OpenBao"). Whether the failed
Job and the new bodies are still on the zone after the rollback is not stated in the repository; both
the bodies and the hash are in the offline render (`install.sh render ztd-openbao`), as the
[token path's section](#the-token-paths-proof-on-zone-a-after-the-tamper) shows ("What changed
in the store's block"). The rollback leaves the release at its previous revision, so the new
configuration reaches the release only through an upgrade run again after the step. The Job stops
only while the hash recorded in the Secret differs from the rendered one (the same lines of
`_helpers.tpl`; the chart's table, `templates/bootstrap.yaml`, lines 31 to 33); with the rendered hash
recorded it goes on to the table's last row, `state=configured` (lines 34 and 35).

Decision of 10 December 2026 by the project lead: the new role and key reach zone A's store this way,
the upgrade of `ztd-openbao` with the administrator's step, on the store and its data as they are, not
by a reinstall on a new store ([the variant](#variant-the-slice-reinstalled-on-a-new-store), not
taken). The project lead takes the administrator's step, at the start of the window, before the
token path's rerun. The sequence is the tree's, above: the upgrade fails and is rolled back, the
administrator applies the bodies and records the hash of the offline render, and the upgrade is run
again. This page's form for the upgrade, not the decision's, names the release alone, as zone A's
plan holds it (`install.sh plan` lists `ztd-openbao`):
`ZONE_VALUES=deployment/helm/ztd/zones/zone-a.yaml KUBE_CONTEXT=zerotrust-a scripts/install-zone/install.sh install ztd-openbao`;
who runs the upgrade (as opposed to the step), and its command line on the day, are not stated. "At the
start of the window" is the decision's wording; [The order](#the-order) gives this page's reading of
it. The
upgrade leaves the StatefulSet unchanged, so it does not restart the server (the
[token path's section](#the-token-paths-proof-on-zone-a-after-the-tamper), "What changed in the
store's block"); this step's restarts, those `roll-proxies.sh` suggests, do.

An OpenBao server with a mesh proxy seals itself on restart, and is not Ready until it is unsealed. For
it, run `scripts/secrets/unseal.sh` between the two commands, behind the README's check that the
current context is the zone. The step is done only when it prints `ztd-openbao-0 unsealed`; on
"already unsealed" (the old pod still answers) or an error, look at the pod with `kubectl get pod` and
run it again. `rollout status` then ends.

Admission and the new `proxyv2`, read on the zones on 10 December 2026: on both zones Gatekeeper holds
four constraints, `ztd-allowed-repositories` (one repository prefix, the project's on `ghcr.io`),
`ztd-image-digest`, `ztd-naming` (`^ztd-[a-z0-9-]+$`) and `ztd-verified-images` (provider
`ztd-image-verifier`), all `deny`, with 0 violations, and all select only namespaces labelled
`facis.ztd/admission-proof=true`, as the committed constraints do (`deployment/admission/constraints/`).
The labelled namespaces were `ztd-adm-001` and `ztd-adm-002` on zone A, and those two and `ztd-m3-b` on
zone B. The proxies ran `docker.io/istio/proxyv2:1.31.4@sha256:04f0f4a8…`, 28 on zone A and 26 on zone
B, and `ztd-m3-b`'s ran the project's `proxy-runtime` from `ghcr.io` under two digests (12 and 4
pods). The read gives no namespace for the 28 and 26 proxies. Its basis for the rest: the four
constraints, `ztd-allowed-repositories` included, which admits only the project's prefix on
`ghcr.io`, reported 0 violations, and `ztd-m3-b`'s proxies ran the `ghcr.io` `proxy-runtime`. What
follows from that, as far as the constraints' report shows: on that day no pod of a labelled
namespace was reported running `docker.io/istio/proxyv2`, and a 1.31.5 `proxyv2` injected where the
1.31.4 one ran is outside the constraints as the 1.31.4 one is; in
`ztd-m3-b`, which is labelled, the proxies run the image of `mesh.namespaceProxyImages.ztd-m3-b`, not
`proxyv2` ([Zone B and `ztd-m3-b`](#zone-b-and-ztd-m3-b)). In a namespace that carries the label on the
day, a pod restarted with `docker.io`'s `proxyv2` is refused by `ztd-allowed-repositories`, the zone
files setting no `allowedDigests`. This page's choice: read the labels again on the day, read-only,
before each zone's installer run, and compare them with the read above:

```bash
kubectl --context zerotrust-a get namespaces -l facis.ztd/admission-proof=true -o name
kubectl --context zerotrust-b get namespaces -l facis.ztd/admission-proof=true -o name
```

Which namespaces the 1.31.5 `proxyv2` then reaches under the label is the day's read, not this page's.

**Check.** With release names, the installer judges each named release only by its own resources
(`scripts/install-zone/README.md`, "Usage"). The README gives the zone-wide judgement, every pod in the
plane and control-plane namespaces Ready, only for a run without names. For this step it is not
stated in the repository. `roll-proxies.sh` exits 0 only when every proxy in the cluster
runs its expected image, `proxySocketPolicy.proxyImage` on zone A. It does not read whether a pod is
Ready: that is the `rollout status` of each restarted workload, all of which must have exited 0. It
names every pod left on another
image, and says why it suggests no restart for one (a bare pod or a Job pod, for example). The
installer's `zone-policy` step runs the
identity-band Jobs.

**Rollback.** Rerun the installer from the previous commit, then restart the meshed workloads by
hand, one at a time, each with its `rollout status` and, for OpenBao, the unseal in between, as
above: `roll-proxies.sh` checks against its own commit's
pin only. The README reruns `install`
without names; this page names the same four releases, for the
reason above. A rollback below the security floor reopens the advisories that set it. Prefer the rerun
to a `helm rollback` of `istiod`, which can also bring back TLS 1.2 on ports 15012 and 15017
(`scripts/install-zone/README.md`, "Rollback").

### Zone B and `ztd-m3-b`

`ztd-m3-b` runs the project's proxy runtime, not `proxyv2` (`mesh.namespaceProxyImages` in
`zone-b.yaml`). In this window it moves to the signed runtime that `zone-b.yaml` pins at `cd082cda`,
the candidate build of `01036c16` on proxyv2 1.31.5 with the glibc and D-Bus updates (see
[Before the window](#before-the-window)). The file says the pin alone changes nothing on the zone:
"the injector's manual change and the namespace's restart are steps on the zone". The README orders
them: the manual change is rebuilt on the new release's template "at once" after the `istiod` upgrade
(its step 3), then `install.sh install istio-cni` and `install.sh install zone-policy`, "with the zone
file's `mesh.namespaceProxyImages` naming the image the injector now writes there" (step 4), then the
namespace's restart (step 5) ("A namespace with its own proxy runtime"). Between the `istiod` step and
the `zone-policy` step a plane pod created in that interval "is refused with a `FailedCreate` event"
and retried by its controller; "such a pod can stay missing for a minute or two after that step"
(the README, "Short admission refusals"). The README states why it should not stay behind: a namespace
left on the previous runtime keeps Envoy's c-ares 1.34.6, before the 14 c-ares advisories fixed in
1.34.7 and 1.34.9, three of them High; "Whether Envoy reaches the affected code is not established"
(`scripts/install-zone/README.md`, "A namespace with its own proxy runtime"). The tree names c-ares
there only, not in `docs/dependencies.md`.

**Precondition.** Step 1 done on the zone, and step 2 on zone A. The new runtime signed, and
`zone-b.yaml` naming it in `mesh.namespaceProxyImages.ztd-m3-b` (the case at `cd082cda`, see
[Before the window](#before-the-window)). Zone B's `KUBE_CONTEXT` and `ZONE_VALUES` exported (decision of
9 December 2026):

```bash
export ZONE_VALUES=deployment/helm/ztd/zones/zone-b.yaml KUBE_CONTEXT=zerotrust-b
```

**Command.** Release by release, the README's five steps ("A namespace with its own proxy runtime"),
with the command lines of the decision of 9 December 2026 for the injector:

**Command step 1.** Save the injector's ConfigMap with its managed fields:
`kubectl -n istio-system get configmap istio-sidecar-injector -o yaml --show-managed-fields`.

**Command step 2.** `install.sh install istio-base`. Then the injector, by the decision's command lines: render
`istiod`, and dry-run every rendered object on the server. The decision's own dry run was
`helm upgrade --dry-run=server`; it is corrected here, because that one passes over a hand edit of a
field the release owns, so it would show no conflict and the real upgrade would then fail.

```bash
export RENDER_DIR=$(mktemp -d)
scripts/install-zone/install.sh render istiod &&
  scripts/install-zone/check-release-conflicts.sh "$RENDER_DIR/istiod.yaml"; echo "exit $?"
```

It covers all of the release's objects, because `--force-conflicts` below does too, and prints one line
for each. Run it right before the upgrade, and again if anything was changed in between.

Exit 0, no conflict: the README's own step applies, `install.sh install istiod`. Exit 4, the only
conflict in the release is `.data.config` of `istio-sidecar-injector`: run the upgrade by hand.

```bash
chart="${INSTALL_ZONE_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/ztd-install-zone}/istio-1.31.5/istio-control/istio-discovery"
helm --kube-context "$KUBE_CONTEXT" upgrade istiod "$chart" --namespace istio-system -f "$RENDER_DIR/istiod.values.yaml" \
  --force-conflicts --rollback-on-failure --wait=watcher --timeout 10m
```

Any other exit stops the step, and the lines marked `STOP` say why: the decision covers that one
conflict only. These match `install.sh` as written:
`render` writes `<release>.yaml` and `<release>.values.yaml` into `RENDER_DIR`, the
cache is `INSTALL_ZONE_CACHE`, else `${XDG_CACHE_HOME:-$HOME/.cache}/ztd-install-zone`, and the
`istiod` chart is `istio-control/istio-discovery` of the archive unpacked as
`istio-$ISTIO_VERSION`, 1.31.5. The installer's own upgrade (`scripts/lifecycle.sh`) also passes
`--install`, and reaches the zone through a kubeconfig holding only `KUBE_CONTEXT` instead of
`--kube-context`. With `RENDER_DIR` still exported, the later `install` runs of this step write
their renderings into the same directory. The README: "The manual change holds `.data.config` under
another field manager, so a conflict there is to be expected, and the installer has no option to take
that field over: only on exit 4, when it is the only conflict, run that one `helm upgrade` by hand with the
pinned `istiod` chart of the release archive (the
installer's cache, `INSTALL_ZONE_CACHE`), the values `install.sh render istiod` writes
(`RENDER_DIR`) and `--force-conflicts` added, keeping the installer's other flags
(`scripts/lifecycle.sh`): `--namespace istio-system --rollback-on-failure --wait=watcher --timeout
10m`". The dry run above is the README's; it gives no full command line for the manual upgrade, and
that line is the decision's. If the release does
not become Ready, it is rolled back, "and Helm passes `--force-conflicts` to that rollback too, so
the injector ConfigMap holds the previous release's template without the manual change: apply the
saved ConfigMap's `.data` at once".

**Command step 3.** At once, rebuild the `ztd-m3-b` override on the new release's template (the injector ConfigMap
`istio-sidecar-injector` in the manifest `install.sh render istiod` writes, `$RENDER_DIR/istiod.yaml`,
the whole rendered `istiod`) with the namespace's image, and apply it. Do not put the saved ConfigMap
back. `scripts/install-zone/rebuild-injector-override.py` writes the patch: in the `sidecar` template
only, each of the four image choices takes the namespace's image when the pod's namespace is
`ztd-m3-b`, as the manual change of 2 December 2026 did on 1.31.4, and it stops on any other count.

```bash
IMG=$(python3 -c "import yaml;print(yaml.safe_load(open('$ZONE_VALUES'))['mesh']['namespaceProxyImages']['ztd-m3-b'])")
scripts/install-zone/rebuild-injector-override.py "$RENDER_DIR/istiod.yaml" "$IMG" > "$RENDER_DIR/injector-patch.json" &&
  kubectl --context "$KUBE_CONTEXT" -n istio-system patch configmap istio-sidecar-injector --type merge --patch-file "$RENDER_DIR/injector-patch.json"
```

Then check every recreated pod of `ztd-m3-b` (command step 5): `istio-proxy` and `istio-validation`
run the namespace's image.

**Command step 4.** `install.sh install istio-cni`, then `install.sh install zone-policy`, with the zone file's
`mesh.namespaceProxyImages` naming the image the injector now writes there.

**Command step 5.** `scripts/install-zone/roll-proxies.sh`. It only reads the cluster. Run the restarts it suggests for
the other namespaces as on zone A, one workload at a time, each followed by its `rollout status` and,
for OpenBao, the unseal in between; it suggests none for `ztd-m3-b`, whose image is an entry of the
zone file.
Restart that namespace's Deployments and StatefulSets by hand in the same way (`kubectl -n <namespace>
rollout restart`, then `rollout status`), a database first.

The `kubectl` lines of command steps 1 and 5 are the README's, and like the README's they carry no
`--context`. They act on kubectl's current context, so check that it is `zerotrust-b` first, as the
README checks it before `unseal.sh` (`kubectl config current-context`).

The injector and `mesh.namespaceProxyImages` must name the same image: `zone-policy` admits only that
image in `ztd-m3-b`, and refuses new pods there while the injector writes another.

**Check.** The installer, run here with release names, judges each release only by its own resources
(`scripts/install-zone/README.md`, "Usage"). The zone-wide judgement of a run without names does not
happen on zone B in this step. The manual upgrade is judged by Helm's own wait (`--wait=watcher`).
`roll-proxies.sh` compares every proxy with its expected image, those of `ztd-m3-b` with the zone
file's entry, but on zone B it exits 1 even when all of them match, because of that entry. It then
lists the proxies of `ztd-m3-b` only, each as "on its namespace image". By hand, compare the image of
the `istio-proxy` and `istio-validation` init containers of every pod in
`ztd-m3-b` with `mesh.namespaceProxyImages.ztd-m3-b` in `zone-b.yaml`, and of every other meshed pod
with `proxySocketPolicy.proxyImage` in `deployment/helm/zone-policy/values.yaml`.

**Rollback.** If the manual `helm upgrade` of command step 2 fails, Helm rolls it back with
`--force-conflicts`. Apply the saved ConfigMap's `.data` at once (the README). After `helm rollback`
of `istiod`, apply the saved ConfigMap's `.data`, then roll back `istio-cni` and `zone-policy` and
restart the namespace's workloads again (the README). The general rollback of zone A applies to the
other releases.

## 3. Argo CD again, for the TLS 1.3 floor

The API server and the repo server accept TLS 1.3 only (`configs.params`,
`server.tls.minversion` and `reposerver.tls.minversion` in `deployment/argocd/argocd-values.yaml`).
An Argo CD installed before the setting takes it when the installer is run again
([osc.md, step 5](osc.md#5-admission-control); `deployment/argocd/README.md`, "TLS"). Zone A first, then
zone B (decision of 9 December 2026).

**Precondition.** The zone's Argo CD installed. `scripts/argocd/install.sh` acts on kubectl's
**current context**; it takes no `KUBE_CONTEXT`. The repository gives no command that sets it.

**Command.** As `osc.md` gives it for the two OSC clusters, with the values each zone's Argo CD runs
with, read from both zones on 9 December 2026 and kept for this rerun (decision of 9 December 2026):

```bash
BIN=<dir> TRUST_REPOSITORY=ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator CILIUM=1 \
REPO_URL=<fork URL> REVISION=feat/admission-gitops \
NAMESPACE_LABELS=apiserver-proxy.networking.gardener.cloud/inject=disable \
scripts/argocd/install.sh
```

`<fork URL>` is the repository the zone's Argo CD already follows, read on each zone without changing
it from the parent Application that `scripts/argocd/install.sh` creates, `ztd-admission` in `argocd`,
whose single source carries it:
`kubectl --context zerotrust-a -n argocd get application ztd-admission -o jsonpath='{.spec.source.repoURL}'`
(zone B: `zerotrust-b`).

No `POLICY_REPOSITORY`: both zones read the admission policy from Git (read from the zones on
9 December 2026). The team's findings of 9 December 2026, 11:42 UTC: on both zones the four
Applications follow the fork's branch `feat/admission-gitops` (commit `1c9eea7c`), with no package and
no puller, and are `Synced/Healthy`. Without `REPO_URL` and `REVISION` the script follows
`https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator.git` at `main` (its header); the team's
findings add that such a run moves a zone to upstream `main` with the rules byte-identical, the chart
rendering the same 4 objects, and that pointing the zones at the candidate would change one rule:
`allowed-repositories` gains `allowedDigests`, empty by default.

Zone A changed after those reads: do not run the command above there. Since 18 December 2026 it reads the
signed policy package through its policy puller, and its parent Application follows upstream at commit
`40965cd1`, no longer `feat/admission-gitops` ([record](../evidences/zt-12-2026-12-18/README.md)). Three cases:

- As written, the command is refused on zone A and changes nothing.
- With `POLICY_REPOSITORY` and `PULLER_IMAGE` added, `REVISION=feat/admission-gitops` kept and the fork as
  `REPO_URL`, it is not refused, and that is worse: the chart at that branch (`1c9eea7c`) does not know the
  package, so the zone's policy goes back to Git before the installer's last check fails. This needs the
  fork's URL: the command above that reads `<fork URL>` now returns the upstream repository on zone A, where
  that branch does not exist.
- To stay on the package, `REPO_URL` and `REVISION` are the ones the parent Application has
  (`.spec.source.repoURL` and `.spec.source.targetRevision`, read as for `<fork URL>` above),
  `POLICY_REPOSITORY` is its `.spec.source.helm.valuesObject.package.repository`, and `PULLER_IMAGE` is the
  image of the CronJob `ztd-policy-puller`. This run has no record on zone A yet.

`BACK_TO_GIT=1` sends zone A back to Git. The record leaves zone B on Git.

A run without `POLICY_REPOSITORY` does not send a zone that reads the policy package back to Git. The
installer first reads what the zone has, the package repository on the parent Application
`ztd-admission` and the release `policy-puller`; when either is there it refuses the run before it
changes anything (exit 2). Its message names the repository when the parent Application carries one,
and says "(policy puller installed)" when the release is there. `BACK_TO_GIT=1`, without `POLICY_REPOSITORY`, sends
the zone back to Git: the puller, the repository and its lane go (`scripts/argocd/install.sh`, its
header and lines 86 to 95 and 214 to 219; `deployment/argocd/README.md`, "Policy from the registry";
[osc.md, step 5](osc.md#5-admission-control)). Once the puller is installed, every run therefore gives
`POLICY_REPOSITORY` and `PULLER_IMAGE` again. With no package and no puller, as on
both zones on 9 December (the team's findings above), the command above is not refused. The
`TRUST_REPOSITORY` above is the one of `admissionProvider.trust.repositories` in both zone files; the
script stops when it is not among the provider's (its header).

**Check.** The installer refuses a render whose two minimums are not 1.3, then ends with every
Application `Synced/Healthy` and one `argocd_app_info` series with `sync_status="Synced"` per
Application ([osc.md, step 5](osc.md#5-admission-control)). On the zone, the rows `argocd-server`
and `argocd-repo-server` of `scripts/verify-tls-endpoints/verify.sh` probe the two listeners:

```bash
KUBE_CONTEXT=zerotrust-a ZTD_CONFIRM_CLUSTER=zerotrust-a scripts/verify-tls-endpoints/verify.sh
```

(zone B: `zerotrust-b` for both.)

An endpoint passes when TLS 1.3 is accepted and every older version is refused. On a zone, every
endpoint that the list (`scripts/verify-tls-endpoints/endpoints.yaml`) names for that zone counts,
because `NOT_INSTALLED` is for kind only. A listed Service that is missing fails its row, and so does a
Service with no ready pod on the listed port (`verify.sh`). At step 3 these rows cannot pass yet,
because the steps that install their Services come later:

- both zones: `estserver` (`ztd-mgmt/estserver`), installed at S0;
- zone A: `attested-ingress-a` (`ztd-data/ztd-atls-gateway-ingress`), zone A's attested gateway,
  installed at S3 ("if a zone fact is missing on the day: the egress only, and S3b adds the ingress
  later", `osc.md`). Also `zone-entry-a` (`ztd-data/ztd-edge`), zone A's entry, installed at S9, after
  this window;
- zone B: `attested-ingress-b` (`ztd-m3-b/ztd-atls-gateway-ingress`), installed at S1 to S2. Also
  `zone-entry-b` (`ztd-m3-b/ztd-edge`, port 8443): while `ztd-edge` is direct, its Service has only
  port 443, and port 8443 exists only with `ingress.behindChannel` ([The attested channel between the
  zones](osc.md#the-attested-channel-between-the-zones), steps 3 and 5). It is set at the cutover, S6.

So an exit status 0 is not expected at step 3 on either zone. Whether the other rows pass is not
stated in the repository. The check of this step is the two rows `argocd-server` and
`argocd-repo-server` in the run's record (`evidence.md` and `endpoints.json` in its run directory, per
the header of `verify.sh`). The same run's rows `spire-server`, `spire-controller-manager-webhook`,
`istiod-xds` and `istiod-webhook` probe the listeners of steps 1 and 2. Read them the same way.

**Rollback.** Not stated in the repository.

## The release trust anchor served, before step 4

`scripts/trust-anchor/serve.sh` serves the release's `did.json` at TRAIN's public entry
(`deployment/helm/tspa-public`, values `deployment/helm/tspa-public/zones/zone-b.yaml`), the install
step of the image-signing trust anchor ([Trust anchor](../ci-cd.md#trust-anchor-didweb)). Decision of
9 December 2026: the real run waits for the window, because the entry does not answer while its new
pod starts. Decision of 11 December 2026 by the project lead: it runs on zone B right after
[the new TSPA image](#the-new-tspa-image-right-before-step-4) and before step 4, run by the owner of
the TRAIN publication.

From the script's header: the first run on a zone is an adoption, because the entry runs there
already, created with kubectl; one new pod is expected, "with the entry away while it starts: one
replica, Recreate"; it is not rolled back on failure, "a failed run is run again"; the kubeconfig in
use must be one file. It needs helm (v4), kubectl and jq. Read from zone B on 11 December 2026:
`ztd-train` holds the releases `tspa`, `tspa-republish` and `train-zone-manager`, and none for the
entry.

**Precondition.** The `did.json` and the manifest of the window's release
([Before the window](#before-the-window)). The dry run of 9 December 2026 on zone B, with the
document of `v0.1.0-rc.4`, is recorded
([trust-anchor-zone-b-dry-run-2026-12-09](../evidences/trust-anchor-zone-b-dry-run-2026-12-09/README.md)).

**Command.** The dry run, then the run, with `KUBECONFIG` naming zone B's file alone:

```bash
KUBECONFIG=<zone B's kubeconfig> KUBE_CONTEXT=zerotrust-b scripts/trust-anchor/serve.sh --did-json <did.json> --values deployment/helm/tspa-public/zones/zone-b.yaml --dry-run
KUBECONFIG=<zone B's kubeconfig> KUBE_CONTEXT=zerotrust-b scripts/trust-anchor/serve.sh --did-json <did.json> --values deployment/helm/tspa-public/zones/zone-b.yaml
```

**Check.** `check.sh` keeps asking for the served document for `WAIT` seconds and compares it with the
release's; run from the repository's root (the manifest's `publicKey` is the key's file under
`docs/contracts/keys/`, [Trust anchor](../ci-cd.md#trust-anchor-didweb)), with `--out` a directory
outside the checkout, as for the reads after S6. It needs curl and jq, and go for `--key` (its header):

```bash
WAIT=180 scripts/trust-anchor/check.sh --did-json <did.json> --key "$(jq -r .publicKey <release manifest>)" --manifest <release manifest> --out <dir of the anchor check>
```

It passes with the stages `served`, `key` and `release`, exit status 0 (the number of failed checks).
The stage `linked` needs the anchor's entry in the trust list. That entry is sent only after `served`
passes (agreed on 9 December 2026; [Trust anchor](../ci-cd.md#trust-anchor-didweb), "Only then link
it") and is not a step of this page.

**Rollback.** Not stated in the repository beyond the header's "a failed run is run again".

## 4. TRAIN: verify the new gateway measurements

Both zones pin one gateway image (`atlsGateway.values.image` in both zone files), so both records
under `deployment/train/measurements/trust.facis.cloud/` (`zone-a/atls-gateway.json`,
`zone-b/atls-gateway.json`) carry one value. `osc.md` asks for the records to be published in TRAIN
before S1. Read from the zones on 9 December 2026: the new gateway measurements are already published in
TRAIN. Publishing is therefore not an action of this window; the window verifies them with `zone-read.sh` on
both zones (decision of 9 December 2026), before S0 in this page's order.

Background, for a failed read. The writer (`deployment/helm/train-writer`, namespace `ztd-train-writer`,
`trainWriter` in `zone-b.yaml`) applies the commits of `upstream.repo` at `upstream.branch`, at its
next pass (`pollSeconds`, 60 by default); the chart's
default branch is `main`, and the repository is given at install. Read from the zones on 9 December
2026: zone B's writer follows the Fune5tiAtlas fork, branch `candidate/dec-integration`. Its log holds, for each commit it applies, a receipt `RECEIPT_JSON=` with
the outcome of each record (`published`, `pruned`, `removed`); a refused record gets a `failure` receipt and
**blocks** the framework: nothing later is applied until a commit changes the file or a record
(`scripts/train-writer/README.md`). The same README describes the rollout form of a record
(`<component>.previous.json` beside the new one, both values accepted until it is deleted); whether
the published records use it is not stated.

**Precondition.** The window's commit checked out: `zone-read.sh` expects the records it carries, and
the framework's trust-list file `deployment/train/trust-lists/trust.facis.cloud.json`, whose `zones`
declare zone `a` as `zone-a.trust.facis.cloud` and zone `b` as `zone-b.trust.facis.cloud`. A context
"that may read the kube-system namespace and the mesh configuration" (the header of `zone-read.sh`).
The window's commit is `v0.1.0-rc.5` ([Before the window](#before-the-window)). The new TSPA image
and the release trust anchor's `serve.sh` have run right before this step
([The order](#the-order); decision of 11 December 2026 by the project lead).

**Command.** In each zone, the read, zone B first (decision of 10 December 2026 by the project lead):

```bash
KUBE_CONTEXT=zerotrust-b ZONE=b scripts/train-resolve/zone-read.sh --out <dir>
KUBE_CONTEXT=zerotrust-a ZONE=a scripts/train-resolve/zone-read.sh --out <dir>
```

**Who runs it.** Decision of 11 December 2026 by the project lead: the owner of the TRAIN publication
runs the read on both zones, zone B first. It comes right after the new TSPA image and the release
trust anchor's `serve.sh`, so it is also the on-zone proof that TRAIN answers again and that the DID
verifies.

The order between the two zones is not stated in the repository; it is the decision's. The repository also has
`scripts/train-resolve/trust-zone-read.sh`, which runs `zone-read.sh` on zone A and on zone B under one
run identifier, each with its own kubeconfig (`ZONE_A_KUBECONFIG`, `ZONE_B_KUBECONFIG`, its header),
and checks that the two records are this run's and come from two clusters
(`scripts/train-resolve/README.md`).
This page keeps the two reads of the decision; `trust-zone-read.sh` runs later, as one of
[the reads for the Trust Zone row, after the caller's checks](#the-reads-for-the-trust-zone-row-after-the-callers-checks).

At `cd082cda`, `zone-read.sh` runs 8 checks: first that the cluster of the context is the zone, that
is, the trust domain of the cluster's mesh configuration is the domain the trust-list
file declares for the zone; then the seven cases: accepted, the second answer from the verifier's cache,
mismatch, no measurement, unpublished, a zone the framework does not declare, and a zone of another
domain (`outside-framework`). The cluster check and the last case were added after `01036c16`. It
refuses to start when the peer's gateway identity is not in the domain declared for the peer zone,
and removes the three record files of an earlier run from `--out` before it reads (its header).

The team's findings of 9 December 2026: this read ran at 10:13 UTC from the candidate `00ea0f16` on both
zones, 6 checks of 6 passed on each, with the new measurement
`bd01a285e5fc9e80ceedf2682105e9afe436d28ec86e902299ccfabb9d435bb6` (the value of both records under
`deployment/train/measurements/trust.facis.cloud/`); both resolvers report `did:web:connector-a` and
`did:web:connector-b` as active services with `didVerified` and `vcVerified` true, and the public list
has 4 entries. That read was of the script before the cluster check and the outside-framework case:
the script changed after `01036c16`, the two records did not. The latest record of `zone-read.sh`
under `docs/evidences/` is
[the trust relationship read on both zones, 9 December 2026](../evidences/bdd-zt-003-2026-12-09/README.md):
`trust-zone-read.sh` at `2377a39c`, from 12:46:21 to 12:46:44 UTC, "zone A 8 of 8 checks, zone B 8 of 8,
and the two records come from two clusters". The record states that the two scripts "were corrected
afterwards for what happens when a run fails" and that "what a passing run asks and writes is
unchanged". The earlier records are those of
[zone A, 8 December 2026](../evidences/train-read-zone-a-2026-12-08/README.md) and
[zone B, 5 December 2026](../evidences/train-read-zone-b-2026-12-05/README.md).

**Check.**

- `zone-read.sh` in both zones: one PASS line per check in `verdict.txt`, 8 at `cd082cda`, exit status
  0 (the number of failed checks; 1 when the run could not start, 64 for a wrong call, its header). It
  asks with the DID configuration check required (`-require-did-verified`).
- No wait before the read. The wait of 300 s the request for this window had asked for covered a
  publication made in the window, which is no longer part of it. The verifier caches a resolution for
  300 s ([The cache and the window](../train-resolve.md#the-cache-and-the-window)), but `zone-read.sh`
  starts a fresh verifier for every case, so no case answers from an earlier cache; the zone's
  resolver keeps a trust list for `cacheTimeout` (`deployment/helm/tcr`, 1 minute by default), which
  the publication before the window has outlasted.
- The trust list's credential is signed anew only by a publication, at least every 30 days with `P30D`
  ([Our TSPA image](../tspa-publish-api.md#11-our-tspa-image-2026-11-21), "Renewal"). The team's findings
  of 9 December 2026: the next re-sign is just after 15 December 2026, 09:43:59 UTC, after the
  window's planned date of 14 December 2026 (decision of 10 December 2026 by the project lead,
  pending the client's confirmation).

Caveats:

- `zone-read.sh`'s `accepted` case expects the committed record of the peer's gateway. It fails when what TRAIN
  holds is not that record, for example a value published from another commit than the one checked out.
- The path of `scripts/attestation-provision/check-measurement.sh` that measures the image on a hosted
  runner is a CI matter (`.github/workflows/attestation-provision.yml`), not part of the window.

**Rollback.** None needed: `zone-read.sh` reads only, "nothing in the zone is changed" (its header).
A failed read stops the window before S0.

## 5. The gateways, S0 to S6

Only after steps 1 to 4. The steps, their order and what passes are those of the table in
[B → A on the zones](osc.md#b-a-on-the-zones), with the A → B steps 1 to 6 of
[The attested channel between the zones](osc.md#the-attested-channel-between-the-zones) they refer
to, apart from the CA swap, which the decision of 9 December 2026 moves (see
[The channel CAs swap](#the-channel-cas-swap)). This page does not repeat them:

| Step | In `osc.md` | For this window |
|---|---|---|
| S0 | on each zone, before its attester: `zone-policy`, then `ztd-estserver` and `ztd-cmcd` with the signed material verified and delivered first, then the umbrella's lanes `atls-gateway-to-cmcd` and `atls-gateway-to-tcr` | the lanes on both planes (decision of 9 December 2026); zone B first (decision of 10 December 2026 by the project lead) |
| S1-S2 | zone B's attested ingress (A → B steps 1 and 2) | installed with the new channel CAs (decision of 9 December 2026); zone B's egress stays off until S10, as the committed `zone-b.yaml` keeps it (`egress.enabled: false`) |
| S3 | zone A's `ztd-atls-gateway`, both roles, a first install; then Gate 1 | installed with the new channel CAs (decision of 9 December 2026) |
| S4 | the A → B channel (A → B step 4) | as `osc.md` |
| S5 | the prerequisites of the trust-list read, the CA swap among them | without the CA swap (decision of 9 December 2026) |
| S6 | the A → B cutover (A → B step 5); passes by A → B step 6 | as `osc.md`; zone A's file of S6's values for the zone gateway also gives its whole `egress.callers` list, the kept list and `ztd-caller`, and `trustDomain: <the mesh's trust domain>` only in the fallback where the release's `trustDomain` is not the mesh's; from the principal read on the zones on 10 December 2026 and the chart, which builds it from the release's `trustDomain` (as the precondition derives it), the release ran under the mesh's, so the expected file has no `trustDomain` (command step 2 of [The tamper probe's caller, from S6](#the-tamper-probes-caller-from-s6)) |

S7 and later are not part of this window.

**Precondition.** Steps 1 to 4 done on both zones; each zone's signed material at hand; the read-only
look and the server-side dry run of [Before the window](#before-the-window). `zone-policy` must hold
the gateway's lanes before A → B step 2 on zone B and before A → B step 3 on zone A
([The attested channel between the zones](osc.md#the-attested-channel-between-the-zones)). The
window's commit checked out: at `cd082cda` both zone files install `ztd-estserver` and `ztd-cmcd` and
keep `atlsGateway.install: false` (see [Before the window](#before-the-window)). Decisions of
9 December 2026: every installer run has the zone's `KUBE_CONTEXT` and `ZONE_VALUES` exported; S0 has
the signed material verified and delivered (`ATTESTATION_MATERIAL`, `ATTESTATION_CA`; `ATTESTATION_CA`
again at S2 and S3, see [Before the window](#before-the-window)) and the lanes `atls-gateway-to-cmcd`
and `atls-gateway-to-tcr` on both planes; S1 to S3 have the install values (the TLS Secret, the CAs,
the addresses, the source ranges). Zone B's egress stays off until S10: the committed `zone-b.yaml`
keeps it off, "so no install or upgrade from this file before S10 adds the role" (the comment on
`egress` in `zone-b.yaml`), and S10's upgrade turns it on ([B → A on the zones](osc.md#b-a-on-the-zones),
the row S10).

**Command.** For S0, the repository's own command, "S0's command" in
[B → A on the zones](osc.md#b-a-on-the-zones), on each zone after `zone-policy`, zone B first, as at
S1 and S2 (decision of 10 December 2026 by the project lead; the repository states no order between
the zones at S0). Zone B first:

```bash
ZONE_VALUES=deployment/helm/ztd/zones/zone-b.yaml KUBE_CONTEXT=zerotrust-b \
  ATTESTATION_MATERIAL=<the directory holding the material of each zone, under its zone name> ATTESTATION_CA=<the metadata CA> \
  scripts/install-zone/install.sh install ztd-estserver ztd-cmcd
```

then zone A, the same with `zone-a.yaml` and `zerotrust-a`. `zone-policy` before it is
`scripts/install-zone/install.sh install zone-policy` with the same `ZONE_VALUES` and `KUBE_CONTEXT`.
Both zone files set `estserver.install` and `cmcd.install` to `true` at `cd082cda`, so the installer
knows the two releases; it stops on a release name the plan does not hold ("unknown release",
`install.sh`). The command does not name `ztd-atls-gateway`: the committed files do not install it,
and from them the installer refuses that name as an unknown release. The gateway's command of
[Attestation provisioning](../attestation-provisioning.md#delivery-to-a-zone)
(`install ztd-estserver ztd-cmcd ztd-atls-gateway`, repeated in the release notes of
`scripts/supplychain/release-set.sh`) is therefore not the command on zones A and B; that page says
so too ("there the command names `ztd-estserver ztd-cmcd` only"). Naming the two releases also skips
the telemetry check that refuses an `install` without names (osc.md, "S0's command"). For the
umbrella's two lanes `osc.md` names no command. The release that carries them is stated: the umbrella
`ztd` (release 1 of the plan) writes the gateway's lanes into `atlsGateway.namespace` "even with
atlsGateway.install false" (the header of `install.sh`; [the zone layout](osc.md#2-the-zone-layout)),
and `zone-policy` carries their mesh side, the rules `allow-atls-gateway-to-tcr` and
`allow-atls-gateway-to-cmcd` (`osc.md`, "The attested channel between the zones").

**The gateway's installs, S2 and S3, and every later install of the release.** The runbook uses an
install-time values file, `ZONE_VALUES_EXTRA`, over the zone's committed file at every install of the
attested gateway (S2 on zone B, S3 on zone A, the upgrade that pins zone A's address right after S3,
S10), for the values given at install. A window-only copy of the zone file is the fallback, used only
if the run with the values file fails. The comment on `atlsGateway` in both zone
files still reads "Whether the window keeps that copy, or the installer takes an install-time values
file instead, is not decided yet".

**The install-time values file, `ZONE_VALUES_EXTRA`** (`scripts/install-zone/README.md`,
"Install-time values"; the header of `install.sh`): "a second file, kept outside the repository,
instead of editing a copy of the zone file", merged over the committed zone file once, before
anything reads it. The README names as its keys the gateway's `tlsSecret`, `trustCaCert`,
`ingress.sourceRanges`, `egress.peer.address`, `ingress.service.loadBalancerIP`, `egress.enabled`
(zone B at S10, with `egress.peer.address`) and `atlsGateway.install`. The merge is Helm's for two
`-f` files (maps merge key by key; a list such as `sourceRanges`, a scalar or `null` replaces), and
`scripts/install-zone/values-extra_test.sh`, which CI runs without a cluster, sets
`egress.enabled: true` in its extra file "as the zone window's upgrade does". Its limits, from the
README: YAML merge keys are not followed and must not be used in the file; a file that is missing,
unreadable, not YAML or not a map stops the run before anything is rendered or installed; the run
prints the file and the key paths it set, never a value; a relative path is taken from the directory
the installer is called from; and the same values are given to every later `install`, `render` and
`uninstall` of that zone, because a run without them renders the zone file's values. "The file is read
once, so it may be a process substitution, which leaves the day's values on no disk:
`ZONE_VALUES_EXTRA=<(<command that prints them>)`" (the README). A substitution is read by the one run
it is given to, so each command line carries its own, printing the same values, and
`ZONE_VALUES_EXTRA` is not exported with one. A run that prints `keys set: none` read an empty file:
the committed file's `atlsGateway.install: false` then stands, and the installer refuses
`ztd-atls-gateway` as an unknown release. The file is proven on kind for a layered trust domain
([install-values-kind-2026-12-09](../evidences/install-values-kind-2026-12-09/README.md)); the
gateway's values are covered only by rendering them, in `values-extra_test.sh`, and not on a zone
(that record, "What it does not prove"). That is the record's statement of 9 December 2026; the
installs of 15 December 2026 on both zones were made with such a file
([observed](#observed-on-the-zones-on-15-and-16-december-2026)).

The keys the file sets at each install, from the table of
[osc.md](osc.md#the-attested-channel-between-the-zones) (all under `atlsGateway.values` but
`atlsGateway.install`). The release takes no earlier values, so each later install of the same
zone's release sets every key of the install before it again:

- S2, zone B (`zone-b.yaml`, `zerotrust-b`): `atlsGateway.install: true`, `tlsSecret`, `trustCaCert`,
  `ingress.sourceRanges` (zone A's egress address, while not committed in zone B's file) and
  `ingress.service.loadBalancerIP` (zone B's fixed attested-ingress address; who reserved it is open,
  below).
- S3, zone A (`zone-a.yaml`, `zerotrust-a`): `atlsGateway.install: true`, `tlsSecret`, `trustCaCert`
  and `egress.peer.address` (zone B's attested ingress address, its `loadBalancerIP` of S2); zone A's
  file commits its `ingress.sourceRanges`, and S3 sets no `loadBalancerIP`.
- The upgrade right after S3, zone A: the keys of S3 and `ingress.service.loadBalancerIP`, the address
  the balancer assigned at S3 (osc.md, "The addresses").
- S10, zone B: the keys of S2 and `egress.enabled: true` with `egress.peer.address`, zone A's ingress
  address recorded at S3.

`ATTESTATION_CA` is not a key of the file: it stays an environment variable of each of these runs.
The commands, in the README's form (`ZONE_VALUES` the committed file, `ZONE_VALUES_EXTRA` the day's
values), with `render` before `install` as osc.md gives them; zone B's at S2 and at S10, each with the
values of its own install:

```bash
ZONE_VALUES=deployment/helm/ztd/zones/zone-b.yaml ZONE_VALUES_EXTRA=<(<command that prints them>) \
KUBE_CONTEXT=zerotrust-b ATTESTATION_CA=<the metadata CA> scripts/install-zone/install.sh render ztd-atls-gateway
ZONE_VALUES=deployment/helm/ztd/zones/zone-b.yaml ZONE_VALUES_EXTRA=<(<command that prints them>) \
LIFECYCLE_VERIFY_RECORD=deployment/train/measurements/trust.facis.cloud/zone-b/atls-gateway.json \
TSPA_URL=https://tspa.facis.cloud/tspa-service TSPA_FRAMEWORK=trust.facis.cloud \
KUBE_CONTEXT=zerotrust-b ATTESTATION_CA=<the metadata CA> scripts/install-zone/install.sh install ztd-atls-gateway
```

Zone A's at S3 and at the upgrade right after it, each with the values of its own install:

```bash
ZONE_VALUES=deployment/helm/ztd/zones/zone-a.yaml ZONE_VALUES_EXTRA=<(<command that prints them>) \
KUBE_CONTEXT=zerotrust-a ATTESTATION_CA=<the metadata CA> scripts/install-zone/install.sh render ztd-atls-gateway
ZONE_VALUES=deployment/helm/ztd/zones/zone-a.yaml ZONE_VALUES_EXTRA=<(<command that prints them>) \
LIFECYCLE_VERIFY_RECORD=deployment/train/measurements/trust.facis.cloud/zone-a/atls-gateway.json \
TSPA_URL=https://tspa.facis.cloud/tspa-service TSPA_FRAMEWORK=trust.facis.cloud \
KUBE_CONTEXT=zerotrust-a ATTESTATION_CA=<the metadata CA> scripts/install-zone/install.sh install ztd-atls-gateway
```

The record and the two TRAIN variables are required at every install of the gateway: it goes ahead only
once the list is proven to hold the measurement of what it is about to run, by a publication no earlier install
used (osc.md, the same section). Each of the installs above therefore needs its zone's record committed with a
new `publication` and published by the writer before it: two for zone B (S2, S10) and two for zone A (S3 and
the upgrade after it), and one more for any install repeated after it failed. The records committed on 9
December carry no `publication`, and these commands are refused with them. Before the first such record is
committed, the writer runs an image whose publisher knows the field: an earlier one refuses the record and
publishes nothing. And each zone needs, once and before its first such install, the namespace where the used publications
are marked (`kubectl --context <context> create namespace ztd-publications`); without it the install is refused.

**The fallback, a window-only copy of the zone file**, only if the run with the install-time values
file fails ([osc.md](osc.md#the-attested-channel-between-the-zones), "How the values given at install
reach the installer"): a copy of the zone's committed file made for the window and kept outside the
repository, never under `deployment/helm/ztd/zones/`, which sets `atlsGateway.install: true` and the
same keys as above. `attestation.metadataCaCert` is not set in the copy: the installer gives it from
`ATTESTATION_CA`. Every later install of the release, each upgrade included, is then made from the
copy again, with the same values, and is installed alone. The command, as osc.md gives it, after
`install.sh render ztd-atls-gateway` from the same copy, without `ZONE_VALUES_EXTRA`:
`ZONE_VALUES=<the copy> KUBE_CONTEXT=<context> ATTESTATION_CA=<the metadata CA> scripts/install-zone/install.sh install ztd-atls-gateway`,
with the zone's record and the TRAIN variables of the commands above.

At every one of these installs, the fallback's included, `ATTESTATION_CA` is given as at S0: unless
`atlsGateway.values` gives it, the installer takes the certificate `ATTESTATION_CA` names as
`attestation.metadataCaCert`, and it adds the zone's `deployment/attestation/<zone.name>.json` as
`attestation.zone` (`install.sh`, lines 907 to 926, and its header on `ATTESTATION_CA`).
Zone B's fixed address of its attested ingress, `ingress.service.loadBalancerIP` at S2 (A → B step 2,
"its own fixed address"): zone B's ingress address was pinned on 15 December 2026
([observed](#observed-on-the-zones-on-15-and-16-december-2026)). Who reserved it is still to be
identified (**OPEN**).

For S1, S4 and S6 `osc.md` gives the values and the order and no command line; for S5 it gives the
reads and checks of the prerequisites of the trust-list read. The other installer commands for the
gateway are in the kind proofs (`scripts/verify-atls-gateway`, `scripts/verify-connector-channel`)
and their records.

**Check.** The "Passes when" column of the table in [B → A on the zones](osc.md#b-a-on-the-zones),
with Gate 1 after S3 there, and A → B step 6 for the cutover. The installer's S0 run names its
releases, so it judges each only by its own resources (`scripts/install-zone/README.md`, "Usage"). A
zone-wide readiness judgement for S0 is not stated in the repository.

**Rollback.** As `osc.md` gives it: the revert of both releases' values after the cutover, in the order
A → B step 6 and the paragraph after it give. The way back of the CA swap does not apply to the attested
gateways, which take the new CAs at their first install (see below). A step for which `osc.md` gives
none has none stated.

## The tamper probe's caller, from S6

Decision of 10 December 2026: the tamper scenario's probe (`scripts/scenario-tamper/probe-kubectl.sh`,
which the worker `tamper.sh` runs through `by-hand.sh`) sends its request through zone A's zone
gateway, `ztd-connector-gateway`, from S6 on. It is not a deviation from ZT-26 and no check gets an
exception: `ztd-caller` is never a row of the attested egress's `egress.callers`. For zone A from S6
this answers the two points `scripts/scenario-tamper/README.md` leaves open ("Not done here"): which
workload sends the request, and the zone gateway's pooled channel (the restart below). That README
says, of a participant zone, that `probe-caller.yaml` "has no place" and "is not applied there", and
that "Which workload sends the request is not settled"; the head of `probe-caller.yaml` says "Not on
a participant zone". Both files now mark zone A from S6 as the exception to those sentences, by the
decision of 10 December 2026 ("Zone A from S6 is the exception, by the decision of 10 December
2026"): there the file is applied as a caller of the zone gateway, never of the attested egress, whose
callers the zone files hold to the zone gateway alone, and the README says the workload is settled
for zone A from S6, and only there. Those exception sentences were added after `3cb0609f`; the
sentences they qualify are as at `3cb0609f`. Unlike the rest of this page, this section was checked
against `1d1520ed`, and its statements of `scripts/scenario-tamper/` against `3cb0609f`, which
outside `docs/` differs from `1d1520ed` only in the comments and prose of `README.md` and
`probe-caller.yaml` there and of `scripts/verify-atls-gateway/train-tamper-by-hand.sh`:
`probe-caller.yaml` and `by-hand.sh` are not in the tree at `cd082cda`. Nothing in it has run on a
zone; the pooled channel and the restarts below were measured on kind on 10 December 2026 ([record](../evidences/tamper-probe-zone-gateway-kind-2026-12-10/README.md)).

**Why the zone gateway, and why from S6.** The attested egress admits the zone gateway alone:
`scripts/ci/check-policy-l7-owner.sh` fails a zone file whose `atlsGateway.values.egress.callers` names
any account but `ztd-connector-gateway` ("every caller reaches the channel through it", its finding),
the rule `osc.md` states for zone B's stand-in caller: "zone B's traffic reaches the channel through
the Connector's zone gateway only (ZT-26)". The comment at the head of `probe-caller.yaml` says the
same: the two-zone test cluster's attested egress names the caller, a zone file's admits the zone
gateway alone, and from S6 on zone A the caller is one of zone A's zone gateway, never of the attested
egress. The zone gateway admits its callers by its own `egress.callers` (`deployment/helm/connector-gateway`,
README, "Egress": the NetworkPolicy and the AuthorizationPolicy `ztd-connector-gateway-callers`, hop
`caller-to-gateway`); an entry there is one exact service account and labels that are not empty (the
same README), and neither `check-policy-l7-owner.sh` nor `check-policy-addresses.sh` restricts which
workload it names. Run offline at `1d1520ed`: both checks on the attested-channel composition with the
entry added to its zone gateway, and `check-policy-addresses.sh` on the zone gateway's render for zone A
in the channel mode (a stand-in list, `backend`, and the entry), exit 0 with the same output as without
the entry; `check-policy-l7-owner.sh --composition` on zone A's own render with that zone gateway exits
1 with and without the entry alike, on one finding only: the attested ingress's upstream, zone A's entry
`ztd-edge`, which comes at S9, is not in the render. The zone gateway reaches the attested egress only
in its channel mode, which it takes at S6 (A → B step 5 of
[The attested channel between the zones](osc.md#the-attested-channel-between-the-zones)). Before S6
a request through it goes to zone B's entry directly, opens no attested channel, and the probe finds
no record of the verifier: the worker would answer `409 TAMPER-BASELINE-NOT-REPORTED`. The tamper
scenario therefore runs only after S6 passes (A → B step 6). The repository does not state who runs it,
or when after S6; the decision below does. Stated on 10 December 2026: the tamper journey of 11 December 2026 runs on
kind. Decision of 10 December 2026 by the project lead: on the zones, the owner of the tamper scenario
runs it right after S6 passes, in this window, and `ztd-caller` and its entry are removed at the end of
the scenario. The two stand together: the journey of 11 December 2026 on kind, before the window; the
scenario on the zones in the window. Inside "right after S6", the sequence is (decisions of 10 and
11 December 2026 by the project lead): the probe's caller installed at S6 (command steps 1 and 2) and
its checks 1 to 3; [the reads for the Trust Zone row](#the-reads-for-the-trust-zone-row-after-the-callers-checks);
the scenario with its three restarts, up to its restore; the removal of `ztd-caller` and its entry;
the token path's proof on zone A, after the restore, with the zone already restored, and before S9
([its section](#the-token-paths-proof-on-zone-a-after-the-tamper)). The owner of the tamper
scenario sends the journey's A → B call with the probe's exec (stated by that owner on 11 December
2026) and announces the end of the scenario to the owner of the mesh; the owner of the mesh then
removes `ztd-caller` and its entry ("After the scenario" below), before the token path's proof.
Decision of 11 December 2026 by the project lead: the decision's "after the tamper" means after the
scenario's restore, with the zone already restored, and the caller is removed when the owner of the
tamper scenario announces the end of the scenario, before the token path's proof. Decision of
12 December 2026 by the project lead: if the scenario's restore fails, the removal comes in two halves,
the workload at once and the zone gateway's upgrade with the kept list once the zone is restored,
before the token path's proof ("After a restore that failed" below).

**The zone gateway's values.** The zone gateway is not a release of the installer: `install.sh plan`
for zone A does not list `ztd-connector-gateway`.
It is a Helm release of its own, upgraded by `helm upgrade` (`osc.md`, row S7), so `ZONE_VALUES_EXTRA`
does not reach it. No file of the repository holds its `callers`: its file
`deployment/helm/connector-gateway/zones/zone-a.ztd-connector-gateway.yaml` sets the trust-list tunnel
only, and says that "the release's other values (callers, peer, the client certificate) are the ones
it runs with" and that the file "is applied by an upgrade that keeps them". The routing record says of
the peer only, "zone B's entry address and CA", that it was "given at install, not committed"
([connector-routing evidence](../evidences/connector-routing/README.md), "Live state left in place");
when the callers were given is not stated.
The tree names callers of the zone gateway only as examples or stand-ins: `backend` (the table of
[Zero Trust Connector routing](../architecture.md#zero-trust-connector-routing-zt-26)) and
`ztd-participant` (the CI composition,
`deployment/helm/ztd/ci/composition/zone-a.ztd-connector-gateway.yaml`); which callers the release on
zone A names is not stated in the repository, so they are read from the release first (read on the zones
on 10 December 2026: one, service account `backend`, in the precondition below). Read on the zones on
10 December 2026, the release `ztd-connector-gateway` was at revision 3, chart
`connector-gateway-0.1.0` (the tree's chart version), and its ConfigMap's `envoy.yaml` was in the
direct mode: a listener on port 8080 of every address, cluster `peer` to zone B's entry address on
port 443 with `trusted_ca` from `peer-ca.crt`, no channel mode; S6 is its change to the channel mode,
as above. A list given in a values file
replaces the release's list: Helm merges a map key by key and replaces a list (the merge `osc.md`
describes for two `-f` files). So the values given to an upgrade that names `egress.callers`
carry the whole list: the kept list (the precondition below) and `ztd-caller`.

**Precondition.** S5 passed and S6 about to start; this read and the dry run are made then, not
before the window. Zone A's commands below carry `--context zerotrust-a` or `--kube-context
zerotrust-a`. The trust domain and the callers the release runs with, read-only, and nothing else of
its values:

```bash
helm --kube-context zerotrust-a -n ztd-data get values ztd-connector-gateway -o json | jq -c '{trustDomain, callers: .egress.callers}'
```

Keep the printed `callers`. When the release's `trustDomain` is the mesh's, they are, unchanged, the
kept list (defined below). The chart builds every caller's principal from the release's own
`trustDomain` (`<trustDomain>/ns/ztd-data/sa/<account>`, `templates/policies.yaml`, the rule of
`ztd-connector-gateway-callers`, and the same for the trust-list tunnel's one caller in
`ztd-connector-gateway-tunnel` where the release has the tunnel, `egress.tunnel`, which comes at S7),
given at install and kept by `--reset-then-reuse-values`; no file of the repository holds the release's
value, and the routing record of 21 November 2026 was made on `zone-a.trust.invalid`
([zone A](../evidences/connector-routing/zone-a-2026-11-21.md)). Then the mesh's own trust domain, read
live and read-only, as the repository's scripts read it (`scripts/verify-atls-gateway/train-tamper-by-hand.sh`,
`scripts/train-resolve/zone-read.sh`: the `trustDomain:` line of the `mesh` key of the ConfigMap `istio`
in `istio-system`):

```bash
kubectl --context zerotrust-a -n istio-system get configmap istio -o jsonpath='{.data.mesh}' | sed -n 's/^trustDomain: *//p'
```

Confirm that the release's `trustDomain` is the one this prints, which should be the zone's
`zone-a.trust.facis.cloud` (`zone.trustDomain` of `deployment/helm/ztd/zones/zone-a.yaml`; the read of
9 December 2026 found it as the cluster's, see [osc.md](osc.md)).

Read on the zones on 10 December 2026: the mesh's trust domain (the ConfigMap `istio`) was
`zone-a.trust.facis.cloud`, and the AuthorizationPolicy `ztd-connector-gateway-callers` (ALLOW,
selector `app.kubernetes.io/name=ztd-connector-gateway`) named one principal,
`zone-a.trust.facis.cloud/ns/ztd-data/sa/backend`. The chart builds that principal from the release's
`trustDomain` and the entry's service account (above), so on that day the release ran under the mesh's
trust domain, not `zone-a.trust.invalid`, with one entry, service account `backend`; its `podSelector`
is not in that read. The expected case at S6 is therefore the one where the two printed domains are
the same, and the kept list the printed `callers`, expected to be that one entry; the owner of the mesh still
takes the list from the day's `helm get values` read above, which is the rule. The paragraph below is
the fallback, not the expected case per that read.

**Fallback: the release's `trustDomain` is not the mesh's.** If the release's is another one, access
moves the other way from what the change looks like: the mesh's
identities are all under its own trust domain, so the release's AuthorizationPolicies, which admit only
the principals they name, admit no real workload today: no caller of the list, and no tunnel caller,
reaches zone B through the zone gateway's channel. Setting `trustDomain: <the printed mesh trust
domain>` in the file of S6's values (command step 2; the chart's key `trustDomain`, required in the
egress role, `templates/_helpers.tpl`) newly admits every entry of the list at once, the stand-ins and
examples among them, to zone B through the channel, and the tunnel's caller where the tunnel exists,
not only `ztd-caller`. Review the printed list before that upgrade, entry by entry, and keep only the
entries that are to reach zone B; the list is the project's, not this page's. The new `trustDomain`
then stays: the removal after the scenario and a revert by an upgrade with `--reset-then-reuse-values`
whose file does not name `trustDomain` keep it, and with it the admission of whatever list they give;
a `helm rollback` to the revision before S6 restores that revision's values, the earlier `trustDomain`
included, so the list is refused again.

**The kept list.** One list, fixed here, is the one S6's file gives beside `ztd-caller` and the one
the removal after the scenario and an upgrade of the rollback give without it. When the release's
`trustDomain` is the mesh's (the expected case, per the read of 10 December 2026 above), it is the
`callers` the first command printed, unchanged, and this page's file of S6's values carries no
`trustDomain`. In the fallback, when the release's is not the mesh's, it is the reviewed entries
alone, and this page's file of S6's values carries `trustDomain: <the mesh's trust domain>` (command
step 2; step 5, row S6). No file of this page then gives the printed list again: under the new
`trustDomain` it would admit the entries the review left out. A `helm rollback` to the revision before
S6 gives no file: it restores that revision's values, the printed list with the earlier `trustDomain`,
under which the policies admit no real workload, as before S6 (see the rollback below). An S6 upgrade
in the fallback whose file leaves `trustDomain` out, which is not this page's file, keeps the printed
list under the release's own domain: the policies admit no real workload, `ztd-caller` included, so
check 3 cannot pass and the probe cannot reach zone B through the zone gateway. Command step 2, check
2, the removal after the scenario and their read-backs name the kept list; the rollback's read-backs
show the kept list or the printed one, by branch.

Then the server-side dry run of the manifest:

```bash
kubectl --context zerotrust-a -n ztd-data apply --dry-run=server -f scripts/scenario-tamper/probe-caller.yaml
```

A refusal in the dry run stops this section: the manifest is not applied, and `ztd-data` is never
relabelled or exempted for it. The dry run reaches the admission of the manifest's two objects, the
ServiceAccount and the Deployment, not of the pod: the admission policy `proxy-takes-spire-socket` matches
pods only (`deployment/helm/zone-policy/templates/validatingadmissionpolicy-proxy-spire-socket.yaml`,
`resources` `pods`, `pods/ephemeralcontainers`, `pods/status`), so it acts when the Deployment's pod is
created; a refusal then leaves `rollout status` of command step 1 waiting until its timeout, with the
reason in the events of the Deployment's ReplicaSet (`kubectl --context zerotrust-a -n ztd-data describe
replicaset -l app.kubernetes.io/name=ztd-caller`), and the manifest's objects are deleted (the
`delete` line of "After the scenario" below).

What admits it, as rendered from the committed files (`install.sh render ztd` and `render
zone-policy` for zone A): `ztd-data` carries `ztd.facis.io/plane: data` and `istio-injection: enabled`
and no `facis.ztd/admission-proof`, since `zone-a.yaml` leaves `admission.enforceDataPlane` at the
chart's `false` (`deployment/helm/ztd/values.yaml`). The Gatekeeper constraints select only
namespaces with that label (`deployment/admission/constraints/`), so they do not select `ztd-data`.
`zone-policy`'s admission policies `proxy-takes-spire-socket` and `l7-owner-is-the-mesh` bind every
plane namespace; by this page's reading the manifest carries none of the annotations the first
refuses (it carries `sidecar.istio.io/nativeSidecar`), and its pod gets its identity from the
ClusterSPIFFEID `plane-workloads` by its label `spiffe.io/spire-managed-identity: "true"`. The image is
`CURL_IMAGE` of `scripts/tools/pins.env`, from `docker.io`: in a namespace under the admission label it
would be refused, as the admission preflight of 22 November 2026 lists `docker.io` images of
`ztd-data` as `ADM-REGISTRY-DENIED` "for comparison"
(`docs/evidences/tenants-zone-a-2026-11-22/admission-preflight.txt`). Read on the zones on 10 December
2026, `ztd-data` on zone A carried `istio-injection=enabled`, `ztd.facis.io/plane=data`,
`ztd.facis.io/zone=zone-a` and the Helm chart label `ztd-0.4.0`, and no `facis.ztd/admission-proof`;
the four constraints, all `deny`, select only namespaces with that label (zone A's were `ztd-adm-001`
and `ztd-adm-002`), so on that day they did not select `ztd-data` and the caller's `docker.io` image
was outside them. The server-side dry run above stays the check on the day.

**Command.** In this order:

**Command step 1. The manifest, before S6's upgrade of the zone gateway.**

```bash
kubectl --context zerotrust-a -n ztd-data apply -f scripts/scenario-tamper/probe-caller.yaml
kubectl --context zerotrust-a -n ztd-data rollout status deploy/ztd-caller --timeout=240s
```

Until the upgrade the zone gateway's mesh rule names its earlier callers only, so the caller is
refused there (a `403` "RBAC: access denied" from the zone gateway's proxy, as for the impostor of
the [routing record on zone A](../evidences/connector-routing/zone-a-2026-11-21.md)), and it has no
lane out of the cluster.

**Command step 2. The `callers` entry, in S6's upgrade of the zone gateway.** `osc.md` gives S6's
values (`egress.channel.enabled`, `egress.peer.serverName`) and no command line. The file of S6's
values, kept outside the repository, also gives the whole list, and `trustDomain` in the fallback
only (the kept list above):

```yaml
# Only in the fallback, where the release's trustDomain (the precondition's first command) is not the
# mesh's (its second command); left out in the expected case, where they are the same:
# trustDomain: <the mesh's trust domain, as the precondition's second command printed it>
egress:
  callers:
    # every entry of the kept list (above): the printed callers, unchanged, in the expected case; the
    # reviewed entries in the fallback. Then:
    - {serviceAccount: ztd-caller, podSelector: {app.kubernetes.io/name: ztd-caller}}
```

The upgrade, in the form `osc.md` gives for S7 (this page's form for S6):

```bash
helm --kube-context zerotrust-a -n ztd-data upgrade ztd-connector-gateway deployment/helm/connector-gateway \
  --reset-then-reuse-values -f <the file of S6's values>
```

`--reset-then-reuse-values` resets the values "to the ones built into the chart, apply the last
release's values and merge in any overrides from the command line via --set and -f" (`helm upgrade
--help`, Helm v4.3.0). An upgrade whose file does not name `egress.callers`
keeps the list the release holds, and one whose file names it gives the whole list again. S7 is after
this window, and the removal ("After the scenario" below) comes in the window, except the zone
gateway's upgrade after a restore that failed when the zone is not restored within the window, which
moves to the morning of 15 December 2026 (decision of 12 December 2026 by the project lead); where
S7 falls against that morning is not stated.
S7's upgrade (`--reset-then-reuse-values -f zones/zone-a.ztd-connector-gateway.yaml`, `osc.md` row S7)
passes a file that does not name `egress.callers`, so it keeps whatever list the release holds then.
Read the list back after every upgrade and every rollback of the release (check 2's first line).

**Command step 3. The probe's variables**, for `scripts/scenario-tamper/by-hand.sh` (its README, "By
hand"), in the shell it runs from:

```bash
export TAMPER_PROBE_NAMESPACE=ztd-data TAMPER_PROBE_CALLER=deploy/ztd-caller TAMPER_PROBE_CALLER_CONTAINER=caller
export TAMPER_PROBE_URL=http://ztd-connector-gateway:8080/echo
```

The first three are the defaults of `probe-kubectl.sh`; `TAMPER_PROBE_URL` replaces its default
`http://ztd-atls-gateway-egress:8080/echo`, the attested egress, which does not admit `ztd-caller`.
`TAMPER_PROBE_GATEWAY_SELECTOR` and `TAMPER_PROBE_GATEWAY_CONTAINER` keep their defaults: the record the
probe reads is still the attested egress's own (`decision`, `peer`, `train`). `/echo` is the path of
the kind stand-in; on the zones the request goes through zone B's entry to its upstream, zone B's
Participant, whose answer to it is not stated in the repository. The probe does not read the answer
(`probe-kubectl.sh`: "The request's own result is not looked at").

**Check.** Three checks, each read-only but the call of check 3.

**Check 1. The caller ready with its proxy** (`istio-proxy` is a native sidecar, an init container):

```bash
kubectl --context zerotrust-a -n ztd-data get pods -l app.kubernetes.io/name=ztd-caller \
  -o jsonpath='{range .items[*]}{.metadata.name}{" "}{range .status.initContainerStatuses[*]}{.name}={.ready}{" "}{end}{range .status.containerStatuses[*]}{.name}={.ready}{" "}{end}{"\n"}{end}'
```

Passes when one pod prints `istio-proxy=true` and `caller=true`.

**Check 2. The release and its two objects name it:**

```bash
helm --kube-context zerotrust-a -n ztd-data get values ztd-connector-gateway -o json | jq -c '.egress.callers'
kubectl --context zerotrust-a -n ztd-data get networkpolicy ztd-connector-gateway-callers -o jsonpath='{.spec.ingress[*].from[*].podSelector.matchLabels}{"\n"}'
kubectl --context zerotrust-a -n ztd-data get authorizationpolicy ztd-connector-gateway-callers -o jsonpath='{.spec.rules[*].from[*].source.principals}{"\n"}'
```

Passes when the list is the kept list's entries and `ztd-caller`, the NetworkPolicy names
`{"app.kubernetes.io/name":"ztd-caller"}` and the AuthorizationPolicy
`<trust domain>/ns/ztd-data/sa/ztd-caller` beside one principal for each other entry of the kept list,
all under one trust domain, as the chart renders them at `1d1520ed`. The trust domain to expect, by
case of the kept list:

- the expected case, the release's `trustDomain` the mesh's: the one the precondition printed for
  both, which the read of 10 December 2026 found to be `zone-a.trust.facis.cloud` (the policy's one
  principal on that day: `zone-a.trust.facis.cloud/ns/ztd-data/sa/backend`);
- the fallback, S6's file setting the mesh's: the mesh's, as the precondition's second command printed
  it, for every principal, the reviewed entries' and `ztd-caller`'s;
- the fallback with an S6 file that leaves `trustDomain` out (not this page's): the release's own
  domain, as the precondition's first command printed it, not the mesh's. The principals then match no
  workload, check 3 fails and the probe cannot work through the zone gateway: stop the scenario here.

**Check 3. One call through the zone gateway, and its record:**

```bash
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
kubectl --context zerotrust-a -n ztd-data exec deploy/ztd-caller -c caller -- curl -s -m 20 -o /dev/null -w '%{http_code}\n' "http://ztd-connector-gateway:8080/echo?msg=caller-check"
kubectl --context zerotrust-a -n ztd-data logs deploy/ztd-connector-gateway -c envoy --since-time="$since" | grep caller-check
```

Passes when the zone gateway's record holds the request: `role` `egress:zone-b`, `path` with
`msg=caller-check`, `tls` `TLSv1.3`, `status` the answer zone B gave (the record's fields:
`gateway.accessLog` in the chart's `_helpers.tpl`). What that answer is on the zones is not stated;
`osc.md`'s pass for S6 is A → B step 6, "a call through every zone B node is answered", and this
call is not that check. A `403` "RBAC: access denied" with no record of the zone gateway means the
entry is not in force. A record may appear a few seconds after the call; read again if none is
printed.

The reads for the Trust Zone row come next, after check 3 and before the scenario's first restart
([their section](#the-reads-for-the-trust-zone-row-after-the-callers-checks)).

**After the scenario.** The caller is the scenario's, not a standing workload: once the tamper scenario
has ended with a restore that succeeded, the entry and the workload are removed, in the reverse order of the commands. First the zone gateway's upgrade with the
list without `ztd-caller`, the command of step 2 with a file whose `egress.callers` is the kept list,
then the read-back; then the manifest's objects, then a check that both are gone. The owner of the
mesh, who installs the caller and its entry at S6, removes them so, with the zone gateway's upgrade
and the `kubectl delete -f` below, when the owner of the tamper scenario announces the end of the
scenario, and before the token path's proof
([its section](#the-token-paths-proof-on-zone-a-after-the-tamper)) (decision of 11 December 2026 by
the project lead):

```bash
helm --kube-context zerotrust-a -n ztd-data upgrade ztd-connector-gateway deployment/helm/connector-gateway \
  --reset-then-reuse-values -f <a file whose egress.callers is the kept list>
helm --kube-context zerotrust-a -n ztd-data get values ztd-connector-gateway -o json | jq -c '.egress.callers'
kubectl --context zerotrust-a -n ztd-data get authorizationpolicy ztd-connector-gateway-callers -o jsonpath='{.spec.rules[*].from[*].source.principals}{"\n"}'
kubectl --context zerotrust-a -n ztd-data delete -f scripts/scenario-tamper/probe-caller.yaml
kubectl --context zerotrust-a -n ztd-data get deployment,serviceaccount,pods -l app.kubernetes.io/name=ztd-caller
```

Done when the list is the kept list, the AuthorizationPolicy names no `ztd-caller` principal and
the last line prints `No resources found in ztd-data namespace.` Decision of 10 December 2026 by the
project lead: `ztd-caller` and its entry are removed at the end of the scenario. This page's moment
for it, above, refines that: once the scenario has ended with a restore that succeeded, which the
announcement of its end follows, and before the token path's proof (decision of 11 December 2026 by
the project lead). For a scenario whose restore failed, the paragraph below applies (decision of
12 December 2026 by the project lead).

**After a restore that failed.** Decision of 12 December 2026 by the project lead: if the scenario's
restore fails, the two halves of the removal are taken apart, and the reverse order above does not
hold.

1. The workload goes at once: the `kubectl delete -f scripts/scenario-tamper/probe-caller.yaml`
   above and the check that nothing is left (the last line prints
   `No resources found in ztd-data namespace.`). It touches neither the zone gateway nor the tampered
   zone, and it closes what matters: nothing is left to call zone B's entry through the zone gateway
   as `ztd-caller`.
2. The zone gateway's upgrade with the kept list (the `helm upgrade` above with a file whose
   `egress.callers` is the kept list, and its read-back) waits for the restored zone: it comes right
   after the restore by hand, before the token path's proof. If the zone is not restored within the
   window, it moves to the morning of 15 December 2026, before the token path's proof, which moved
   there by the decision of 11 December 2026. Until then, the list's `ztd-caller` entry names a
   service account that no longer exists. Done when the list is the kept list and the
   AuthorizationPolicy names no `ztd-caller` principal.

With a restore that succeeded nothing changes: the reverse order of the commands, as above.

**What the caller can reach.** The zone gateway treats its callers alike: its mesh rule admits a
caller by principal and port alone (`templates/policies.yaml`, `ztd-connector-gateway-callers`), and
its route sends any method and path to the peer (`templates/config.yaml`, a route on the prefix `/`).
So whoever can run a command in `ztd-caller` can send any request to zone B's entry, as every caller of
the zone gateway can. Zone B sees such a request as zone A's zone gateway: it arrives on that gateway's
TLS with that gateway's client certificate (`deployment/helm/connector-gateway/README.md`, the entry behind the channel:
"the client certificate the entry sees is the peer gateway's own"), and nothing tells it apart from the
Connector's own traffic. The zone gateway's own access record has no field for the caller either
(`gateway.accessLog`, `templates/_helpers.tpl`: time, role, peer, method, authority, path, tls, status,
flags, upstream, user agent and request id).
Who may `kubectl exec` into `ztd-data` is the cluster's RBAC, which the repository does not state.

**Rollback.** In the same order as the removal of "After the scenario" above (the zone gateway's
upgrade, then the manifest's objects). When the cutover itself is reverted
([step 5](#5-the-gateways-s0-to-s6), the revert of `osc.md`), the revert's own values name no callers
(`osc.md`, "the rollback is reverting both releases' values"), and an upgrade with
`--reset-then-reuse-values` whose file does not name `egress.callers` keeps the list of S6, `ztd-caller`
included: the revert's file therefore names `egress.callers`, the kept list without `ztd-caller`, or
the revert is a `helm rollback` to the revision before S6, which drops it. What each branch's read-back
shows:

- The upgrade whose file names `egress.callers`: the kept list without `ztd-caller`, under the
  `trustDomain` S6 left, which `--reset-then-reuse-values` keeps. Where that is the mesh's (as it was,
  or as S6's file set it), the policies admit the list the file gives, which is why that list is the
  kept list; a file that also sets `trustDomain` back to the earlier one makes them admit no real
  workload, as before S6.
- The `helm rollback` to the revision before S6: that revision's values, the printed list and the
  release's earlier `trustDomain`. Where S6's file did not set `trustDomain`, the printed list is the
  kept list and the domain is unchanged. Where S6's file set the mesh's, the policies again name the
  printed list under the earlier domain and admit no real workload, as before S6.

After every branch of the rollback, read the list back (the second line above), and the release's
`trustDomain` (the precondition's first command), before anything else.

Either leaves the release's revisions that name `ztd-caller` in its history (a `helm rollback` to one of
them admits the account again, with no workload until the manifest is applied again), and the records
of its requests in the logs of zone A's zone gateway and attested egress and of zone B's entry and
Participant.

**The pooled channel and the restart.** Read from the code at this commit, and measured on kind on
10 December 2026 by `scripts/scenario-tamper/gateway-pool-kind.sh` at `b65e45fe`, a commit from before a
rebase that `a4429bcc` carries, the script the same byte for byte ([record](../evidences/tamper-probe-zone-gateway-kind-2026-12-10/README.md): two
kind clusters, the composition of `scripts/verify-connector-channel`, stand-in workloads, the path
`/echo`, cache windows of 12 and 60 s, one run of each step); not measured on the zones. The attested egress opens one attested channel per accepted TCP connection
(`internal/connectorgateway/gateway.go`, lines 146 to 166, and `forward`, lines 193 to 223: one
`atls.Dial` per connection, then its `established` record) and checks the peer's measurement, TRAIN
included, only in that handshake (`internal/atls/conn.go`, `verdict`, lines 227 to 248). A channel ends
at its `ValidUntil` (`gateway.go`, line 217), the earlier of the attestation's time plus the channel
lifetime, 15 minutes by default (`internal/atls/config.go`, line 23), and the end of the peer's evidence
(`internal/atls/peer.go`, line 60). The zone gateway keeps HTTP/1.1 connections to the attested egress
in a pool, the cluster `peer` (`deployment/helm/connector-gateway/templates/config.yaml`, lines 94 to
131): each is closed after `max_connection_duration`, from `egress.peer.maxConnectionDuration`, 14
minutes when empty in the channel mode (`_helpers.tpl`, line 163), "once idle; a request in flight
finishes" (`values.yaml`); the chart sets no idle timeout and no cap of requests per connection; Envoy
runs `--concurrency 2` (`workload.yaml`, line 54), one pool per worker; the tunnel has a pool of its own
(`config.yaml`, line 111). So a call through the zone gateway can ride a channel opened before the
peer's measurement changed in TRAIN, and then shows neither a refusal nor a new `established` record.
On kind it did: after the tamper, ten calls through a warm zone gateway were answered `200` and the
attested egress wrote no decision, and the worker's baseline and restore probes through it found no
record (`409 TAMPER-BASELINE-NOT-REPORTED`, `502 TAMPER-RESTORE-NOT-PROVEN`). A request goes to the
Envoy worker of the connection it arrives on, and on kind the requests arrived over the pooled
connections of the caller's and the zone gateway's sidecars (two each, read once after the retry
step), so the caller does not choose which worker's pool serves it: in one sequence of five calls after
the tamper, three were answered (`200`) with no decision and two opened channels and were refused
(`503`), consistent with two worker pools, one empty; no per-worker count was read. That reuse is how every Connector call through the zone gateway behaves, not something this section
introduces: the repository bounds the window of an established channel by the channel's lifetime
([Staleness matrix](../architecture.md#staleness-matrix), row "Trust list / measurement": "≤ 300 s +
channel lifetime 15 min ⇒ ≤ ~20 min for an established channel"). The restarts below are hygiene for
the scenario's probe and the journey's call, not a fix of that window. The runbook restarts zone A's
zone gateway at three moments:

```bash
kubectl --context zerotrust-a -n ztd-data rollout restart deploy/ztd-connector-gateway
kubectl --context zerotrust-a -n ztd-data rollout status deploy/ztd-connector-gateway --timeout=300s
for _ in $(seq 1 120); do
  [ "$(kubectl --context zerotrust-a -n ztd-data get pods -l app.kubernetes.io/name=ztd-connector-gateway -o name | wc -l)" -eq 1 ] && break
  sleep 1
done
kubectl --context zerotrust-a -n ztd-data get pods -l app.kubernetes.io/name=ztd-connector-gateway
```

`rollout status` returns once the new pod is ready, while the replaced pod still serves through its
`preStop` sleep (`workload.yaml`, lines 64 to 66) with its pool; a request sent then can ride that pool.
The loop waits until one pod is left (at most 120 s); the last line shows it. The restart is done when
it lists one pod, the new one; until then nothing is sent through the zone gateway.

1. **Before the baseline probe**: immediately before `by-hand.sh tamper`. The worker's baseline probe
   comes after the writer's Lease and, when it replaced a live writer, its quiet period of 90 s
   (`tamper.sh`, lines 421 to 428 and 458). After the restart the probe's request finds no pooled
   connection and opens a channel, whose record under the published entry the worker requires; a probe
   that rides an older channel finds no record, and the worker answers `409
   TAMPER-BASELINE-NOT-REPORTED`, having changed nothing.
2. **Before the journey's A → B call**: after the tamper's result, which comes after its cache window
   (`tamper.sh`, line 506), and before the journey's first call. The journey's call then opens a channel
   under the tampered entry, and the attested egress refuses it (`refused`, with the TRAIN check's
   `code`), instead of riding the channel the baseline probe opened, which can stay in the pool for 14
   minutes.
3. **Before the restore probe**: the probe runs inside `by-hand.sh restore`, after the restore's cache
   window (`tamper.sh`, lines 628 to 639). From a second terminal, once the restore prints its
   `cache-expiry` event as `running`, run the restart's lines above. The probe then opens a channel
   under the restored entry; one that rides an older channel finds no record, and the worker answers
   `502 TAMPER-RESTORE-NOT-PROVEN` and keeps the lock. The restart, the replaced pod gone, must end
   before the cache window (`TAMPER_TTL_SECONDS`, 300 s on the zones) does. When nothing has been sent
   through the zone gateway since the restart of moment 2, every channel since then was refused and
   the pool holds none; this restart then guards against a call sent during the restore.

Each restart guarantees only that the next request opens a new channel: no other A → B call may cross
the zone gateway between the restart and the probe or the journey's call, since a connection it opens
in either worker's pool can carry the next request. On kind each moment behaved as written: after the
restart before the tamper the baseline was proven every time (four tampers); after the restart before
the journey every call was refused, `503` with two `refused` records `CHAN-MEASUREMENT-MISMATCH` each
(the route's one retry), twenty calls in two cycles; the restore restarted inside its 60 s cache window
was proven. Without moment 3's restart, after moment 2's restart and its refused calls, the restore was
proven too: the pool held no channel. The zone gateway runs one replica (`workload.yaml`, line 20) with
no update strategy set, a `preStop` sleep of 5 s and the comment "A replaced pod keeps serving while the
network drops its endpoint, so a rollout loses no call" (lines 64 to 66). The cost measured on kind,
once: 182 calls, one every 0.8 s across a restart, all answered `200`; the first through the new pod
took 0.14 s, waiting for its attested handshake, against 0.011 to 0.079 s (median 0.018 s) for the
others; a restart took 12 to 35 s until one pod was left (13 restarts). Not measured on a zone. The
tunnel's reads are not in this window: the tunnel port comes at S7 and its one caller, zone A's entry,
at S9 (`osc.md`, rows S7 and S9). From S9 on, a restart cuts a read in flight, which the reader retries
after 5 s, doubled up to 60 s, while zone A's entry admits from the list it holds for at most 5 minutes
([osc.md](osc.md#b-a-on-the-zones), "How long zone A admits without a read"), and a tunnel read's own
channel can put an `established` record into the probe's window, which `probe-kubectl.sh` would take
(it keeps the last record for the peer). On kind the one read that fell during a restart was not cut and
was verified (consistent with the replaced pod serving it while it drained); a restart that cuts a read
was not seen. Two alternatives, each measured once on kind, at its own step of the measurement. The probe
retried with a cap (step `retry`, at most 20 tries and 300 s): repeated until the attested egress
records a new decision for the peer, which happens only when a pooled connection closes or a new one is
opened. Before the tamper it reached its cap, 20 tries in 249 s with no record, so the tamper stopped
with `409`; after the tamper and at the restore it got a record after 2 tries (17 s) and 4 tries
(40 s), consistent with a try landing on a worker whose pool was empty. A short `egress.peer.maxConnectionDuration`
(step `mcd`, 1m), which the chart refuses at 14m30s or more in the channel mode (`_helpers.tpl`, line
34): it bounds how old a pooled channel can be and changes the release's values; on kind it opened no
channel in 180 s idle and one every 61 s under one call every 2 s, and the first call after the
tamper's result was refused, the pooled channel being older than 60 s by then. It was not measured on
the probe before the tamper or at the restore, and it does not by itself make the next probe open a
channel within less than its duration. This page keeps the restart at the three moments: it is the one
of the three measured at all three moments, and it worked at each; the retry did not reach a record
before the tamper, and the duration was not measured on the probe.

Decision of 10 December 2026 by the project lead: the restart of zone A's zone gateway at the three
moments stays, as above. The reason given with the decision: the measurements show that a connection
duration of 1 minute does not guarantee a new decision. What the record shows, which is narrower:
under steady calls one channel every 61 s, the first call after the tamper's result refused because
the pooled channel was older than 60 s by then, once; not measured on the probe before the tamper or
at the restore; and its section "What it does not prove" reads "nor does the setting make a probe
open a channel within less than its duration"
([record](../evidences/tamper-probe-zone-gateway-kind-2026-12-10/README.md)). The record does not state that the duration does not guarantee a new decision; that is the
decision's reason. The alternatives' measurements stay as reported above. None of the three is
measured on the zones.

## The reads for the Trust Zone row, after the caller's checks

Decision of 11 December 2026 by the project lead: after the checks of `ztd-caller` (checks 1 to 3 of
[the probe's section](#the-tamper-probes-caller-from-s6)) and before the tamper scenario's first
restart (moment 1), never between the scenario's `tamper` and `restore`, the owner of the TRAIN
publication takes the two reads that the Trust Zone row (Annex A, ZT-03) needs:
`scripts/train-resolve/trust-zone-read.sh`, in one run across both zones, and
`scripts/verify-atls-gateway/zone-record.sh`, the channel's record at both ends, zone A's attested
egress and zone B's attested ingress.

Step 4 does not serve the row. The row's condition, stated on 7 December 2026, asks for the
resolution made by workloads on both zones in one run, both contexts recorded, the positives on both
sides and the outside name refused in the same run; step 4 is two runs, one per zone, before the
gateways. The row also needs the channel's record at both ends, which exists only after S6. The
channel A → B of S6 is enough for the row (the decision). Between `tamper` and `restore` TRAIN holds
the tampered value, so by this page's reading the accepted case of the first read would fail there.

Both reads only read: nothing in either zone is changed (their headers, "Reads only").

**Precondition.** Each `--out` a directory of its own outside the checkout: both write a
`verdict.txt`, `trust-zone-read.sh` removes what an earlier run left in its directory, and records
inside the repository count as uncommitted files of the tree (the header of `trust-zone-read.sh`);
the token path's proof, later, wants a checkout with no local changes. `zone-record.sh` needs kubectl,
python3 with PyYAML and a jq that keeps a long number's text, jq 1.7 or later; it refuses jq 1.6 (its
header).

**Command.**

```bash
ZONE_A_KUBECONFIG=<zone A's kubeconfig> ZONE_B_KUBECONFIG=<zone B's kubeconfig> scripts/train-resolve/trust-zone-read.sh --out <dir of the trust read>
KUBECONFIG=<one file with both contexts> ZONE_A_CONTEXT=zerotrust-a ZONE_B_CONTEXT=zerotrust-b scripts/verify-atls-gateway/zone-record.sh --out <dir of the channel record>
```

`zone-record.sh` takes both contexts from one `KUBECONFIG` (its header). Two kubeconfig files that
give their user entry one name cannot be joined as they are (the header of `trust-zone-read.sh`).
This page's way, not stated in the repository: the second read uses a temporary file in which each
user entry carries its context's name, deleted right after.

**Check.** Each passes when it exits 0, the number of its failed checks (their headers). The first
read: each zone passes its checks under one run identifier, and the two records come from two
clusters (`verdict.txt`). The second: `verdict.txt` records one channel at both ends as established
after mutual attestation, TLS 1.3, with the same channel binding, each end naming the other zone's
gateway and the TRAIN entry that vouched for it (its header).

**Rollback.** None needed: both read only.

The row itself moves in a later change, outside this window.

Decision of 11 December 2026 by the project lead: these two reads, taken in the window on both zones in one run, also cover the mutual resolution of the complete-zone checks of 15 December. What stays for 15 December is the dependency checks only.

## The token path's proof on zone A, after the tamper

Decision of 10 December 2026: the proof of the token path's slice on zone A
([token-path-zone-a-2026-12-07](../evidences/token-path-zone-a-2026-12-07/README.md)) runs again in zone
A's window, from the candidate with no local changes, "right after the probe's caller is installed";
the decision of 11 December 2026 by the project lead refines that place: it runs after the tamper and before S9, after the probe caller's
checks and [the reads for the Trust Zone row](#the-reads-for-the-trust-zone-row-after-the-callers-checks).
"After the tamper" means after the scenario's restore, with the zone already restored, and the probe's
caller is removed before it, when the owner of the tamper scenario announces the end of the scenario
(decision of 11 December 2026 by the project lead). It runs only with the zone restored. If the
tamper scenario's restore fails, any operator holding the Lease restores the zone by hand, as decided
on 9 December 2026 (as the decision of 11 December 2026 recalls it; the repository lets any operator
call the restore, not only the one who tampered: [Scenarios, Tamper](../scenarios.md#tamper) and
`scripts/scenario-tamper/README.md`), and the token path's proof follows right after. If the zone is
not restored within the window, the token path's proof moves to the morning of 15 December 2026,
before the dependency checks, and nothing runs on a tampered zone (decision of 11 December 2026 by the
project lead). In both cases the zone gateway's upgrade with the kept list, the second half of the
caller's removal, comes before it, right after the restore by hand or on that morning, and the
probe's workload is already gone, removed at once (decision of 12 December 2026
by the project lead; "After a restore that failed" in
[the probe's section](#the-tamper-probes-caller-from-s6)). It runs once, in
this window, and is not repeated after S9; its record is that run's (decision of 10 December 2026 by
the project lead, as the owner of the token path stated it on 11 December 2026). Like
the section before it, this section was checked against `1d1520ed`. Nothing in it has run on a zone.

**What runs again, and what does not.** The proof is the command `prove` of
`scripts/install-token-path/install.sh`: "the checks that decide row ZT-73 (authorized upstreaming) on
the installed slice" (its header, lines 7 to 20). The slice is the five releases `ztd-postgres`,
`ztd-connector`, `ztd-token-store`, `ztd-resource` and `ztd-participant` in `ztd-data` (line 91), behind
the zone's `ztd-guard`. The zone file states they are "in the zone since 7 Dec 2026" (the comment on
`guard` in `zone-a.yaml`). Read on the zones on 10 December 2026, the releases of `ztd-data` on zone A
were these five, each at revision 1 (`ztd-connector` chart `connector-0.2.0`, `ztd-token-store`
`token-store-0.3.0`, `ztd-participant` `application-service-0.2.0`, as in the record's
`environment.json`), `ztd-guard` at revision 5 (4 in that record) and `ztd-connector-gateway` at
revision 3: no `ztd-edge`, and no attested egress or ingress yet. The rerun is `prove` alone, and it
installs and upgrades nothing:

- `prove` stops unless the five releases and `ztd-guard` are deployed (lines 1129 to 1133), and changes
  no release. `install` refuses a slice that is there: its preflight reads each deployed release, the
  objects the install made and the claim `ztd-postgres` as not ready (lines 608 to 616, 629, 636 to
  639). With `--resume` it keeps a deployed release (line 884). Installing the slice again would take
  `uninstall --yes`, which removes the five releases and the Secrets and ConfigMaps the install made,
  and the claim deleted by hand (line 1452). The tree gives no reason for that, and this page does not do it.
- The script does not touch OpenBao: "Not here: OpenBao" (lines 72 to 74), and `uninstall` leaves
  `ztd-openbao` (line 1453). On 7 December 2026 the store was started over by hand before the install,
  from [Secrets, Teardown](../secrets.md#teardown), "The store alone" (the record's table, 16:54 to
  16:57). That step is not repeated. It is for a store "used by nothing yet", and "Everything the old
  store held is gone: never on a store a workload uses" (the same section). Since 7 December the slice's
  connector and token store sign with the keys `connector-at` and `ztd-token-store` that the bootstrap
  created then. The store also keeps the token store's upstream tokens under its key-value prefix
  (`store.kv_prefix` of `deployment/helm/values/token-path/zone-a/slice.json`).
- What changed in the store's block since 7 December: on 9 December 2026 `openbaoKubernetesAuth` of
  `zone-a.yaml` gained the verification service's role `ztd-verification-service` and its key
  `verification-service-outcome`. The roles `ztd-connector` and `ztd-token-store` and their keys did not
  change. That change does not restart OpenBao. Rendered offline with the candidate's installer and
  chart (`install.sh render ztd-openbao`; neither the chart's templates nor the installer's
  `ztd-openbao` step changed since the record's commit), from `zone-a.yaml` as at the record's commit
  and as at `1d1520ed`, the StatefulSet `ztd-openbao` is the same in both, its pod template included. What differs is the ConfigMap
  `ztd-openbao-bootstrap-kubernetes-auth` (the new role's, policy's and key's bodies), the bootstrap
  Job's name and its `AUTH_HASH`. An upgrade of `ztd-openbao` from the candidate therefore runs the
  bootstrap Job again, under its new name; the StatefulSet is not changed. The verification hook
  `ztd-verify-openbao` (`post-install,post-upgrade`,
  `deployment/helm/ztd-openbao/templates/verify-hook.yaml`) runs only once the release's regular
  resources are ready (`templates/bootstrap.yaml`, lines 2 to 4), so not on an upgrade whose Job fails. The Job
  finds the store `configured` with another recorded hash and exits with "the Kubernetes auth
  configuration is not applied to this store" (`templates/_helpers.tpl`, lines 467 and 468; the
  chart's table, `templates/bootstrap.yaml`, lines 31 to 33), retried up to its `backoffLimit` of 3
  (line 239). The zone installer waits for the Job (`wait-for-jobs`, `scripts/install-zone/install.sh`,
  line 277) and deploys through `scripts/lifecycle.sh`, which rolls a failed upgrade back
  (`--rollback-on-failure`, lines 42 and 221 to 227). So the upgrade fails until the administrator's
  step ([step 2](#zone-a)) is taken, and the server keeps running with its data.
  Whether the failed Job, its log and the new bodies of the ConfigMap are still on the zone after that
  rollback is not stated in the repository: the kind proof of the refused upgrade runs `helm upgrade`
  without a rollback (`scripts/verify-openbao-kubernetes-auth/verify.sh`, lines 204 to 215). Both the
  bodies and the hash are in the offline render; the hash, the rendered `AUTH_HASH`, is
  `ab3cf372ac4c06a1` from `zone-a.yaml` at `1d1520ed`. The record's `environment.json` reads `"tree": "dirty"`, but `prove` writes
  it at its end, 17:09, from `git status` then (`install.sh`, lines 1356 and 1357), and the record says
  the script was changed after the first `prove` at 17:02 ("It now states the probe as deployed"): it
  does not show the tree of the store's install at 16:54 to 16:57. What the release on the zone runs is
  read on the zone, not from this render.

This window restarts OpenBao in step 2, not here. `roll-proxies.sh` suggests the restart of
OpenBao's StatefulSet (update strategy `RollingUpdate`) while its proxy is not on the pinned image (`scripts/install-zone/README.md`,
"Upgrading a zone in place"), and the server is meshed. After that restart it stays sealed until
`scripts/secrets/unseal.sh` runs ([step 2](#zone-a)).

**Who uses zone A's OpenBao.** From the committed zone file at `1d1520ed`, whose plan lists the same 16
releases as at [step 2](#zone-a):

- the slice's `ztd-connector` and `ztd-token-store`, each logging in with Kubernetes auth;
- the release's own bootstrap Job and verification hook (`ztd-verify-openbao`), which run at an install
  or upgrade of `ztd-openbao`.

`statusList`, `verificationService` and `seedCredential`, which would use it, are `install: false`, and the
zone file sets no `openbaoServiceTokens`. The charts of the zone gateway, the attested gateway, the
enrolment server, the attester, the guard, the TCR and the tenants do not name OpenBao. The tamper
scenario's writer client comes from zone B's OpenBao: unless `BAO_KUBECONFIG` says otherwise,
`by-hand.sh` gives `client-openbao.sh` zone B's kubeconfig, the writer's zone (lines 337 and 343).

Stated on 10 December 2026: nothing else uses zone A's store; the TCR and the connector's zone gateway
do not refer to it, and no token was issued from it by hand. The tree agrees for everything else this
window installs up to S6, the window's own upgrade of `ztd-openbao`, the store's own release, aside
(the list above; the charts and renders in
[the variant](#variant-the-slice-reinstalled-on-a-new-store), "Who uses zone A's store"). A token
issued by hand is not something the tree can show; that one rests on the statement.

While zone A's OpenBao is sealed or down, the connector's and the store's readiness check `signing_key`
answers `unreachable` and the pod leaves Ready without a restart. It comes back on the next successful
login ([Secrets, Kubernetes auth](../secrets.md#kubernetes-auth), "The workload side"), and until then
the token path refuses.

**Order against the provisioning of the revocation scenario.** Decision of 10 December 2026: in the
window the token path's rerun comes first and the provisioning of the revocation scenario on zone A
(`scripts/install-zone/provision-revocation.sh`, whose header says "The phases follow the window's
order, each after the install it depends on", lines 8 to 10, and names neither the window nor a place
in this page's order) after it. The place of the
rerun, after the tamper, that is after the scenario's restore and the caller's removal, stands as
decided (decision of 11 December 2026 by the project lead). Stated
on 10 December 2026: no phase of that
script was run with `--apply` on zone A, and a read of zone A that day found no status-list or
seed-credential Secrets and no verification-service database there. The zone's owner runs every
phase of the provisioning with `--apply` in this window, after the rerun, with the four installs its
phases name (decision of 12 December 2026 by the project lead). Right after it, in this window and by
the zone's owner, the switch of the token store to the presented credential:
`scripts/install-token-path/install.sh revocation-route --values deployment/helm/values/token-path/zone-a`
(`--dry-run` first), which registers the store's route `participant-reader`, writes its acquisition
and the connector's trust of the verifier, and upgrades `ztd-token-store` to release v0.1.0-rc.5's
image (the retire and acquire endpoints) and `ztd-resource` and `ztd-participant` with the runner as
their reset caller; then `install.sh prove` once more on the fixture routes. Its rehearsal on kind is
`scripts/verify-revocation-route/verify.sh`. Its undo is `revocation-route --rollback`, which rolls the
three releases back to the revisions it recorded before the switch (decision of 12 December 2026 by
the project lead). S9 runs after the demonstration of 18 December 2026, so the Participant stays in token mode with the runner as its reset caller until then (decision of 12 December 2026 by the project lead): S9 upgrades `ztd-participant` from
`zones/zone-a.ztd-participant.yaml` (`http-sample` mode, caller `ztd-edge`) without
`--reuse-values`, which replaces the switch's reset caller and takes the Participant out of token
mode, so the runner's `reset-participant` and `observe-bootstrap` no longer apply after S9; and a
rollback of S9 names the revision read before S9, which after the switch is no longer revision 1, so S9 reads that revision on the day. The tree's reason for this order concerns a reinstall, which
the rerun is not: a reinstall after the provisioning would lose its work
([the variant](#variant-the-slice-reinstalled-on-a-new-store), not taken).

**The probe, the scenario and the proof.** `prove` creates three kinds of objects in `ztd-data`, each
labelled with its run: its lock, the ConfigMap `install-token-path-lock`; the ServiceAccount and Pod
`operator`; and the Pod `participant-probe`. It removes them by that label when it ends, its trap
included (the header, lines 56 to 65; lines 1134, 1155 to 1159, 1347 and 1348). None of its calls
goes to zone B or through the zone gateway:

- the Participant's call (case A2), from the Pod `operator`, through the guard and the token store to
  the resource, which makes one real, read-only request to the cloud API with the zone owner's token
  of `protected-resource-cloud-api`: `GET https://api.github.com/repos/eclipse-xfsc/facis-zero-trust-demonstrator/pulls?state=open&per_page=100`
  (`services/protectedresource/cloud.go`, lines 22 and 23, and `list`; zone A's `ztd-resource.yaml`
  sets no other base URL). That request counts against the token's rate limit at the provider, which
  the repository does not state;
- a call to the guard without a token (case T1);
- a direct call to the resource (case D1).

T1 and D1 do not reach the resource (case N1), so the cloud API is reached for case A2's call only;
the resource makes one request for each call it serves (`Request` calls `list` once). T1 and D1 are
sent from the Pod `participant-probe`, which runs under the Participant's own ServiceAccount
(`ztd-participant`, `serviceAccount.name` of `ztd-participant.yaml`; `install.sh`, line 1156) and is
registered by SPIRE as every workload of the plane: for the run's length a second pod carries the
Participant's mesh identity, `<trustDomain>/ns/ztd-data/sa/ztd-participant`.

`prove` reads the logs of the connector, the store, the guard and the resource, and the counters of
their sidecars. It upgrades and restarts nothing: not `ztd-connector-gateway`, `ztd-atls-gateway` or
`ztd-guard` (the guard's one restart is in `install` only, lines 1073 to 1113), and not OpenBao. It does
not touch `ztd-caller` or the zone gateway's `egress.callers` and `trustDomain`, and it sends nothing
through the zone gateway, so no channel enters its pool and the attested egress records nothing for it.

The scenario touches nothing `prove` reads. Its lock is on the workstation (`TAMPER_STATE_DIR`), its
Lease is in zone B, its client is in zone B's OpenBao, and its restarts are of zone A's zone gateway.
Neither order invalidates the other, and the tree shows no conflict with the decided place: after the
tamper, before S9 (decision of 11 December 2026 by the project lead).

The rule, this page's and not stated in the repository:

- not while zone A's OpenBao is sealed (from step 2's restart until `unseal.sh` has run);
- not during the administrator's step on `ztd-openbao`, which writes the Kubernetes auth configuration
  and the roles the connector and the store log in with (`config.json`, `role-ztd-connector.json` and
  `role-ztd-token-store.json` of that ConfigMap, as rendered).

That `prove` and the scenario touch nothing of each other describes what `prove` reads, not when it
may run: its place is the decision's, after the scenario's restore, with the zone already restored,
and after the caller's removal (decision of 11 December 2026 by the project lead). No check of the probe section has to
be repeated before it.

**Relation to the upgrade of `ztd-openbao` and the administrator's step.** Independent: the rerun is not that upgrade, does not include
it and needs nothing of it (its place after the step is the decision below, not a need of `prove`). `prove` reaches OpenBao only through the connector's and the store's own
logins; it reads neither the release `ztd-openbao` nor its bootstrap Secret: it reads the six releases
of `ztd-data` by name (`helm status`, lines 1129 to 1133) and lists the releases of `ztd-data` (`helm
list -n ztd-data`, line 1358), and reads no release of `ztd-mgmt`. Decision of 10 December 2026 by the project lead: the step is taken
at the start of the window, before the rerun ([step 2](#zone-a)), so cases A1 to A5 also show that the
step left the connector's and the store's logins working. The rule above, not during the
administrator's step, still holds; the rerun stays independent of the step in what it runs and reads.

**After S9.** Decision of 10 December 2026 by the project lead: S9, after this window, replaces the
slice's Participant; its rollback for the Participant is `helm rollback ztd-participant 1`. The token
path's rerun is not repeated after S9: it runs once, in this window (decision of 10 December 2026 by
the project lead, as the owner of the token path stated it on 11 December 2026). This page's form of
that rollback, not the decision's, adds
zone A's context and the release's namespace:
`helm --kube-context zerotrust-a -n ztd-data rollback ztd-participant 1`. Revision 1 is the slice's release as the record of 7 December 2026
(`environment.json`) and the read on the zones of 10 December 2026 show it; it is read again on the
day (`helm --kube-context zerotrust-a -n ztd-data history ztd-participant`) before any rollback.

**Precondition.**

- The candidate is checked out with no local changes: `git status --porcelain` prints nothing. The
  script does not refuse a tree with changes. It records the commit and `clean` or `dirty` in
  `environment.json` (lines 1356 and 1357) and writes its records to `--out`, by default
  `.dev/install-token-path`, which git ignores (`/.dev/` in `.gitignore`). Never give the record's
  folder as `--out`: `prove` deletes its earlier results there (lines 1138 to 1141).
- The tools of the script's header: kubectl, helm, jq 1.6 or later, openssl, python3 with PyYAML (line 81).
- Zone A's `kube-system` UID equal to `cluster_uid` of the record's `environment.json`
  (`docs/evidences/token-path-zone-a-2026-12-07/environment.json`): the command takes the expected UID
  from that file, and the script reads the live one and stops on any other (lines 33 to 35, 214 to
  222).
- A context `zerotrust-a` that may do what these commands and `prove` do, and no more is needed. Which
  account holds those rights, and the RBAC verbs each operation takes on the zone's API server, are not
  stated in the repository:
  - read the namespaces `kube-system` (its UID, at the start and before every write, lines 211 and
    214) and `ztd-data` (its admission label, below);
  - read the server's version (`kubectl version`, line 1355: the API server's path `/version`, not a
    resource);
  - in `ztd-data`: read Helm's release records, with `helm status` (line 452) and `helm list` (line
    1358). Helm keeps them as Secrets of type `helm.sh/release.v1` in the release's namespace under its
    default storage ([BDD](../bdd.md), "Helm metadata"; nothing here sets another), so the account
    reads Secrets of `ztd-data`, a right that covers every Secret there, though `prove` reads none by
    name. Create, read, list and delete ConfigMaps (its lock, lines 245 and 247, and the two it reads,
    lines 1163 and 1227), ServiceAccounts (`operator`, line 832) and Pods (`operator` and
    `participant-probe`, lines 834 and 1159; removed by label, line 140), and wait on Pods (`kubectl
    wait`, lines 503, 836 and 1160) and on the ServiceAccount `operator` (the wait of line 503 is for
    the helper objects of an earlier run, lines 827, 828 and 1157: the ServiceAccount `operator` and the
    Pods `operator` and `participant-probe`); read and list Deployments; exec into pods (the calls from the two
    pods and the sidecars' counters, lines 728, 730 and 788); read pod logs; reach a pod through the
    API server's pod proxy (the readiness, line 762);
  - in `ztd-mgmt`: read the Pod `ztd-openbao-0` and exec into it, for this section's own `bao status`
    only; `prove` reads nothing in `ztd-mgmt`.

  The ClusterRoleBindings (line 558), `istio-system`, `ztd-system`, storage classes and the two Secrets
  the preflight reads by name are not needed: the preflight is not run (the command below).
- Step 2's unseal done, and no administrator's step on `ztd-openbao` in progress.
- The upgrade of `ztd-openbao` and the administrator's step done. That is the decision's order
  (decision of 10 December 2026 by the project lead), not a need of `prove` (see the relation to the
  upgrade and the step, above).
- After the tamper, that is after the scenario's restore, with the zone already restored, the owner
  of the tamper scenario having announced the end of the scenario, and after the removal of
  `ztd-caller` and its entry ("After the scenario" of the probe section done), and S9 not run
  (decision of 11 December 2026 by the project lead), after the probe section's checks
  1 to 3 and the reads for the Trust Zone row. That is the decided place, not a technical need: `prove`
  uses nothing of `ztd-caller` or the zone gateway (above), so a probe manifest refused at its dry run
  would not stop it from running; where the rerun goes in that case is not stated. After a restore of
  the scenario that failed, the zone is not restored, so the rerun does not run yet: any operator
  holding the Lease restores the zone by hand (as decided on 9 December 2026), and the rerun follows right
  after; if the zone is not restored within the window, the rerun moves to the morning of
  15 December 2026, before the dependency checks, and nothing runs on a tampered zone (decision of
  11 December 2026 by the project lead; [the section's opening](#the-token-paths-proof-on-zone-a-after-the-tamper)).
  In that case the removal of `ztd-caller` and its entry is done in two halves: the workload at once, and the
  zone gateway's upgrade with the kept list right before the rerun, after the restore by hand or on
  that morning (decision of 12 December 2026 by the project lead).
- `ztd-data` without `facis.ztd/admission-proof=true`, as for the probe's caller (read below). With
  it, Gatekeeper would refuse the helper pods `operator` and `participant-probe` (`install.sh`, line
  529, the preflight's line), so `prove` would stop when it creates them, and its trap removes what it
  made.
- The token of the Secret `protected-resource-cloud-api` current. The resource reads it at each call
  (`services/protectedresource/cloud.go`, line 107), so with a token the API refuses, case A2 fails.
  Whoever owns the Secret confirms it (`deployment/helm/values/token-path/zone-a/README.md`).

None of these lines reads a Secret by name or prints a token. `helm status` reads Helm's release
records, as the script does (line 452), and only `.info.status` reaches the terminal. All read only,
but for the `exec` of `bao status`, which runs a command in the server's pod and changes nothing:

```bash
git status --porcelain
kubectl --context zerotrust-a get namespace kube-system -o jsonpath='{.metadata.uid}{"\n"}'
jq -r .cluster_uid docs/evidences/token-path-zone-a-2026-12-07/environment.json
kubectl --context zerotrust-a get namespace ztd-data -o jsonpath='{.metadata.labels.facis\.ztd/admission-proof}{"\n"}'
for r in ztd-postgres ztd-connector ztd-token-store ztd-resource ztd-participant ztd-guard; do
  printf '%s ' "$r"; helm --kube-context zerotrust-a -n ztd-data status "$r" -o json | jq -r .info.status
done
kubectl --context zerotrust-a -n ztd-mgmt get pod ztd-openbao-0
kubectl --context zerotrust-a -n ztd-mgmt exec ztd-openbao-0 -c openbao -- bao status
```

The precondition holds when:

- the first line prints nothing;
- the two UIDs are equal;
- the namespace's line is not `true`;
- each release prints `deployed`;
- the pod shows all its containers ready;
- `bao status` prints `Sealed` `false`.

The server's readiness probe is `bao status` (the StatefulSet as rendered), so a sealed server is not
ready. `scripts/secrets/unseal.sh` asks the same command (its line 14).

**Command.** The record's run, without its store, preflight and install steps: `prove` alone, from the
checkout's root, with the expected UID taken from the record, not from the live read:

```bash
EXPECTED_CLUSTER_UID=$(jq -er .cluster_uid docs/evidences/token-path-zone-a-2026-12-07/environment.json)
export EXPECTED_CLUSTER_UID KUBE_CONTEXT=zerotrust-a
scripts/install-token-path/install.sh prove --values deployment/helm/values/token-path/zone-a
```

On a context that reaches another cluster, `prove` stops after reading its `kube-system` UID and
reads or writes nothing else (lines 214 to 222). The preflight is left out: it decides whether the
install may start, and `prove` checks itself that the five releases and `ztd-guard` are deployed (lines
1129 to 1133). The preflight would fetch the Secret objects `protected-resource-cloud-api` and
`ztd-mgmt/ztd-openbao-bootstrap` (lines 542, 658 and 660; the header, lines 78 to 81) and read the
ClusterRoleBindings (line 558), none of which the rerun needs. `prove` reads no Secret by name (what
it reads is in the rights above), and `--out` takes its records, "never a secret" (the header, line
28).

`prove` waits:

- up to 300 s for the Pod `operator` (line 836);
- up to 300 s for the Pod `participant-probe` (line 1160);
- up to 120 s for the Participant to report ready (line 1199);
- up to 180 s for a helper object of an earlier run that is being deleted (line 503).

`STEP_TIMEOUT` and `GUARD_WAIT` are `install`'s. **Expected duration**, the record's and not a promise:
on 7 December 2026 `prove` ran from 17:06 to 17:09 UTC, after a first run at 17:02. Its duration on the
day is not stated in the repository.

**Check.**

```bash
head -1 .dev/install-token-path/verdict.txt
jq -r '[.commit, .tree, .cluster_uid] | join(" ")' .dev/install-token-path/environment.json
git rev-parse HEAD
kubectl --context zerotrust-a -n ztd-data get pod,serviceaccount,configmap -l ztd.facis.io/created-by=install-token-path,ztd.facis.io/run
kubectl --context zerotrust-a -n ztd-mgmt get pod ztd-openbao-0
kubectl --context zerotrust-a -n ztd-mgmt exec ztd-openbao-0 -c openbao -- bao status
```

It passes when:

- the script exited 0 and the verdict reads `PASS (14 case(s) passed, 0 failed)`. These are the
  record's cases: R1 to R3, the readiness of the connector, the store and the guard; A1 to A7, the
  authorized call; T1, D1 and N1, the two refused calls; and E1, the run's facts. The script exits
  non-zero when a case fails (lines 1380 to 1386);
- `environment.json` names the commit `git rev-parse HEAD` prints, `clean`, and zone A's UID;
- the `kubectl get` of the run's objects prints `No resources found in ztd-data namespace.`;
- OpenBao still reads as in the precondition.

Cases R1 and R2 are the health of the two services that use OpenBao on the zone. Of the probe section,
check 2 may be read again; nothing there has to be.

**Rollback.** None needed: `prove` installs, upgrades and restarts nothing, and removes what it made. A
run that died without its trap leaves its objects. The next run stops and prints the command that
removes them by that run's label, to be run by hand and only when no other run is active (the header,
lines 60 to 65; `removal`, line 179):

```bash
kubectl --context zerotrust-a -n ztd-data delete pod,serviceaccount,configmap -l ztd.facis.io/created-by=install-token-path,ztd.facis.io/run=<that run's id>
```

Never `uninstall --yes` as a rollback: it removes the slice. A failed case is a finding of the proof, not
a step to undo. What follows from one is not stated in the repository.

Decision of 11 December 2026 by the project lead: the dependency checks of 15 December run after the token path's proof, on both zones, and only read (when the token path's proof moves to the morning of 15 December because the zone was not restored within the window, they follow it that day; decision of 11 December 2026 by the project lead): each installed component's /readyz with every dependency ok, and the installed versions and digests compared with release-manifest.json of v0.1.0-rc.5, except on zone A the five images of the token path's slice, compared with the zone A values and recorded as a known difference. Nothing is cut off on the zones. The run is recorded under docs/evidences/ like the others.
When the tamper scenario's restore failed and the zone was not restored within the window, the order
on the morning of 15 December is the zone gateway's upgrade with the kept list (the second half of
the probe caller's removal, decision of 12 December 2026 by the project lead), then the token path's
proof, then the dependency checks.

### Variant: the slice reinstalled on a new store

Proposed on 10 December 2026, not taken (decision of 10 December 2026 by the project lead: the
upgrade with the administrator's step, [step 2](#zone-a)). The proposal was to uninstall the slice,
delete the claim `ztd-postgres` of `ztd-data`, start the store over by
[Secrets, Teardown](../secrets.md#teardown), "The store alone", install the slice again and run
`prove`. Nothing of it has run on a zone, and this page gives no procedure for it.

**Why the tree did not require it.** A change to the store's block does not require a start-over: the
way `zone-a.yaml` names for this change is the upgrade of `ztd-openbao` with the administrator's step,
on the store as it is ("the next upgrade of ztd-openbao waits for that step, taken in zone A's window",
the comment on `openbaoKubernetesAuth`; [Kubernetes auth](../secrets.md#kubernetes-auth), "A store
configured earlier"). "The store alone" is for a store "used by nothing yet", "never on a store a
workload uses", and the installer's preflight names it "only for a store nothing uses, by starting it
over in an agreed window" (`scripts/install-token-path/install.sh`, line 553); the slice's connector
and token store use zone A's store. Their roles and keys are unchanged since 7 December; the new role
and key serve the verification service, which the rerun does not exercise.

**Who uses zone A's store and its `ztd-postgres`, for this window's part.** Nothing else this
window installs up to S6 (the window's own upgrade of `ztd-openbao` being the store's own release),
nor the probe's caller: from the charts and the zone file at `1d1520ed`, rendered
offline where the installer could (`zone-policy`, `ztd-guard`, `ztd-estserver`, `ztd-cmcd`,
`ztd-tenant-tenant-a`, `ztd-tenant-tenant-b`, `ztd-openbao`; `ztd-tcr` with `helm template` and a
placeholder resolver, since its render reads the cluster's DNS Service), the charts
`connector-gateway`, `atls-gateway`, `cmcd`, `estserver`, `tcr`, `tenant` and `application-service`
name neither OpenBao nor PostgreSQL, `zone-policy` renders only the lanes `allow-connector-to-openbao`
and `allow-token-store-to-openbao`, SPIRE's and Istio's values and `scripts/argocd` name neither, and
`probe-caller.yaml` mounts nothing of either. The store serves the slice's connector and token store
and the release's own bootstrap Job and hook; `ztd-postgres` of `ztd-data` serves the same two and
their schema Jobs and, once provisioned, the runner `scenario-hooks`
(`deployment/helm/values/token-path/zone-a/ztd-postgres.yaml`).

**What remains of the dry-run decision.** The decision of 10 December 2026 that the installer's
`--dry-run` commands (`uninstall --yes --dry-run` and `install --dry-run`, which runs the preflight
first and so fetches the Secret `ztd-mgmt/ztd-openbao-bootstrap` that holds the unseal key) may be run
on zone A before the window was asked for this variant. With the variant not taken, no step of this
window needs them: the rerun is `prove`, which has no `--dry-run` (line 107). The later decision does
not withdraw the permission; whether they are run, and by whom, is not stated.

**Order against the provisioning.** For a reinstall the tree's reason puts the provisioning of the
revocation scenario after it, never before: a reinstall would lose its work (the role and database
`hooks` go with the claim, and the trust ConfigMaps name keys a new store does not hold;
`scripts/install-zone/provision-revocation.sh`, lines 128 to 187). With the variant not taken, the
decided order of the rerun and the provisioning applies
([the rerun's section](#the-token-paths-proof-on-zone-a-after-the-tamper)).

## The channel CAs swap

The entry CA and the attested-gateway CA of [The channel's certificates](../channel-certificates.md).

**In `osc.md`.** `osc.md` places the swap in S5, "in one window for both zones, before the cutover
(S6)": first the attested gateways of both zones, zone B first, then the A → B entry pair (zone A's
`ztd-connector-gateway`, then zone B's `ztd-edge`), then the checks after. The table, the checks and
the way back are in [B → A on the zones](osc.md#b-a-on-the-zones), "The CA swap". Values not installed
yet take the new CA at their own step: zone B's entry's `clientCaCert` at S8, zone A's entry at S9,
zone B's zone gateway at S10 and S11 (`osc.md`).

**For this window: a different placement.** Decision of 9 December 2026, which departs from `osc.md`:
the attested gateways are installed at S2 (zone B) and S3 (zone A) directly with the new channel CAs,
zone B first, and the CA swap is removed from S5. The CA keys are held outside the repository by the
project, which issues the certificates. The attested gateways' row of `osc.md`'s swap, an upgrade of
releases that already run on the old CA, therefore does not happen in this window; neither does its way
back for them. The decision names the attested gateways only. Where the A → B entry pair (`osc.md`'s
row "Entry pair") and the row "Checks after" go now that the swap is not in S5 is not stated in the
decision or in the repository.

**Precondition.** The certificates of the new CAs issued by the project, and the install values of
S1 to S3 (see [The gateways, S0 to S6](#5-the-gateways-s0-to-s6)). Whether the leaf checks of
`osc.md`'s row "Before the window" are run before S2 and S3 is not stated.

**Command.** The installs of S2 and S3, with the new CAs' material among their install values: the new
certificate's Secret applied in the gateway's namespace before the install, its name as `tlsSecret`,
and the attested-gateway CA as `trustCaCert`. The command is the gateway's install of step 5, which
the runbook makes from the install-time values file `ZONE_VALUES_EXTRA` over the committed zone file,
the window's copy of the zone file being the fallback if that run fails (see
[The gateways, S0 to S6](#5-the-gateways-s0-to-s6)).

**Check.** The "Passes when" column of S1-S2 and S3 in `osc.md` (Gate 1 after S3), and the channel of
S4.

**Rollback.** For the attested gateways, `osc.md` rolls a role back "by an upgrade that disables it,
which leaves the Service and its address" ("The addresses"), and its stop rule 1 forbids uninstalling
zone A's `ztd-atls-gateway` or deleting `ztd-atls-gateway-ingress`.
`osc.md`'s way back of the swap ("`helm rollback` of each release to the revision recorded before the
window") has no earlier revision to return to here.

## The TSPA's `well-known.validity`

TSPA patch `deployment/docker/tspa/patches/0004-did-configuration-validity.patch` issues the
did-configuration with `expirationDate` = issuance + `well-known.validity` and renews it while it is
served ([Our TSPA image](../tspa-publish-api.md#11-our-tspa-image-2026-11-21)). The TSPA's
configuration takes `"validity": "P30D"` in its `well-known` block (`well-known.validity`; the
Docker proof `scripts/verify-tspa-vc/run.sh` writes it so).

**Placement.** "Setting before image": the setting is in the TSPA's configuration when an image with
0004 starts. Without it there is no did-configuration, the resolver's DID check fails, and a gateway
that requires that check refuses its peer; both zone files set `requireDidVerified: true`. An image
without 0004 ignores the setting, so the setting goes in first (`docs/tspa-publish-api.md`). The
setting is in place (below); the new TSPA image starts right before step 4
([The new TSPA image, right before step 4](#the-new-tspa-image-right-before-step-4)).

Decision of 9 December 2026: the setting is the release values key
`application.properties.well-known.validity` = `"P30D"`, set before the new TSPA image starts on
zone B; the `well-known` block exists already in the release's values. The tree holds no TSPA chart
and no values file, so the key is the decision's, not the repository's (`deployment/helm/tspa-public`,
at `cd082cda`, is the chart of TRAIN's public entry, the Caddy in front of the TSPA, not of the
TSPA). Not a statement of the
repository but read from the script: `zone-read.sh` asks with `-require-did-verified`, so a TSPA
that serves no did-configuration would fail step 4's read in both zones.

**The live configuration.** The team's findings of 9 December 2026, read from zone B: the TSPA's
configuration is the ConfigMap `trust-framework-administration-authority` in `ztd-train`, key
`SPRING_APPLICATION_JSON`, which the pod reads only at start. Read from zone B on 9 December 2026,
after the upgrade below: the release `tspa` is at revision 6, and its values and the ConfigMap's JSON
hold the same two settings, the keys `application.properties.well-known.validity` (`P30D`) and
`application.properties.request.get.mapping` (`https://tspa.facis.cloud/tspa-service/tspa/v1/`) in
the values, `"well-known".validity` and `request.get.mapping` in the JSON, which the check below
reads; the ConfigMap's only field manager is `helm`, which owns `data.SPRING_APPLICATION_JSON`.
Before it, at revision 5, both settings had been patched by hand in the ConfigMap, and the release's
values lacked `validity` and held `http://localhost:16003/tspa-service/tspa/v1/` as
`request.get.mapping` (the team's findings of 9 December 2026). A values upgrade with only `validity`
would have put the list's address back to localhost, so to the decision's key the findings added the
second one: both were set in the same upgrade. How the chart maps the values onto the JSON is not
stated in the repository.

**Precondition.** The new TSPA image not started yet on zone B; kubectl's current context is zone B's
(`kubectl config current-context`): the `helm` and `kubectl` lines below carry no `--kube-context` or
`--context`.

**Command.** A values-only upgrade of the release `tspa` that sets both keys, recorded here as what
ran; the window does not run it again. The team's findings of 9 December 2026: it ran on zone B on
9 December 2026 with the command below, a server dry run at 20:17 UTC, then the upgrade at 21:32 UTC:

```bash
helm upgrade tspa <chart tspa-service-0.2.1> -n ztd-train --reset-then-reuse-values --set-string application.properties.well-known.validity=P30D --set-string application.properties.request.get.mapping=https://tspa.facis.cloud/tspa-service/tspa/v1/ --force-conflicts
```

Before that the team had rendered it locally: the ConfigMap equal to the live one, the Deployment
unchanged. Read from zone B on 9 December 2026 at 21:49 UTC: `helm history` shows revision 6
`deployed` (chart `tspa-service-0.2.1`, updated 2026-12-09 21:31:53 UTC, "Upgrade complete") and
revision 5 superseded; the release's values and the ConfigMap hold both keys; `helm` is the
ConfigMap's only field manager (operation Apply, 2026-12-09T21:32:06Z); the team's findings of
9 December 2026 name `kubectl-patch` as a field manager before the upgrade. The pod of the Deployment
`tspa-service` is the one started on 2 December 2026 at 22:48:49 UTC, ready, 0 restarts, and no
ReplicaSet was created after 2 December: the upgrade rolled nothing out, and the image is still
`tspa:candidate-2c34b1e72933`, so the new TSPA image has not started. The dry
run leaves no trace on the cluster; it rests on the team's findings. The chart
is not in the repository; `<chart tspa-service-0.2.1>` stands for it. The evidence records
name a release `tspa` in `ztd-train` on zone B, chart `tspa-service-0.2.1` and the Deployment
`tspa-service` (lines 5 and 8 of `docs/evidences/trust-list-zone-b-2026-11-24/live-records.txt`, in
the [trust-list record of 24 Nov 2026](../evidences/trust-list-zone-b-2026-11-24/README.md)); the
release-candidate rollout record of 4 Dec 2026 left `tspa` out because its ConfigMap had been patched
by hand and conflicted with the stored manifest
([rc2-zone-rollout-2026-12-04](../evidences/rc2-zone-rollout-2026-12-04/README.md)).

**Check.** Before the new image starts, the check of the team's findings of 9 December 2026, which
confirms that the setting is still there; read from zone B on 9 December 2026, after the upgrade, it
printed `"P30D"` and `"https://tspa.facis.cloud/tspa-service/tspa/v1/"`:

```bash
kubectl -n ztd-train get configmap trust-framework-administration-authority -o jsonpath='{.data.SPRING_APPLICATION_JSON}' | jq '."well-known".validity, .request.get.mapping'
```

By this page's reading it passes when it prints the two values above, `P30D` and the `https://tspa.facis.cloud` address. The
check after the image starts is the new image's, below.

**Rollback.** Of the setting: not stated in the repository or in the team's findings. Without a
usable period nothing is tried again while the TSPA runs: "the setting cannot change while the TSPA
runs" (`docs/tspa-publish-api.md`).

### The new TSPA image, right before step 4

Decision of 11 December 2026 by the project lead: the new TSPA image, with 0004, starts on zone B right
before step 4, run by the owner of the TRAIN publication; [the release trust anchor's
`serve.sh`](#the-release-trust-anchor-served-before-step-4) follows it. Read from zone B on
11 December 2026: the Deployment `tspa-service` has one replica and the `Recreate` strategy and runs
`tspa:candidate-2c34b1e72933`, and the did-configuration it serves carries an `expirationDate` of
4 December 2025. With `Recreate` the old pod stops before the new one starts, so `tspa.facis.cloud`
does not answer in between. Before step 4 that gap meets no attested gateway and no tamper scenario,
and step 4's read, which requires the DID check, then shows on both zones that TRAIN answers again
and that the DID verifies. Not measured: how long the gap lasts, and what a gap during S0 to S6 would
do to a channel.

**Precondition.** The setting's check above prints both values. The image is the `tspa` image of the
window's release ([Before the window](#before-the-window)), by tag and digest, read from the release
manifest (the release builds one image per `deployment/docker/*/Dockerfile`, named after its
directory, `scripts/supplychain/build-push.sh`). kubectl's current context is zone B's, as above.

**Command.** A server dry run of the change, then an upgrade of the release `tspa` that changes the
image and nothing else. The chart is not in the repository (above), so the key `image.tag` is the
chart's as the owner of the TRAIN publication gives it, not the repository's:

```bash
helm -n ztd-train get values tspa -o yaml | helm template tspa <chart tspa-service-0.2.1> -n ztd-train --skip-tests -f - --set-string image.tag=<tag>@<digest> | kubectl -n ztd-train apply --server-side --field-manager=helm --force-conflicts --dry-run=server -f -
helm upgrade tspa <chart tspa-service-0.2.1> -n ztd-train --reset-then-reuse-values --set-string image.tag=<tag>@<digest> --force-conflicts
kubectl -n ztd-train rollout status deploy/tspa-service --timeout=300s
```

Stated on 11 December 2026 by the owner of the TRAIN publication: rendered that day with the release's values and the tag of
`v0.1.0-rc.4`, without touching the zone, it gave four objects, which differ in one line, the image.
The image itself has run on Docker only (`scripts/verify-tspa-vc/run.sh`), not on a zone.

**Check.** The served did-configuration carries an `expirationDate` 30 days after its
`issuanceDate`:

```bash
curl -s https://tspa.facis.cloud/.well-known/did-configuration.json | jq -c '[.. | objects | to_entries[] | select(.key | test("issuanceDate|expirationDate")) | {(.key): .value}]'
```

On the zone, the check is then step 4's `zone-read.sh` in both zones, which requires the DID check.

**Rollback.** Not rehearsed. By this page's reading, the same upgrade with the image the release
holds today (`tspa:candidate-2c34b1e72933` on 11 December 2026, above).

## Not stated in the repository

What remains open after the decisions, the team's findings of 9 December 2026, the statements of
10 and 11 December 2026 and the kind proof:

- The kind proof of the SPIRE upgrade: [pending merge](#evidence-the-kind-proof-pending-merge); its
  paths are given as plain text until it lands.
- That the SPIRE upgrade keeps the CA and the trust bundle on a zone: shown on kind by the proof,
  pending merge, not yet on a zone, until reads 1 and 3 of step 1 show it there. The proof's `verify.sh`
  compares its reads within its own run on kind only; on a zone reads 1 and 3 are compared by this
  page's lines.
- What `spire-server localauthority x509 show` lists besides the active X.509 authority: the proof's
  files read only `.active.authority_id`, so the rule for a read 3 that differs from read 1 does not
  use the authorities.
- The return to SPIRE 1.15.3: the proof's rollback, on kind only, with the window's installer set back
  to the 0.30.2 pin and values; an installer checked out at the commit before `9931aedf` has not been
  run, and a command that builds that installer for a zone is not stated.
- What the kind proof does not show: an agent of 1.15.3 talking to a server of 1.15.5 (one worker
  only); a new mutual TLS handshake with renewed SVIDs on both sides; how long the restart takes on a
  zone.
- A zone-wide readiness judgement after the installer runs that name their releases (steps 1 and 2,
  S0).
- A single command that checks the proxies of `ztd-m3-b`.
- Whether the zones' admission admits the 1.31.5 `proxyv2` digest in a namespace under the admission
  label (`admissionProvider.trust.allowedDigests` of the zone file, or `ALLOWED_DIGESTS` of
  `scripts/admission/install.sh`, `deployment/admission/README.md`); the zone files set none. From the
  read on the zones on 10 December 2026 (0 violations of the constraints, `ztd-allowed-repositories`
  included, and `ztd-m3-b`'s proxies on the `ghcr.io` `proxy-runtime`; step 2) it follows that no
  labelled namespace was reported running `docker.io`'s `proxyv2`, so the question arises for a
  namespace labelled since, or one the read did not show; the read of the labels on the day shows it.
  The decision of 10 December 2026 by the project lead that the dry run on the day confirms admission
  is recorded at the item on `ztd-data` below; whether it also covers this item, whose check on the
  day is the read of the labels, not a dry run, is not stated.
- How the current context is set for `scripts/argocd/install.sh`; a rollback of step 3.
- Whether the published measurement records use the rollout form (`<component>.previous.json`).
- No longer open: the order of steps 1 to 4 (SPIRE, Istio 1.31.5, Argo CD, TRAIN) and the order
  between the zones at step 4, zone B first (decision of 10 December 2026 by the project lead).
- The upgrade of `ztd-openbao` on zone A and the administrator's step
  ([step 2](#zone-a)): who runs the upgrade, as opposed to the step, and its command line on the
  day; whether the decision's "at the start of the window" means before step 1, as
  [The order](#the-order) reads it. No longer open: the way (the
  upgrade with the administrator's step, on the store and its data as they are, not a reinstall on a
  new store), who takes the step (the project lead) and where (at the start of the window, before the
  token path's rerun) (decision of 10 December 2026 by the project lead).
- No longer open: whether anything outside the repository uses zone A's store (stated on 10 December
  2026: nothing else does, and no token was issued from it by hand).
- The rerun of the token path's proof on zone A
  ([its section](#the-token-paths-proof-on-zone-a-after-the-tamper)): who runs it, under which
  account (the rights are in the section),
  and how long it takes on the day (the record's `prove` took three minutes). No longer open: the provisioning, run by the zone's owner in this window after the rerun
  (decision of 12 December 2026 by the project lead). Whether the `ztd-openbao` release on zone A matches the
  candidate's render is read on the zone. No longer open: its place, after the tamper and before S9
  (decision of 11 December 2026 by the project lead), with the two items below, after the probe's caller and before the
  provisioning of the revocation scenario on zone A (decisions of 10 December 2026), and
  after the administrator's step (decision of 10 December 2026 by the project lead); a reinstall of the slice on a new store
  ([the variant](#variant-the-slice-reinstalled-on-a-new-store), not taken, decision of 10 December
  2026 by the project lead); OpenBao is restarted in step 2, not here.
- No longer open: where the token path's rerun goes after a restore of the tamper scenario that
  failed. The rerun runs only with the zone restored. If the scenario's restore fails, any operator
  holding the Lease restores the zone by hand, as decided on 9 December 2026, and the rerun follows
  right after; if the zone is not restored within the window, the rerun moves to the morning of
  15 December 2026, before the dependency checks, and nothing runs on a tampered zone (decision of
  11 December 2026 by the project lead; [its section](#the-token-paths-proof-on-zone-a-after-the-tamper)).
- No longer open: what the decision's "after the tamper" (the token path's proof) means. It means
  after the scenario's restore, with the zone already restored, not after the scenario's `tamper`
  alone; the proof does not run between `tamper` and `restore` (decision of 11 December 2026 by the
  project lead).
- No longer open: the removal of `ztd-caller` against the token path's proof. The owner of the mesh
  removes `ztd-caller` and its entry when the owner of the tamper scenario announces the end of the
  scenario, before the token path's proof (decision of 11 December 2026 by the project lead).
- No longer open: the removal of `ztd-caller` and its entry after a restore of the tamper scenario
  that failed. Its two halves are taken apart: the workload at once (`kubectl delete -f
  scripts/scenario-tamper/probe-caller.yaml` and the check that nothing is left), and the zone
  gateway's upgrade with the kept list right after the restore by hand, before the token path's
  proof, or, if the zone is not restored within the window, on the morning of 15 December 2026,
  before the token path's proof; until then the list's `ztd-caller` entry names a service account
  that no longer exists. With a restore that succeeded, the reverse order of the commands stands
  (decision of 12 December 2026 by the project lead;
  [the probe's section](#the-tamper-probes-caller-from-s6)).
- No longer open: a repetition of the token path's rerun after S9. The rerun runs once, in this
  window, and is not repeated after S9; its record is that run's (decision of 10 December 2026 by the
  project lead, as the owner of the token path stated it on 11 December 2026).
- The installer's `--dry-run` commands, allowed on zone A before the window (decision of 10 December
  2026) and asked for the variant, which was not taken: whether they are still run, by whom, and
  whether `preflight` run alone, which is not a dry-run and fetches the bootstrap Secret that holds
  the unseal key, is covered (`install --dry-run` runs the same preflight first).
- S9, after this window, on a zone A that holds the token path's slice: `osc.md` (row S9) installs
  `ztd-participant` from `deployment/helm/application-service/zones/zone-a.ztd-participant.yaml`
  (`http-sample` mode, its caller `ztd-edge`), and the record of 7 December 2026
  ([token-path-zone-a-2026-12-07](../evidences/token-path-zone-a-2026-12-07/README.md),
  `environment.json`) shows a release of that name, chart `application-service-0.2.0`, revision 1
  (read on the zones on 10 December 2026: the same chart and revision),
  installed by `scripts/install-token-path/install.sh` from
  `deployment/helm/values/token-path/zone-a/ztd-participant.yaml` (`token` mode, its caller `operator`).
  The S9 file's header command (`helm -n ztd-data upgrade --install ztd-participant
  deployment/helm/application-service -f <that file> --set image.digest=<digest>`) is an upgrade of
  the release that record shows, to the candidate's chart `application-service` 0.3.0 (`Chart.yaml`),
  not 0.2.0. It carries neither `--reuse-values` nor `--reset-then-reuse-values`, the two flags under
  which `helm upgrade --help` (Helm v4.3.0) merges the last release's values, so as written it gives
  the release the chart's defaults, S9's file and the digest, and nothing of the slice's values. `helm template` of the chart at this commit
  with S9's file, against the same with the slice's file: `PARTICIPANT_ADAPTER_MODE` `http-sample`
  (the slice's: `token`, with the connector's address, the client's credentials and the outcome
  signer's settings); the AuthorizationPolicy `ztd-participant-callers` names
  `zone-a.trust.facis.cloud/ns/ztd-data/sa/ztd-edge` only (the slice's: `.../sa/operator`); the
  NetworkPolicies admit `ztd-edge` only (the slice's: `operator`); no mount of the Secret
  `ztd-participant-client` (the Secret is `install.sh`'s, not the release's). Read from the code
  (`install.sh`, lines 1196 to 1290), `prove` then fails cases A1 to A7: A1 and A2 call the Participant
  from the Pod `operator` and want mode `token` (lines 1204 and 1217), and A3 to A7 read what that
  call leaves. The others, R1 to R3, T1, D1, N1 and E1, do not call the Participant (E1 reads the
  record's facts): T1 and D1 are sent from the Pod
  `participant-probe`, which carries no instance label, so neither of the Participant's NetworkPolicies
  selects it. Whether S9 is to end the slice's Participant so, and S9's rollback for the Participant
  (the row uninstalls `ztd-edge` only): not stated in the repository. No longer open (decision of
  10 December 2026 by the project lead): S9 replaces the slice's Participant, and its rollback is
  `helm rollback ztd-participant 1`, revision 1 being the one the record of 7 December 2026 and the
  read of 10 December 2026 show, read again on the day; this page's form of it, not the decision's,
  adds zone A's context and the release's namespace
  (`helm --kube-context zerotrust-a -n ztd-data rollback ztd-participant 1`). The token path's rerun
  is not repeated after S9 (the item on that repetition above).
- The TSPA chart, which is not in the repository; a rollback of the TSPA setting.
- The new TSPA image on a zone: it has run on Docker only; how long `tspa.facis.cloud` is away while
  it starts is not measured; its rollback is not rehearsed.
- A rollback of the release trust anchor's `serve.sh` beyond its header's "a failed run is run again".
- No longer open: where the new TSPA image starts and the release trust anchor's `serve.sh` runs,
  right before step 4 in that order, who runs them and step 4 (the owner of the TRAIN publication),
  and who removes `ztd-caller` (the owner of the mesh) (decision of 11 December 2026 by the project
  lead).
- An installer command for the umbrella's lanes of S0 (the release that carries them, `ztd`, with
  `zone-policy` for their mesh side, is stated).
- No longer open: the order between the zones at S0, zone B first (decision of 10 December 2026 by
  the project lead).
- **OPEN:** who reserved zone B's fixed attested-ingress address (`ingress.service.loadBalancerIP` at
  S2). Who reserves it, and its value, were asked on 10 December 2026 and still open as of that day.
  The address was pinned at zone B's install on 15 December 2026
  ([observed](#observed-on-the-zones-on-15-and-16-december-2026)), so its value is no longer open.
- Where the A → B entry pair takes the entry CA, and where the row "Checks after" of `osc.md`'s swap
  goes, now that the swap is not in S5; whether the leaf checks of its row "Before the window" are run
  before S2 and S3.
- A command line in `osc.md` for S1, S4 and S6. For the zone gateway's `callers` at S6 this page uses
  the form of S7's upgrade ([The tamper probe's caller, from S6](#the-tamper-probes-caller-from-s6)).
- Whether rows of `verify.sh` other than those named in step 3 pass on the zones during the window.
- No longer open: the tamper scenario from S6 on. Which workload sends the probe is settled (decision of 10 December
  2026: `ztd-caller` through zone A's zone gateway), and so are who runs it and when (decision of
  10 December 2026 by the project lead: the owner of the tamper scenario, right after S6 passes, in
  this window). Stated on 10 December 2026: the tamper journey of 11 December 2026 runs on kind; both
  stand. Its place against the reads for the Trust Zone row and the token path's rerun (decision of
  11 December 2026 by the project lead) is in [the probe's section](#the-tamper-probes-caller-from-s6)
  and the items on the rerun above.
- The callers zone A's `ztd-connector-gateway` runs with, and its `trustDomain`: in no file of the
  repository. Read on the zones on 10 December 2026: one principal in its AuthorizationPolicy,
  `zone-a.trust.facis.cloud/ns/ztd-data/sa/backend`, under the mesh's trust domain. Not in that read,
  and so read from the release before S6: the entry's `podSelector`, the release's values as `helm get
  values` prints them, and whether they are the same on the day. In the fallback (the release's
  `trustDomain` not the mesh's), which entries the kept list keeps after the review is the project's to
  decide; this page's file of S6's values then sets the mesh's.
- Who may `kubectl exec` into `ztd-data` on zone A, and so send requests as `ztd-caller`: the
  cluster's RBAC, not stated in the repository.
- A path for the probe's request whose answer on zone B is stated: `/echo` is the kind stand-in's;
  what zone B's entry and Participant answer and record for it on the zones is not stated.
- Whether `ztd-data` on zone A carries the admission label `facis.ztd/admission-proof`, under which
  the probe caller's `docker.io` image would be refused, on the day: not in the committed files; read
  on the zones on 10 December 2026, it did not; the server-side dry run shows it on the day. No longer
  open: what confirms it, the dry run on the day (decision of 10 December 2026 by the project lead);
  the procedure is unchanged.
- No longer open: the mitigation of the pooled channel for the tamper scenario's probe and the
  journey's call, the restart of zone A's zone gateway before each of the three moments (decision of
  10 December 2026 by the project lead; its reason and what the record shows are in
  [the probe's section](#the-tamper-probes-caller-from-s6)); the probe retried with a cap and a short
  `egress.peer.maxConnectionDuration` were the alternatives. Measured on kind on
  10 December 2026, once each ([record](../evidences/tamper-probe-zone-gateway-kind-2026-12-10/README.md)): the restart worked at all three moments and lost no
  call of 182 in flight; the retry reached its cap of 20 tries (249 s) before the tamper and got a
  record after 2 and 4 tries at the other two moments; a duration of 1m cost no handshake while idle
  and one a minute under steady calls, and refused the first call after the tamper's result, but was
  not measured on the probe. None is measured on the zones.
  What a probe through the zone gateway leaves on zone B, on kind: one request at the entry, one
  decision of its allow list and one line of the stand-in Participant, and one decision at the
  attested ingress for each channel it opens (two when refused: the route's retry).
