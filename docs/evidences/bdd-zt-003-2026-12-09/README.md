# ZT-03 Trust Zone: the trust relationship read on both zones in one run (2026-12-09)

**The row stays `pending`.** This record shows both halves of the row's Then from two clusters in
one run, and the row's decider accepts it. It does not show the caller's side: the verifier ran on
the operator's workstation and reached each zone's resolver through a port-forward, because the only
workload the zones' policies admit to the resolver, the attested gateway, runs on neither zone yet
([Limits](#limits), [Left pending](#left-pending)). Whether the row can be closed on this record, or
needs the resolution asked by a workload of each zone through the zone's policies, is not confirmed,
and a row with a point not yet confirmed stays `pending`.

Annex A row ZT-03, gate G2: GIVEN the two federation zones are deployed as separate participants in
isolated cluster contexts WHEN the configured trust relationship between them is exercised THEN each
zone resolves the other as an explicitly configured participant AND a zone outside the configured
relationship is not resolvable as a participant.

| | |
|---|---|
| Run | `20261209T124621Z-2377a39c`, 2026-12-09 12:46:21 to 12:46:44 UTC |
| Commit | `2377a39c` (clean tree) |
| What ran | `scripts/train-resolve/trust-zone-read.sh`: `scripts/train-resolve/zone-read.sh` on zone A, then on zone B, under one run identifier |
| Where | each zone's own Trust Content Resolver (release `ztd-tcr` in `ztd-mgmt`, 1/1 ready, image `…/tcr@sha256:2b98fe1a…` on both), asked through the gateway's verifier (`cmd/train-resolve-probe`, `internal/trainresolve`) with the resolver's DID configuration check required, as both zone files set it |
| Changed on the zones | nothing: the run reads the resolver's Deployment, the `kube-system` namespace's UID, the server version and the mesh configuration, and opens a port-forward |
| Result | zone A 8 of 8 checks, zone B 8 of 8, and the two records come from two clusters: [`verdict.txt`](verdict.txt), [`zone-a/verdict.txt`](zone-a/verdict.txt), [`zone-b/verdict.txt`](zone-b/verdict.txt) |

```bash
ZONE_A_KUBECONFIG=<zone A's kubeconfig> ZONE_B_KUBECONFIG=<zone B's kubeconfig> \
  scripts/train-resolve/trust-zone-read.sh --out <a directory outside the repository>
go test -count=1 ./internal/bdd -run TestTrustZoneRecordDecider
```

The record is of the two scripts at commit `2377a39c`. They were corrected afterwards for what
happens when a run fails (see [The two scripts after this run](#the-two-scripts-after-this-run));
what a passing run asks and writes is unchanged.

## What the relationship is, and what is outside it

The relationship is the one the framework's trust-list file declares,
`deployment/train/trust-lists/trust.facis.cloud.json`, `zones`: zone `a` is
`zone-a.trust.facis.cloud` and zone `b` is `zone-b.trust.facis.cloud`. Each record copies that list
(`relationship.zones` of `environment.json`); the decider reads the file itself, never the copy, and
refuses a record whose copy differs from it. The participant each zone must resolve is the other
zone's gateway, the identity `/gateway` in the trust domain that zone's file states
(`deployment/helm/ztd/zones/zone-b.yaml`, `zone.trustDomain`:
`spiffe://zone-b.trust.facis.cloud/gateway`; `zone-a.yaml`:
`spiffe://zone-a.trust.facis.cloud/gateway`). It is the identity the zone files also give each
gateway as its peer (`peerIdentity`).

A name is inside the relationship when it is one of those two domains, and outside it otherwise. The
run asks each zone for two names outside it:

| Name | Why this one |
|---|---|
| `zone-unknown.trust.facis.cloud` | a zone under the framework's own domain that the framework does not declare |
| `zone-c.trust.example` | a zone of another domain; `.example` is a reserved top-level domain, so no one can register the name later and make the case pass or fail for another reason |

`zone-read.sh` refuses to start when the peer's identity is not in the domain declared for the peer,
or when one of the two outside names is a declared zone.

## The row, clause by clause

| Clause | Decided from | In this record |
|---|---|---|
| GIVEN the two federation zones are deployed as separate participants in isolated cluster contexts | each zone's `environment.json`: the kubectl context, the UID the cluster gave for its `kube-system` namespace (no two clusters share one), the trust domain of the cluster's own mesh configuration against the domain declared for the zone, the record's copy of the declared zones against the repository's, the resolver's readiness; one run, one clean commit, the two reads within 15 minutes; every verification dated inside its record's read | zone A: context `zerotrust-a`, UID `3fbf9fda-…`, mesh trust domain `zone-a.trust.facis.cloud`; zone B: context `zerotrust-b`, UID `a39ae8ea-…`, mesh trust domain `zone-b.trust.facis.cloud`; each names the other as its peer; 11 seconds apart |
| WHEN the configured trust relationship between them is exercised | each zone's `probe.jsonl` holds an answered verification of the peer zone's name and of a name outside the relationship | 7 verifications per zone |
| THEN each zone resolves the other as an explicitly configured participant | the first verification of the case `accepted`: the identity is the peer's gateway as the peer's zone file names it, asked through the domain declared for the peer zone and no other name; accepted; from a fresh resolution, not the cache; an expected value and the peer's trust-list entry found, in a trust list of the framework; both zones in one trust list, each with an entry of its own; and no verification of a declared zone's name in the record says the zone is unknown to TRAIN or that TRAIN could not be asked | zone A resolved `spiffe://zone-b.trust.facis.cloud/gateway` through the pointer `zone-b.trust.facis.cloud`: accepted, entry `4989e45c-…`; zone B resolved `spiffe://zone-a.trust.facis.cloud/gateway` through `zone-a.trust.facis.cloud`: accepted, entry `3724e47e-…`; both in `https://tspa.facis.cloud/tspa-service/tspa/v1/trust.facis.cloud/trust-list` |
| AND a zone outside the configured relationship is not resolvable as a participant | every verification that names a zone outside the relationship, in its identity or in a name it was resolved through: refused, `CHAN-ZONE-UNKNOWN`, from a fresh resolution, no expected value, no entry, no trust list, at most one minute after the zone's fresh resolution of its peer; at least one zone under the framework's domain and one of another domain, each asked through its own name | on zone A and on zone B: `zone-unknown.trust.facis.cloud` and `zone-c.trust.example` refused `CHAN-ZONE-UNKNOWN`, "no trust list is anchored behind the pointer" |

A refusal with another code does not decide the second half: `CHAN-TRUST-UNREACHABLE` says TRAIN
could not be asked, not that the zone is absent from it.

## The verifications of the run

The same seven on each zone; "peer" is zone B on zone A and zone A on zone B.

| Case | Asked for | Zone A | Zone B |
|---|---|---|---|
| accepted | the peer's gateway with the measurement the repository records as published for it | accepted, fresh, 551 ms | accepted, fresh, 442 ms |
| accepted, again | the same, same verifier | accepted, from the cache | accepted, from the cache |
| mismatch | the peer's gateway with another value | refused `CHAN-MEASUREMENT-MISMATCH` | refused `CHAN-MEASUREMENT-MISMATCH` |
| no-digest | the peer's gateway without a measurement | refused `CHAN-MEASUREMENT-MISMATCH` | refused `CHAN-MEASUREMENT-MISMATCH` |
| unpublished | `…/not-published` in the peer's domain | refused `CHAN-MEASUREMENT-UNPUBLISHED` | refused `CHAN-MEASUREMENT-UNPUBLISHED` |
| unknown-zone | `spiffe://zone-unknown.trust.facis.cloud/gateway` | refused `CHAN-ZONE-UNKNOWN`, 550 ms | refused `CHAN-ZONE-UNKNOWN`, 537 ms |
| outside-framework | `spiffe://zone-c.trust.example/gateway` | refused `CHAN-ZONE-UNKNOWN`, 418 ms | refused `CHAN-ZONE-UNKNOWN`, 484 ms |

On each zone the two names outside the relationship were refused within five seconds after the fresh
resolution of the peer (the `ts` of each line: 3.8 s and 4.4 s after it on zone A, 3.3 s and 3.9 s on
zone B). What that closeness shows, and what it does not, is the third point of [Limits](#limits).

Files: per zone `environment.json`, `probe.jsonl` (every verification with its reason) and
`verdict.txt`; for the run [`run.json`](run.json) and [`verdict.txt`](verdict.txt).

## The decider and its strict test

`internal/bdd/trust_zone_rows_test.go` decides the row from the two zones' directories. What it
decides against comes from the repository, not from the record: the declared zones from the
trust-list file, each zone's gateway from the zone files.

`TestTrustZoneRecordDecider` accepts this record, in either order of the two zones, and refuses a
copy of it with one fact changed. Each case names the refusal that fact must cause:

- **the record itself**: a file missing; a failed check, or a `FAIL` line, or no passed check in
  `verdict.txt`; a verification that is not a record; two verifications under one case and attempt; a
  framework the repository does not declare, or one named by a path;
- **the Given**: one zone alone, or the same zone twice; two clusters that are both zone A; both
  records from one cluster context, or from one cluster; a record that names no cluster, no context,
  no run or no commit; a zone that is its own peer; a zone, or a list of zones, the repository does
  not declare; another framework of the repository; a cluster whose mesh trust domain is not the
  zone's; a resolver that is not ready (four spellings); a dirty tree; two runs; two commits; reads
  hours apart; a read with no start, no finish, or a finish before its start; a verification dated
  before or after its record's read, or not dated;
- **the When**: no verification; no name outside the relationship asked;
- **the first half of the Then**: zone A, or zone B, not resolving the other, or not asking; an
  answer from the cache only; an acceptance with no expected value, without an entry, or without a
  trust list; another identity of the peer's domain than its gateway; a second name asked through; a
  neighbouring zone asked instead; a refusal at the second attempt; another verification in which a
  declared zone's name is unknown to TRAIN, or TRAIN could not be asked; the two zones reading two
  trust lists, a trust list of another framework, or one and the same entry;
- **the second half of the Then**: an undeclared zone, or a zone of another domain, resolved; an
  outside zone not refused, refused with the code that says TRAIN could not be asked, refused from
  the cache, or with an expected value, an entry or a trust list found; an outside identity accepted
  with no name asked through, through the peer's name, or through two names; a declared identity
  accepted through an outside name; no undeclared zone of the framework asked, or not through its
  own name; no zone of another domain asked; an outside zone refused before the peer was resolved, or
  more than a minute after.

The single-zone reads of 5 and 8 December
([zone B](../train-read-zone-b-2026-12-05/README.md), [zone A](../train-read-zone-a-2026-12-08/README.md))
are refused too: they name no cluster and are of two commits, days apart.

## Limits

- **The caller's side is not shown.** The verifier ran on the operator's workstation and reached each
  resolver through a port-forward, not from a workload of the zone over the lane
  `atls-gateway-to-tcr`. The resolution itself (DNS with DNSSEC, the DID document, the trust-list
  credential) ran in each zone, by the zone's resolver under its own egress policy. No workload of
  either zone could have asked on 9 December 2026; read on both clusters at about 13:40 UTC, reads only,
  each cluster with its own kubeconfig (these reads are not files of this record):

  | Read | Zone A | Zone B |
  |---|---|---|
  | `kubectl -n ztd-mgmt get authorizationpolicies.security.istio.io allow-atls-gateway-to-tcr`: action, selector, the principals of its one rule | `ALLOW`, the resolver's pods, `zone-a.trust.facis.cloud/ns/ztd-data/sa/atls-gateway` | `ALLOW`, the resolver's pods, `zone-b.trust.facis.cloud/ns/ztd-m3-b/sa/atls-gateway` |
  | other `ALLOW` rules of `ztd-mgmt` whose selector is the resolver's pods; rules of `ztd-mgmt` and `istio-system` without a selector | none; the mesh-wide `default-deny` | none; the mesh-wide `default-deny` |
  | `kubectl get serviceaccounts -A --field-selector metadata.name=atls-gateway` | none | none |
  | `kubectl get deployments,daemonsets,pods -A -o name`, names holding `atls-gateway` | 0 | 0 |
  | Helm releases (`kubectl get secrets -A -l owner=helm`) with `atls-gateway` in the name | 0 | 0 |

  Both zone files set `atlsGateway.install: false`.
- **Not inside a handshake.** The row is decided by the gateway's verifier outside a channel. The
  handshake with the TRAIN check is proven on kind ([TRAIN resolution](../../train-resolve.md), "What
  the proofs show").
- **`CHAN-ZONE-UNKNOWN` is also the answer for a name the resolver could not validate.** The
  verifier gives this code whenever no pointer of the name leads to a DID
  (`internal/trainresolve/tcr.go`, `interpret`), and the resolver answers with no DID both for a name
  that does not exist and for a DNS answer it could not validate (the controls of
  [the resolver on kind](../tcr-kind-2026-12-02/README.md): a broken chain, a wrong root anchor). For
  one name, the record cannot tell the two apart. What it holds against the second reading is that
  the same resolver validated and resolved the peer's name seconds before each refusal, and the
  decider counts a refusal only within one minute after that resolution. It is a control, not a
  proof that the two names are absent from DNS: the run does not query DNS itself.
- **No third zone exists.** Both outside names are names nothing stands behind. A third cluster with
  a gateway of its own, and a zone whose domain carries a pointer to another trust framework, were
  not tried: neither exists. Whether the resolver would refuse the second was not tested; the zone
  files give each gateway one peer identity (`peerIdentity`, `peer.identity`).

## The two scripts after this run

The record was written by the scripts of commit `2377a39c`. A review of them found what a failed run
could leave behind, and they were corrected in a later commit:

| Before | After |
|---|---|
| A run that stopped before writing left the three files of an earlier run in `--out`, and `trust-zone-read.sh` then printed "the two records come from two clusters" from those files while ending with a failure | `zone-read.sh` removes the three files before its first read; `trust-zone-read.sh` removes `run.json` and fails the two-clusters check unless both records are of its own run |
| `trust-zone-read.sh` added each zone's exit status to its count of failed checks | it counts one failed check per zone whose read did not pass |
| A cluster that did not state its version, or did not give the `kube-system` UID, ended the run without a message | the version is a label and may be empty; a missing UID ends the run with a message |
| The detail of a failed case was empty on macOS (`tr` given two files) | the case's records and errors are printed |

A run in which every check passes asks the same seven verifications and writes the same files.

## Left pending

| Row | Why |
|---|---|
| ZT-03 Trust Zone | The resolution from a workload of each zone through the zone's normal policies: no workload of either zone can ask the resolver under those policies yet (first point of [Limits](#limits)). Closing it needs the gateways rolled out with the `train` block of the zone files, then this run repeated and, from each gateway's log, an established handshake whose decision names the peer zone's trust-list entry (the format of `internal/bdd/testdata/attested-channel-zones`). Or the reading of this record accepted: the row's status then changes in `features/annex/annex-a.json`, the generated files follow (`go run ./cmd/bddpack`), and the row's three steps are registered against this decider with the two zones' directories as their input |
| ZT-35, ZT-64 | not part of this work: they are decided by a handshake, not by a read |
