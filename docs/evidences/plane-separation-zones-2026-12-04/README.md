# Plane-separation verifier on zone A and zone B, for ZT-49 (2026-12-04)

`scripts/verify-plane-separation/verify.sh`, run three times, never two at once, from a workstation
(Darwin arm64; bash 5.3, kubectl v1.35.0, helm v4.1.3, istioctl 1.31.1, `/usr/bin/python3` with PyYAML):
zone A and zone B at commit `005164e5` (`feat/zt49-zones`), then zone B again at `8347a4dc`, the commit
that declares the TRAIN writer's namespace in `zone-b.yaml` ([below](#zone-b-second-run)). The tree was
clean for every run. The trust domains are the final ones
(`zone-a.trust.facis.cloud`, `zone-b.trust.facis.cloud`). Nothing was installed, upgraded, rolled back or
uninstalled.

```bash
KUBECONFIG=<zone kubeconfig> KUBE_CONTEXT=zerotrust-<a|b> ZTD_CONFIRM_CLUSTER=zerotrust-<a|b> \
ZONE_VALUES=deployment/helm/ztd/zones/zone-<a|b>.yaml ZTD_EVIDENCE_DIR=<run directory> \
  scripts/verify-plane-separation/verify.sh
```

| Zone | Run | Commit | Start - end (UTC) | Exit | Matrix lines: pass / fail / n/a / declared | Failed checks | Status |
|---|---|---|---|---|---|---|---|
| A (`zerotrust-a`) | `r07c1ce4e` | `005164e5` | 00:08:54 - 01:05:35 | 17 | 120 / 4 / 14 / 3 | 17 ([below](#zone-a)) | superseded, not held |
| B (`zerotrust-b`) | `r08c62d2d` | `005164e5` | 01:07:16 - 01:20:07 | 1 | 40 / 0 / 6 / 1 | 1 ([below](#zone-b)) | superseded by `r95a25dd3` |
| B (`zerotrust-b`) | `r95a25dd3` | `8347a4dc` | 09:27:19 - 09:39:59 | **0** | 40 / 0 / 6 / 1 | **0** ([below](#zone-b-second-run)) | **the record ZT-49 is decided from** |

Each run's record is the verifier's own three files, unchanged but for the names of the nodes: [`zone-a/`](zone-a/),
[`zone-b/`](zone-b/) and [`zone-b-r2/`](zone-b-r2/) (`evidence.md`, `matrix.csv`, `environment.json`). Every cluster address is
`<address>` (the verifier's masking); the workstation path of the repository is written `<repository>`.
The verifier writes the real node names; here they are `node-<n>`, the same node always by the same number
within a zone (zone A's `node-1` is not zone B's).

## The temporary change to the admission policy

The verifier creates its proxy-less probes with the capture validation removed from the
`ValidatingAdmissionPolicy` `proxy-takes-spire-socket` (an object of the `zone-policy` release) and puts
it back (`capture_lift_create`, `scripts/lib/probe.sh`). The project lead approved that for these runs,
for up to about 45 s per zone, and then one more lift on zone B for its second run. The policy was read
once a second beside each run ([`zone-a/policy-window.txt`](zone-a/policy-window.txt),
[`zone-b/policy-window.txt`](zone-b/policy-window.txt), [`zone-b-r2/policy-window.txt`](zone-b-r2/policy-window.txt)):

| Zone | Last read with the validation | First read without | Last read without | First read with it again | Window |
|---|---|---|---|---|---|
| A | 00:11:26 (generation 29) | 00:11:27 (30) | 00:11:35 (30) | 00:11:37 (31) | under 11 s |
| B | 01:09:04 (generation 25) | 01:09:06 (26) | 01:09:15 (26) | 01:09:17 (27) | under 13 s |
| B, second run | 09:28:59 (generation 27) | 09:29:01 (28) | 09:29:07 (28) | 09:29:08 (29) | under 10 s |

Every run checked five refusals in a row after the restore (the check passed each time). Before each
run the object was saved (`kubectl get -o yaml`, kept outside the repository). After each run:

- the live `.spec` equals the saved one (`diff` of `jq -S .spec`: no difference; after zone B's second
  run also the `spec:` text of the two `-o yaml` reads, byte for byte), so the saved copy was not needed; its field managers are `helm` and `validatingadmissionpolicy-status`. Zone A's object
  also carried a `kubectl-patch` manager before the run, left by an earlier change; it no longer does;
- no pod was created on either zone between the run's start and the check after it other than the
  run's own (`kubectl get pods -A` by creation time);
- no object labelled `app.kubernetes.io/part-of=verify-plane-separation` remains;
- `helm list -A`: every release has the revision, status and update time it had before;
- every NetworkPolicy, CiliumNetworkPolicy, CiliumClusterwideNetworkPolicy, AuthorizationPolicy and
  PeerAuthentication has the UID and resourceVersion it had before (99 objects on zone A, 135 on B).

Between zone B's two runs nothing changed on the zone: the policy spec, `helm list -A` and the 135
policies read before the second run equal those read after the first.

Before each zone B run, Gatekeeper's image-verification provider was warmed with three server-side dry runs of
the verifier's image (`kubectl run --dry-run=server` in `ztd-network-check`; nothing created).

## Zone A

17 failed checks, in three groups:

1. **The umbrella did not render (1 + 8 checks).** The worktree held no built chart dependencies
   (`deployment/helm/ztd/charts/`, git-ignored), so `helm template` stopped, and the eight allow-matrix
   rows were then reported without their rendered NetworkPolicy pair. A workstation fault, not the
   zone's: the dependencies were put in place (the pinned Gatekeeper chart's digest checked against
   `scripts/tools/pins.env`) before zone B's run, whose umbrella rendered.
2. **Callers not scheduled (4 checks).** The verifier places a row's callers on one node other than the
   destination's (`other_node`); with three data-plane namespaces (`tenant-a`, `tenant-b`, `ztd-data`)
   that put most of them on node `node-2`, which reached 99 % of its allocatable CPU in requests. Seven
   pods stayed `Pending` (`Insufficient cpu`): `mesh-prober-1` in `tenant-a`, `tenant-b`, `ztd-data` and
   `ztd-mgmt`, and `token-store-to-openbao-impostor`, `token-store-to-openbao-unlabelled`,
   `train-writer-to-openbao-caller` in `ztd-data`.
3. **Four probes without a result (4 matrix lines `fail`)**, the probes of those pods:
   `error(no exit code)`, "pod … does not have a host assigned". They show nothing either way.

Every other line held: 8 legitimate callers served over mutual TLS and counted to the destination's
SPIFFE ID, 5 impostors refused 403 with a denial line naming both identities, 81 network-layer refusals
each with Hubble's `Policy denied DROPPED` line, 26 mesh-layer refusals behind probe-scoped openings
(7 with the proxy's denial line naming both identities, 19 plain-text resets under `STRICT` to the
zone's real workloads), the xDS port recorded as declared.

## Zone B

Superseded by the [second run](#zone-b-second-run). One failed check: "row train-writer-to-openbao: the umbrella rendered no NetworkPolicy pair". The zone
runs the TRAIN writer (`ztd-train-writer`, release `train-writer`) and holds the row's pair
(`allow-train-writer-to-openbao-egress` / `-ingress`) and its `AuthorizationPolicy`; the release `ztd`
was installed with `trainWriter.namespace: ztd-train-writer`. This commit's
`deployment/helm/ztd/zones/zone-b.yaml` does not set `trainWriter.namespace`, so the umbrella rendered
from it has no such lane. The zone file in the repository does not describe the live zone on this point.

Every matrix line held: 6 legitimate callers served over mutual TLS and counted to the destination's
SPIFFE ID, 4 impostors refused 403 with a denial line naming both identities, 24 network-layer refusals
each with Hubble's drop line, 6 mesh-layer refusals behind probe-scoped openings (3 with the proxy's
denial line, 3 plain-text resets under `STRICT`),
each with the same attempt dropped by the network and logged by Hubble. Destinations are real for the
TCR and OpenBao rows; the other management destinations and the data plane's (`ztd-data/data-target`)
are the verifier's stand-ins, as on 24 Nov (zone B's workloads run in `ztd-m3-b`, plane `m3`).

## Zone B, second run

Commit `8347a4dc` sets, in `deployment/helm/ztd/zones/zone-b.yaml`, `trainWriter.namespace:
ztd-train-writer` and the `planes.extra` entry `{name: ztd-train-writer, plane: management, mesh: true}`,
read from the live release (`helm get values ztd -n ztd-system`); the file's `planes` and `trainWriter`
now equal the release's. Nothing was changed on the cluster. Against the commit before it, the render of
the zone's releases (`scripts/install-zone/install.sh render ztd spire-crds spire istio-base istiod
istio-cni zone-policy ztd-openbao`) differs only by the writer's lane: its NetworkPolicy pair in `ztd`
and its `AuthorizationPolicy` in `zone-policy`, the objects the zone already holds. The zone-file checks
pass: `helm lint` and `helm template` with every shipped zone file (as `ci.yml`),
`scripts/check-plane-separation.sh`, `scripts/ci/check-policy-addresses.sh`,
`scripts/ci/check-policy-l7-owner.sh`, `scripts/install-zone/tenants_test.sh`,
`scripts/install-zone/gateway-namespace_test.sh`, `scripts/verify-plane-separation/verify_test.sh`.
(`install.sh render` of all releases stops on the telemetry releases, which the zone file does not
configure; it did so before this change too.)

Run `r95a25dd3`: exit 0, no failed check. The writer's row now has its rendered pair and is probed:
its legitimate labels from `ztd-data` dropped with Hubble's line (the lane admits `ztd-train-writer` only).
The matrix: 6 legitimate callers served over mutual TLS and counted to the destination's SPIFFE ID;
4 impostors refused 403 with a denial line naming both identities; 24 network-layer refusals (16 TCP
probes without a proxy, 4 unlabelled callers, 3 legitimate labels outside the row's namespace, 1 off the
row's ports), each with Hubble's `Policy denied DROPPED` line; 6 mesh-layer refusals behind
probe-scoped openings (3 with the proxy's denial line, 3 plain-text resets under `STRICT`), each with the
same attempt dropped by the network and logged by Hubble; the xDS port declared. Destinations as in the
first run: real for TCR and OpenBao, stand-ins otherwise.

## ZT-49

The decider is `internal/bdd/microsegmentation_rows_test.go` (`readPlaneRecord`, `authorized`,
`blockedAndLogged`). A record holds when its run is on a clean tree and a final trust domain, no check
of the run failed, its matrix is held in both directions (`decidePlaneMatrix`, as ZT-55), and:

- **permitted traffic inspected and authorized**: every legitimate caller `pass`, 200, its proxy's count
  to the destination's SPIFFE ID; every probed impostor refused 403 at the mesh with `rbac_access_denied`
  and both SPIFFE IDs;
- **unauthorized lateral movement blocked and logged**: every network-layer refusal a `denied(…)` with
  Hubble's `Policy denied DROPPED` line; every mesh-layer refusal with the proxy's denial line or, without
  an identity, the reset under `STRICT`; and the same attempt (row, namespace, destination, port) dropped
  by the network with Hubble's line. At least one unlabelled caller, one management -> data drop and one
  mesh refusal.

Each record is decided on its own: the decider reads the trust zones as one zone's plane namespaces and
does not require both zones. **Zone B's second run holds, so ZT-49 is implemented** (`@cluster`).
`TestMicroSegmentationRecordDecider` accepts it, refuses the two superseded runs (zone A: its failed
checks and probes; zone B's first run: its one failed check), and refuses a copy of the accepted record
with any one fact taken out (a failed check, dirty tree, interim trust domain, a network refusal served,
a legitimate caller not counted, the impostor's denial line, a Hubble drop, a `STRICT` reset, the
management -> data lines).

The scenario, run from the record (no cluster read):

```bash
BDD_PLANE_RECORDS=docs/evidences/plane-separation-zones-2026-12-04/zone-b-r2 BDD_TARGET=zone-b-records \
BDD_RUN_ID=<run> BDD_MODE=cluster GODOG_CUCUMBER_OUT=bundles/bdd/zt49-cluster.json \
  go test -count=1 ./internal/bdd -godog.tags=@ZT-49
```

passed, its three steps passed (the cucumber report is git-ignored). Pointed at `zone-b/` it fails on
the failed check.

Zone A was not run again: its record stays failed. A zone A run needs room for the verifier's callers
on the node it picks (or a verifier that spreads its callers over the nodes).

## Limits

- The trust zones of the row are read as the plane namespaces of one cluster (`ztd.facis.io/plane`),
  not as the two participant zones: no cross-cluster east-west traffic is probed.
- The row is decided from zone B alone, where most destinations are stand-ins and the data plane
  (`ztd-data`) runs only the verifier's stand-in; zone B's own workloads run in `ztd-m3-b` (plane `m3`),
  which the verifier does not probe.
- The plain-text resets are not paired here with the proxy's `filter_chain_not_found` line (the
  verifier does not read it; the 24 Nov record paired them with a follower). The decider takes the
  network-layer drop of the same attempt, with Hubble's line, as its log.
