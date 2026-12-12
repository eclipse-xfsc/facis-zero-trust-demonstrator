verify-spire-upgrade — a zone's SPIRE upgraded to the pin and rolled back, with the same CA

The zones run chart `spire` 0.30.2 (SPIRE v1.15.3, controller-manager 0.7.0). The pin in
`scripts/install-zone/install.sh` is a later chart (0.30.4: SPIRE v1.15.5, controller-manager 0.8.0),
whose server refuses TLS below 1.3. An upgrade restarts the server and every agent. It must keep the
server's CA and the trust bundle, since a new root would leave every workload and every peer that trusts the
old one without a chain. The SVIDs the workloads hold must stay valid throughout, and the registrations
must keep being reconciled. This proof performs the upgrade, and the rollback, on a disposable kind cluster
and checks those properties at each point.

```bash
scripts/verify-spire-upgrade/verify.sh            # creates ztd-spire-upgrade, runs, deletes it
scripts/verify-spire-upgrade/verify.sh --help
```

Needs Docker, kind, kubectl, helm, istioctl, jq, openssl, python3 with PyYAML and git, and Go to build
`cmd/tls-probe` (or `TLS_PROBE`, a built probe). It uses its own cluster and never touches another: it
refuses to start when a cluster of its name exists, names the cluster's context on every command, and
leaves the caller's current context as found. Never run by CI.

## The zones' release

`fixtures/spire-0.30.2.yaml` is `deployment/helm/values/spire.yaml` as it was before the upgrade (the
release the zones run), verbatim. The proof copies the committed tree (`git archive HEAD`) to a work
directory, builds the umbrella's dependencies there from its `Chart.lock` (with a Helm repository
configuration of its own), puts the fixture in place of `spire.yaml` there and sets that copy's installer to
`SPIRE_VERSION=0.30.2` and its archive digest. Everything else is the same commit, so the only difference
between the two installers is the SPIRE release. The CRD chart is `spire-crds` 0.6.1 on both sides.

## What a run shows

1. **The cluster and the zone.** The proof creates the cluster with one control plane and one worker, and
   `scripts/dev/kind-cilium-up.sh` installs Cilium on it. The upgrade restarts the agent of every node it runs
   on (the DaemonSet schedules it on the worker), and a third node would only take disk. The zones' installer installs `ztd spire-crds spire istio-base istiod istio-cni
   zone-policy` with `deployment/helm/ztd/ci/values.yaml`. Three stand-ins of
   `scripts/verify-mesh-identity/fixtures/stand-ins.yaml` are applied: `ztd-policy-evaluator` and
   `data-plain` in the data plane, and `tsa-policy-engine` in the management plane. They are meshed, and
   the zone's ClusterSPIFFEID registers them.
2. **Before the upgrade.** The proof records:
   - the trust bundle (`spire-server bundle show`): the SHA-256 fingerprints of its X.509 roots and the key
     ids of its JWT keys;
   - the roots of the bundle ConfigMap `spire-bundle` (the key `bundle.spiffe`, which the chart's bundle
     publisher writes in the SPIFFE format), which must be the server's;
   - the active X.509 authority (`spire-server localauthority x509 show`);
   - the server's PersistentVolumeClaim, which holds the CA's keys (the chart's disk key manager) and the
     datastore;
   - the agents and their SVID serials (`spire-server agent list`), and the SPIFFE IDs of the entries.

   It also checks that the lane `ztd-policy-evaluator` → `tsa-policy-engine` answers 200 through both
   proxies and that the caller's SVID chains to the bundle. Last, it probes the server's listener
   (`cmd/tls-probe` through a port-forward to port 8081), which must accept TLS 1.2. This shows that the
   check after the upgrade can fail.
3. **The upgrade**, with this checkout's installer and in the order of `docs/dependencies.md`:
   `install.sh install spire-crds`, then `install.sh install spire`.
   - The CRDs must keep their generation, since the CRD chart does not change.
   - Every SPIRE pod must come up ready on the pinned images.
   - Every node's agent must re-attest: as many agents as the agent DaemonSet schedules, each with a new
     agent SVID serial for the same agent ID. An agent SVID rotation would pass this too; on a cluster
     minutes old, with the chart's agent SVID TTL, none falls within the run.
   - The caller's SVID must be renewed: a sample of the phase reads a serial other than the last one read
     before it. The record gives when the first such sample was taken.
4. **After the upgrade.**
   - The bundle holds the same roots, no more and no fewer, and the same JWT keys. So does the ConfigMap.
   - The active authority, the server's volume and the entries' SPIFFE IDs are the same.
   - The listener accepts TLS 1.3 and refuses 1.2, 1.1 and 1.0.
   - The controller-manager reconciles: `data-plain` is deleted and created again. Its new pod uid must get
     an entry with its SPIFFE ID, and the old pod's entry must go.
5. **The rollback**, with the zones' installer, in reverse order: `install spire`, then
   `install spire-crds`. The checks of 3 apply again, against the zones' images.
6. **After the rollback.** The comparisons of 4 are repeated, still against the values recorded before
   the upgrade, together with the controller-manager check. The listener accepts TLS 1.2 again, as the
   zones' release does.

**No gap.** A sampler runs from before the upgrade to after the rollback, every `SAMPLE_SECONDS`. Each
sample records:

- the lane call;
- the caller proxy's SVID (`istioctl proxy-config secret`): its serial, whether it is valid at that moment,
  and whether it chains to the roots recorded before the upgrade;
- the readiness of the server and of the agents.

A gap is a sample with a failed call, or without an SVID that is read, valid and chaining, or an interval
between two samples longer than `SAMPLE_SECONDS` plus 75 s (every call of a sample is bounded at 20 s).
One gap fails the phase. The record lists the serials in order and the number of samples in which the server or an agent was
not ready, and `samples.tsv` keeps every sample.

## Inputs

| Variable | Default | Meaning |
|---|---|---|
| `KIND_CLUSTER` | `ztd-spire-upgrade` | the disposable cluster; refused when it exists |
| `KIND_NODE_IMAGE` | `KIND_NODE_IMAGE` of `scripts/tools/pins.env` | the node image |
| `KEEP_CLUSTER` | unset | `1` keeps the cluster at the end |
| `TIMEOUT` | `600` | seconds each wait may take |
| `SAMPLE_SECONDS` | `3` | the pause between two samples |
| `TLS_PROBE` | built with `go` | a built `cmd/tls-probe` |
| `ZTD_EVIDENCE_DIR` | a new directory per run (below) | the run directory; refused inside the repository |

## Run directory and exit status

Like `scripts/verify-cni-chaining-upgrade`: `evidence.md`, `samples.tsv` and `environment.json` are
written to `${XDG_STATE_HOME:-$HOME/.local/state}/ztd/verify-spire-upgrade/kind-<cluster>/<UTC start>/`,
or to `ZTD_EVIDENCE_DIR`, never inside the repository. The last line of the output is that directory alone.

The exit status is:
- 0 when every check passed;
- the number of failed checks, capped at 124;
- 125 when the run was refused before it created anything;
- when the zone does not install, the run stops there and writes its record with that failure;
- 130 or 143 when interrupted.

## What it does not show

- **The zones' own data.** The kind CA is minutes old and has not rotated. A zone's bundle may also hold a
  prepared or an old authority from its rotations, which the chart's 24 h CA TTL drives, not the upgrade.
  The comparison on a zone is the same: the same roots before and after.
- **The zones' storage and provider network.** On a zone the upgrade is checked afterwards with
  read-only checks, never with `scripts/verify-mesh-identity/verify.sh`, which uninstalls the zone
  first and so replaces its root CA. The checks:
  - the roots of the bundle (`spire-server bundle show -format pem`, their SHA-256 fingerprints) and the
    active authority (`spire-server localauthority x509 show`) equal those recorded before the upgrade;
  - the agents ready on every node, and `spire-server agent list`;
  - every meshed pod's certificate carries its own SPIFFE ID and verifies against the bundle, as the
    readback [`docs/evidences/bdd-mesh-zones-2026-11-24/readback.sh`](../../docs/evidences/bdd-mesh-zones-2026-11-24/readback.sh)
    reads it (`kubectl get`, and `pilot-agent request GET` through `kubectl exec`).
- **Expiry.** The chart's SVID TTL is 4 h, so within a run no SVID can expire and the validity part of
  the gap check cannot fail. What can fail is a missing SVID, one that does not chain to the old roots,
  and a failed call. A renewal within the run is attributed to the restarted agents, but the proof does
  not check the new SVID's issuance time.
- **New handshakes.** A lane call may ride a connection between the two proxies opened before the
  upgrade. The callee's SVID is not sampled, so the proof does not show a new mutual TLS handshake made
  with renewed SVIDs on both sides.
- **The server log.** The excerpt is of the server container at the end of each phase, filtered. An
  empty excerpt does not show that no handshake failed.

## When to run it

At every change of the SPIRE pin in `scripts/install-zone/install.sh`, with the fixture set to the release
the zones run.
