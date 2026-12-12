# verify-install-values

Proves on a kind cluster that the zone installer's install-time values file
(`ZONE_VALUES_EXTRA`, [scripts/install-zone](../install-zone/README.md#install-time-values)) reaches
every release that reads it. The installer layers the file over the zone file before anything reads the zone.

```bash
scripts/verify-install-values/kind.sh [--out DIR]     # KEEP=1 keeps the cluster
```

The proof creates its own cluster `ztd-ivf` with Cilium (`scripts/dev/kind-cilium-up.sh`), using
its own kubeconfig in `DIR`, so the caller's kubectl context is not changed. It then installs the
kind zone's base releases through the installer: the umbrella, SPIRE, Istio in sidecar mode, and
zone-policy.

It installs them from the CI zone file (`deployment/helm/ztd/ci/values.yaml`) plus an extra file
that sets another trust domain (`day.facis-ztd.local`). Every release reads the trust domain as a
zone fact, so it shows whether the layered value landed. The checks:

| Check | Holds when |
|---|---|
| install | the base releases install with the extra file |
| log | the run names the extra file and the key it set, and prints no value |
| umbrella | release `ztd` has the extra trust domain and keeps the zone file's other zone keys |
| SPIRE | the server's `trust_domain` is the extra one |
| Istio | istiod's mesh configuration has the extra trust domain |
| policy | zone-policy's allow rules name principals in the extra trust domain, none in the zone file's |
| identity | every SPIRE agent attested with a SPIFFE ID in the extra trust domain |
| Git | the zone file is unchanged |

`DIR` (default `.dev/verify-install-values`) receives:
- `verdict.txt`
- the install log
- the extra file
- the agents' logs
- `environment.json`, which holds the commit and the tool versions

The exit status is the number of failed checks, or 125 when the run is refused. The run is refused
when the cluster already exists, a tool is missing, or the Docker disk has less than 6 GB free.

The run takes about 15 minutes. The record of a run at `7df4d53c` is in
[docs/evidences/install-values-kind-2026-12-09](../../docs/evidences/install-values-kind-2026-12-09/README.md). The rules of the merge itself are held without a cluster by
`scripts/install-zone/values-extra_test.sh`, in CI.
