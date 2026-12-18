# The six M3 releases deployed twice on kind, with the corrected values and the migration hook

Run of 17 December 2026, from 16:27:37 to 16:43:00 UTC, at commit `1e8588f9cf990da56775e79027d1e0c8162d4458` with a clean
tree, on a macOS arm64 workstation: a throwaway kind cluster of one node, Kubernetes v1.35.8 with Cilium
([environment.json](environment.json)). Every check passed ([verdict.txt](verdict.txt)).

What Helm stores for six releases of zone B still selects a node that is gone. The corrected charts and values are in the
record `zone-b-clean-values-2026-12-16` (commit `f841a24756429be4b2e586d616b94649e8592886`, not on this branch). There they
were tried on the zone by dry runs, which create nothing, and the plan for the zone upgrades the token store once without
its hooks. Not seen until this run: the six installed from those charts and values and then deployed again, with the token
store's migration hook running each time.

| Question | Answer |
|---|---|
| Did the token store's migration hook run? | Yes, in both deploys, as two different Jobs. The first applied the five migrations; the second found the schema current and applied none. |
| Was the data kept? | Yes: the same 24 rows in the seven tables of the store that hold any, with the same content, and not one written again. |

```bash
git fetch <the fork> <the branch with the corrected values>
docs/evidences/m3-releases-redeploy-kind-2026-12-17/redeploy.sh <new output directory>
```

## What was deployed

| Release | Chart | Source of the chart |
|---|---|---|
| `ztd-resource` | application-service 0.2.0 | commit `f818e29889` |
| `ztd-participant` | application-service 0.2.0 | commit `0826858875` |
| `ztd-connector` | connector 0.1.0 | commit `29cd1e6d19` |
| `ztd-guard` | guard 0.1.0, a static manifest | `guard-chart/` in the corrected record |
| `ztd-token-store` | token-store 0.3.0 | commit `29cd1e6d19` |
| `ztd-edge` | connector-gateway 0.1.0 | commit `4969c60d27` |

These are the versions the corrected record names as installed on the zone; none had to be another. Packed again from their
sources, the six hold the same 95 files, by SHA-256, as that record's packages. The images are those the values name, by
digest, pulled from their public registry without a login. Order and command are those of that record's `run.sh`, with the
hooks left on; the first deploy adds `--install`:

```bash
helm upgrade <release> <chart> --reset-values -f <values> --server-side=true --history-max 0 --wait --timeout 5m
```

One value was adapted, in a file of its own ([adapted-ztd-resource.yaml](adapted-ztd-resource.yaml)): the protected resource
answers from its sample data, not from the cloud API. With the cloud API it makes one call at start and does not serve if
the call is refused, and this run had no credential for that API. The other five used the corrected files as they are
([values.sha256](values.sha256)).

## What was observed

| Check | First deploy | Second deploy |
|---|---|---|
| Releases | six installed, revision 1 | six upgraded, revision 2; the same chart, values, manifest and hooks |
| Job `ztd-token-store-migrate` | `629bb160-f5bd-4919-a8ea-54e8dbd6481a`, 16:41:14 to 16:41:22 UTC, completed | `19de2b47-fe05-49ed-93c8-15e752a544a9`, 16:41:43 to 16:41:53 UTC, completed |
| The Job's pod | exit 0, with the image that serves, no node selected | the same |
| Its log | five `migration applied`, then `schema is current`, version 5, `applied_now` 5 ([hook-1.log](hook-1.log)) | `schema is current`, version 5, `applied_now` 0 ([hook-2.log](hook-2.log)) |
| `migrate status`, in the serving pod | version 5 of 5, nothing pending | the same answer, byte for byte, with the times the migrations were applied |
| Rows of the store's database | 24 | the same 24, digest `3f58d594…`; none written again |
| Tables, indexes and sequences | 38 | the same 38; none made again |
| Objects of the namespace | 104 | the same 104 by kind and name: 102 with the same UID, and the hook's own two; no content changed, no pod restarted, every workload ready |
| Node selectors | none in the values or in what the charts render | none in the releases as stored, hooks included, nor in the 9 pods |

**The rows.** Five were written by the store itself, when a pod with the guard's identity sent it five proofs of
possession; the service and its migrations wrote seven more (the five of the schema, one signing key, one replay epoch); the script
put in twelve by SQL (three outcomes, three upstream tokens, one retired key, five audit events). Each row is read as the
SHA-256 of all its fields and the number of the transaction that wrote it ([rows-1.txt](rows-1.txt),
[rows-2.txt](rows-2.txt)). After the second deploy the service was asked as well: it refused the same five proofs as
replays and accepted a sixth it had never seen.

**The hook's own two objects** are the ServiceAccount and the NetworkPolicy `ztd-token-store-schema`. Helm deletes and
creates them each time the hooks run, so they have a new UID, with the same content. The corrected record expects this.

**A second source.** After the run, with the cluster still up, the API server's events were read apart from the script
([hook-events.txt](hook-events.txt)): they name the same Jobs, by UID, as created and completed at the same times. The
times the database holds for the five migrations (16:41:17 UTC) fall within the first Job.

## Controls

Each was made on the same cluster after the second deploy, to show that the check can fail:

| What was done | What the check said |
|---|---|
| One field of one row changed | that row, and nothing else |
| One row written again with the same content | that row, and nothing else |
| One row deleted | that row, and nothing else |
| A ConfigMap deleted and created again with the same content | that object, and nothing else |
| The token store deployed with `--no-hooks` | revision 3 deployed, and no Job found |
| The token store deployed with a selector for a node that does not exist | the deploy fails: the hook's pod stays `Pending`, `Unschedulable`, and no row changes |
| The corrected values again after that failure | revision 5 deployed, the hook ran in another Job, and no row changed |
| In the inputs, the host name put back as the selector | both hook Jobs of the token store are named |

The sixth is why the correction matters: with the old selector the hook cannot start, and a deploy with hooks stops there.

## The ground

The base releases came from this repository's installer: the umbrella, SPIRE, Istio, the zone policy and OpenBao. In the
kind zone file the trust domain and the namespace of the data plane were set to what the corrected values expect, and
OpenBao was given the two roles they name and a signing key for the connector and one for the store, with the policies of
`deployment/m3`.

The six also need things that none of them creates and that the zone already has. The script made its own: PostgreSQL from
this repository's chart, on the public image the project's is built on; the issuer's schema, which connector 0.1.0 does not
apply; Secrets and ConfigMaps generated for the run; the authorization policies between the workloads; two OAuth
clients, inserted in the database. They are a reconstruction, not a copy of the zone's.

## What it does not show

- **It is not the zone.** Nothing was run there. There the data, the Secrets, the policies and the admission control are
  the zone's own; this cluster had no admission policies or provider and no second node.
- **It does not start from the state stored today.** The first deploy is an install in an empty namespace, not an upgrade of
  the six from the old values. Only the token store went from the old kind of selector to the corrected values, in the
  controls, after a deploy that had failed.
- **The second deploy had nothing to migrate.** The hook ran against a schema already at version 5. How data fares
  when a migration is pending was not tried.
- The second deploy changed no pod template, so no workload was rolled. That data outlives a restart of PostgreSQL or of
  the store was not tried.
- OpenBao was not compared. The three upstream tokens are rows with synthetic references; no token was stored behind them.
- No request went through the whole path, from the entry to the protected resource, and no token was issued. The
  releases were ready, and the store answered the guard's identity.
- The images are for amd64 and ran under emulation, so the times say nothing of the zone's.

## The files

`deploy-*.txt` and `install-ground.txt` are Helm's output, with the times of the workstation's clock, one hour behind UTC.
`hook-*.json` is what was read of each hook run, `objects-*.jsonl` and `releases-*.jsonl` the two lists compared,
[compare.txt](compare.txt) the result for the objects. In `install-ground.txt` the path of a temporary file was shortened by
hand. This was the first whole run of the script. Before it, parts of it were tried apart and corrected; the chart
comparison, for one, had failed on `Chart.yaml`, which Helm rewrites when it packs a chart, so the sources are packed too.
