# The zone installer's install-time values file on kind

Run of 2026-12-09, 15:09:14 to 15:16:13 UTC, on a Linux amd64 workstation. Commit `7df4d53c`, with a
clean tree (`environment.json`).

The cluster was one kind cluster, `ztd-ivf`: `kindest/node` v1.35.8 (the pin in
`scripts/tools/pins.env`), one control-plane node and two workers, with Cilium 1.20.2 chained as on
the zones (`scripts/dev/kind-cilium-up.sh`).

The tools were kind v0.33.0, Helm v4.3.0, kubectl v1.37.1, cilium-cli v0.20.1, Docker 29.8.2,
Python 3.12.3 and PyYAML 6.0.1.

```
scripts/verify-install-values/kind.sh --out <DIR>
```

## What it proves

The zone installer (`scripts/install-zone/install.sh`) installed the kind zone's base releases from
the CI zone file `deployment/helm/ztd/ci/values.yaml`. The releases were the umbrella, SPIRE, Istio in
sidecar mode and zone-policy.

It installed them with `ZONE_VALUES_EXTRA` pointing to an extra file outside the repository
(`extra.yaml`). That file sets one value, another trust domain: `zone.trustDomain:
day.facis-ztd.local`, where the zone file has `kind.facis-ztd.local`. Every one of these releases
reads the trust domain as a zone fact, so the run shows that the value layered at install time
reaches each reader the installer has:

| Check | Verdict |
|---|---|
| install: the base releases installed with the extra file (206 s) | PASS |
| log: names the extra file and the key `zone.trustDomain` | PASS |
| log: prints no value of the extra file | PASS |
| umbrella: release `ztd` has `zone.trustDomain` `day.facis-ztd.local` and keeps the zone file's other zone keys | PASS |
| SPIRE: the server's `trust_domain` is `day.facis-ztd.local` | PASS |
| Istio: istiod's mesh configuration has `trustDomain` `day.facis-ztd.local` | PASS |
| policy: 10 allow rules name principals in `day.facis-ztd.local`, none in `kind.facis-ztd.local` | PASS |
| identity: both SPIRE agents attested in `day.facis-ztd.local` | PASS |
| Git: `deployment/helm/ztd/ci/values.yaml` is unchanged | PASS |

All 9 checks passed (`verdict.txt`).

## What it does not prove

- **The attested gateway.** It is not installed, because it needs the zone's attestation material,
  attester and enrolment server. The gateway's day values (`tlsSecret`, `trustCaCert`,
  `ingress.sourceRanges`, `ingress.service.loadBalancerIP`, `egress.peer.address`,
  `atlsGateway.install`) are covered only by rendering them, in
  `scripts/install-zone/values-extra_test.sh`. That test runs in CI with zone B's file and needs no
  cluster. It also holds the merge rules: maps merge, lists and `null` replace, and Helm reads the
  merged document as it reads the two files.
- **OpenBao and the telemetry releases.** These were not installed in this run.
- **A real zone.** The run used kind, not zone A or zone B.
- **Later runs without the file.** A later install without the extra file would bring back the
  zone file's values. This run does not exercise that case.

## Files

- `verdict.txt` and `environment.json`, as written by the proof.
- `extra.yaml`, the extra file.
- `install.log`, the installer's output, with the run directory written as `<DIR>`.
- `agent-attestation.log`, the two SPIRE agents' attestation lines.

The cluster was deleted after the run.

Earlier runs, before commit `7df4d53c`, are not part of this record:
- **At `e2f30bb5`, two runs failed.** In the first, the SPIRE agents did not become ready in time
  while other checks were running on the host. In the second, the probe pod the script then used got
  stuck in init. The script now checks the agents' attested identities instead of a probe pod.
- **At `7d3e54be`, one run passed all checks.** Between that commit and this one, only how the
  installer writes the merged file changed.
