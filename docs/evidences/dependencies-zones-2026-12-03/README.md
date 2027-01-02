# TDR-BDD-10 External dependency reachability, from inside zone A and zone B (2026-12-03)

`scripts/verify-dependencies/verify.sh`, commit `9f86caee` (clean), run on both participant zones at
2026-12-03T22:30:05Z: zone A run `dep-223005-21884` ([zone-a](zone-a/evidence.md)), zone B run
`dep-223005-30363` ([zone-b](zone-b/evidence.md)). Both `verdict: all checks passed`. No release was
installed, upgraded, patched or removed; the run's probe objects (labelled
`app.kubernetes.io/part-of=verify-dependencies`) were removed by the run, and none was found on either
zone afterwards.

```bash
KUBE_CONTEXT=zerotrust-b ZTD_CONFIRM_CLUSTER=zerotrust-b ZTD_EVIDENCE_DIR=<dir> scripts/verify-dependencies/verify.sh
BDD_DEPENDENCIES_RECORDS=docs/evidences/dependencies-zones-2026-12-03/zone-a,docs/evidences/dependencies-zones-2026-12-03/zone-b \
  BDD_TARGET=zone-records BDD_RUN_ID=<run> BDD_MODE=cluster go test -count=1 ./internal/bdd -godog.tags=@TDR-BDD-10
```

The row passed in the cluster mode against these two records; `TestDependencyRecordDecider` (strict)
accepts them and refuses a copy with one fact taken out (a failed check, a dirty tree, another
Keycloak issuer, no signing key, another TSPA DID, a credential issued by another, an empty trust
list, an unverified DID or credential at the TCR, a pointer not resolved) and a set without a TCR
resolve.

*Note, 2027-01-01:* the command above is the one of this run, which took the realm issuer from the
Keycloak chart's default. The script now takes it from `FACIS_OIDC_ISSUER`, and refuses to start without it.

## What was asked, from where

| Dependency | Endpoint (where it is configured) | Probe | Zone A | Zone B |
|---|---|---|---|---|
| Keycloak | realm issuer `https://keycloak.203.0.113.22.sslip.io/realms/facis-ztd` (`keycloak.publicUrl` of `deployment/helm/facis-ztd-keycloak/values.yaml`, `/realms/facis-ztd` from its `templates/configmap.yaml`) | OIDC discovery over verified TLS: issuer equal to the configured one, authorization, token and JWKS endpoints under it; the JWKS it names holds a signing key | pass | pass |
| TSPA | `did:web:tspa.facis.cloud`, the DID behind the zones' trust-scheme pointers | DID document (a verification method, a `gx-trust-list-issuer` service), the trust-list credential that service names (issued by the DID, proof by its key), the trust list the credential names (provider entries) | pass, directly | through the TCR (below) |
| TCR | Service `tcr` in `ztd-mgmt` on 8087 (zone B only), `POST /tcr/v1/resolve` with the zone's trust domain as pointer and `spiffe://zone-b.trust.facis.cloud/gateway` as key (`docs/train-resolve.md`) | pointer resolved in DNS to the TSPA's DID, DID document verified, credential verified, trust list returned (entry `atls-gateway (zone-b)`) | n/a, no TCR | pass |

The external probes ran from a pod without a proxy in `ztd-network-check`, each zone's diagnostics
namespace (no injection, no default deny), image `curlimages/curl:8.10.1` by digest.

## Limits

- **Zone B reads the TSPA through its TCR only.** Zone B hosts the TSPA (`ztd-train/tspa-public`, a
  LoadBalancer). Its ingress admits outside callers and the zone's TCR only (NetworkPolicies
  `tspa-public`, `ztd-tcr-to-tspa-public`); a pod of the zone that calls the public name hairpins to
  the balancer and arrives as itself, so the probe pod was dropped (curl exit 28, recorded and not
  counted). The TCR is that zone's consumer of the TSPA, and its verified read is what the row takes.
- **The TCR's own lane is not usable as deployed.** The mesh rule `allow-atls-gateway-to-tcr`
  (release `zone-policy`) admits `zone-b.trust.facis.cloud/ns/ztd-data/sa/atls-gateway`, the
  NetworkPolicy `allow-atls-gateway-to-tcr-ingress` admits `atls-gateway` pods of `ztd-m3-b`; no
  caller passes both. The zone file places the gateway in `ztd-m3-b`, and it is not installed yet
  (`atlsGateway.install: false`, the composition's rollout). The probe used a meshed stand-in in
  `ztd-data` with the service account the mesh rule names (created for the run, removed after) and
  a probe-scoped NetworkPolicy pair admitting that stand-in only, to the TCR on 8087 only. So the
  record shows the TCR answering through the mesh to the identity its rule names, not the gateway's
  own path; the mesh rule needs to follow the zone file at the rollout.
- Keycloak is the demonstrator's realm on the IONOS cluster. TRAIN's own Keycloak in `ztd-train` on
  zone B serves the TSPA's administration API and was not probed.
- DNSSEC of the trust-scheme pointer is as the TCR validates it; the probe does not query DNS itself.

The addresses of the cluster and the zone in this record are replaced by documentation addresses (RFC 5737,
`203.0.113.0/24`), the same address always by the same one; nothing else is changed.
`zone-a/keycloak-discovery.json` and `zone-b/keycloak-discovery.json` carry no note of their own: each is the
server's answer, kept as one JSON line.
