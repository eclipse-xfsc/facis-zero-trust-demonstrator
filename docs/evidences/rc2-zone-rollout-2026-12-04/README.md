# Release v0.1.0-rc.2 onto the participant zones by digest: 4 Dec 2026

Release `v0.1.0-rc.2` (Fune5tiAtlas fork, revision `005164e5`, 23 images) rolled onto zone A
(`zerotrust-a`) and zone B (`zerotrust-b`) between 09:48:51 and 10:02:01 UTC, one release at a time,
zone A first. Nothing on the IONOS cluster was touched or read. Images were updated by digest only. The
zone B `ztd-guard` release and `tspa` were left out on purpose. Every Helm release was upgraded with
its own stored chart and stored values (`--reuse-values`), with only the image digest changed;
`scripts/install-zone/install.sh` was not used. The timestamped command log is
[`rollout.log`](rollout.log).

## Release and image trust

- `release-manifest.json` and its `.sig` were downloaded with `gh release download`.
  `cosign verify-blob --key docs/contracts/keys/interim-cosign.pub --insecure-ignore-tlog=true`
  returned `Verified OK`. The manifest has `tag v0.1.0-rc.2`, `revision 005164e5…` and
  `publicKey docs/contracts/keys/interim-cosign.pub`, and lists the same 23 image names as rc.1.
- `cosign verify --key docs/contracts/keys/interim-cosign.pub` passed for each of the 12 images rolled
  out. All digests below were taken from the verified manifest.
- Before each upgrade in `ztd-m3-b`, a server-side dry-run Pod carrying the new images was admitted by
  `ztd-verified-images` (signature, SBOM and provenance checks on the zone). The only refusal seen was
  `ADM-PROVIDER-DOWN` on the provider's first, cold call, and the next try was admitted.

## Pre-check (gate) per release

A plain `helm template` diffed against the stored manifest produced noise. The stored manifest has no
hooks, the tenant charts generate a `client-secret` without a lookup, and the stored manifests of
participant and edge are formatted differently. Following the plan's fallback, each gate instead ran
`helm upgrade --dry-run=server` with the stored chart, `--reuse-values` and the new digest. It then
compared the result with the live release object by object, both manifest and hooks (`helm get
hooks`). Every release showed only `image:` digest changes, with one exception: `zone-policy`
differed in one more field, the CEL expression `spec.variables[6]` of
`ValidatingAdmissionPolicy/proxy-takes-spire-socket`. That expression was checked to equal the old one
with only the proxy-runtime digest replaced.

## Per release

| Step | Zone / release (namespace) | Image | Digest before → after | Revision before → after | Upgrade time | Health |
|---|---|---|---|---|---|---|
| A1 | A `admission` (gatekeeper-system) | admission-provider | `e54967a2…` → `fd722722…` | 17 → 18 | 11 s | 2/2 Ready, 0 restarts; fixture `windows` refused `ADM-NOT-LINUX`, `app` admitted |
| A2 | A `ztd-guard` (ztd-data) | guard, policy-evaluator, envoy-runtime | `a885b465…` → `ee1f5ac6…`, `5f77bbe8…` → `52074a1a…`, `0cd70a69…` → `2f4c63ba…` | 3 → 4 | 23 s | guard 3/3, evaluator 2/2, 0 restarts; evaluator logs decisions as `policy-a` (config has `event_source`) |
| A3 | A `ztd-tenant-tenant-a` / `-b` | envoy-runtime | `0cd70a69…` → `2f4c63ba…` | 2 → 3, 2 → 3 | 15 s each | `tenant-data` 2/2, 0 restarts |
| B1 | B `admission` (gatekeeper-system) | admission-provider | `e54967a2…` → `fd722722…` | 9 → 10 | 10 s | 2/2 Ready; `windows` refused `ADM-NOT-LINUX`, `app` admitted |
| B2 | B injector ConfigMap `istio-system/istio-sidecar-injector` (hand-patched) + `zone-policy` (istio-system) | proxy-runtime for `ztd-m3-b` | `fd4b5075…` → `9ea7d6ae…` | zone-policy 8 → 9 | 46 s from the ConfigMap patch to zone-policy deployed | every recreated `ztd-m3-b` pod got `istio-proxy`/`istio-validation` `9ea7d6ae…` and was admitted |
| B3 | B `ztd-postgres` (ztd-m3-b, hand-applied, Recreate) | postgres-runtime | `ac62b37e…` → `c1097dbc…` | Deployment revision 5 → 6 | 16 s | 2/2, 0 restarts; token store and connector Ready again; public route PASS |
| B4 | B `ztd-connector` (ztd-m3-b) | connector | `da4e8d2e…` → `ef6ee90c…` | 5 → 6 | 23 s | 2/2, 0 restarts, no WARN/ERROR; route PASS |
| B5 | B `ztd-token-store` (ztd-m3-b) | token-store | `eb01405a…` → `037c6361…` | 11 → 12 | 35 s | 2/2, 0 restarts; pre-upgrade migrate hook passed; no orphan-sweep failure; route PASS |
| B6 | B `ztd-guard` (ztd-m3-b) | — | **excluded** | 4 (unchanged) | — | — |
| B7 | B `ztd-resource` (ztd-m3-b), the GitHub dock | protected-resource | `b1f70eb8…` → `71f274f0…` | 8 → 9 | 14 s | 2/2 (Ready means the live interface check passed); `/demo` returned `RESOURCE_REPORT_RETURNED` `CLOUD-PULL-REQUESTS`; adapter `cloud-api` |
| B8 | B `ztd-participant` (ztd-m3-b) | participant | `addb70cc…` → `7480fc44…` | 5 → 6 | 11 s | 2/2, 0 restarts; state `ready`; route PASS |
| B9 | B `ztd-edge` (ztd-m3-b), public entry | envoy-runtime | **not changed**, stays `0cd70a69…` | 3 → 4 (failed) → 5 (rollback to 3) | — | stopped, see below |
| B10 | B `ztd-tcr` (ztd-mgmt) | tcr | `99fb9533…` → `2b98fe1a…` | 9 → 10 | 30 s | 2/2, 0 restarts; resolve on 8087: `didVerified true`, `vcVerified true` |
| B11 | B `train-writer` (ztd-train-writer) | train-writer | `3d521750…` → `73fe908d…` | 3 → 4 | 108 s | 2/2, 0 restarts; took the lease when the old one expired (10:01:57), renews it; no `pass-failed` or retry events |
| B12 | B `tspa` (ztd-train) | — | **excluded** | 5 (unchanged) | — | — |

Rollback targets recorded beforehand: A admission 17, ztd-guard 3, tenants 2/2; B admission 9,
zone-policy 8 (and the saved injector ConfigMap), `ztd-postgres` `rollout undo`, ztd-connector 5,
ztd-token-store 11, ztd-resource 8, ztd-participant 5, ztd-edge 3, ztd-tcr 9, train-writer 3. Only
ztd-edge was rolled back.

## B9 `ztd-edge`: stopped and rolled back

The upgrade failed before anything was applied. Server-side apply reported a conflict:
`.spec.template.spec.containers[name="envoy"].image` is co-owned by field manager `kubectl-create`
(2026-10-27, from before Helm adopted the Deployment on 21 Nov). The server dry run used as the gate
does not detect this conflict. The Deployment did not change: generation 6, the same pod (46 h old,
0 restarts), LoadBalancer `203.0.113.5` unchanged, public route PASS before and after. `helm
rollback ztd-edge 3` (now revision 5, `deployed`) returned the release record to a deployed state.
The rollback changed no object: generation stayed at 6. Getting past the conflict requires
`--force-conflicts`, which moves ownership of the field from `kubectl-create` to Helm. That was not
approved, so it was not done. Steps B10 and B11 went ahead: they are in other namespaces, and their
Deployments have only `helm` and `kube-controller-manager` as field managers, so the same conflict
could not occur there. A separate decision is needed: take the field with `--force-conflicts` on
the next upgrade, or leave `ztd-edge` on the old digest.

## Planned outage: `ztd-postgres`

The Deployment uses the Recreate strategy, so the token store's database was briefly unavailable.
- 09:54:44 `kubectl set image`; 09:54:48 the old pod was gone and the new pod was not yet Ready.
- 09:55:00 `ztd-postgres` Ready (**16 s without a database**).
- During that window the token store logged `signing keys unreadable` and `renewal claim failed`
  (WARN). Its readiness failed, then it logged `ready` at 09:55:02 and was 2/2 by 09:55:11. The
  connector logged `database unreachable` / `not ready` from 09:54:47 to 09:54:57. Neither container
  restarted. The public route was PASS at 09:55:24.

## Live demo paths

- Public route `https://203.0.113.5` (CA-verified): `/health` `ok`, `/state` `ready` and `POST /demo`
  `{"resource":"sample-report","action":"read"}` returned `200 success RESOURCE_REPORT_RETURNED`,
  report `CLOUD-PULL-REQUESTS` (the GitHub dock). This was checked before the rollout, after B3, B4,
  B5, B7, B8 and B9, and at the end (10:05:43). `/reset` was not called.
- TCR resolve (port-forward to `svc/tcr` 8087, `POST /tcr/v1/resolve`, pointer
  `zone-b.trust.facis.cloud`, `endpointTypes ["gx-trust-list-issuer"]`): `did:web:tspa.facis.cloud`,
  `didVerified true`, `vcVerified true`. Checked before, after B10 and at the end.
- train-writer: Running and holding the lease before and after.

## Transient events (recovered by themselves)

- `ReplicaSetCreateError ztd-protected-resource` (09:57:11) and `FailedCreate
  ztd-token-store-migrate` (09:56:24): both `[ztd-verified-images] ADM-PROVIDER-DOWN`. The provider
  cache was still cold despite the warm-up (it has two replicas). The controllers retried within
  seconds and the pods were admitted.
- New sidecars failed their startup probes while starting, and the old token store pod failed
  readiness while it was being replaced.

## After the rollout

- [`verify/`](verify/evidence.md): `scripts/verify-release-images/verify.sh`, read-only, zone A and
  zone B only (IONOS out of scope), 10:04:43. **12 of the 23 rc.2 images now run by release digest**:
  admission-provider (A, B), envoy-runtime, guard, policy-evaluator (A), connector, participant,
  postgres-runtime, protected-resource, proxy-runtime, token-store, tcr and train-writer (B). On both
  zones the `windows` fixture is refused with `ADM-NOT-LINUX` and `app` is admitted.
- Mesh readback ([`../bdd-mesh-zones-2026-11-24/readback.sh`](../bdd-mesh-zones-2026-11-24/readback.sh),
  unchanged, bash 5, OpenSSL 4.1): zone A 6/6 and zone B 11/11 meshed pods hold their own SPIFFE ID,
  verify against the SPIRE bundle, and run native sidecars; every `PeerAuthentication` is `STRICT`
  ([`zone-a-mesh-readback.txt`](zone-a-mesh-readback.txt), [`zone-b-mesh-readback.txt`](zone-b-mesh-readback.txt)).
  In both the names of the nodes are replaced by `node-<n>`: numbered per zone (zone A's `node-1` is not
  zone B's), the same node always by the same number. Nothing else is changed.
- On zone B, `ztd-edge`, `ztd-guard` and `ztd-policy-evaluator` were not recreated and still run proxy
  `fd4b5075…`. They will get `9ea7d6ae…` the next time they are recreated. The injector and
  zone-policy already agree on the new proxy.

## Excluded, and why

- Zone B `ztd-guard` (guard `038c3d47…`, policy-evaluator `30519d3e…`, envoy `0cd70a69…`): the rc.2
  guard and evaluator refuse to start without `event_source`. Zone B's static chart does not carry it,
  so this upgrade is a configuration change, not a digest change. Project lead's decision: it stays on
  its current digest.
- `tspa`: its ConfigMap was patched by hand, which conflicts with the stored manifest. It needs a
  separate fix later.
- No `istiod` upgrade (it would wipe the hand patch on the injector). Nothing on IONOS. Nothing in
  any namespace outside those named above.

## Repository

`deployment/helm/ztd/zones/zone-a.yaml` (admission provider, guard, policy evaluator and envoy runtime of
`ztd-guard`, the tenants' data image) and `zone-b.yaml` (admission provider; `mesh.namespaceProxyImages`
for `ztd-m3-b`, which was `3b8fe2fb…` in the file and `fd4b5075…` live) now carry the rc.2 digests that
run. A later install therefore does not revert them. `tenants.guard` (installed false) is unchanged.
Checks on the edited files: `helm lint` and `helm template` of the umbrella with each zone file,
`install.sh render zone-policy` for both zones (zone B renders proxy `9ea7d6ae…`),
`scripts/check-plane-separation.sh` and `scripts/ci/check-policy-addresses.sh` all pass. One caveat
from the plan still applies: `install.sh install ztd-guard` with the repository's guard chart (which
probes `/readyz`) is not a path to zone A's guard. Zone A has no connector or token store, and the
rc.2 guard reports ready only when they are up.

## Follow-up: `ztd-edge` on zone B, 4 Dec 2026

Approved separately after the rollout. The release's stored chart, its stored values and only the new
Envoy digest (`envoy-runtime@sha256:2f4c63ba…`), with `--force-conflicts` so the image field moves from
the `kubectl-create` manager of 27 Oct to Helm; the server dry run had shown no other change. Rollback
target was revision 5. The admission provider was warmed with server-side dry runs first.

| | Result |
|---|---|
| Release | `ztd-edge` revision 5 → 6, `deployed` |
| Deployment | rolled out; pod 2/2 Running, 0 restarts; Envoy on `2f4c63ba…` |
| Public address | unchanged, `203.0.113.5` |
| Route | `/health` 200, `/state` 200; `POST /demo` with the documented body: `success`, `RESOURCE_REPORT_RETURNED`, report `CLOUD-PULL-REQUESTS` |

With this, 13 of the 23 rc.2 images run on the zones by their release digest.

The addresses of the cluster and the zone in this record are replaced by documentation addresses (RFC 5737,
`203.0.113.0/24`), the same address always by the same one; nothing else is changed.
