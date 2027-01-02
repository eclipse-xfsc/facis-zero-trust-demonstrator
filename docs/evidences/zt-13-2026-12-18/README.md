# ZT-13 Linux-based Docker images: the signed release image set, each image Running on zone A (2026-12-18)

Release: run `50193721321` of the Release workflow on the Fune5tiAtlas fork (commit `291a2782`,
branch `candidate/dec-integration`, 2026-12-18 00:35Z), a signed candidate (no release tag). Its job "Candidate
images" built and pushed 29 images by digest, and its step "Sign, attest and verify every image by digest"
(`scripts/supplychain/sign-verify.sh`, interim key `docs/contracts/keys/interim-cosign.pub`) ended `success`
with one `verified` line per digest ([signing-verified.txt](signing-verified.txt)). The run's `candidate` artifact
lists the same 29 in `images.txt` ([release-images.txt](release-images.txt)). That list is the denominator.

## Result

| Clause of the criterion | Shown | Evidence |
|---|---|---|
| every image is Linux-based | **yes**: 29 of 29 are single-platform image manifests whose configuration declares `linux/amd64` | [platforms.tsv](platforms.tsv) |
| every image is up and running (reaches Running state) | **yes**: 29 of 29 ran on zone A by the exact release digest. `guard` runs as the serving workload in `ztd-data`. The other 28, which no cluster ran by these digests, were started one at a time in an isolated namespace: 25 services reached Running and were still running 60 s later with 0 restarts; 3 one-shot roles (`log-redact`, the wallet signer's init step; `seed-credential`; `policy-puller`) ran and Succeeded with exit 0 | table below, [runs/](runs) |
| an image that is not Linux-based is rejected before deployment | **yes**: in the same namespace, under the zones' signed-image admission, the signed Windows fixture is refused with `ADM-NOT-LINUX`; the signed Linux fixture is admitted and the unsigned copy of the same Linux image is refused with `ADM-UNSIGNED`; all 28 release images were admitted for real under that same admission | [admission-controls.txt](admission-controls.txt) |

The zone A nodes are `linux/amd64` (Garden Linux 2150.7.0, containerd 2.2.6) ([nodes-zone-a.tsv](nodes-zone-a.tsv)).

## Release digest -> running container

Each row: release manifest digest, platform, cluster / namespace / pod / container, the container's
`imageID` as the kubelet reported it, state and time (UTC). Full digests: [release-images.txt](release-images.txt),
`runs/<image>/row.tsv` (imageID, state, start, finish, exit code, restarts, node), `runs/<image>/timeline.txt`
(create, first phase, observation, deletion) and [runs/status.json](runs/status.json) (each pod's full status at observation).

| Image | Release digest | Platform | Cluster / ns / pod / container | imageID | State, time | Role run and test configuration |
|---|---|---|---|---|---|---|
| access-runner | `sha256:acbe296a4c2c…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-access-runner / access-runner | `sha256:acbe296a4c2c…` | Running from 2026-12-18T05:15:29Z, 0 restarts, still running at 2026-12-18T05:16:30Z | service; listens :8443 (test TLS, test approver key) |
| admission-provider | `sha256:10943474e9e0…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-admission-provider / admission-provider | `sha256:10943474e9e0…` | Running from 2026-12-18T05:26:31Z, 0 restarts, still running at 2026-12-18T05:27:32Z | service; "admission-provider listening" :8443 (test trust policy) |
| atls-gateway | `sha256:c1badd868c02…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-atls-gateway / atls-gateway | `sha256:c1badd868c02…` | Running from 2026-12-18T05:21:58Z, 0 restarts, still running at 2026-12-18T05:22:58Z | service; ingress role, test gateway.json; no log line, process up 60 s |
| cmcd | `sha256:8beee043ec36…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-cmcd / cmcd | `sha256:8beee043ec36…` | Running from 2026-12-18T05:23:59Z, 0 restarts, still running at 2026-12-18T05:25:02Z | service; "Waiting for grpc requests on [::]:9955" (chart config; metadata fetch fails offline) |
| connector | `sha256:7e318d4a317b…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-connector / connector | `sha256:7e318d4a317b…` | Running from 2026-12-18T05:19:13Z, 0 restarts, still running at 2026-12-18T05:20:17Z | service; retries OpenBao/PostgreSQL (not reachable by design); /healthz 200 and /readyz 503 seen in the local Docker run only |
| envoy-runtime | `sha256:d476bcdd0156…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-envoy-runtime / envoy-runtime | `sha256:d476bcdd0156…` | Running from 2026-12-18T05:53:05Z, 0 restarts, still running at 2026-12-18T05:54:08Z | service; the guard chart's Envoy role with zone A's rendered guard `envoy.yaml`, "starting main dispatch loop" |
| estserver | `sha256:ff0f401fb08a…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-estserver / estserver | `sha256:ff0f401fb08a…` | Running from 2026-12-18T05:25:16Z, 0 restarts, still running at 2026-12-18T05:26:17Z | service; "Waiting for EST requests on 0.0.0.0:9000 (https)" (test TLS pair) |
| feed-bridge | `sha256:4e14653854a4…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-feed-bridge / feed-bridge | `sha256:4e14653854a4…` | Running from 2026-12-18T05:11:04Z, 0 restarts, still running at 2026-12-18T05:12:05Z | service; image default args (--listen=:8090); no log line, process up 60 s |
| guard | `sha256:5b18eb1cdd23…` | linux/amd64 | zone A / ztd-data / ztd-guard-7cccbc5b79-bk8hc / guard (serving workload) | `sha256:5b18eb1cdd23…` | Running since 2026-12-18T01:21:53Z, ready, 0 restarts; read 04:58Z and 05:44Z | live demo workload |
| log-redact | `sha256:50f11276b66c…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-log-redact / log-redact | `sha256:50f11276b66c…` | Succeeded, exit 0, 2026-12-18T05:15:12Z | job: the wallet signer chart's init step (`install` into an emptyDir, deployment/helm/ocm-wallet/templates/signer.yaml), exit 0 |
| orce | `sha256:3f4448e85979…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-orce / orce | `sha256:3f4448e85979…` | Running from 2026-12-18T05:34:53Z, 0 restarts, still running at 2026-12-18T05:35:54Z | service; Node-RED "Server now running", flows started (throwaway credentials) |
| participant | `sha256:7df6443772e0…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-participant / participant | `sha256:7df6443772e0…` | Running from 2026-12-18T05:17:57Z, 0 restarts, still running at 2026-12-18T05:19:00Z | service; serving; lifecycle failed_connector_unreachable (no connector by design) |
| policy-evaluator | `sha256:90b96f64bead…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-policy-evaluator / policy-evaluator | `sha256:90b96f64bead…` | Running from 2026-12-18T05:16:43Z, 0 restarts, still running at 2026-12-18T05:17:44Z | service; built-in M3 rules; no startup log line (/healthz 200 in the local Docker run) |
| policy-puller | `sha256:0a9b499c75da…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-policy-puller / policy-puller | `sha256:0a9b499c75da…` | Succeeded, exit 0, 2026-12-18T05:43:38Z | job; exit 0 "applied": signed package verified and digest written, against an in-pod test registry and test API |
| postgres-runtime | `sha256:b61e908a60ec…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-postgres-runtime / postgres-runtime | `sha256:b61e908a60ec…` | Running from 2026-12-18T05:36:05Z, 0 restarts, still running at 2026-12-18T05:37:08Z | service; "database system is ready to accept connections" |
| protected-resource | `sha256:fe3ed579b132…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-protected-resource / protected-resource | `sha256:fe3ed579b132…` | Running from 2026-12-18T05:54:20Z, 0 restarts, still running at 2026-12-18T05:55:24Z | service; zone A token-mode values (sample adapter instead of the cloud API), `"mode":"token"` on :8080 |
| proxy-runtime | `sha256:d2415907c545…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-proxy-runtime / proxy-runtime | `sha256:d2415907c545…` | Running from 2026-12-18T05:37:21Z, 0 restarts, still running at 2026-12-18T05:38:22Z | service; pilot-agent + envoy up; Kubernetes reported ready=true at observation; the proxy failed to obtain a workload certificate from istiod (not reachable by design) |
| scenario-hooks | `sha256:737f10911c4b…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-scenario-hooks / scenario-hooks | `sha256:737f10911c4b…` | Running from 2026-12-18T05:27:58Z, 0 restarts, still running at 2026-12-18T05:29:01Z | service; "scenario-hooks serving" (in-pod PostgreSQL from postgres-runtime) |
| seed-credential | `sha256:6cbe11e4cf5c…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-seed-credential / seed-credential | `sha256:6cbe11e4cf5c…` | Succeeded, exit 0, 2026-12-18T05:43:09Z | job; exit 0 "seeded credential", signature valid, against in-pod test OpenBao and test API |
| status-list | `sha256:7688fc6f9f91…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-status-list / status-list | `sha256:7688fc6f9f91…` | Running from 2026-12-18T05:29:19Z, 0 restarts, still running at 2026-12-18T05:30:20Z | service; "status-list serving"; /readyz 503 in the local Docker run (no OpenBao by design) |
| tcr | `sha256:d49102eb48b2…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-tcr / tcr | `sha256:d49102eb48b2…` | Running from 2026-12-18T05:38:46Z, 0 restarts, still running at 2026-12-18T05:39:48Z | service; Spring Boot up, servlet initialised (chart config, console logback; /actuator/health 200 in the local Docker run) |
| token-store | `sha256:3eec751f99ce…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-token-store / token-store | `sha256:3eec751f99ce…` | Running from 2026-12-18T05:20:34Z, 0 restarts, still running at 2026-12-18T05:21:35Z | service; "token store listening" (serve role; database on a .invalid host) |
| trace-echo | `sha256:9180732d4075…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-trace-echo / trace-echo | `sha256:9180732d4075…` | Running from 2026-12-18T05:09:43Z, 0 restarts, still running at 2026-12-18T05:10:48Z | service; "trace-echo listening" :8080 |
| train-writer | `sha256:bf8df347d7ae…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-train-writer / train-writer | `sha256:bf8df347d7ae…` | Running from 2026-12-18T05:33:10Z, 0 restarts, still running at 2026-12-18T05:34:14Z | service; writer loop running; every pass fails (no Kubernetes API / GitHub / TSPA by design) |
| train-zone-manager | `sha256:a879f81d341b…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-train-zone-manager / train-zone-manager | `sha256:a879f81d341b…` | Running from 2026-12-18T05:40:12Z, 0 restarts, still running at 2026-12-18T05:41:14Z | service; zone manager API workers booted (NSD + API :16001 and zone-ready seen in the local Docker run) |
| tsa-bundle | `sha256:f583f1e739ad…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-tsa-bundle / tsa-bundle | `sha256:f583f1e739ad…` | Running from 2026-12-18T05:30:39Z, 0 restarts, still running at 2026-12-18T05:31:43Z | service; serving; ledger not opened (no TSA on 127.0.0.1:8081 by design) |
| tsa-git | `sha256:bb5b6a0f11b4…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-tsa-git / tsa-git | `sha256:bb5b6a0f11b4…` | Running from 2026-12-18T05:31:56Z, 0 restarts, still running at 2026-12-18T05:32:57Z | service; chart command ending in `exec git daemon`; no log line, process up 60 s |
| tspa | `sha256:26062cb20aae…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-tspa / tspa | `sha256:26062cb20aae…` | Running from 2026-12-18T05:13:39Z, 0 restarts, still running at 2026-12-18T05:14:40Z | service; Tomcat "Server startup", image default config; its did-configuration issuance failed |
| verification-service | `sha256:4ddbab44dc0d…` | linux/amd64 | zone A / ztd-imagecheck / ztd-ic-verification-service / verification-service | `sha256:4ddbab44dc0d…` | Running from 2026-12-18T05:41:39Z, 0 restarts, still running at 2026-12-18T05:42:41Z | service; key created in in-pod test OpenBao, schema applied on in-pod PostgreSQL, "serving"; trust source FIXTURE (one test issuer) |

All 28 `imageID`s recorded in `runs/*/row.tsv` are byte-identical to the release digests (checked with `comm`, 0 differences).

## How the 28 were run

1. Join (read only), 2026-12-18T04:58Z: `kubectl get pods -A -o json` on zone A (78 pods), zone B (83) and the
   IONOS cluster (29); every container and init container `imageID` was matched against the 29 digests
   ([live-join-0458.tsv](live-join-0458.tsv), counts in [cluster-reads.txt](cluster-reads.txt)). Only `guard` matched
   (zone A, `ztd-data`); none of the other 28 digests runs on any of the three clusters (the zones run their
   components under other digests). Nothing in the serving namespaces was changed.
2. A new namespace `ztd-imagecheck` on zone A, created 2026-12-18T05:04:51Z ([namespace.yaml](namespace.yaml)):
   label `facis.ztd/admission-proof=true` (the label that puts a namespace under the signed-image constraints;
   the constraints and the webhook select by that label only, so no other namespace is affected),
   `istio-injection=disabled`, Pod Security `baseline`, ResourceQuota 2 CPU / 4 Gi / 2 pods / no Services,
   LimitRange, and a NetworkPolicy denying all ingress and egress (no DNS either). Node headroom: 3-6 % CPU and
   11-26 % memory in use, 39-53 % CPU requested, before and after the runs ([headroom.txt](headroom.txt)).
3. Admission prewarmed with server-side dry runs of each pod (a cold verification answers `ADM-PROVIDER-DOWN`
   within the provider's 1 s budget; the retries are in `runs/<image>/prewarm.txt` where they happened).
4. One pod at a time ([run1.sh](run1.sh)): create, wait for Running (services) or completion (jobs), hold 60 s,
   record status, logs and events, delete the pod and its ConfigMaps/Secrets, then the next. Every pod:
   `automountServiceAccountToken: false`, `restartPolicy: Never`, no Istio sidecar, no SPIRE identity,
   no host access, `allowPrivilegeEscalation: false`, `RuntimeDefault` seccomp; every container image is a
   release digest. The pods as applied are in `runs/<image>/pod.yaml` (Secret values redacted; they held
   throwaway test values generated for this run and were deleted with the pods).
5. Configuration: each image runs its own entrypoint in the role its chart gives it, with test configuration
   (`runs/<image>/test-config.md` says which chart and which values; `feed-bridge`, `trace-echo` and `tspa` ran
   with the image's own defaults and have no such file). Because the namespace has no network,
   three images were given in-pod test doubles on 127.0.0.1, started first as native sidecars:
   - `verification-service`: an OpenBao transit double and PostgreSQL (`postgres-runtime` image);
   - `seed-credential`: an OpenBao transit double (real P-256 signatures) and a Kubernetes API double holding the target Secret;
   - `policy-puller`: an OCI registry double serving a policy package with a real cosign signature by a throwaway key, and a Kubernetes API double holding the Argo CD Application.
   `scenario-hooks` also has PostgreSQL (`postgres-runtime`) in its pod. The doubles run in the `orce` image, used
   only for its Node.js runtime; `orce`'s own role is shown by its own row.
6. The namespace was deleted at the end, 2026-12-18T05:56:13Z ([namespace-deleted.txt](namespace-deleted.txt)).

## Admission controls (zone A, `ztd-imagecheck`, server-side dry runs)

| Case | Image | Platform | Signed | Outcome |
|---|---|---|---|---|
| Linux control | `fixtures/app@sha256:3e9b4b68…` | linux/amd64 | yes | admitted |
| unsigned control | `fixtures/unsigned@sha256:3e9b4b68…` (same image) | linux/amd64 | no | refused `ADM-UNSIGNED` |
| Windows | `fixtures/windows@sha256:0d6b4a6b…` | windows/amd64 | yes | refused `ADM-NOT-LINUX: … image configuration declares os "windows"` |

[controls-images.txt](controls-images.txt) shows the platform and signature tag of each fixture.

## Limits

- The 28 images ran in an isolated test namespace on zone A with test configuration, not in the zones' serving
  namespaces with the demonstrator's configuration; `guard` is the only release digest in a serving deployment.
  At 04:58Z, guard was the only candidate digest matched across the three clusters.
- "Running" is the Kubernetes container state with the image's own process. Where an application dependency is out
  of reach by design, the process runs but its own logs report the failure: `connector` retries OpenBao and
  PostgreSQL; `status-list` has no OpenBao; `tsa-bundle` has no ledger (no TSA); `participant` is in
  `failed_connector_unreachable`; `proxy-runtime` gets no certificate from istiod; `train-writer` runs its loop
  with every pass failing; `tspa` serves without its did-configuration. These are application states, not
  Kubernetes readiness: the pods had no readiness probes unless their `pod.yaml` shows one. HTTP health results
  quoted as local come from the Docker runs used to prepare each configuration, not from the cluster.
  `token-store` ran its server role; its migration hook needs PostgreSQL and was not run.
- `envoy-runtime` ran the guard's Envoy role with zone A's rendered guard configuration; `protected-resource` ran
  zone A's token-mode values with the sample adapter in place of the cloud API; `verification-service` used the
  FIXTURE trust source with one test issuer.
- Three roles ran against test doubles (above), not against OpenBao, a registry or the API server.
- Zone B was not used for the admission controls (frozen); zone B and IONOS were read only for the join.
- The first runs of `envoy-runtime` and `protected-resource` (image defaults, sample mode) were replaced by the runs above.
- The Windows check is shown on a fixture; no release image is Windows-based.

The addresses of the cluster in this record are replaced by documentation addresses (RFC 5737,
`203.0.113.0/24`), the same address always by the same one: in `runs/status.json`, in the `events.txt` of
`orce` and `tcr`, and in the `logs.txt` of `cmcd` and `proxy-runtime`. In `runs/tcr/logs.txt` the Java version has
four parts, and its fourth part, 1, is written as a word (`21.0.13.one`), because the address check of CI reads
four dotted numbers as an address. The names of zone A's nodes are replaced by `node-<n>`, the same node always by
the same number: `node-3` is the node of that number in the records of 4 December, and `node-4` and `node-5` are in
none of them. In `run1.sh` the path of the kubeconfig, whose file name held the cluster's name, is a placeholder.
Nothing else is changed.
