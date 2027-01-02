# Zone B: longer admission time limits (plan)

**Status: approved as a measurement plan, not applied.** The project lead approved it as a plan on 17 December
2026. Nothing in this page has been done in a zone, apart from reads. The upgrades are **not** approved yet. The
values 6, 8 and 10 s are candidates: the final ones come from the measurements, and `zones/zone-b.yaml` takes them
then.

## Conditions of the approval

Nothing starts before the demonstration of Friday 18 December 2026 has ended. After it, each part below needs the
confirmation of the project lead and of the zone's operator at that time.

| Part | Conditions |
|---|---|
| Before any upgrade | The whole scope of the webhooks is checked, only the authorised fields change, and the revision to go back to is validated (steps 1 and 3) |
| 1. Metrics | Port-forward on localhost only; each replica identified; two samples 10 minutes apart; the connections closed (step 2) |
| 2. Temporary pod in `default` | Namespace confirmed, unique name, approved image by digest, limited duration, deletion confirmed. It measures the access to the registry; the time of a cold verification is measured on each replica (step 2) |
| 3. Three upgrades | Only with the measurements done, the corrections of this change reviewed, and an exclusive window with the way back ready. The last one replaces the provider's pods and empties both caches: go on only with 2 replicas and 2 endpoints ready, the routes working and admission validated (step 3) |
| 4. Validation | Single requests with `--dry-run=server` only (step 4) |

**Not in this pass:** scaling the provider to zero, and many requests at once. A test of unavailability needs
a window and an approval of its own ([below](#not-in-this-pass)).

Requirements served: ZT-02 and ZT-72 (signed-image admission).

## What changes

| Limit, from the outside in | Where | Now | Candidate |
|---|---|---|---|
| API server waits for Gatekeeper's webhook | release `gatekeeper`, `validatingWebhookTimeoutSeconds` | 3 s | 10 s |
| Gatekeeper waits for the provider | release `admission`, `provider.timeoutSeconds` (object `ztd-image-verifier`) | 2 s | 8 s |
| The provider waits for a verification | release `admission`, `requestTimeout` (`--request-timeout`) | 1 s | 6 s |

The reason: a first verification needs about 16 registry requests, one after the other, and nearly never
finishes within 1 s, so the first request for an image is refused with `ADM-PROVIDER-DOWN`.

What stays the same:

- The webhook's scope (`facis.ztd/admission-proof=true`) and `failurePolicy: Fail`. The script checks both
  after every step. Gatekeeper's configuration holds a second webhook, `check-ignore-label.gatekeeper.sh`, for
  changes to the labelled namespaces themselves, with `failurePolicy: Ignore`. Its time limit comes from the
  same value and changes too; nothing else of it does.
- A time-out is neither a refusal for a missing signature nor an approval. It answers `ADM-PROVIDER-DOWN`,
  which refuses the object that time and is never cached. Only a verification that finished is cached: 5 minutes
  if the image is good, 30 s if not.

The limits are cluster-wide. They hold for **every namespace the webhook selects**: `ztd-m3-b`,
`ztd-adm-001` and `ztd-adm-002` today, and any namespace labelled later.

## The order, and why there is a script

Each limit must stay below the one around it at every moment. Raising goes webhook, Provider, verifier;
lowering goes the other way. One `helm upgrade` of `admission` cannot do this, because Helm would change the
Deployment before the Provider object. `scripts/admission/timeouts.sh` therefore does one upgrade per limit.
Before each one it compares a server-side dry run with the installed release and stops if anything but a time
limit would change.

Only the verifier's step restarts pods, the provider's two. **Their caches start empty.** The other two steps
restart nothing.

The comparison is with the release, not with the live objects. An edit made past Helm, such as a trusted key
removed by hand, is not seen and may be reverted. Step 3 looks for one first, in both releases. It shows a value
that was changed or removed by hand, but not a field that was added to a live object.

## Read from the zones

Reads only (`get`, `logs`, and the API server's own counters), 17 December 2026.

### Zone B

Real admission requests that reached Gatekeeper's webhook, from both API server instances, 16 December
10:10 to 17 December 03:22 UTC:

| Instance up since | Requests | Refused | Refused after 1 to 2.5 s | Slowest accepted |
|---|---|---|---|---|
| 10:10:02 | 93 | 16 | 15 | at most 0.5 s |
| 10:10:26 | 55 | 19 | 17 | at most 0.5 s |
| Total | **148** | **35** | **32** | at most 0.5 s |

- 32 of the 35 refusals took as long as the 1 s limit gives. The counter holds no reason, so that they are
  verification time-outs is inferred. All 25 refused updates are among them.
- The API server recorded no failed call and no time-out of the webhook itself.
- The counters may include server dry-runs.

The audit, 00:00 to 03:37 UTC: 92 of about 218 audits had time-outs, 1,423 in all. 62 audits were cold (16 or
more time-outs) and lasted about 23 s from the first time-out to the last.

### Zone A

| Read | Zone A | Zone B |
|---|---|---|
| Verifier, Provider, webhook | 1 s, 2 s, 3 s | the same |
| `failurePolicy` | `Fail` | the same |
| Webhook selector | `facis.ztd/admission-proof` is `true`; not `admission.gatekeeper.sh/ignore`; not `gatekeeper-system` | the same |
| Labelled namespaces | `ztd-adm-001`, `ztd-adm-002`, both without pods | those two, and `ztd-m3-b` with 11 pods |

**The risk in zone A.** Today no workload is affected, because the labelled namespaces are empty. The same
fault starts on the day `ztd-data` is labelled (12 pods, 9 Deployments and 1 DaemonSet): its first admissions meet
cold caches, a 1 s limit and `failurePolicy: Fail`. A rollout, a restart or a pod that has to be recreated can
then be refused until it is repeated, and a Helm release can end as `failed`. This plan does not change zone A.

Before `ztd-data` is labelled, the author of this plan prepares the measurement and the proposal for zone A, and the project
lead and the zone's owner approve its limits and its validation.

## What reads could not measure

| Asked for | Why not | What is known |
|---|---|---|
| Cache misses per replica | The counter is only on each pod's metrics port (9090), which needs a port-forward | Nothing per replica |
| Cold latency from the zone to the registry | It needs a pod in the zone; the provider's histogram stops at the 1 s limit | More than 1 s, nearly always. From a host outside the zone: 2.0 to 4.5 s, and one of 17.5 s |

The commands are in step 2. **They act on the zone and need approval**, as does everything after them.

## Steps

`tools/measure.sh` does the reads and the measurements. It stores nothing in the zone: it reads, opens
port-forwards on `127.0.0.1`, and sends creates with `--dry-run=server`, one at a time.

```bash
export KUBECONFIG=<zone B kubeconfig> BIN=<folder with the pinned Gatekeeper chart archive>
out=<new private folder>; mkdir -m 700 "$out"    # the outputs are not masked
m=docs/evidences/zone-b-admission-timeouts/tools/measure.sh
pods=<folder of the two pod manifests of the zone B admission proof>
```

### 1. Before (reads only)

```bash
scripts/admission/timeouts.sh show    # expected: 3 2 1
$m state "$out/before"
jq '.webhooks | map(del(.clientConfig.caBundle))' "$out/before"
jq '.gatekeeperMutatingWebhooks, .gatekeeperConfig, .selectedNamespaces, .readyEndpoints' "$out/before"
kubectl -n gatekeeper-system get pods
```

Check the **whole scope** of the webhooks by eye: for both, the namespace and object selectors, the rules, the match
policy, the failure policy and the time limit; and no mutating webhook of Gatekeeper. On 17 December 2026 the
webhooks selected `ztd-m3-b`, `ztd-adm-001` and `ztd-adm-002`.

Go on only with both provider pods ready, no rollout under way and no other work in the zone.

### 2. Measure with the present limits (needs approval: port-forward, dry-runs, one temporary pod)

**Metrics of each replica**, two samples 10 minutes apart. The script names each replica by pod and UID, prints the
difference, closes the connections, and refuses the samples if a replica was replaced or restarted:

```bash
$m samples "$out/samples"
```

**Cold verification on each replica.** This works with the 1 s limit: a request that times out leaves the
verification running, and the next one for the same image waits for it. The script sends the pod again, one request at a
time, until there is a verdict, and gives the time between which it came. It waits 330 s before each further
sample, so that the caches have expired:

```bash
$m cold "$out/cold-signed" "$pods/pod-signed.yaml" signed 10
$m cold "$out/cold-unsigned" "$pods/pod-unsigned.yaml" unsigned 2
```

- Ten samples take about 50 minutes. The API server chooses the replica, not the script: repeat in a new folder, 330 s after the last sample, until **each
  replica** has at least 10 signed samples.
- The answer is to the whole pod, so it includes the sidecar's image when that is cold too.
- If an audit (every 60 s) or another admission runs at the same time, the script stops, because the request cannot be given
  to one replica. The samples before that one stay valid; start again after 330 s in a new folder.
- It also shows that **a time-out is not remembered**: after the time-outs, the same replica gives the true verdict
  within 25 s, and a stored refusal would last 30 s. In the code, `ADM-PROVIDER-DOWN` is never put in the cache, and
  the test `TestSlowVerificationCompletesDetached` covers it.

**Access to the registry**, from a temporary pod: 16 requests in a row, about as many as one verification makes.
First confirm the namespace: `default` must not be selected by the admission webhooks or by the mesh.

```bash
kubectl get ns default -o jsonpath='{.metadata.labels}{"\n"}'    # only kubernetes.io/metadata.name
p=ztd-registry-latency-$(openssl rand -hex 4)
kubectl -n default get pod "$p"    # must answer NotFound
kubectl create -f - <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $p, namespace: default}
spec:
  activeDeadlineSeconds: 120
  automountServiceAccountToken: false
  enableServiceLinks: false
  restartPolicy: Never
  securityContext: {runAsNonRoot: true, runAsUser: 65532, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: curl
      image: docker.io/curlimages/curl:8.10.1@sha256:d9b4541e214bcd85196d6e92e2753ac6d0ea699f0af5741f8c6cccbfcf00ef4b
      command: [sh, -c, 'for i in \$(seq 16); do curl -s -m 5 -o /dev/null -w "%{http_code} %{time_connect} %{time_total}\\n" https://ghcr.io/v2/; done']
      resources: {requests: {cpu: 10m, memory: 16Mi}, limits: {cpu: 100m, memory: 64Mi}}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
EOF
kubectl -n default wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$p" --timeout=130s
kubectl -n default logs "$p" > "$out/registry-access"
kubectl -n default delete pod "$p" --wait --timeout=60s
kubectl -n default get pod "$p"    # must answer NotFound: the deletion is confirmed
```

The image is the one the repository's charts already use for their checks; the lead confirms it with the part. Run the last two
commands whatever the others answered. The expected HTTP status is 401: the registry answers without a login. This gives
the cost of a request, not of a verification.

### 3. Raise (needs approval: changes the zone, in an exclusive window)

Only with the measurements of step 2 and the final values chosen from them; the commands show the candidates.

**Check first that only the authorised fields would change.** These are the time limit of the two webhooks, the
Provider's `timeout` and the verifier's `--request-timeout`:

```bash
$m state "$out/start"; $m compare "$out/before" "$out/start"    # nothing changed since step 1
for r in gatekeeper admission; do    # must print nothing: the zone is as its releases say
  helm get manifest "$r" -n gatekeeper-system | kubectl diff -n gatekeeper-system -f -
done
DRY_RUN=1 scripts/admission/timeouts.sh 10 8 6    # must list only those fields
```

The loop and the `DRY_RUN=1` command send server-side dry runs, which store nothing.

**Validate the revision to go back to.** Both releases must be `deployed`, with no later revision, and hold 3, 2 and
1 s. Only the lines with limits are printed, because the `admission` manifest holds a private key:

```bash
for r in gatekeeper admission; do
  ( set -o pipefail    # a failed read must not pass for an empty manifest
    helm history "$r" -n gatekeeper-system -o json | jq -er --arg r "$r" '.[-1] | [$r, .revision, .status, .chart] | @tsv' &&
    n=$(helm history "$r" -n gatekeeper-system -o json | jq -er '.[-1] | select(.status == "deployed") | .revision') &&
    helm get manifest "$r" -n gatekeeper-system --revision "$n" | grep -E '^  (timeoutSeconds|timeout):|--request-timeout=' &&
    helm get manifest "$r" -n gatekeeper-system --revision "$n" | sed '/^[[:space:]]*$/d' | openssl dgst -sha256 > "$out/way-back-$r"
  ) || { rm -f "$out/way-back-$r"; echo "STOP: $r is not validated"; }
done
```

On 17 December 2026 they were revision 5 of `gatekeeper` and revision 10 of `admission`. The way back is
`timeouts.sh` (step 5), not a rollback to these revisions; they are what its result is compared with.

**Then one upgrade at a time**, one block each. A block changes one limit, compares, and sees that the way back is
ready. Run the next block only after `go on`:

```bash
# 1: webhook
scripts/admission/timeouts.sh 10 2 1 && $m state "$out/after-1" && $m compare "$out/before" "$out/after-1" 10 2 1 &&
  DRY_RUN=1 scripts/admission/timeouts.sh 3 2 1 && echo "go on" || echo "STOP"
```

```bash
# 2: Provider
scripts/admission/timeouts.sh 10 8 1 && $m state "$out/after-2" && $m compare "$out/before" "$out/after-2" 10 8 1 &&
  DRY_RUN=1 scripts/admission/timeouts.sh 3 2 1 && echo "go on" || echo "STOP"
```

```bash
# 3: verifier; replaces the provider's pods and empties both caches
scripts/admission/timeouts.sh 10 8 6 && kubectl -n gatekeeper-system rollout status deploy/ztd-admission-provider --timeout=120s &&
  $m state "$out/after-3" && $m compare "$out/before" "$out/after-3" 10 8 6 &&
  DRY_RUN=1 scripts/admission/timeouts.sh 3 2 1 && echo "go on" || echo "STOP"
```

`compare` fails if the limits are not the expected ones, or if anything else that `state` reads differs: the webhooks, the
trusted keys, the constraints and their templates, Gatekeeper's configuration with its excluded namespaces and its mutation objects, the
pod templates and replicas in `gatekeeper-system`, the selected namespaces, or the number of ready endpoints of any
Service in `gatekeeper-system` and in the selected namespaces. It does not read Secrets, roles or network policies. The
policy objects are kept by Argo CD and can change by themselves in the window. After any `STOP`, find the cause and go back (step 5).

**After the third upgrade go on only if all of this holds**, otherwise go back:

- two provider pods ready, and `jq '.readyEndpoints["gatekeeper-system/ztd-admission-provider"]' "$out/after-3"` prints 2;
- the routes work. Zone B has no Istio route and no Ingress: its routes are the Services of `ztd-m3-b`. Ready endpoints alone do
  not show that a route works, so the zone's operator also sends a request through its entries, as before the window;
- admission is validated: checks 1 and 2 of step 4.

### 4. Validate (needs approval: port-forward and server dry-runs)

Single requests with `--dry-run=server` only, so no pod is created. The script sends them one at a time.

| # | Check | How | Passes when |
|---|---|---|---|
| 1 | Cold admission on **each** replica | `$m cold "$out/raised-signed" "$pods/pod-signed.yaml" signed 10`; repeat until each replica has answered cold 10 times | Every line says `time-outs: replica 1 0, replica 2 0`: each was admitted at the first request |
| 2 | Exact refusal | `$m cold "$out/raised-unsigned" "$pods/pod-unsigned.yaml" unsigned 2` | The script accepts only `ADM-UNSIGNED` for this; in `requests.txt` the image is `…/fixtures/unsigned@sha256:…` |
| 3 | Latency | The lines of check 1, `in the provider`; it is a time only when the request did not meet a verification under way | The slowest is below the verifier's limit with a margin |
| 4 | Audit | Read the next 30 minutes of audits | No `ADM-PROVIDER-DOWN`, and the length of a cold audit is known |

- The buckets of the provider's histogram end at 2 s, so the script uses the difference of the sum before and after the request.
- In the minute after the third upgrade, one `connection refused` is possible while the Service is updated.

**Final values.** Verifier: above the slowest cold sample of any replica, with a margin. One verification at a time is
measured, so the margin must allow for several at once, which this pass does not test. Provider: 2 s more. Webhook: 2 s more
again, 30 s at most. If the verifier would need more than about 10 s, do not raise further: shorten the
verification instead (requests in parallel, or a cache renewed before it expires).

### 5. Go back

```bash
scripts/admission/timeouts.sh 3 2 1    # verifier, then Provider, then webhook
```

Then compare with the state and the revisions from before:

```bash
$m state "$out/back" && $m compare "$out/before" "$out/back" 3 2 1
for r in gatekeeper admission; do
  ( set -o pipefail
    helm get manifest "$r" -n gatekeeper-system | sed '/^[[:space:]]*$/d' | openssl dgst -sha256 | cmp - "$out/way-back-$r"
  ) && echo "$r: as before" || echo "$r: NOT as before, or not read"
done
```

Going back restarts the provider's pods, so the caches are empty again. Go back when a check of step 4 fails, when a
namespace outside the three is affected, or when an admission takes longer than 10 s. `helm rollback` is not used: it would
restore one release without regard to the other.

A run that stopped half way is safe, because the order holds after each step:

- **An upgrade failed** (for example, the pods were not ready in 5 minutes): run the script again, in either direction.
  It completes the failed release, also when the limit itself is already in place.
- **Helm was killed or lost the connection** and the release stays `pending-upgrade`: Helm refuses every upgrade. The
  script stops. If that upgrade changed only time limits, it prints the one `helm rollback` that clears it, and the
  order holds after it. Make sure first that no Helm command is still running; then run the script again. If
  the upgrade changed anything else, the script prints no rollback, because it could bring back a removed
  trusted key: find out what it was and finish it first.
- **The webhook was removed** (break-glass) while the limits are raised: `install.sh` with `RESTORE=1` needs
  `WEBHOOK_TIMEOUT=10`. Until it runs, the zone has no admission control. If the Provider object was removed,
  it needs `PROVIDER_TIMEOUT=8` in the same way.

## Not in this pass

These tests need a window and an approval of their own. Until they are done, what they would show is not known:

- **The provider unavailable** (scaled to zero): that every create and update in the labelled namespaces is refused with
  `ADM-PROVIDER-DOWN` within 10 s, and that admission recovers. It was seen on `kind` only.
- **Many cold images at once:** whether some verifications pass 6 s when a replica works on 8 of them. The risk below
  stays open.

## Risks

- **Less admission capacity when the registry or the provider is slow.** Gatekeeper reviews a limited number of objects at
  a time per replica (as many as it has processors, read in its source), and a review waits for the provider. A slow
  verification holds a place for up to 6 s instead of 1 s, and a provider that hangs for up to 8 s instead of 2 s:
  about six and four times less capacity in the worst case. When all places are taken, images already verified wait too, and are
  refused after 10 s. Each waiting call also holds a request of the API server and a worker of the controller
  that sent it, which the whole cluster shares, so rollouts elsewhere can slow down.
- **Many cold images at once.** A replica runs 8 verifications at a time. 22 cold images at 2.0 to 4.4 s need about 6 to
  13 s, so some can pass 6 s even with a healthy registry. The verifier's step itself empties the caches.
  **This pass does not measure it.**
- **Who can cause it:** anyone who may create pods, or send dry runs, in a labelled namespace, with many different digests.
- **A provider that does not answer holds each admission for up to 8 s**, instead of 2 s. It is refused all
  the same.
- **6 s may not be enough.** One chain took 17.5 s outside the zone. Such a request is still refused, and works
  when repeated.
- **A cold audit gets longer.** It checks one object at a time. With 22 images at 2.0 to 4.4 s each it would take about
  45 to 100 s, more than the 60 s between audits. Today it stops waiting after 1 s per image. What Gatekeeper does then
  was not checked; check 4 of step 4 shows it.
- **Two replicas are two caches.** One cold admission warms only the replica that answered.
- **`install.sh` from a checkout without this change puts the limits back in the wrong order.** With this change it refuses,
  before it changes anything, limits other than the installed ones: pass `WEBHOOK_TIMEOUT`, `PROVIDER_TIMEOUT` and
  `VERIFIER_TIMEOUT`. With `RESTORE=1`, which the fault cases use, it keeps the installed limits.
- **In the umbrella layout one upgrade changes all three limits**, in no safe order. Zone B does not use that layout yet;
  raise the limits before it moves.
- `zones/zone-b.yaml` does not name the limits yet, so it gives the charts' 3, 2 and 1 s, which the zone had on
  17 December 2026. Put the measured limits there once they are set in the zone, never the candidates.

## Rehearsal

On a temporary `kind` cluster (Kubernetes 1.35.8), with the zone's provider image, trusted key and Gatekeeper
chart, 17 December 2026. It shows that the steps work, **not** the zone's latency:

| Step | Result |
|---|---|
| Limits 3, 2, 1: four signed requests | The first two refused, `verification did not finish within 1s`; then admitted |
| Raise to 10, 8, 6 | Three upgrades in order; only time limits changed; scope and `Fail` confirmed after each |
| First signed request, cold | **Admitted at the first try, 2.5 s** (with `kubectl`'s own time) |
| Unsigned | Refused with the exact `ADM-UNSIGNED` answer, twice |
| `install.sh` with `RESTORE=1` | Limits still 10, 8, 6 |
| Provider scaled to 0 | Refused with `ADM-PROVIDER-DOWN`: once after 8.3 s, once at once |
| Provider back | One `connection refused`, then admitted |
| Lower to 3, 2, 1 | Three upgrades in the inverse order |
| Verifier step recorded as failed, then the script again | The release is completed, limits 10, 8, 6 |
| Helm killed during the verifier's step and during the webhook's | The script stops and names the rollback; after it, both directions work |
| Helm killed during an upgrade that also changed the trusted repositories | The script stops and names no rollback |
| Webhook removed, then `install.sh` with `RESTORE=1` | Refused without `WEBHOOK_TIMEOUT`; with `WEBHOOK_TIMEOUT=10` the limits are 10, 8, 6 |
| `install.sh` on the raised zone with the default limits, one limit missing, an old snapshot, or limits that cannot be read | Refused, nothing changed |
| Provider object deleted, then `install.sh` with `RESTORE=1` | Refused without `PROVIDER_TIMEOUT`; with `PROVIDER_TIMEOUT=8` the limits are 10, 8, 6 |
| Both releases compared with the live objects, then again with the webhook's `failurePolicy` edited by hand | Nothing printed; the edit is printed |
| This pass with `tools/measure.sh`: state, samples, three single upgrades with a comparison after each, and back | Only the time limits differed each time; at the end both the state and the `admission` manifest were those of before |
| Cold signed pod, 1 s limit, three samples, two of them 330 s apart | Each time two time-outs, then admitted by the same replica: verdict in at most 3.0 to 3.2 s |
| Cold signed pod, 6 s limit | Admitted at the first request, 3.3 s in the provider |
| The same pod again at once; a sample while other creates are sent | Both refused as samples: answered from the cache; not to be given to one replica |
| Cold unsigned pod, 1 s limit | `ADM-UNSIGNED` at the first request, 0.4 s in the provider |
| The temporary pod in `default` | 16 answers with status 401, about 0.3 s each; deletion confirmed |

`tools/measure_test.sh` tests that script against a simulated `kubectl`: a time-out before the verdict, a cached answer, a metric that is
not a number, an interruption, and changes that `compare` must report.

Not rehearsed: ten samples in a row, a cold audit, many cold images at once, and a verification longer than
6 s. `scripts/admission/timeouts_test.sh` covers the order, failed and killed upgrades and the refusals without
a cluster, and runs in CI.

For the zone itself, the two releases were compared with what this checkout renders from their values: besides
blank lines, only the two webhook time limits differ when 10 s is set, and nothing in `admission` outside the
certificate data, which was left out of the comparison.
