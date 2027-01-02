# Signed-image admission in zone B's `ztd-m3-b`: plan of the proof

**Status: prepared, not run.** No proof pod has been created in the zone. This page holds the plan, the
two manifests, the script that runs them and the state read on 17 December 2026 (UTC)
(`check-2026-12-17-b/`, reads only). The result is added here after the run.

## What the proof shows, and what it does not

In `ztd-m3-b`, where zone B's data-plane workloads run:

1. a signed pod is admitted and reaches Running **in the mesh**: its sidecar is ready and holds the
   workload's mesh identity;
2. the same pod from an unsigned image is refused **for that reason**, before any pod exists. The
   verifier's code is `ADM-UNSIGNED`, "no valid signature by a trusted key"; the registry holds no
   signature at all for this image (below). A time-out of the verifier does not count.

It is a technical proof with the project's **interim key**, not the client trust chain. It does not
close acceptance:

| Requirement | State |
|---|---|
| ZT-02 | Pending |
| ZT-72 | Implemented; a limited technical PASS in the admission pool of zone A on 21 November 2026 ([record](../admission/zone-a-2026-11-21.md)). Acceptance is open in both zones: it needs the client trust chain, or revised criteria approved by the project lead |

Recorded gaps, accepted for the demonstration:

- Zone A's `ztd-data` is not under admission. Its injected sidecar and the Envoy of
  `ztd-connector-gateway` are unsigned upstream images. Enabling it is a separate change, in an agreed
  stop of its own.
- The management plane `ztd-mgmt` is outside admission in both zones
  ([design](../../umbrella-chart.md)), and so are the platform namespaces.
- `tenant-a` and `tenant-b` (zone A) and `ztd-train`, `ztd-train-writer` and `ztd-wallet` (zone B) are
  outside admission.

## The two pods

`manifests/pod-signed.yaml` and `manifests/pod-unsigned.yaml` differ only in the pod's name and in the
image's repository (`fixtures/app`, `fixtures/unsigned`). `RUN` in the name and in the annotation
`facis.ztd/admission-proof-run` is replaced by the run's own id, 16 random hex digits; as committed, the API
server rejects the files. Both repositories hold the same image, digest
`sha256:3e9b4b680bfc9fb5269227cffbd6d42be39fbf7c0b908123913864aa4447e764`; only the first is signed. Read
from the registry on 17 December 2026: `fixtures/app` has the signature and attestation tags of that
digest (`.sig`, `.att`), `fixtures/unsigned` has neither.

- The mesh policy refuses the sidecar opt-out in this namespace, so the pod takes the injected sidecar.
  It carries the labels and the annotation of the namespace's own workloads, and its name label matches
  no Service.
- It runs as the `default` service account with no API token mounted, sleeps for 15 minutes and is not
  restarted.
- Checked without the zone: `istioctl kube-inject` (client 1.31.1) with zone B's live injector
  configuration gives this pod the same `istio-validation` and `istio-proxy` containers as the running
  `ztd-participant` pod (image, security context, probes, capture annotations), apart from API-server
  defaults and the values that name the pod.

## Run

From the repository root. `check` only reads; `run` repeats the reads, stops if one fails, then creates
and deletes the two pods. The record directory must not exist.

```bash
docs/evidences/admission-proof-zone-b/tools/prove.sh check <zone B kubeconfig> <record dir>
docs/evidences/admission-proof-zone-b/tools/prove.sh run   <zone B kubeconfig> <record dir>
```

The script works on zone B only: it compares the cluster's `kube-system` UID first, and stops there if it
differs.

| Write of `run`, all in `ztd-m3-b` | Undone by |
|---|---|
| Create pod `ztd-admission-proof-signed-<run>` | Deleted by the script, also when it fails or is interrupted |
| Send the create request of `ztd-admission-proof-unsigned-<run>` (expected: refused, nothing stored) | Deleted by the script if it was admitted |
| `exec` in the signed pod's sidecar, to read its certificate's identity and dates | Nothing to undo |

No workload, label, policy or release is changed. A pod is the run's own only when its annotation holds the
run's id. The script reads that before it deletes, and the deletion names the pod's UID, so the API server
refuses it for any other pod. During the clean-up it ignores signals; if the API server does not answer, this
can take several minutes. A create whose answer does not settle whether the pod was stored is waited for, 40 s
after the command ended, before its pod is recorded as gone.

| Verdict | Exit | Meaning |
|---|---|---|
| `PASS` | 0 | Every check passed: the proof |
| `FAIL` | 1 | A check failed: for example the unsigned pod was admitted, or refused for another reason |
| `INCONCLUSIVE` | 3 | No verdict: time-outs only, a mixed answer, a create that could not be confirmed, a proof pod or its certificate that could not be read, or a pod left behind |
| `FAIL: interrupted` | 130 | Stopped by a signal, after the clean-up |

### Clean-up by hand

Only when the record says `LEFT BEHIND`, or the machine stopped during the run. `verdict.txt` gives the run id
in its first line.

```bash
export KUBECONFIG=<zone B kubeconfig>    # in another cluster NotFound would look like a clean zone
run=<run id>; pod=ztd-admission-proof-signed-$run    # then the same with "unsigned"
kubectl -n ztd-m3-b get pod "$pod" -o json | jq -r '.metadata | [.uid, .annotations["facis.ztd/admission-proof-run"]] | @tsv'
```

Go on only if the second value is the run id. The deletion carries the UID just read:

```bash
uid=<first value>
printf '{"apiVersion":"v1","kind":"DeleteOptions","preconditions":{"uid":"%s"}}' "$uid" \
  | kubectl delete --raw "/api/v1/namespaces/ztd-m3-b/pods/$pod" -f -
```

A `Conflict` answer means that the pod is another one: leave it. At the end the first command must answer
`NotFound`.

Do not run it while other work changes zone B: the script compares the namespace's other pods before and
after, and a restart caused elsewhere fails the proof.

A create refused only because the verifier or the webhook did not answer (`ADM-PROVIDER-DOWN`, a failed
webhook call) is sent again, up to six times. The whole answer must be one of these: the verification
did not finish in time, with a limit that is a valid duration, or is still in progress, the provider has no capacity left, or the call of the webhook ended in a time-out or a refused
connection. Gatekeeper's own time limit for the provider (`failed to send external data request`) is not among them: it makes the
run `INCONCLUSIVE`. An answer that only
begins like a time-out and goes on with something else, even on the same line, is not sent again. The refusal counts only when the answer is, whole, the expected
one: Gatekeeper's denial by `ztd-verified-images`, with `ADM-UNSIGNED`, for the unsigned image, and nothing
else; and when the API server then answers `NotFound` for the pod.

No other answer is sent again, for either pod, because a later answer would hide it. For the unsigned pod a create that
succeeds is a `FAIL`, even if the pod is then not found. An unclear answer (one more line, a lost answer, a
server time-out, a pod that cannot be read) makes the run `INCONCLUSIVE`, or a `FAIL` if the pod appears
during the clean-up.

`kubectl` itself sends a create again when the API server answers 5xx with `Retry-After`, and shows only the
last answer. The script therefore counts the requests in `kubectl`'s own log: a refusal counts only when
exactly one create was sent. The output must be whole records, then the answer, all in printable ASCII. A NUL byte, which
the shell drops when it stores a text, is replaced before that by a byte that no check accepts. If a record is cut
short, damaged or joined to another, if the one create did not go to the path of the
namespace's pods (what follows the `?` of its URL does not count), or if its HTTP status is not that of the answer, the count is not known, the run is `INCONCLUSIVE` and
nothing is sent again. For the signed pod the answer must be the pod's name alone, or a lost one: no HTTP status, and one of the known
messages of `kubectl` for a lost connection or a time-out, whole, with the URL of the recorded request. A record that is missing without any trace cannot be noticed. `check` confirms that the
installed `kubectl` writes that log in the known form.

## Record

| File | Holds |
|---|---|
| `verdict.txt` | Cluster, commit, every check with its time, and the verdict |
| `namespace.json` | The namespace and its labels |
| `trust.json` | SHA-256 fingerprint of the key the provider trusts and of the committed interim key; trusted repositories; images admitted without a signature (must be none) |
| `constraints.json`, `webhook.json` | The policy in force: rules, scope, enforcement, failure policy |
| `policy-source.json` | The Git revision the policy is synced from |
| `admission-images.json` | Digests and replicas of Gatekeeper and of the verification provider (two wanted, both ready) |
| `provider-endpoints.json` | The endpoints of the provider's Service (two, both ready) |
| `sidecar.json` | The sidecar image the namespace's pods run |
| `signed-pod.json` | Namespace, phase, declared and running digest of every container, sidecar state |
| `signed-pod-identity.json` | The mesh identity in the sidecar's certificate |
| `signed-create.txt`, `unsigned-create.txt` | Every attempt, with the API server's answer |
| `workloads-before.tsv`, `workloads-after.tsv` | The namespace's other pods and their restarts |

The files hold selected fields, and the API server's answers to the two create requests. Addresses, host
names and local paths are masked; no Secret and no token is read. Review the record before it is committed.

## State read on 17 December 2026 (UTC)

Every read check passed (`check-2026-12-17-b/verdict.txt`). `check-2026-12-17/` is an earlier read of the same
day, made with the previous version of the script.

| Item | Value |
|---|---|
| Trusted key, SHA-256 of its DER form | `d27dd73a7fb7b2fd6dfc859d3e4b44cd1ceb4898a23b575c0fc3ba607c585914`, the committed interim key |
| Policy revision | `1c9eea7cd24f10b1504ffc7f27646050f5217cac` |
| Rules that deny | `ztd-allowed-repositories`, `ztd-image-digest`, `ztd-naming`, `ztd-verified-images` |
| Sidecar injected in `ztd-m3-b` | `proxy-runtime@sha256:7686c8cb78cf18fb0ddaacd5525aaa8bfda60db78dc42b34c59cdec31d2a2910` |
| Verification provider | `admission-provider@sha256:fd7227229be96e2c5fb5c43bfa46b70b9974821af1f12d40c316938c864c176d` |

The audit count of `ztd-verified-images` is not stable: 0 in both committed records, but for example 21 in the
audit of 00:20. These are time-outs of the verifier, not unsigned images. They also refuse real admissions.
Cause, figures and consequences: [verifier-timeouts.md](verifier-timeouts.md). `check` records the count and
does not judge it.

Where the live zone differs from this repository:

- On `main` at that date, `deployment/helm/ztd/zones/zone-b.yaml` named the interim trust domain
  `zone-b.trust.invalid` and earlier digests of the sidecar (`3b8fe2fb3c11…`) and of the provider
  (`e54967a2433a…`). The file of this tree names `zone-b.trust.facis.cloud`, with which the mesh runs and which
  `check` reads, and the two digests of the table above.
- `ztd-m3-b` is not created by the umbrella chart; its admission label was set on the namespace by hand.
- The policy is synced by Argo CD from the branch `feat/admission-gitops`. The revision is in this
  repository's history; later changes under `deployment/admission` are not in force there.

## What is tested, and what is not yet

`tools/prove_test.sh` runs the script against a simulated `kubectl`, with no cluster: 132 cases. Seven may pass:
normal; a time-out followed by the refusal; a create whose answer was lost, in three forms; a deletion that worked at the
second try; one failed read of the signed pod. Among the others: an admitted unsigned pod; time-outs only; the
refusal followed by a time-out or any other line; a create that succeeded but is not found, or an unclear
answer, each followed by the expected refusal; a create that `kubectl` itself sent twice; a request log that is cut short, joined or
does not fit the answer; a refusal mixed on one line; a NUL byte in the answer, the log or a read of the pods;
a request with the pods' path only in its query; a time-out with an invalid duration; another's pod that takes the name after a lost answer, at an
interruption or just before the deletion (it stays); this run's own pod stored after an interruption (it is
deleted); one replica, one ready replica or one ready endpoint; a key that does not decode; a read that gives the right answer and then
ends with an error; a lost answer that names another URL.

The deletion by UID was also tried on a real API server (kind, Kubernetes 1.35.8): with another UID it answers
`Conflict` and the pod stays.

The injected pod's start and the reading of its certificate are exercised for the first time in the zone.
