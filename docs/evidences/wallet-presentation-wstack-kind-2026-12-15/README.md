# The W-Stack's second check behind the token path, on kind

Run of 2026-12-15 on a workstation with 7.75 GiB for Docker (Docker 28.5.1, linux/arm64,
[`environment.json`](environment.json)), from 14:41:34 to 15:10:15 UTC:
`scripts/verify-wallet-presentation/verify.sh` with `WSTACK=1` and `WALLET_LANE=full`, from commit
`add8b7f4` with no uncommitted change (`"tree": "clean"`, read by the script at the end of the run).
The run set `STEP_TIMEOUT=30m` in its environment. That setting, and the other kind clusters
stopped for the run, are known from the workstation's console, not from this record's files.
34 cases, all passed ([`verdict.txt`](verdict.txt), [`cases.md`](cases.md)). Paths of the
workstation in the records are written `<out>`.

The run is the proof recorded in
[wallet-presentation-kind-2026-12-10](../wallet-presentation-kind-2026-12-10/README.md), on the same
layout (one kind node with Cilium, SPIRE, Istio in sidecar mode, the token path, the verifier and
the OCM wallet lane in `ztd-mgmt`), with the W-Stack's check added
([scripts/verify-wallet-presentation/README.md](../../../scripts/verify-wallet-presentation/README.md#the-w-stacks-check)).
Files are kept under the same names as there; [`prove-cases.md`](prove-cases.md),
[`prove-verdict.txt`](prove-verdict.txt), [`slice-environment.json`](slice-environment.json) (the
releases' update times left out), [`zone-cases.md`](zone-cases.md) and
[`zone-openbao-bootstrap.log`](zone-openbao-bootstrap.log) are the token path proof's and the zone
run's files of those names. What `WSTACK=1` adds:

- the wallet lane installed with `presentationVerify` on: sd-jwt-service 1.2.14 by digest, the
  verification service as the signer's one caller, the status-list server as sd-jwt-service's one
  egress, and the signer run under `log-redact`, built from that commit
  (`wstack_images` in [`environment.json`](environment.json));
- Cassandra's memory request lowered to its heap, 1024Mi (its limit unchanged), so that the
  publisher Job's pod fits on the one node beside sd-jwt-service;
- the verifier configured with the signer's Service (`wstack.url`) and the egress to its port
  ([`values/verification-service.yaml`](values/verification-service.yaml));
- the credentials and the status lists issued with the issuer's public key beside the kid
  (`sdjwt-fixture --header-jwk`), and a third credential without it.

## What it shows

| Case | Shown |
|---|---|
| 4a | The whole lane came up: 8 pods in `ztd-mgmt`, each with the mesh proxy as a native sidecar, none Pending or OOMKilled. The wallet's storage service restarted twice, the last ending in `Error`, then ran ([`wallet-lane-pods.txt`](wallet-lane-pods.txt)); its own log was not kept. |
| 4f | The credential's and the clear status list's headers carry the fixture issuer's public key beside the kid, the trust set's key; the third credential carries none. |
| 6c | The outcome behind ZT-73 was signed `verified` after the W-Stack accepted the presentation: the verifier's log records `wstack accepted` for that outcome ([`verification-service-path.jsonl`](verification-service-path.jsonl)). |
| 7b | The revoked credential is refused by the verifier's own policy: none of the 2 `revoked` outcomes was sent to the W-Stack. |
| 7c, 7c' | The third credential passes the verifier's policy and the W-Stack refuses it: 4 outcomes `failed` / `CRED-INVALID` with the detail `wstack-refused`, none failed for another reason; the store refused each (`CRED-OUTCOME-NOT-VERIFIED`, cause `CRED-INVALID`), the renewal ended and the Participant's request was answered 502 ([`refusal-wstack.http`](refusal-wstack.http), [`refusal-wstack-store.jsonl`](refusal-wstack-store.jsonl), [`refusal-wstack-verifier.jsonl`](refusal-wstack-verifier.jsonl)). With the wallet's credential back, 200 again, and the next outcome signed with the W-Stack's acceptance ([`restored-wstack.http`](restored-wstack.http)). |
| 7d | The signer runs as `/redact/log-redact run -- /opt/signer`; its log over the run (28 lines) holds no JWS, compact or base64, and 8 notices of a line removed. The log itself is not kept. |

The other cases are those of the earlier record, with the counts of this run in
[`cases.md`](cases.md).

Memory ([`memory.txt`](memory.txt)): the node used 5.4 GiB with the whole lane and 5.6 GiB after
the refusals. The scheduler held 91 % of the node's allocatable memory in requests with the lane,
93 % after the path.

## What it does not show

- That sd-jwt-service checks the presentation's key binding: it does not, in 1.2.14 (it checks
  neither the key-binding JWT's signature nor its `sd_hash`); the verifier's own policy does, and
  this run shows only that the W-Stack's answer is added to it
  ([verification-service.md](../../verification-service.md#w-stack-second-check)).
- That the verification service reaches only the verify endpoint: it does not. The wallet release
  admits it (`presentationVerify.callers`) to the signer's whole port 8080, signing with the
  tenant's key included, since the mesh sees that port as plain TCP and narrows it by caller and
  port, not by path ([ocm-wallet.md, Open points](../../ocm-wallet.md#open-points)).
- A credential of record: the issuer is the fixture issuer, and the verifier's trust list is a
  fixture file, not TRAIN.
- The W-Stack unavailable or slow, and a caller gone during its check (`wstack-unavailable`,
  `wstack-caller-gone`): shown by the service's tests, not on a cluster.
- The log redactor as it was changed after this run, to pass only the records of the signer's log,
  with a fixed set of fields written anew and none holding a part of a credential (a JWS header or
  payload, or a disclosure, found wherever it starts in a line), and to drop and count every other
  line: this run used the one that replaced the lines matching headers
  starting `eyJ` (and `ZXlK` in base64) and passed the rest, and its 7d looked for those only.
- A zone: this is one kind node.
- The limits of the earlier record, which hold here too.

## Earlier run

The first run with `WSTACK=1`, from the same change before it was committed, failed in group 6:
the publisher Job's pod could not be scheduled (memory requests at 98 % of the node's allocatable
memory with sd-jwt-service), the wallet lane fell back to the key Job, and no signer was there to
ask. Cassandra's lower request comes from that run. A second run from the uncommitted change, with
that request, passed 34 cases; it is not recorded here.

The addresses of the cluster and the zone in this record are replaced by documentation addresses (RFC 5737,
`203.0.113.0/24`), the same address always by the same one; nothing else is changed.
