# Attestation evidence provisioned through each zone's enrolment server, on kind

Run of 2026-11-30, 19:43 to 20:01 UTC, on a workstation: two kind clusters (`kindest/node` v1.35.8,
one control-plane and one worker each, Cilium 1.20.2 with `cni.exclusive=false`), both installed as
participant zones through `scripts/install-zone` (umbrella, SPIRE, Istio sidecar mode, zone-policy),
each with the enrolment server release `ztd-estserver`, the attester release `ztd-cmcd` and the
gateway release `ztd-atls-gateway` from its zone file; CMC v0.9.15; images built from the working tree
for `linux/arm64`, the platform of these nodes. Commit `8717bea6` (tree clean). Eighteen minutes from
two empty clusters to the verdict.

Two earlier runs on the same day, on the commit before the last change to this proof: one passed all
27 checks; the other, on a workstation busy with another cluster, failed the check "started while its
enrolment server was away", which read the attester pod a fixed 20 seconds after it was created,
before its mesh sidecar was ready and its wait for the metadata had begun. The proof now reads the pod
as soon as it waits or is Ready, within 180 seconds.

Reproduce:

```
scripts/verify-atls-gateway/verify.sh --kind --out .dev/verify-atls-gateway
```

## What each step calls

| Step | What it does | Decided from |
|---|---|---|
| sign | `scripts/attestation-provision/sign.sh` per zone: renders the reference values and the measurement log from `deployment/attestation/<zone>.json`, signs them with `metatool` under a metadata CA and pipeline signer created for the run, and verifies the result against that CA and the zone file | the files in Git |
| deliver and install | `install.sh install ztd spire-crds spire istio-base istiod istio-cni zone-policy`, then, with `ATTESTATION_MATERIAL` and `ATTESTATION_CA` set, `install.sh install ztd-estserver ztd-cmcd ztd-atls-gateway`: the installer verifies the zone's material again, writes the metadata ConfigMap the enrolment server serves and the attester's material Secret, creates the server's self-signed TLS certificate, then installs the three releases in order | the zone file (`estserver`, `cmcd`, `atlsGateway` blocks) and the signed material |
| startup | waits for `started`/`evidence_verified` from each gateway role | the gateways' decision records (stdout) |
| fetch | the enrolment server's log, and the attester's rendered configuration | `GET /metadata-signed/...` lines; `rootCas` holds the metadata CA alone |
| rollout | the pods of both releases | the annotation `ztd.facis.io/estserver-cert-sha256` equals the digest of the server's certificate |
| data plane | a `curl` from the zone's data-plane caller to `https://estserver.ztd-mgmt.svc.cluster.local:9000/metadata-signed/manifest.json` | no answer (status `000`, timeout) |
| call | a `curl` from the zone's caller pod to `ztd-atls-gateway-egress:8080`, answered by the peer zone's echo | the HTTP status and body; both ends' `established` records |
| stranger | a pod outside the mesh with a certificate from another CA, `curl -k --cert` at zone B's entry | no application answer; a new `refused` record at the ingress |
| attester | `ztd-cmcd` of zone A scaled to zero, a new call, then scaled back and a new call | the egress's `refused` record; the later call's status |
| enrolment server | `ztd-cmcd` and `ztd-estserver` of zone A scaled to zero, `ztd-cmcd` started alone, a new call; then the server back | the attester pod waiting in `wait-for-metadata` and not Ready; the egress's `refused` record; the later call's status |
| tamper | the `rootfs_sha256` of zone A's gateway configuration changed in place, the ingress restarted; then restored and restarted | the new pod's exit code and its previous log; whether a Ready pod remained; zone B's call afterwards |

## Result

| Check | Result |
|---|---|
| zone A, zone B: base releases | PASS |
| zone A, zone B: signed material verified and delivered by the installer, `ztd-estserver` and `ztd-cmcd` (management plane) and `ztd-atls-gateway` (data plane, both roles) installed from the zone file | PASS |
| four gateway roles: startup check `evidence_verified` against Git before serving | PASS |
| zone A, zone B: the attester fetched the signed metadata from the zone's enrolment server (`estserver-<zone>.log`: `manifest.json`, the folder, `image-description.json`) | PASS |
| zone A, zone B: the attester's only root is the metadata CA; the server's certificate is trusted for the fetch alone | PASS |
| zone A, zone B: the pods of both releases carry the digest of the server certificate they use | PASS |
| zone A, zone B: the data-plane caller gets no answer from the enrolment server | PASS |
| A → B: 200, body `from-zone-a`; both ends one channel, `mutual_attestation`, TLS 1.3 (772), binding `c5527dd5742b9df7…` at both ends, the peer identity each expected | PASS |
| B → A: 200, body `from-zone-b`; binding `a2166f40d104c1d4…` at both ends | PASS |
| stranger at B's entry: `curl: (56) Recv failure: Connection reset by peer`, status `000`; ingress recorded `refused` / `atls: peer certificate identity rejected` | PASS |
| A's attester away: the call ends in a reset (`exit code 56`), egress recorded `refused` / `atls: local attester unavailable` | PASS |
| A's attester back: 200, body `attester-back` | PASS |
| A's attester started while its enrolment server was away: the pod waits for the metadata and is not Ready (`[{"waiting":1,"ready":0}]`), the call ends in a reset, egress recorded `refused` / `atls: local attester unavailable` | PASS |
| A's enrolment server back: the attester starts with the metadata, 200, body `estserver-back` | PASS |
| A's ingress with the tampered configuration: the new pod exits 2, `{"role":"ingress","decision":"refused","reason":"evidence_rejected"}`, never Ready; the rolling update keeps the previously verified pod | PASS |
| A's ingress restored: B's call answered by the restored pod, 200, body `after-restore` | PASS |

`verdict.txt`: `verdict: all checks passed`, 27 checks.

The records here: `verdict.txt`, `environment.json` (commit, dirty flag, versions, image digests),
`calls.txt` (each call's status and body), `decisions-<zone>-<role>.jsonl` (every decision each
gateway role recorded, from every pod of the role), `tampered-ingress-a.log` (the refused start) and
`estserver-<zone>.log` (the enrolment server's log at the end of the run: its configuration, with
enrolment by token over an empty token directory, and the attester's fetch; zone A's is the server
started again after the step in which it was away). The `TLS handshake error … EOF` lines every ten
seconds are the server's TCP readiness probe, which connects and closes without a handshake. The
installer, Cilium, signing and attester logs and the plane listings stay in the run directory
(`--out`).

## Limits

- The metadata is signed by a key created for the run, not by the pipeline's metadata key: the
  release signing step and its key are proven by `scripts/supplychain/metadata-keys_test.sh`,
  `release-set_test.sh` and `verify-release_test.sh`, and the installer's verification against the
  committed CA by `scripts/install-zone/attestation-material_test.sh`.
- A change of a measurement in Git, re-signed and re-delivered, giving a different aggregate, and
  metadata signed with the enrolment server's own key being refused, are proven by
  `scripts/attestation-provision/prove.sh` with the processes outside a cluster (Linux only; the
  workflow `attestation-provision.yml`), not here.
- Two zones on one workstation, over kind's Docker network; on the zones the peer entry is the zone's
  load-balancer address and the interconnect is the CUG.
- The evidence is mock (CMC's software driver over a measurement log rendered from Git); nothing
  measures the running container, and the rootfs digest in `deployment/attestation/<zone>.json` is
  the mock value.
- The peer's measurement is verified against the metadata the attester holds, not against TRAIN.
- The images were built for the nodes' platform (`linux/arm64`); the release pipeline builds
  `linux/amd64`. The workflow `atls-gateway.yml` runs the same proof on an amd64 runner.
