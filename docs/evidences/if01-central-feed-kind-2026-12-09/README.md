# The IF-01 feed read by the ORCE from its chart, on kind: 9 Dec 2026

A run of `scripts/verify-if01-central-feed/kind.sh` on a workstation (Docker 28.5.1 on arm64), from
commit `b3943a2b` with no uncommitted change ([`run.txt`](run.txt)). The reader is no longer only a
curl pod with the ORCE's labels: the ORCE itself is installed from its chart
(`deployment/helm/orce`, release `orce` in `ztd-orce`, the image named in `run.txt`;
[`orce-install.txt`](orce-install.txt)) with `feed.baseUrl` and `feed.caSecret` set as in
[docs/environments/ionos.md](../../environments/ionos.md), "The IF-01 feed", step 5; what the chart
rendered into the ORCE's process is in [`orce-environment.txt`](orce-environment.txt). The record of
4 Dec ([README](../if01-central-feed-kind-2026-12-04/README.md)) used the curl reader only; its
checks are all run again here.

Verdict: **17 of 17** ([`verdict.txt`](verdict.txt)). The pods with their labels are at the end of
[`objects.txt`](objects.txt), with the ORCE Deployment's image.

## What is new in this run

| Check | Result |
|---|---|
| `orce-feed-environment` | The ORCE's process (PID 1, [`orce-pid1.txt`](orce-pid1.txt)) carries `FACIS_IF01_BASE_URL=https://ztd-feed-bridge.ztd-observability.svc:8443` and `NODE_EXTRA_CA_CERTS=/etc/ztd/if01-feed/ca.crt` ([`orce-environment.txt`](orce-environment.txt)); the mounted `ca.crt` and the bridge's have the same SHA-256, given in [`verdict.txt`](verdict.txt) |
| `orce-reads-feed` | Node.js in the ORCE's container reads `/v2/snapshot` of zone A's guard run: 200 over TLS 1.3, `as_of_seq` 2, panel `guard-a` allowed ([`orce-read.json`](orce-read.json)) |
| `runbook-verify` | The JavaScript of step 5's Verify, as the runbook gives it, run in the chart's pod, prints the output the runbook states: `400 TLSv1.3 from_seq required` ([`runbook-verify.txt`](runbook-verify.txt)). The script compares the runbook's command, JavaScript and stated output with what it runs before it sets anything up, and stops if they differ. The runbook's own `kubectl exec deploy/orce` is not used: here it could land in the curl stand-in, which carries the ORCE's labels |
| `orce-needs-the-ca` | The same read with `NODE_EXTRA_CA_CERTS` removed is refused for the certificate ([`orce-read-without-ca.json`](orce-read-without-ca.json)) |
| `ca-only-for-the-feed` | Node.js in the ORCE's container, trusting the CA only through `NODE_EXTRA_CA_CERTS`, accepts a certificate the CA signed for the feed's name, and refuses one for `other-host.example.org` (`permitted subtree violation`) and one for `127.0.0.1` (`excluded subtree violation`) ([`ca-only-for-the-feed.json`](ca-only-for-the-feed.json)); the CA's constraints as cert-manager issued them are in [`ca-name-constraints.txt`](ca-name-constraints.txt) |
| `server-certificate-names` | The bridge's server certificate names `ztd-feed-bridge.ztd-observability.svc` and `ztd-feed-bridge.ztd-observability.svc.cluster.local` and nothing else ([`server-names.txt`](server-names.txt)) |

The other eleven checks are those of 4 Dec.

## How the test certificates of `ca-only-for-the-feed` were made

The CA's private key was read from its Secret into a directory of the run's temporary directory,
used to sign the three test certificates with `openssl ca` (valid from an hour before the
workstation's clock), and that directory, with the test keys, was deleted after the probe; the
script's cleanup deletes it too when a run stops earlier, whether or not the cluster is kept. No key
is in this record; [`ca.crt`](ca.crt) is the throwaway cluster's CA certificate.

## What this record does not show

- The route on the IONOS cluster: nothing of it is installed there.
- A flow of the ORCE reading the feed: the reads are Node.js processes started in the ORCE's
  container with what the chart gave it. No flow of the image reads the feed yet.
- The renewal of a CA installed without name constraints (`cmctl renew`, in the runbook's step 5):
  not run.
- The ORCE as it runs on amd64. The image is linux/amd64 and ran on this arm64 workstation under
  emulation. PID 1's command line ([`orce-pid1.txt`](orce-pid1.txt)) starts with
  `node --no-opt -r /proc/.reset`, ahead of the image's own entrypoint (`node` with Node-RED's
  `red.js`). Those two arguments are not in the image or the chart. During an earlier run of the same
  script, the process's executable on the kind node was Docker Desktop's `/run/rosetta/rosetta`,
  which is where they come from; this record's files do not show that.
