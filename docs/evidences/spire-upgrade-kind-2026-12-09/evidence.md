# SPIRE upgrade from the zones' release to the pin, and back

Run of `scripts/verify-spire-upgrade/verify.sh` at commit `f293df661870ff57dd0f72dd9ca833a698d99f0e`, started 2026-12-09T11:48:50Z.

Chart spire 0.30.2 (server 1.15.3, agents 1.15.3, controller-manager 0.7.0; the zones' release) is upgraded to 0.30.4 (server 1.15.5, agents 1.15.5, controller-manager 0.8.0; the installer's pin) and rolled back, on the disposable kind cluster `ztd-spire-upgrade`, with the zone installed from `deployment/helm/ztd/ci/values.yaml`.


## 1. The cluster, and the zone at SPIRE 0.30.2

- PASS: the zones' installer: this commit with SPIRE_VERSION=0.30.2 and fixtures/spire-0.30.2.yaml as its spire.yaml
   1 file changed, 5 insertions(+), 16 deletions(-)
- PASS: the umbrella's dependencies are built from its Chart.lock in the copy
  Deleting outdated charts
- PASS: the cluster ztd-spire-upgrade is created (one control plane, one worker) and Cilium installed (scripts/dev/kind-cilium-up.sh)
  cluster ztd-spire-upgrade ready: Kubernetes v1.35.8, Cilium 1.20.2, cni.exclusive=false
- PASS: the zone is installed with the zones' installer (ztd spire-crds spire istio-base istiod istio-cni zone-policy)
  installed: ztd spire-crds spire istio-base istiod istio-cni zone-policy
- PASS: the stand-ins ztd-policy-evaluator, data-plain (ztd-data) and tsa-policy-engine (ztd-mgmt) are Ready, meshed and registered
  

```
NAME STATUS ROLES AGE VERSION INTERNAL-IP EXTERNAL-IP OS-IMAGE KERNEL-VERSION CONTAINER-RUNTIME
ztd-spire-upgrade-control-plane Ready control-plane 4m43s v1.35.8 203.0.113.51 <none> Debian GNU/Linux 13 (trixie) 6.8.0-147-generic containerd://2.3.4
ztd-spire-upgrade-worker Ready <none> 4m30s v1.35.8 203.0.113.52 <none> Debian GNU/Linux 13 (trixie) 6.8.0-147-generic containerd://2.3.4
```


## 2. Before the upgrade (chart 0.30.2)

- PASS: every SPIRE pod is ready on the zones' images
  spire-agent-krtmx 1/1;spire-server-0 2/2;spire-spiffe-csi-driver-qpn6v 2/2;
- PASS: the bundle ConfigMap spire-bundle (bundle.spiffe) holds the server's roots
  6B:DB:41:35:AD:D6:02:3D:FC:ED:D3:61:B9:1C:67:9C:C2:84:CC:07:0E:07:17:17:14:18:B2:F9:C0:84:52:8D 
- PASS: the trust bundle and the X.509 CA are recorded
  roots: 6B:DB:41:35:AD:D6:02:3D:FC:ED:D3:61:B9:1C:67:9C:C2:84:CC:07:0E:07:17:17:14:18:B2:F9:C0:84:52:8D ; active authority 4b12f83d0864fb5f25e8bc40ffdac6daf7e41785; spire-data-spire-server-0 30cd1610-ad31-41d6-87c1-a7805917ef23
- PASS: one attested agent per node of the agent DaemonSet (1)
  /spire/agent/k8s_psat/kind/16071dca-d1fc-4861-bd13-2020ee23a6a7	119289585804055370547021796881619127674;
- PASS: the stand-ins are registered
  3 SPIFFE IDs in the entries
- PASS: the lane ztd-policy-evaluator -> tsa-policy-engine answers through both proxies
  -> 200
- PASS: the caller's proxy holds an SVID that chains to the bundle
  serial=4E0CCF647FA47F2F731552ACD2422E12 notAfter=Dec  9 15:53:42 2026 GMT 
- PASS: the server's listener accepts TLS 1.2 as well as TLS 1.3 (the release the zones run; the check below can fail)
  [{"version":"TLS 1.3","outcome":"accepted","error":null},{"version":"TLS 1.2","outcome":"accepted","error":"remote error: tls: bad certificate"},{"version":"TLS 1.1","outcome":"refused","error":"remote error: tls: protocol version not supported"},{"version":"TLS 1.0","outcome":"refused","error":"remote error: tls: protocol version not supported"}]

```
spire-agent-krtmx spire-agent ghcr.io/spiffe/spire-agent:1.15.3
spire-server-0 spire-controller-manager ghcr.io/spiffe/spire-controller-manager:0.7.0
spire-server-0 spire-server ghcr.io/spiffe/spire-server:1.15.3
spire-spiffe-csi-driver-qpn6v node-driver-registrar registry.k8s.io/sig-storage/csi-node-driver-registrar:v2.15.0
spire-spiffe-csi-driver-qpn6v spiffe-csi-driver ghcr.io/spiffe/spiffe-csi-driver:0.2.7
```


## 3. The upgrade to chart 0.30.4: spire-crds first, then spire

- PASS: install.sh install spire-crds (this commit)
  installed: spire-crds
- PASS: the CRDs keep their generation: the CRD chart is the same (spire-crds 0.6.1 on both sides), the step changes no schema
  clusterfederatedtrustdomains.spire.spiffe.io 1 1083;clusterspiffeids.spire.spiffe.io 1 1082;clusterstaticentries.spire.spiffe.io 1 1079;
- PASS: install.sh install spire (this commit, chart 0.30.4)
  installed: spire
- PASS: every SPIRE pod is ready on the pinned images (server 1.15.5, controller-manager 0.8.0, agents 1.15.5)
  95s after the upgrade started
- PASS: every node's agent has re-attested: 1 agents, each with a new agent SVID serial
  96s after the upgrade started

```
/spire/agent/k8s_psat/kind/16071dca-d1fc-4861-bd13-2020ee23a6a7 serial 119289585804055370547021796881619127674 -> 183195563196259120057281643814134503605
```

- PASS: the caller's SVID is renewed after the upgrade (a serial other than 4E0CCF647FA47F2F731552ACD2422E12)
  first sample with serial 6573A8FFDC7EA6F4324C7ED16935028B, 97s after the phase's first sample

## 4. After the upgrade (chart 0.30.4)

- PASS: after the upgrade: the trust bundle holds the same X.509 roots, no more and no fewer
  6B:DB:41:35:AD:D6:02:3D:FC:ED:D3:61:B9:1C:67:9C:C2:84:CC:07:0E:07:17:17:14:18:B2:F9:C0:84:52:8D 
- PASS: after the upgrade: the trust bundle holds the same JWT keys
  key ids: NyeeE4QDBfXX6CfXPtLwNZrIgFmqAQaE
- PASS: after the upgrade: the bundle ConfigMap spire-bundle holds the same roots
  6B:DB:41:35:AD:D6:02:3D:FC:ED:D3:61:B9:1C:67:9C:C2:84:CC:07:0E:07:17:17:14:18:B2:F9:C0:84:52:8D 
- PASS: after the upgrade: the active X.509 authority is the same (no new CA)
  authority 4b12f83d0864fb5f25e8bc40ffdac6daf7e41785
- PASS: after the upgrade: the server keeps its volume (keys and datastore)
  spire-data-spire-server-0 30cd1610-ad31-41d6-87c1-a7805917ef23
- PASS: after the upgrade: the registration entries name the same SPIFFE IDs
  3 SPIFFE IDs
- PASS: the server's listener accepts TLS 1.3 and refuses TLS 1.2, 1.1 and 1.0
  [{"version":"TLS 1.3","outcome":"accepted","error":null},{"version":"TLS 1.2","outcome":"refused","error":"remote error: tls: protocol version not supported"},{"version":"TLS 1.1","outcome":"refused","error":"remote error: tls: protocol version not supported"},{"version":"TLS 1.0","outcome":"refused","error":"remote error: tls: protocol version not supported"}]
- PASS: after the upgrade: the controller-manager reconciles: data-plain, created again (pod uid 0d316b46-f945-4df4-9128-fc95deebf00f), has its entry, and the entry of its old pod (effd7ca4-06f2-4a27-900f-c93d04d59db4) is gone
  new pod's entry: spiffe://kind.facis-ztd.local/ns/ztd-data/sa/data-plain; old pod's entry: gone
- PASS: upgrade: no gap: every sample's lane call answered 200 and the caller's proxy held an SVID valid at that moment that chains to the roots recorded before the upgrade
  34 samples from 11:54:11 to 11:56:24 UTC; 0 with a gap
- PASS: upgrade: no stretch without a sample: the widest interval between two samples is at most 78s
  widest 5s
  Serials of the caller's SVID during the upgrade, in order: 4E0CCF647FA47F2F731552ACD2422E12 6573A8FFDC7EA6F4324C7ED16935028B 
  Not ready: the server in 5 samples, an agent in 17 samples (about 3s and one call each).

```
spire-agent-49fvb spire-agent ghcr.io/spiffe/spire-agent:1.15.5
spire-server-0 spire-controller-manager ghcr.io/spiffe/spire-controller-manager:0.8.0
spire-server-0 spire-server ghcr.io/spiffe/spire-server:1.15.5
spire-spiffe-csi-driver-d9zpr node-driver-registrar registry.k8s.io/sig-storage/csi-node-driver-registrar:v2.15.0
spire-spiffe-csi-driver-d9zpr spiffe-csi-driver ghcr.io/spiffe/spiffe-csi-driver:0.2.7
```


## 5. The rollback to chart 0.30.2: spire first, then spire-crds

- PASS: install.sh install spire (the zones' installer, chart 0.30.2)
  installed: spire
- PASS: install.sh install spire-crds (the zones' installer)
  installed: spire-crds
- PASS: the CRDs still keep their generation after the rollback
  clusterfederatedtrustdomains.spire.spiffe.io 1 1083;clusterspiffeids.spire.spiffe.io 1 1082;clusterstaticentries.spire.spiffe.io 1 1079;
- PASS: every SPIRE pod is ready on the zones' images again
  66s after the rollback started
- PASS: every node's agent has re-attested again: 1 agents, each with a new agent SVID serial
  66s after the rollback started
- PASS: the caller's SVID is renewed after the rollback (a serial other than 6573A8FFDC7EA6F4324C7ED16935028B)
  first sample with serial 27257793E51333BBA1CD51F221B61D04, 51s after the phase's first sample

## 6. After the rollback (chart 0.30.2)

- PASS: after the rollback: the trust bundle holds the same X.509 roots, no more and no fewer
  6B:DB:41:35:AD:D6:02:3D:FC:ED:D3:61:B9:1C:67:9C:C2:84:CC:07:0E:07:17:17:14:18:B2:F9:C0:84:52:8D 
- PASS: after the rollback: the trust bundle holds the same JWT keys
  key ids: NyeeE4QDBfXX6CfXPtLwNZrIgFmqAQaE
- PASS: after the rollback: the bundle ConfigMap spire-bundle holds the same roots
  6B:DB:41:35:AD:D6:02:3D:FC:ED:D3:61:B9:1C:67:9C:C2:84:CC:07:0E:07:17:17:14:18:B2:F9:C0:84:52:8D 
- PASS: after the rollback: the active X.509 authority is the same (no new CA)
  authority 4b12f83d0864fb5f25e8bc40ffdac6daf7e41785
- PASS: after the rollback: the server keeps its volume (keys and datastore)
  spire-data-spire-server-0 30cd1610-ad31-41d6-87c1-a7805917ef23
- PASS: after the rollback: the registration entries name the same SPIFFE IDs
  3 SPIFFE IDs
- PASS: the server's listener accepts TLS 1.2 again, as the zones' release does
  [{"version":"TLS 1.3","outcome":"accepted","error":null},{"version":"TLS 1.2","outcome":"accepted","error":"remote error: tls: bad certificate"},{"version":"TLS 1.1","outcome":"refused","error":"remote error: tls: protocol version not supported"},{"version":"TLS 1.0","outcome":"refused","error":"remote error: tls: protocol version not supported"}]
- PASS: after the rollback: the controller-manager reconciles: data-plain, created again (pod uid 09f160c3-1587-4e45-869a-74a4345427a3), has its entry, and the entry of its old pod (0d316b46-f945-4df4-9128-fc95deebf00f) is gone
  new pod's entry: spiffe://kind.facis-ztd.local/ns/ztd-data/sa/data-plain; old pod's entry: gone
- PASS: rollback: no gap: every sample's lane call answered 200 and the caller's proxy held an SVID valid at that moment that chains to the roots recorded before the upgrade
  23 samples from 11:56:28 to 11:58:03 UTC; 0 with a gap
- PASS: rollback: no stretch without a sample: the widest interval between two samples is at most 78s
  widest 5s
  Serials of the caller's SVID during the rollback, in order: 6573A8FFDC7EA6F4324C7ED16935028B 27257793E51333BBA1CD51F221B61D04 
  Not ready: the server in 3 samples, an agent in 8 samples (about 3s and one call each).

```
spire-agent-v7vxj spire-agent ghcr.io/spiffe/spire-agent:1.15.3
spire-server-0 spire-controller-manager ghcr.io/spiffe/spire-controller-manager:0.7.0
spire-server-0 spire-server ghcr.io/spiffe/spire-server:1.15.3
spire-spiffe-csi-driver-qh9hc node-driver-registrar registry.k8s.io/sig-storage/csi-node-driver-registrar:v2.15.0
spire-spiffe-csi-driver-qh9hc spiffe-csi-driver ghcr.io/spiffe/spiffe-csi-driver:0.2.7
```


The server's log: the lines that name TLS, a handshake or an attestation error, of the server container running at the end of each phase (an empty block is no evidence that no handshake failed: the server may not log one at its log level):


```
upgrade: 24 line(s) read, matching:
rollback: 23 line(s) read, matching:
```


## Result

All checks passed.

Cluster: deleted at the end of the run.

The addresses of the cluster and the zone in this record are replaced by documentation addresses (RFC 5737,
`203.0.113.0/24`), the same address always by the same one; nothing else is changed.
