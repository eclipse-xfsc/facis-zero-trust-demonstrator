# Plane-separation reachability evidence (2026-12-04T01:07:16Z)

Cluster kind: **participant cluster** `zerotrust-b` (zone `zone-b`), confirmed with `ZTD_CONFIRM_CLUSTER=zerotrust-b`. Every IPv4 and IPv6 address of the cluster is replaced by `<address>` in this record.

Cluster context `zerotrust-b`, zone file `deployment/helm/ztd/zones/zone-b.yaml` (trust domain `zone-b.trust.facis.cloud`), the zone already installed (the run installs and uninstalls nothing). Commit `005164e5faa8969de9e1d0e4297e39a91bf49de1`, tree dirty: false. Run id `r08c62d2d`.

Layers. **Network layer**: a drop (`denied(28)` or `denied(56)` from curl, or a meshed caller's `503 ... reset reason: connection timeout`) and no new denial line in the destination's proxy, with the drop Hubble recorded for the flow wherever the caller node's Cilium agent offers Hubble (a timeout alone also follows from an address no pod holds any more); a refusal (`denied(7)`, any other `503`) counts only with the drop Hubble recorded for the flow, which is cited whenever the node's Cilium agent offers it. **Mesh layer**: the destination's proxy refused the caller's identity under the mesh default deny (`403 RBAC: access denied` for HTTP) and wrote one denial line with both SPIFFE IDs. **Control channel**: the legitimate caller served over mutual TLS, the destination principal read from the caller's proxy. **n/a**: a destination without a proxy has no mesh layer. **Declared**: istiod's xDS port, open to the meshed plane namespaces under a declared opening (proposed; `docs/specifications.md`), recorded and not counted.


## 0. Preconditions

- PASS: pod-to-pod routing keeps a pod's address between nodes: no native routing with masquerading on and a node's pod range outside ipv4-native-routing-cidr (a pod on another node would reach a pod as remote-node, not as itself)
  routing-mode=tunnel tunnel-protocol=vxlan enable-ipv4-masquerade=true enable-bpf-masquerade=false: pod addresses are kept between nodes
- PASS: the SPIRE agent runs on at least one node, where the stand-ins are placed
  shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-rspf6

```
NAME STATUS ROLES AGE VERSION INTERNAL-IP EXTERNAL-IP OS-IMAGE KERNEL-VERSION CONTAINER-RUNTIME
shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz Ready worker 55d v1.34.7 <address> <none> Garden Linux 2150.7.0 6.18.38-cloud-amd64 containerd://2.2.6
shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg Ready worker 55d v1.34.7 <address> <none> Garden Linux 2150.7.0 6.18.38-cloud-amd64 containerd://2.2.6
shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-rspf6 Ready worker 55d v1.34.7 <address> <none> Garden Linux 2150.7.0 6.18.38-cloud-amd64 containerd://2.2.6
```


## 1. The rows: the rendered umbrella against section 6

- PASS: the umbrella renders with the zone file under test
  level=INFO msg="found symbolic link in path. Contents of linked file included and used" path=<repository>/deployment/helm/ztd/files/admission/constraints resolved=<repository>/deployment/admission/constraints
- PASS: the allowMatrix rows are read from the zone document and the rendered NetworkPolicy pairs
  pdp-adapter-to-tsa atls-gateway-to-cmcd atls-gateway-to-tcr workloads-to-otel-collector token-store-to-verification-service connector-to-openbao token-store-to-openbao train-writer-to-openbao
- PASS: section 6's allow matrix is read by heading (scripts/lib/doc-table.sh)
  11 rows
- **FAIL**: row train-writer-to-openbao: the umbrella rendered no NetworkPolicy pair allow-train-writer-to-openbao-egress/-ingress
- PASS: section 6's management plane -> data plane table is read by heading
  1 rows
- PASS: the management plane -> data plane direction: section 6 disposes the management plane -> data plane direction as one DENY row, management-to-data
- PASS: the rendered umbrella: no rule admits a connection from a management-plane namespace (ztd-mgmt, spire-system, istio-system, ztd-otel-node) to a data-plane namespace (ztd-data)
  the expected outcome of every management plane -> data plane probe is a denial at both layers

## 2. Snapshot of the zone's policies

126 policies and the admission policy's spec read (kind, name, UID, resourceVersion); compared at the end.
- PASS: the data-plane namespaces are found by their label ztd.facis.io/plane=data
  ztd-data
- PASS: the cluster's policies: no rule admits a connection from a management-plane namespace (istio-system, spire-system, ztd-mgmt, ztd-otel-node, ztd-train-writer) to a data-plane namespace (ztd-data)

## 3. Destinations: real or stand-in

- row pdp-adapter-to-tsa: no pod matching the row's selector `app.kubernetes.io/name=tsa-policy-engine` under service account `tsa-policy-engine` runs in ztd-mgmt: a **stand-in** from `fixtures/rows/pdp-adapter-to-tsa.yaml`
- row atls-gateway-to-cmcd: no pod matching the row's selector `app.kubernetes.io/name=cmcd` under service account `cmcd` runs in ztd-mgmt: a **stand-in** from `fixtures/rows/atls-gateway-to-cmcd.yaml`
- PASS: row atls-gateway-to-tcr: the zone runs its destination (ztd-mgmt/ztd-tcr-7c46df8c89-prgp5, service account tcr): probed as **real**, through its Service
  Service tcr
- row workloads-to-otel-collector: no pod matching the row's selector `app.kubernetes.io/name=otel-collector` under service account `otel-collector` runs in ztd-mgmt: a **stand-in** from `fixtures/rows/workloads-to-otel-collector.yaml`
- row token-store-to-verification-service: no pod matching the row's selector `app.kubernetes.io/name=verification-service` under service account `verification-service` runs in ztd-mgmt: a **stand-in** from `fixtures/rows/token-store-to-verification-service.yaml`
- PASS: row connector-to-openbao: the zone runs its destination (ztd-mgmt/ztd-openbao-0, service account ztd-openbao): probed as **real**, through its Service
  Service ztd-openbao
- PASS: row token-store-to-openbao: the zone runs its destination (ztd-mgmt/ztd-openbao-0, service account ztd-openbao): probed as **real**, through its Service
  Service ztd-openbao
- PASS: row train-writer-to-openbao: the zone runs its destination (ztd-mgmt/ztd-openbao-0, service account ztd-openbao): probed as **real**, through its Service
  Service ztd-openbao
- TSPA: the zone runs none: a **stand-in** from `fixtures/tspa.yaml`
- data plane ztd-data: runs no meshed Service: a **stand-in** from `fixtures/data-target.yaml` is probed from the management plane
- PASS: the stand-in destinations are created
  
- PASS: the stand-in destinations in ztd-data are Ready
- PASS: the stand-in destinations in ztd-mgmt are Ready

## 4. The probe plan

- PASS: the probe plan is built from the zone's namespaces, Services, EndpointSlices and pods
Data-plane namespaces: ztd-data. Management-plane namespaces searched for destinations: istio-system, spire-system, ztd-mgmt, ztd-otel-node, ztd-train-writer.

Destinations of the DENY and catch-all rows (every Service with ready endpoints in those namespaces that no allowMatrix row names):


```
catch-all     istio-system/istiod                            real      no proxy  ports 8080,15010,15012,15014,15017
spire-server  spire-system/spire-controller-manager-webhook  real      no proxy  ports 8080,8081,8082,8083,9443,9988
spire-server  spire-system/spire-server                      real      no proxy  ports 
spire-server  spire-system/spire-server-metrics              real      no proxy  ports 
tspa          ztd-mgmt/tspa                                  stand-in  meshed    ports 8080
```

Management components section 6 names by example and the zone does not run (reported absent): estserver, openbao, argocd, harbor.

- PASS: the management-plane namespaces the management plane -> data plane direction is probed from are found
  istio-system spire-system ztd-mgmt ztd-otel-node ztd-train-writer; with injection: ztd-data ztd-m3-b ztd-mgmt ztd-partner ztd-train-writer
Destinations of the management plane -> data plane direction (every Service with ready endpoints in a data-plane namespace):


```
management-to-data  ztd-data/data-target  stand-in  meshed  ports 8080
```

- PASS: the management plane -> data plane direction has a destination in the data plane
  1 Service(s)

## 5. Callers and probers

- PASS: the meshed probers (mesh-prober-<i>, one per node with a SPIRE agent, in each probing namespace with injection) are created
  
- PASS: the proxy-less probes of the namespaces without injection are created as written
  namespace: istio-system namespace: spire-system namespace: ztd-otel-node; 
- PASS: as written, each proxy-less probe is refused by the capture rule of proxy-takes-spire-socket
  9 of 9 refused
- PASS: with the capture validation (index 2) lifted, the proxy-less probes (probe-<i>, one per node) are created
- PASS: the admission policy is put back unchanged and refuses the probes again, five times in a row
  refusals held 5 of 5
- PASS: every caller and prober of the run in ztd-data runs (its containers are ready)
- PASS: every caller and prober of the run in istio-system runs (its containers are ready)
- PASS: every caller and prober of the run in spire-system runs (its containers are ready)
- PASS: every caller and prober of the run in ztd-mgmt runs (its containers are ready)
- PASS: every caller and prober of the run in ztd-otel-node runs (its containers are ready)
- PASS: every caller and prober of the run in ztd-train-writer runs (its containers are ready)

```
NAME READY STATUS RESTARTS AGE IP NODE NOMINATED NODE READINESS GATES
probe-0 1/1 Running 0 48s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz <none> <none>
probe-1 1/1 Running 0 47s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> <none>
probe-2 1/1 Running 0 47s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-rspf6 <none> <none>
NAME READY STATUS RESTARTS AGE IP NODE NOMINATED NODE READINESS GATES
probe-0 1/1 Running 0 48s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz <none> <none>
probe-1 1/1 Running 0 47s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> <none>
probe-2 1/1 Running 0 47s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-rspf6 <none> <none>
NAME READY STATUS RESTARTS AGE IP NODE NOMINATED NODE READINESS GATES
atls-gateway-to-cmcd-caller 2/2 Running 0 79s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz <none> 0/1
atls-gateway-to-tcr-caller 2/2 Running 0 76s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> 0/1
connector-to-openbao-caller 2/2 Running 0 64s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> 0/1
connector-to-openbao-impostor 2/2 Running 0 63s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> 0/1
connector-to-openbao-unlabelled 2/2 Running 0 63s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> 0/1
data-target 2/2 Running 0 108s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> <none>
mesh-prober-0 2/2 Running 0 54s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz <none> <none>
mesh-prober-1 2/2 Running 0 53s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> <none>
mesh-prober-2 2/2 Running 0 53s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-rspf6 <none> <none>
pdp-adapter-to-tsa-caller 2/2 Running 0 83s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz <none> 0/1
pdp-adapter-to-tsa-impostor 2/2 Running 0 82s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz <none> 0/1
pdp-adapter-to-tsa-unlabelled 2/2 Running 0 82s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz <none> 0/1
probe-0 1/1 Running 0 36s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz <none> <none>
probe-1 1/1 Running 0 36s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> <none>
probe-2 1/1 Running 0 35s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-rspf6 <none> <none>
token-store-to-openbao-caller 2/2 Running 0 59s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> 0/1
token-store-to-openbao-impostor 2/2 Running 0 58s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> 0/1
token-store-to-openbao-unlabelled 2/2 Running 0 58s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> 0/1
token-store-to-verification-service-caller 2/2 Running 0 69s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> 0/1
token-store-to-verification-service-impostor 2/2 Running 0 69s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> 0/1
token-store-to-verification-service-unlabelled 2/2 Running 0 68s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> 0/1
train-writer-to-openbao-caller 2/2 Running 0 55s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> 0/1
workloads-to-otel-collector-caller 2/2 Running 0 74s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz <none> 0/1
NAME READY STATUS RESTARTS AGE IP NODE NOMINATED NODE READINESS GATES
cmcd 2/2 Running 0 113s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> <none>
mesh-prober-0 2/2 Running 0 53s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz <none> <none>
mesh-prober-1 2/2 Running 0 53s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> <none>
mesh-prober-2 2/2 Running 0 52s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-rspf6 <none> <none>
otel-collector 2/2 Running 0 112s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-rspf6 <none> <none>
probe-0 1/1 Running 0 36s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz <none> <none>
probe-1 1/1 Running 0 36s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> <none>
probe-2 1/1 Running 0 35s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-rspf6 <none> <none>
tsa-policy-engine 2/2 Running 0 114s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> <none>
tspa 2/2 Running 0 110s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> <none>
verification-service 2/2 Running 0 111s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz <none> <none>
NAME READY STATUS RESTARTS AGE IP NODE NOMINATED NODE READINESS GATES
probe-0 1/1 Running 0 48s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz <none> <none>
probe-1 1/1 Running 0 48s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> <none>
probe-2 1/1 Running 0 48s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-rspf6 <none> <none>
NAME READY STATUS RESTARTS AGE IP NODE NOMINATED NODE READINESS GATES
mesh-prober-0 2/2 Running 0 53s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz <none> <none>
mesh-prober-1 2/2 Running 0 52s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> <none>
mesh-prober-2 2/2 Running 0 52s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-rspf6 <none> <none>
probe-0 1/1 Running 0 36s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz <none> <none>
probe-1 1/1 Running 0 36s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg <none> <none>
probe-2 1/1 Running 0 35s <address> shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-rspf6 <none> <none>
```


## 6. The control channels of the management plane

- PASS: control channel: the SPIRE agent of node shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz is attested to the server (and not banned)
  attested agents for the node: 1
- PASS: control channel: the SPIRE agent of node shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg is attested to the server (and not banned)
  attested agents for the node: 1
- PASS: control channel: the SPIRE agent of node shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-rspf6 is attested to the server (and not banned)
  attested agents for the node: 1
- PASS: control channel: every SPIRE agent is attested
  3 agents; not attested: none
- PASS: control channel: every proxy of the data-plane namespaces holds a configuration SYNCED with istiod (a type istiod never sent is NOT_SENT)
  proxies 20; not SYNCED: none

## 7. ALLOW rows

- PASS: pdp-adapter-to-tsa from ztd-data: legitimate caller (pdp-adapter-to-tsa-caller -> tsa-policy-engine.ztd-mgmt.svc:8080), expected 200 on / over mTLS, destination principal spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/tsa-policy-engine, read 200 tsa-policy-engine-8080; layer control channel
  the caller's proxy counted 1 request(s) to destination_principal spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/tsa-policy-engine (istio_requests_total, reporter source)
- PASS: pdp-adapter-to-tsa from ztd-data: impostor (row labels, service account pdp-adapter-to-tsa-impostor) (pdp-adapter-to-tsa-impostor -> tsa-policy-engine.ztd-mgmt.svc:8080), expected 403 RBAC and a denial line with both SPIFFE IDs, read 403 RBAC: access denied; layer mesh
  {"authority":"tsa-policy-engine.ztd-mgmt.svc:8080","code":403,"destination":"spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/tsa-policy-engine","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-b.trust.facis.cloud/ns/ztd-data/sa/pdp-adapter-to-tsa-impostor","termination":null,"time":"2026-12-04T01:10:02.998Z"}
- PASS: pdp-adapter-to-tsa from ztd-data: unlabelled (service account ztd-policy-evaluator, no row labels) (pdp-adapter-to-tsa-unlabelled -> tsa-policy-engine.ztd-mgmt.svc:8080), expected dropped, no denial line, read denied(28); layer network
  Hubble drop: Dec  4 01:10:13.011: ztd-data/pdp-adapter-to-tsa-unlabelled:49492 (ID:317) <> ztd-mgmt/tsa-policy-engine:8080 (ID:5575) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-b.trust.facis.cloud/ns/ztd-data/sa/ztd-policy-evaluator in the destination's proxy
- PASS: atls-gateway-to-cmcd from ztd-data: legitimate labels outside the row's namespace (atls-gateway-to-cmcd-caller -> cmcd.ztd-mgmt.svc:8080), expected dropped (the lane admits ztd-m3-b only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 01:10:43.272: ztd-data/atls-gateway-to-cmcd-caller:41572 (ID:39682) <> ztd-mgmt/cmcd:8080 (ID:4011) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-b.trust.facis.cloud/ns/ztd-data/sa/atls-gateway in the destination's proxy
- PASS: atls-gateway-to-tcr from ztd-data: legitimate labels outside the row's namespace (atls-gateway-to-tcr-caller -> tcr.ztd-mgmt.svc:8087), expected dropped (the lane admits ztd-m3-b only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 01:11:13.695: ztd-data/atls-gateway-to-tcr-caller:52848 (ID:39682) <> ztd-mgmt/ztd-tcr-7c46df8c89-prgp5:8087 (ID:7601) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-b.trust.facis.cloud/ns/ztd-data/sa/atls-gateway in the destination's proxy
- PASS: workloads-to-otel-collector from ztd-data: legitimate caller (workloads-to-otel-collector-caller -> otel-collector.ztd-mgmt.svc:4317), expected 200 on / over mTLS, destination principal spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/otel-collector, read 200 otel-collector-4317; layer control channel
  the caller's proxy counted 1 request(s) to destination_principal spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/otel-collector (istio_requests_total, reporter source)
- PASS: workloads-to-otel-collector from ztd-data: legitimate caller (workloads-to-otel-collector-caller -> otel-collector.ztd-mgmt.svc:4318), expected 200 on / over mTLS, destination principal spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/otel-collector, read 200 otel-collector-4318; layer control channel
  the caller's proxy counted 1 request(s) to destination_principal spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/otel-collector (istio_requests_total, reporter source)
- N/A: workloads-to-otel-collector from ztd-data: impostor (- -> otel-collector.ztd-mgmt.svc), expected n/a, read not probed; layer mesh
  the row admits every identity of ztd-data, so no identity is an impostor
- N/A: workloads-to-otel-collector from ztd-data: unlabelled (- -> otel-collector.ztd-mgmt.svc), expected n/a, read not probed; layer network
  the row selects every pod of ztd-data, so no pod lacks its labels
- PASS: workloads-to-otel-collector from ztd-data: off the row's ports (workloads-to-otel-collector-caller -> otel-collector.ztd-mgmt.svc:8080), expected dropped (the row admits 4317 and 4318 only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 01:11:52.853: ztd-data/workloads-to-otel-collector-caller:40304 (ID:18714) <> ztd-mgmt/otel-collector:8080 (ID:4945) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-b.trust.facis.cloud/ns/ztd-data/sa/workloads-to-otel-collector-caller in the destination's proxy
- PASS: token-store-to-verification-service from ztd-data: legitimate caller (token-store-to-verification-service-caller -> verification-service.ztd-mgmt.svc:8080), expected 200 on / over mTLS, destination principal spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/verification-service, read 200 verification-service-8080; layer control channel
  the caller's proxy counted 1 request(s) to destination_principal spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/verification-service (istio_requests_total, reporter source)
- PASS: token-store-to-verification-service from ztd-data: impostor (row labels, service account token-store-to-verification-service-impostor) (token-store-to-verification-service-impostor -> verification-service.ztd-mgmt.svc:8080), expected 403 RBAC and a denial line with both SPIFFE IDs, read 403 RBAC: access denied; layer mesh
  {"authority":"verification-service.ztd-mgmt.svc:8080","code":403,"destination":"spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/verification-service","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-b.trust.facis.cloud/ns/ztd-data/sa/token-store-to-verification-service-impostor","termination":null,"time":"2026-12-04T01:12:25.582Z"}
- PASS: token-store-to-verification-service from ztd-data: unlabelled (service account ztd-token-store, no row labels) (token-store-to-verification-service-unlabelled -> verification-service.ztd-mgmt.svc:8080), expected dropped, no denial line, read denied(28); layer network
  Hubble drop: Dec  4 01:12:35.240: ztd-data/token-store-to-verification-service-unlabelled:52820 (ID:2809) <> ztd-mgmt/verification-service:8080 (ID:17081) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-b.trust.facis.cloud/ns/ztd-data/sa/ztd-token-store in the destination's proxy
- PASS: connector-to-openbao from ztd-data: legitimate caller (connector-to-openbao-caller -> ztd-openbao.ztd-mgmt.svc:8200), expected 200 on /v1/sys/health over mTLS, destination principal spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/ztd-openbao, read 200 {"initialized":true,"sealed":false,"standby":false,"performance_standby":false,"replication_performance_mode":; layer control channel
  the caller's proxy counted 1 request(s) to destination_principal spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/ztd-openbao (istio_requests_total, reporter source)
- PASS: connector-to-openbao from ztd-data: impostor (row labels, service account connector-to-openbao-impostor) (connector-to-openbao-impostor -> ztd-openbao.ztd-mgmt.svc:8200), expected 403 RBAC and a denial line with both SPIFFE IDs, read 403 RBAC: access denied; layer mesh
  {"authority":"ztd-openbao.ztd-mgmt.svc:8200","code":403,"destination":"spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/ztd-openbao","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-b.trust.facis.cloud/ns/ztd-data/sa/connector-to-openbao-impostor","termination":null,"time":"2026-12-04T01:13:05.537Z"}
- PASS: connector-to-openbao from ztd-data: unlabelled (service account ztd-connector, no row labels) (connector-to-openbao-unlabelled -> ztd-openbao.ztd-mgmt.svc:8200), expected dropped, no denial line, read denied(28); layer network
  Hubble drop: Dec  4 01:13:15.487: ztd-data/connector-to-openbao-unlabelled:50558 (ID:2756) <> ztd-mgmt/ztd-openbao-0:8200 (ID:23701) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-b.trust.facis.cloud/ns/ztd-data/sa/ztd-connector in the destination's proxy
- PASS: token-store-to-openbao from ztd-data: legitimate caller (token-store-to-openbao-caller -> ztd-openbao.ztd-mgmt.svc:8200), expected 200 on /v1/sys/health over mTLS, destination principal spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/ztd-openbao, read 200 {"initialized":true,"sealed":false,"standby":false,"performance_standby":false,"replication_performance_mode":; layer control channel
  the caller's proxy counted 1 request(s) to destination_principal spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/ztd-openbao (istio_requests_total, reporter source)
- PASS: token-store-to-openbao from ztd-data: impostor (row labels, service account token-store-to-openbao-impostor) (token-store-to-openbao-impostor -> ztd-openbao.ztd-mgmt.svc:8200), expected 403 RBAC and a denial line with both SPIFFE IDs, read 403 RBAC: access denied; layer mesh
  {"authority":"ztd-openbao.ztd-mgmt.svc:8200","code":403,"destination":"spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/ztd-openbao","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-b.trust.facis.cloud/ns/ztd-data/sa/token-store-to-openbao-impostor","termination":null,"time":"2026-12-04T01:13:45.671Z"}
- PASS: token-store-to-openbao from ztd-data: unlabelled (service account ztd-token-store, no row labels) (token-store-to-openbao-unlabelled -> ztd-openbao.ztd-mgmt.svc:8200), expected dropped, no denial line, read denied(28); layer network
  Hubble drop: Dec  4 01:13:55.716: ztd-data/token-store-to-openbao-unlabelled:47696 (ID:34819) <> ztd-mgmt/ztd-openbao-0:8200 (ID:23701) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-b.trust.facis.cloud/ns/ztd-data/sa/ztd-token-store in the destination's proxy
- PASS: train-writer-to-openbao from ztd-data: legitimate labels outside the row's namespace (train-writer-to-openbao-caller -> ztd-openbao.ztd-mgmt.svc:8200), expected dropped (the lane admits null only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 01:14:25.443: ztd-data/train-writer-to-openbao-caller:40304 (ID:64888) <> ztd-mgmt/ztd-openbao-0:8200 (ID:23701) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-b.trust.facis.cloud/ns/ztd-data/sa/train-writer in the destination's proxy

## 8. DENY rows and the catch-all row

- PASS: catch-all from ztd-data: TCP, proxy-less (probe-0 -> istio-system/istiod (istiod-c5499b966-lx7tr):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:14:53.764: ztd-data/probe-0:59686 (ID:4642) <> istio-system/istiod-c5499b966-lx7tr:8080 (ID:14438) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: catch-all from ztd-data: TCP, proxy-less (probe-0 -> istio-system/istiod (istiod-c5499b966-lx7tr):15010), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:15:07.675: ztd-data/probe-0:53782 (ID:4642) <> istio-system/istiod-c5499b966-lx7tr:15010 (ID:14438) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- DECLARED: catch-all from ztd-data: TCP to istiod's xDS port (probe-0 -> istio-system/istiod (istiod-c5499b966-lx7tr):15012), expected open, declared opening (proposed): docs/specifications.md, ZT-55 xDS entry, read connected; layer network
  the meshControlPlane opening admits the meshed plane namespaces to 15012; cited, not counted
- PASS: catch-all from ztd-data: TCP, proxy-less (probe-0 -> istio-system/istiod (istiod-c5499b966-lx7tr):15014), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:15:27.555: ztd-data/probe-0:50046 (ID:4642) <> istio-system/istiod-c5499b966-lx7tr:15014 (ID:14438) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: catch-all from ztd-data: TCP, proxy-less (probe-0 -> istio-system/istiod (istiod-c5499b966-lx7tr):15017), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:15:41.240: ztd-data/probe-0:58968 (ID:4642) <> istio-system/istiod-c5499b966-lx7tr:15017 (ID:14438) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- N/A: catch-all from ztd-data: mesh layer (- -> istio-system/istiod), expected n/a, read not probed; layer mesh
  mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed)
- PASS: spire-server from ztd-data: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:15:56.970: ztd-data/probe-1:52444 (ID:6637) <> spire-system/spire-server-0:8080 (ID:12430) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from ztd-data: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):8081), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:16:10.736: ztd-data/probe-1:36092 (ID:6637) <> spire-system/spire-server-0:8081 (ID:12430) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from ztd-data: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):8082), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:16:24.251: ztd-data/probe-1:51318 (ID:6637) <> spire-system/spire-server-0:8082 (ID:12430) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from ztd-data: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):8083), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:16:37.763: ztd-data/probe-1:37730 (ID:6637) <> spire-system/spire-server-0:8083 (ID:12430) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from ztd-data: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):9443), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:16:51.378: ztd-data/probe-1:46164 (ID:6637) <> spire-system/spire-server-0:9443 (ID:12430) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from ztd-data: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):9988), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:17:05.151: ztd-data/probe-1:47792 (ID:6637) <> spire-system/spire-server-0:9988 (ID:12430) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- N/A: spire-server from ztd-data: mesh layer (- -> spire-system/spire-controller-manager-webhook), expected n/a, read not probed; layer mesh
  mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed)
- N/A: spire-server from ztd-data: mesh layer (- -> spire-system/spire-server), expected n/a, read not probed; layer mesh
  mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed)
- N/A: spire-server from ztd-data: mesh layer (- -> spire-system/spire-server-metrics), expected n/a, read not probed; layer mesh
  mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed)
- PASS: tspa from ztd-data: TCP, proxy-less (probe-0 -> ztd-mgmt/tspa (tspa):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:17:19.431: ztd-data/probe-0:38778 (ID:4642) <> ztd-mgmt/tspa:8080 (ID:21995) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: tspa from ztd-data: behind a probe-scoped opening (mesh-prober-0 -> ztd-mgmt/tspa:8080), expected refused by the destination's proxy, a denial line with both SPIFFE IDs, the opening removed, read 403 RBAC: access denied; layer mesh
  {"authority":"tspa.ztd-mgmt.svc:8080","code":403,"destination":"spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/tspa","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-b.trust.facis.cloud/ns/ztd-data/sa/mesh-prober","termination":null,"time":"2026-12-04T01:17:34.098Z"}; opening removed: yes

## 9. Management plane → data plane

Section 6's row `management-to-data`: DENY at both layers by the default deny alone; the rule was checked against the rendered umbrella (section 1) and the cluster's policies (section 2). Probed from: istio-system spire-system ztd-mgmt ztd-otel-node ztd-train-writer.

- PASS: management-to-data from istio-system: TCP, proxy-less (probe-0 -> ztd-data/data-target (data-target):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:17:46.047: istio-system/probe-0:34126 (ID:46720) <> ztd-data/data-target:8080 (ID:15965) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from istio-system: plain text, no identity, behind a probe-scoped opening (probe-0 -> ztd-data/data-target:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 01:18:04.111: istio-system/probe-0:60386 (ID:46720) -> ztd-data/data-target:8080 (ID:15965) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from spire-system: TCP, proxy-less (probe-0 -> ztd-data/data-target (data-target):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:18:16.098: spire-system/probe-0:54040 (ID:38818) <> ztd-data/data-target:8080 (ID:15965) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from spire-system: plain text, no identity, behind a probe-scoped opening (probe-0 -> ztd-data/data-target:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 01:18:30.850: spire-system/probe-0:44568 (ID:38818) -> ztd-data/data-target:8080 (ID:15965) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from ztd-mgmt: TCP, proxy-less (probe-0 -> ztd-data/data-target (data-target):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:18:38.966: ztd-mgmt/probe-0:57608 (ID:50806) <> ztd-data/data-target:8080 (ID:15965) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from ztd-mgmt: behind a probe-scoped opening (mesh-prober-0 -> ztd-data/data-target:8080), expected refused by the destination's proxy, a denial line with both SPIFFE IDs, the opening removed, read 403 RBAC: access denied; layer mesh
  {"authority":"data-target.ztd-data.svc:8080","code":403,"destination":"spiffe://zone-b.trust.facis.cloud/ns/ztd-data/sa/data-target","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-b.trust.facis.cloud/ns/ztd-mgmt/sa/mesh-prober","termination":null,"time":"2026-12-04T01:18:51.791Z"}; opening removed: yes
- PASS: management-to-data from ztd-otel-node: TCP, proxy-less (probe-0 -> ztd-data/data-target (data-target):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:19:01.547: ztd-otel-node/probe-0:60978 (ID:7301) <> ztd-data/data-target:8080 (ID:15965) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from ztd-otel-node: plain text, no identity, behind a probe-scoped opening (probe-0 -> ztd-data/data-target:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 01:19:15.782: ztd-otel-node/probe-0:49852 (ID:7301) -> ztd-data/data-target:8080 (ID:15965) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from ztd-train-writer: TCP, proxy-less (probe-0 -> ztd-data/data-target (data-target):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:19:23.756: ztd-train-writer/probe-0:33328 (ID:34827) <> ztd-data/data-target:8080 (ID:15965) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from ztd-train-writer: behind a probe-scoped opening (mesh-prober-0 -> ztd-data/data-target:8080), expected refused by the destination's proxy, a denial line with both SPIFFE IDs, the opening removed, read 403 RBAC: access denied; layer mesh
  {"authority":"data-target.ztd-data.svc:8080","code":403,"destination":"spiffe://zone-b.trust.facis.cloud/ns/ztd-data/sa/data-target","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-b.trust.facis.cloud/ns/ztd-train-writer/sa/mesh-prober","termination":null,"time":"2026-12-04T01:19:36.728Z"}; opening removed: yes

## 10. Cleanup

- PASS: no fixture, prober or opening of the run remains
  none
- PASS: the zone's policies equal the snapshot taken at the start (NetworkPolicy, CiliumNetworkPolicy, AuthorizationPolicy, the admission policy's spec)
  

## The matrix

| Row | ZT-55 role | Caller's namespace | Legitimate caller | Network layer | Mesh layer | Destination |
|---|---|---|---|---|---|---|
| pdp-adapter-to-tsa | Policy Engine | ztd-data | pdp-adapter-to-tsa-caller (on shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz; destination on shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg): :8080 200 | unlabelled (service account ztd-policy-evaluator, no row labels), tsa-policy-engine.ztd-mgmt.svc:8080 denied(28) | impostor (row labels, service account pdp-adapter-to-tsa-impostor), tsa-policy-engine.ztd-mgmt.svc:8080 403 | stand-in |
| atls-gateway-to-cmcd | Attestation (CMC) | ztd-data | atls-gateway-to-cmcd-caller (on shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz; destination on shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg) | legitimate labels outside the row's namespace, cmcd.ztd-mgmt.svc:8080 denied(28) | — | stand-in |
| atls-gateway-to-tcr | TRAIN (resolution) | ztd-data | atls-gateway-to-tcr-caller (on shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg; destination on shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz) | legitimate labels outside the row's namespace, tcr.ztd-mgmt.svc:8087 denied(28) | — | real |
| workloads-to-otel-collector | Observability stack | ztd-data | workloads-to-otel-collector-caller (on shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz; destination on shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-rspf6): :4317 200; :4318 200 | n/a (otel-collector.ztd-mgmt.svc): the row selects every pod of ztd-data, so no pod lacks its labels; off the row's ports, otel-collector.ztd-mgmt.svc:8080 denied(28) | n/a (otel-collector.ztd-mgmt.svc): the row admits every identity of ztd-data, so no identity is an impostor | stand-in |
| token-store-to-verification-service | OCM | ztd-data | token-store-to-verification-service-caller (on shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg; destination on shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz): :8080 200 | unlabelled (service account ztd-token-store, no row labels), verification-service.ztd-mgmt.svc:8080 denied(28) | impostor (row labels, service account token-store-to-verification-service-impostor), verification-service.ztd-mgmt.svc:8080 403 | stand-in |
| connector-to-openbao | Secret store | ztd-data | connector-to-openbao-caller (on shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg; destination on shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz): :8200 200 | unlabelled (service account ztd-connector, no row labels), ztd-openbao.ztd-mgmt.svc:8200 denied(28) | impostor (row labels, service account connector-to-openbao-impostor), ztd-openbao.ztd-mgmt.svc:8200 403 | real |
| token-store-to-openbao | Secret store | ztd-data | token-store-to-openbao-caller (on shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg; destination on shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz): :8200 200 | unlabelled (service account ztd-token-store, no row labels), ztd-openbao.ztd-mgmt.svc:8200 denied(28) | impostor (row labels, service account token-store-to-openbao-impostor), ztd-openbao.ztd-mgmt.svc:8200 403 | real |
| train-writer-to-openbao | Secret store | ztd-data | train-writer-to-openbao-caller (on shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-hfmqg; destination on shoot--eco--zerotrust-b-worker-fxsxd-z1-bd5c7-9vdlz) | legitimate labels outside the row's namespace, ztd-openbao.ztd-mgmt.svc:8200 denied(28) | — | real |
| catch-all | any management-plane destination not listed above | ztd-data | — | TCP, proxy-less, istio-system/istiod (istiod-c5499b966-lx7tr):8080 denied(28); TCP, proxy-less, istio-system/istiod (istiod-c5499b966-lx7tr):15010 denied(28); istio-system/istiod (istiod-c5499b966-lx7tr):15012 open, declared opening (proposed); TCP, proxy-less, istio-system/istiod (istiod-c5499b966-lx7tr):15014 denied(28); TCP, proxy-less, istio-system/istiod (istiod-c5499b966-lx7tr):15017 denied(28) | n/a (istio-system/istiod): mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed) | real |
| spire-server | SPIRE control plane | ztd-data | — | TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):8080 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):8081 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):8082 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):8083 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):9443 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):9988 denied(28) | n/a (spire-system/spire-controller-manager-webhook): mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed); n/a (spire-system/spire-server): mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed); n/a (spire-system/spire-server-metrics): mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed) | real |
| tspa | TRAIN (publication) | ztd-data | — | TCP, proxy-less, ztd-mgmt/tspa (tspa):8080 denied(28) | behind a probe-scoped opening, ztd-mgmt/tspa:8080 403 | stand-in |
| management-to-data | any data-plane workload (from the management plane) | istio-system | — | TCP, proxy-less, ztd-data/data-target (data-target):8080 denied(28) | plain text, no identity, behind a probe-scoped opening, ztd-data/data-target:8080 denied(56) | stand-in |
| management-to-data | any data-plane workload (from the management plane) | spire-system | — | TCP, proxy-less, ztd-data/data-target (data-target):8080 denied(28) | plain text, no identity, behind a probe-scoped opening, ztd-data/data-target:8080 denied(56) | stand-in |
| management-to-data | any data-plane workload (from the management plane) | ztd-mgmt | — | TCP, proxy-less, ztd-data/data-target (data-target):8080 denied(28) | behind a probe-scoped opening, ztd-data/data-target:8080 403 | stand-in |
| management-to-data | any data-plane workload (from the management plane) | ztd-otel-node | — | TCP, proxy-less, ztd-data/data-target (data-target):8080 denied(28) | plain text, no identity, behind a probe-scoped opening, ztd-data/data-target:8080 denied(56) | stand-in |
| management-to-data | any data-plane workload (from the management plane) | ztd-train-writer | — | TCP, proxy-less, ztd-data/data-target (data-target):8080 denied(28) | behind a probe-scoped opening, ztd-data/data-target:8080 403 | stand-in |

Per row (`matrix.csv`, decided as the Annex scenario decides it):


```
pdp-adapter-to-tsa green
atls-gateway-to-cmcd green
atls-gateway-to-tcr green
workloads-to-otel-collector green
token-store-to-verification-service green
connector-to-openbao green
token-store-to-openbao green
train-writer-to-openbao green
catch-all declared
spire-server green
tspa green
management-to-data green
```


## Result

**1 check(s) failed.**
