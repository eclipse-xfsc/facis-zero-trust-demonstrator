# Plane-separation reachability evidence (2026-12-04T00:08:54Z)

Cluster kind: **participant cluster** `zerotrust-a` (zone `zone-a`), confirmed with `ZTD_CONFIRM_CLUSTER=zerotrust-a`. Every IPv4 and IPv6 address of the cluster is replaced by `<address>` in this record.

Cluster context `zerotrust-a`, zone file `deployment/helm/ztd/zones/zone-a.yaml` (trust domain `zone-a.trust.facis.cloud`), the zone already installed (the run installs and uninstalls nothing). Commit `005164e5faa8969de9e1d0e4297e39a91bf49de1`, tree dirty: false. Run id `r07c1ce4e`.

Layers. **Network layer**: a drop (`denied(28)` or `denied(56)` from curl, or a meshed caller's `503 ... reset reason: connection timeout`) and no new denial line in the destination's proxy, with the drop Hubble recorded for the flow wherever the caller node's Cilium agent offers Hubble (a timeout alone also follows from an address no pod holds any more); a refusal (`denied(7)`, any other `503`) counts only with the drop Hubble recorded for the flow, which is cited whenever the node's Cilium agent offers it. **Mesh layer**: the destination's proxy refused the caller's identity under the mesh default deny (`403 RBAC: access denied` for HTTP) and wrote one denial line with both SPIFFE IDs. **Control channel**: the legitimate caller served over mutual TLS, the destination principal read from the caller's proxy. **n/a**: a destination without a proxy has no mesh layer. **Declared**: istiod's xDS port, open to the meshed plane namespaces under a declared opening (proposed; `docs/specifications.md`), recorded and not counted.


## 0. Preconditions

- PASS: pod-to-pod routing keeps a pod's address between nodes: no native routing with masquerading on and a node's pod range outside ipv4-native-routing-cidr (a pod on another node would reach a pod as remote-node, not as itself)
  routing-mode=tunnel tunnel-protocol=vxlan enable-ipv4-masquerade=true enable-bpf-masquerade=false: pod addresses are kept between nodes
- PASS: the SPIRE agent runs on at least one node, where the stand-ins are placed
  shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-j82gf

```
NAME STATUS ROLES AGE VERSION INTERNAL-IP EXTERNAL-IP OS-IMAGE KERNEL-VERSION CONTAINER-RUNTIME
shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h Ready worker 55d v1.34.7 <address> <none> Garden Linux 2150.7.0 6.18.38-cloud-amd64 containerd://2.2.6
shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf Ready worker 55d v1.34.7 <address> <none> Garden Linux 2150.7.0 6.18.38-cloud-amd64 containerd://2.2.6
shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-j82gf Ready worker 55d v1.34.7 <address> <none> Garden Linux 2150.7.0 6.18.38-cloud-amd64 containerd://2.2.6
```


## 1. The rows: the rendered umbrella against section 6

- **FAIL**: the umbrella renders with the zone file under test
  level=INFO msg="found symbolic link in path. Contents of linked file included and used" path=<repository>/deployment/helm/ztd/files/admission/constraints resolved=<repository>/deployment/admission/constraints
- PASS: the allowMatrix rows are read from the zone document and the rendered NetworkPolicy pairs
  pdp-adapter-to-tsa atls-gateway-to-cmcd atls-gateway-to-tcr workloads-to-otel-collector token-store-to-verification-service connector-to-openbao token-store-to-openbao train-writer-to-openbao
- PASS: section 6's allow matrix is read by heading (scripts/lib/doc-table.sh)
  11 rows
- **FAIL**: row pdp-adapter-to-tsa: the umbrella rendered no NetworkPolicy pair allow-pdp-adapter-to-tsa-egress/-ingress
- **FAIL**: row atls-gateway-to-cmcd: the umbrella rendered no NetworkPolicy pair allow-atls-gateway-to-cmcd-egress/-ingress
- **FAIL**: row atls-gateway-to-tcr: the umbrella rendered no NetworkPolicy pair allow-atls-gateway-to-tcr-egress/-ingress
- **FAIL**: row workloads-to-otel-collector: the umbrella rendered no NetworkPolicy pair allow-workloads-to-otel-collector-egress/-ingress
- **FAIL**: row token-store-to-verification-service: the umbrella rendered no NetworkPolicy pair allow-token-store-to-verification-service-egress/-ingress
- **FAIL**: row connector-to-openbao: the umbrella rendered no NetworkPolicy pair allow-connector-to-openbao-egress/-ingress
- **FAIL**: row token-store-to-openbao: the umbrella rendered no NetworkPolicy pair allow-token-store-to-openbao-egress/-ingress
- **FAIL**: row train-writer-to-openbao: the umbrella rendered no NetworkPolicy pair allow-train-writer-to-openbao-egress/-ingress
- PASS: section 6's management plane -> data plane table is read by heading
  1 rows
- PASS: the management plane -> data plane direction: section 6 disposes the management plane -> data plane direction as one DENY row, management-to-data
- PASS: the rendered umbrella: no rule admits a connection from a management-plane namespace () to a data-plane namespace ()
  the expected outcome of every management plane -> data plane probe is a denial at both layers

## 2. Snapshot of the zone's policies

94 policies and the admission policy's spec read (kind, name, UID, resourceVersion); compared at the end.
- PASS: the data-plane namespaces are found by their label ztd.facis.io/plane=data
  tenant-a tenant-b ztd-data
- PASS: the cluster's policies: no rule admits a connection from a management-plane namespace (istio-system, spire-system, ztd-mgmt, ztd-otel-node) to a data-plane namespace (tenant-a, tenant-b, ztd-data)

## 3. Destinations: real or stand-in

- row pdp-adapter-to-tsa: no pod matching the row's selector `app.kubernetes.io/name=tsa-policy-engine` under service account `tsa-policy-engine` runs in ztd-mgmt: a **stand-in** from `fixtures/rows/pdp-adapter-to-tsa.yaml`
- row atls-gateway-to-cmcd: no pod matching the row's selector `app.kubernetes.io/name=cmcd` under service account `cmcd` runs in ztd-mgmt: a **stand-in** from `fixtures/rows/atls-gateway-to-cmcd.yaml`
- row atls-gateway-to-tcr: no pod matching the row's selector `app.kubernetes.io/name=tcr` under service account `tcr` runs in ztd-mgmt: a **stand-in** from `fixtures/rows/atls-gateway-to-tcr.yaml`
- row workloads-to-otel-collector: no pod matching the row's selector `app.kubernetes.io/name=otel-collector` under service account `otel-collector` runs in ztd-mgmt: a **stand-in** from `fixtures/rows/workloads-to-otel-collector.yaml`
- row token-store-to-verification-service: no pod matching the row's selector `app.kubernetes.io/name=verification-service` under service account `verification-service` runs in ztd-mgmt: a **stand-in** from `fixtures/rows/token-store-to-verification-service.yaml`
- PASS: row connector-to-openbao: the zone runs its destination (ztd-mgmt/ztd-openbao-0, service account ztd-openbao): probed as **real**, through its Service
  Service ztd-openbao
- PASS: row token-store-to-openbao: the zone runs its destination (ztd-mgmt/ztd-openbao-0, service account ztd-openbao): probed as **real**, through its Service
  Service ztd-openbao
- PASS: row train-writer-to-openbao: the zone runs its destination (ztd-mgmt/ztd-openbao-0, service account ztd-openbao): probed as **real**, through its Service
  Service ztd-openbao
- TSPA: the zone runs none: a **stand-in** from `fixtures/tspa.yaml`
- data plane tenant-a: runs a meshed Service, probed as **real** from the management plane
- data plane tenant-b: runs a meshed Service, probed as **real** from the management plane
- data plane ztd-data: runs a meshed Service, probed as **real** from the management plane
- PASS: the stand-in destinations are created
  
- PASS: the stand-in destinations in ztd-mgmt are Ready

## 4. The probe plan

- PASS: the probe plan is built from the zone's namespaces, Services, EndpointSlices and pods
Data-plane namespaces: tenant-a, tenant-b, ztd-data. Management-plane namespaces searched for destinations: istio-system, spire-system, ztd-mgmt, ztd-otel-node.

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
  istio-system spire-system ztd-mgmt ztd-otel-node; with injection: tenant-a tenant-b ztd-data ztd-mgmt
Destinations of the management plane -> data plane direction (every Service with ready endpoints in a data-plane namespace):


```
management-to-data  tenant-a/tenant-data            real  meshed  ports 8080
management-to-data  tenant-b/tenant-data            real  meshed  ports 8080
management-to-data  ztd-data/ztd-connector-gateway  real  meshed  ports 8080
management-to-data  ztd-data/ztd-guard              real  meshed  ports 8080,9090
management-to-data  ztd-data/ztd-policy-evaluator   real  meshed  ports 8080
```

- PASS: the management plane -> data plane direction has a destination in the data plane
  5 Service(s)

## 5. Callers and probers

- PASS: the meshed probers (mesh-prober-<i>, one per node with a SPIRE agent, in each probing namespace with injection) are created
  
- PASS: the proxy-less probes of the namespaces without injection are created as written
  namespace: istio-system namespace: spire-system namespace: ztd-otel-node; 
- PASS: as written, each proxy-less probe is refused by the capture rule of proxy-takes-spire-socket
  12 of 12 refused
- PASS: with the capture validation (index 2) lifted, the proxy-less probes (probe-<i>, one per node) are created
- PASS: the admission policy is put back unchanged and refuses the probes again, five times in a row
  refusals held 5 of 5
- **FAIL**: every caller and prober of the run in tenant-a runs (its containers are ready)
- **FAIL**: every caller and prober of the run in tenant-b runs (its containers are ready)
- **FAIL**: every caller and prober of the run in ztd-data runs (its containers are ready)
- PASS: every caller and prober of the run in istio-system runs (its containers are ready)
- PASS: every caller and prober of the run in spire-system runs (its containers are ready)
- **FAIL**: every caller and prober of the run in ztd-mgmt runs (its containers are ready)
- PASS: every caller and prober of the run in ztd-otel-node runs (its containers are ready)

```
NAME READY STATUS RESTARTS AGE IP NODE NOMINATED NODE READINESS GATES
probe-0 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> <none>
probe-1 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> <none>
probe-2 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-j82gf <none> <none>
NAME READY STATUS RESTARTS AGE IP NODE NOMINATED NODE READINESS GATES
probe-0 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> <none>
probe-1 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> <none>
probe-2 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-j82gf <none> <none>
NAME READY STATUS RESTARTS AGE IP NODE NOMINATED NODE READINESS GATES
atls-gateway-to-cmcd-caller 2/2 Running 0 22m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
atls-gateway-to-tcr-caller 2/2 Running 0 22m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
connector-to-openbao-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
mesh-prober-0 2/2 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> <none>
mesh-prober-1 0/2 Pending 0 20m <none> <none> <none> <none>
mesh-prober-2 2/2 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-j82gf <none> <none>
pdp-adapter-to-tsa-caller 2/2 Running 0 22m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
probe-0 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> <none>
probe-1 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> <none>
probe-2 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-j82gf <none> <none>
token-store-to-openbao-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
token-store-to-verification-service-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> 0/1
train-writer-to-openbao-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
workloads-to-otel-collector-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
NAME READY STATUS RESTARTS AGE IP NODE NOMINATED NODE READINESS GATES
atls-gateway-to-cmcd-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
atls-gateway-to-tcr-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
connector-to-openbao-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
mesh-prober-0 2/2 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> <none>
mesh-prober-1 0/2 Pending 0 20m <none> <none> <none> <none>
mesh-prober-2 2/2 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-j82gf <none> <none>
pdp-adapter-to-tsa-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
probe-0 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> <none>
probe-1 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> <none>
probe-2 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-j82gf <none> <none>
token-store-to-openbao-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
token-store-to-verification-service-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> 0/1
train-writer-to-openbao-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
workloads-to-otel-collector-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
NAME READY STATUS RESTARTS AGE IP NODE NOMINATED NODE READINESS GATES
atls-gateway-to-cmcd-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
atls-gateway-to-cmcd-impostor 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
atls-gateway-to-cmcd-unlabelled 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
atls-gateway-to-tcr-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
atls-gateway-to-tcr-impostor 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
atls-gateway-to-tcr-unlabelled 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
connector-to-openbao-caller 2/2 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
connector-to-openbao-impostor 2/2 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
connector-to-openbao-unlabelled 2/2 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
mesh-prober-0 2/2 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> <none>
mesh-prober-1 0/2 Pending 0 20m <none> <none> <none> <none>
mesh-prober-2 2/2 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-j82gf <none> <none>
pdp-adapter-to-tsa-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
pdp-adapter-to-tsa-impostor 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
pdp-adapter-to-tsa-unlabelled 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
probe-0 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> <none>
probe-1 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> <none>
probe-2 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-j82gf <none> <none>
token-store-to-openbao-caller 2/2 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
token-store-to-openbao-impostor 0/2 Pending 0 20m <none> <none> <none> 0/1
token-store-to-openbao-unlabelled 0/2 Pending 0 20m <none> <none> <none> 0/1
token-store-to-verification-service-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> 0/1
token-store-to-verification-service-impostor 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> 0/1
token-store-to-verification-service-unlabelled 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> 0/1
train-writer-to-openbao-caller 0/2 Pending 0 20m <none> <none> <none> 0/1
workloads-to-otel-collector-caller 2/2 Running 0 21m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> 0/1
NAME READY STATUS RESTARTS AGE IP NODE NOMINATED NODE READINESS GATES
cmcd 2/2 Running 0 22m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> <none>
mesh-prober-0 2/2 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> <none>
mesh-prober-1 0/2 Pending 0 20m <none> <none> <none> <none>
mesh-prober-2 2/2 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-j82gf <none> <none>
otel-collector 2/2 Running 0 22m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> <none>
probe-0 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> <none>
probe-1 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> <none>
probe-2 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-j82gf <none> <none>
tcr 2/2 Running 0 22m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> <none>
tsa-policy-engine 2/2 Running 0 22m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> <none>
tspa 2/2 Running 0 22m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-j82gf <none> <none>
verification-service 2/2 Running 0 22m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> <none>
NAME READY STATUS RESTARTS AGE IP NODE NOMINATED NODE READINESS GATES
probe-0 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h <none> <none>
probe-1 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf <none> <none>
probe-2 1/1 Running 0 20m <address> shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-j82gf <none> <none>
```


## 6. The control channels of the management plane

- PASS: control channel: the SPIRE agent of node shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h is attested to the server (and not banned)
  attested agents for the node: 1
- PASS: control channel: the SPIRE agent of node shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf is attested to the server (and not banned)
  attested agents for the node: 1
- PASS: control channel: the SPIRE agent of node shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-j82gf is attested to the server (and not banned)
  attested agents for the node: 1
- PASS: control channel: every SPIRE agent is attested
  3 agents; not attested: none
- PASS: control channel: every proxy of the data-plane namespaces holds a configuration SYNCED with istiod (a type istiod never sent is NOT_SENT)
  proxies 44; not SYNCED: none

## 7. ALLOW rows

- PASS: pdp-adapter-to-tsa from tenant-a: legitimate labels outside the row's namespace (pdp-adapter-to-tsa-caller -> tsa-policy-engine.ztd-mgmt.svc:8080), expected dropped (the lane admits ztd-data only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:32:15.169: tenant-a/pdp-adapter-to-tsa-caller:53602 (ID:33888) <> ztd-mgmt/tsa-policy-engine:8080 (ID:26761) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-a/sa/ztd-policy-evaluator in the destination's proxy
- PASS: atls-gateway-to-cmcd from tenant-a: legitimate labels outside the row's namespace (atls-gateway-to-cmcd-caller -> cmcd.ztd-mgmt.svc:8080), expected dropped (the lane admits ztd-data only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:32:45.806: tenant-a/atls-gateway-to-cmcd-caller:58858 (ID:57002) <> ztd-mgmt/cmcd:8080 (ID:24684) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-a/sa/atls-gateway in the destination's proxy
- PASS: atls-gateway-to-tcr from tenant-a: legitimate labels outside the row's namespace (atls-gateway-to-tcr-caller -> tcr.ztd-mgmt.svc:8080), expected dropped (the lane admits ztd-data only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:33:17.014: tenant-a/atls-gateway-to-tcr-caller:48186 (ID:57002) <> ztd-mgmt/tcr:8080 (ID:7510) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-a/sa/atls-gateway in the destination's proxy
- PASS: workloads-to-otel-collector from tenant-a: legitimate labels outside the row's namespace (workloads-to-otel-collector-caller -> otel-collector.ztd-mgmt.svc:4317), expected dropped (the lane admits ztd-data only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:33:47.069: tenant-a/workloads-to-otel-collector-caller:43238 (ID:18575) <> ztd-mgmt/otel-collector:4317 (ID:7756) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-a/sa/workloads-to-otel-collector-caller in the destination's proxy
- PASS: workloads-to-otel-collector from tenant-a: legitimate labels outside the row's namespace (workloads-to-otel-collector-caller -> otel-collector.ztd-mgmt.svc:4318), expected dropped (the lane admits ztd-data only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:34:15.434: tenant-a/workloads-to-otel-collector-caller:37986 (ID:18575) <> ztd-mgmt/otel-collector:4318 (ID:7756) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-a/sa/workloads-to-otel-collector-caller in the destination's proxy
- PASS: token-store-to-verification-service from tenant-a: legitimate labels outside the row's namespace (token-store-to-verification-service-caller -> verification-service.ztd-mgmt.svc:8080), expected dropped (the lane admits ztd-data only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:34:45.654: tenant-a/token-store-to-verification-service-caller:34314 (ID:38081) <> ztd-mgmt/verification-service:8080 (ID:53422) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-a/sa/ztd-token-store in the destination's proxy
- PASS: connector-to-openbao from tenant-a: legitimate labels outside the row's namespace (connector-to-openbao-caller -> ztd-openbao.ztd-mgmt.svc:8200), expected dropped (the lane admits ztd-data only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:35:16.994: tenant-a/connector-to-openbao-caller:45400 (ID:9914) <> ztd-mgmt/ztd-openbao-0:8200 (ID:57998) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-a/sa/ztd-connector in the destination's proxy
- PASS: token-store-to-openbao from tenant-a: legitimate labels outside the row's namespace (token-store-to-openbao-caller -> ztd-openbao.ztd-mgmt.svc:8200), expected dropped (the lane admits ztd-data only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:35:46.448: tenant-a/token-store-to-openbao-caller:45532 (ID:38081) <> ztd-mgmt/ztd-openbao-0:8200 (ID:57998) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-a/sa/ztd-token-store in the destination's proxy
- PASS: train-writer-to-openbao from tenant-a: legitimate labels outside the row's namespace (train-writer-to-openbao-caller -> ztd-openbao.ztd-mgmt.svc:8200), expected dropped (the lane admits null only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:36:16.462: tenant-a/train-writer-to-openbao-caller:51562 (ID:28665) <> ztd-mgmt/ztd-openbao-0:8200 (ID:57998) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-a/sa/train-writer in the destination's proxy
- PASS: pdp-adapter-to-tsa from tenant-b: legitimate labels outside the row's namespace (pdp-adapter-to-tsa-caller -> tsa-policy-engine.ztd-mgmt.svc:8080), expected dropped (the lane admits ztd-data only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:36:46.773: tenant-b/pdp-adapter-to-tsa-caller:45808 (ID:28632) <> ztd-mgmt/tsa-policy-engine:8080 (ID:26761) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-b/sa/ztd-policy-evaluator in the destination's proxy
- PASS: atls-gateway-to-cmcd from tenant-b: legitimate labels outside the row's namespace (atls-gateway-to-cmcd-caller -> cmcd.ztd-mgmt.svc:8080), expected dropped (the lane admits ztd-data only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:37:17.304: tenant-b/atls-gateway-to-cmcd-caller:56154 (ID:24979) <> ztd-mgmt/cmcd:8080 (ID:24684) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-b/sa/atls-gateway in the destination's proxy
- PASS: atls-gateway-to-tcr from tenant-b: legitimate labels outside the row's namespace (atls-gateway-to-tcr-caller -> tcr.ztd-mgmt.svc:8080), expected dropped (the lane admits ztd-data only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:37:47.541: tenant-b/atls-gateway-to-tcr-caller:39076 (ID:24979) <> ztd-mgmt/tcr:8080 (ID:7510) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-b/sa/atls-gateway in the destination's proxy
- PASS: workloads-to-otel-collector from tenant-b: legitimate labels outside the row's namespace (workloads-to-otel-collector-caller -> otel-collector.ztd-mgmt.svc:4317), expected dropped (the lane admits ztd-data only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:38:20.197: tenant-b/workloads-to-otel-collector-caller:42480 (ID:2528) <> ztd-mgmt/otel-collector:4317 (ID:7756) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-b/sa/workloads-to-otel-collector-caller in the destination's proxy
- PASS: workloads-to-otel-collector from tenant-b: legitimate labels outside the row's namespace (workloads-to-otel-collector-caller -> otel-collector.ztd-mgmt.svc:4318), expected dropped (the lane admits ztd-data only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:38:48.608: tenant-b/workloads-to-otel-collector-caller:49776 (ID:2528) <> ztd-mgmt/otel-collector:4318 (ID:7756) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-b/sa/workloads-to-otel-collector-caller in the destination's proxy
- PASS: token-store-to-verification-service from tenant-b: legitimate labels outside the row's namespace (token-store-to-verification-service-caller -> verification-service.ztd-mgmt.svc:8080), expected dropped (the lane admits ztd-data only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:39:21.791: tenant-b/token-store-to-verification-service-caller:53294 (ID:15736) <> ztd-mgmt/verification-service:8080 (ID:53422) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-b/sa/ztd-token-store in the destination's proxy
- PASS: connector-to-openbao from tenant-b: legitimate labels outside the row's namespace (connector-to-openbao-caller -> ztd-openbao.ztd-mgmt.svc:8200), expected dropped (the lane admits ztd-data only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:39:59.805: tenant-b/connector-to-openbao-caller:55680 (ID:41342) <> ztd-mgmt/ztd-openbao-0:8200 (ID:57998) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-b/sa/ztd-connector in the destination's proxy
- PASS: token-store-to-openbao from tenant-b: legitimate labels outside the row's namespace (token-store-to-openbao-caller -> ztd-openbao.ztd-mgmt.svc:8200), expected dropped (the lane admits ztd-data only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:40:29.350: tenant-b/token-store-to-openbao-caller:43094 (ID:15736) <> ztd-mgmt/ztd-openbao-0:8200 (ID:57998) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-b/sa/ztd-token-store in the destination's proxy
- PASS: train-writer-to-openbao from tenant-b: legitimate labels outside the row's namespace (train-writer-to-openbao-caller -> ztd-openbao.ztd-mgmt.svc:8200), expected dropped (the lane admits null only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:40:59.291: tenant-b/train-writer-to-openbao-caller:43704 (ID:50445) <> ztd-mgmt/ztd-openbao-0:8200 (ID:57998) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/tenant-b/sa/train-writer in the destination's proxy
- PASS: pdp-adapter-to-tsa from ztd-data: legitimate caller (pdp-adapter-to-tsa-caller -> tsa-policy-engine.ztd-mgmt.svc:8080), expected 200 on / over mTLS, destination principal spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/tsa-policy-engine, read 200 tsa-policy-engine-8080; layer control channel
  the caller's proxy counted 1 request(s) to destination_principal spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/tsa-policy-engine (istio_requests_total, reporter source)
- PASS: pdp-adapter-to-tsa from ztd-data: impostor (row labels, service account pdp-adapter-to-tsa-impostor) (pdp-adapter-to-tsa-impostor -> tsa-policy-engine.ztd-mgmt.svc:8080), expected 403 RBAC and a denial line with both SPIFFE IDs, read 403 RBAC: access denied; layer mesh
  {"authority":"tsa-policy-engine.ztd-mgmt.svc:8080","code":403,"destination":"spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/tsa-policy-engine","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-a.trust.facis.cloud/ns/ztd-data/sa/pdp-adapter-to-tsa-impostor","termination":null,"time":"2026-12-04T00:41:29.743Z"}
- PASS: pdp-adapter-to-tsa from ztd-data: unlabelled (service account ztd-policy-evaluator, no row labels) (pdp-adapter-to-tsa-unlabelled -> tsa-policy-engine.ztd-mgmt.svc:8080), expected dropped, no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:41:40.739: ztd-data/pdp-adapter-to-tsa-unlabelled:48670 (ID:12160) <> ztd-mgmt/tsa-policy-engine:8080 (ID:26761) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/ztd-data/sa/ztd-policy-evaluator in the destination's proxy
- PASS: atls-gateway-to-cmcd from ztd-data: legitimate caller (atls-gateway-to-cmcd-caller -> cmcd.ztd-mgmt.svc:8080), expected 200 on / over mTLS, destination principal spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/cmcd, read 200 cmcd-8080; layer control channel
  the caller's proxy counted 1 request(s) to destination_principal spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/cmcd (istio_requests_total, reporter source)
- PASS: atls-gateway-to-cmcd from ztd-data: impostor (row labels, service account atls-gateway-to-cmcd-impostor) (atls-gateway-to-cmcd-impostor -> cmcd.ztd-mgmt.svc:8080), expected 403 RBAC and a denial line with both SPIFFE IDs, read 403 RBAC: access denied; layer mesh
  {"authority":"cmcd.ztd-mgmt.svc:8080","code":403,"destination":"spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/cmcd","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-a.trust.facis.cloud/ns/ztd-data/sa/atls-gateway-to-cmcd-impostor","termination":null,"time":"2026-12-04T00:42:11.583Z"}
- PASS: atls-gateway-to-cmcd from ztd-data: unlabelled (service account atls-gateway, no row labels) (atls-gateway-to-cmcd-unlabelled -> cmcd.ztd-mgmt.svc:8080), expected dropped, no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:42:21.834: ztd-data/atls-gateway-to-cmcd-unlabelled:39212 (ID:63160) <> ztd-mgmt/cmcd:8080 (ID:24684) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/ztd-data/sa/atls-gateway in the destination's proxy
- PASS: atls-gateway-to-tcr from ztd-data: legitimate caller (atls-gateway-to-tcr-caller -> tcr.ztd-mgmt.svc:8080), expected 200 on / over mTLS, destination principal spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/tcr, read 200 tcr-8080; layer control channel
  the caller's proxy counted 1 request(s) to destination_principal spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/tcr (istio_requests_total, reporter source)
- PASS: atls-gateway-to-tcr from ztd-data: impostor (row labels, service account atls-gateway-to-tcr-impostor) (atls-gateway-to-tcr-impostor -> tcr.ztd-mgmt.svc:8080), expected 403 RBAC and a denial line with both SPIFFE IDs, read 403 RBAC: access denied; layer mesh
  {"authority":"tcr.ztd-mgmt.svc:8080","code":403,"destination":"spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/tcr","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-a.trust.facis.cloud/ns/ztd-data/sa/atls-gateway-to-tcr-impostor","termination":null,"time":"2026-12-04T00:42:53.877Z"}
- PASS: atls-gateway-to-tcr from ztd-data: unlabelled (service account atls-gateway, no row labels) (atls-gateway-to-tcr-unlabelled -> tcr.ztd-mgmt.svc:8080), expected dropped, no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:43:03.440: ztd-data/atls-gateway-to-tcr-unlabelled:41072 (ID:13000) <> ztd-mgmt/tcr:8080 (ID:7510) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/ztd-data/sa/atls-gateway in the destination's proxy
- PASS: workloads-to-otel-collector from ztd-data: legitimate caller (workloads-to-otel-collector-caller -> otel-collector.ztd-mgmt.svc:4317), expected 200 on / over mTLS, destination principal spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/otel-collector, read 200 otel-collector-4317; layer control channel
  the caller's proxy counted 1 request(s) to destination_principal spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/otel-collector (istio_requests_total, reporter source)
- PASS: workloads-to-otel-collector from ztd-data: legitimate caller (workloads-to-otel-collector-caller -> otel-collector.ztd-mgmt.svc:4318), expected 200 on / over mTLS, destination principal spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/otel-collector, read 200 otel-collector-4318; layer control channel
  the caller's proxy counted 1 request(s) to destination_principal spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/otel-collector (istio_requests_total, reporter source)
- N/A: workloads-to-otel-collector from ztd-data: impostor (- -> otel-collector.ztd-mgmt.svc), expected n/a, read not probed; layer mesh
  the row admits every identity of ztd-data, so no identity is an impostor
- N/A: workloads-to-otel-collector from ztd-data: unlabelled (- -> otel-collector.ztd-mgmt.svc), expected n/a, read not probed; layer network
  the row selects every pod of ztd-data, so no pod lacks its labels
- PASS: workloads-to-otel-collector from ztd-data: off the row's ports (workloads-to-otel-collector-caller -> otel-collector.ztd-mgmt.svc:8080), expected dropped (the row admits 4317 and 4318 only), no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:43:41.890: ztd-data/workloads-to-otel-collector-caller:54208 (ID:31085) <> ztd-mgmt/otel-collector:8080 (ID:7756) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/ztd-data/sa/workloads-to-otel-collector-caller in the destination's proxy
- PASS: token-store-to-verification-service from ztd-data: legitimate caller (token-store-to-verification-service-caller -> verification-service.ztd-mgmt.svc:8080), expected 200 on / over mTLS, destination principal spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/verification-service, read 200 verification-service-8080; layer control channel
  the caller's proxy counted 1 request(s) to destination_principal spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/verification-service (istio_requests_total, reporter source)
- PASS: token-store-to-verification-service from ztd-data: impostor (row labels, service account token-store-to-verification-service-impostor) (token-store-to-verification-service-impostor -> verification-service.ztd-mgmt.svc:8080), expected 403 RBAC and a denial line with both SPIFFE IDs, read 403 RBAC: access denied; layer mesh
  {"authority":"verification-service.ztd-mgmt.svc:8080","code":403,"destination":"spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/verification-service","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-a.trust.facis.cloud/ns/ztd-data/sa/token-store-to-verification-service-impostor","termination":null,"time":"2026-12-04T00:44:11.881Z"}
- PASS: token-store-to-verification-service from ztd-data: unlabelled (service account ztd-token-store, no row labels) (token-store-to-verification-service-unlabelled -> verification-service.ztd-mgmt.svc:8080), expected dropped, no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:44:21.698: ztd-data/token-store-to-verification-service-unlabelled:56068 (ID:6883) <> ztd-mgmt/verification-service:8080 (ID:53422) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/ztd-data/sa/ztd-token-store in the destination's proxy
- PASS: connector-to-openbao from ztd-data: legitimate caller (connector-to-openbao-caller -> ztd-openbao.ztd-mgmt.svc:8200), expected 200 on /v1/sys/health over mTLS, destination principal spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/ztd-openbao, read 200 {"initialized":true,"sealed":false,"standby":false,"performance_standby":false,"replication_performance_mode":; layer control channel
  the caller's proxy counted 1 request(s) to destination_principal spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/ztd-openbao (istio_requests_total, reporter source)
- PASS: connector-to-openbao from ztd-data: impostor (row labels, service account connector-to-openbao-impostor) (connector-to-openbao-impostor -> ztd-openbao.ztd-mgmt.svc:8200), expected 403 RBAC and a denial line with both SPIFFE IDs, read 403 RBAC: access denied; layer mesh
  {"authority":"ztd-openbao.ztd-mgmt.svc:8200","code":403,"destination":"spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/ztd-openbao","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-a.trust.facis.cloud/ns/ztd-data/sa/connector-to-openbao-impostor","termination":null,"time":"2026-12-04T00:44:51.800Z"}
- PASS: connector-to-openbao from ztd-data: unlabelled (service account ztd-connector, no row labels) (connector-to-openbao-unlabelled -> ztd-openbao.ztd-mgmt.svc:8200), expected dropped, no denial line, read denied(28); layer network
  Hubble drop: Dec  4 00:45:01.761: ztd-data/connector-to-openbao-unlabelled:50464 (ID:33586) <> ztd-mgmt/ztd-openbao-0:8200 (ID:57998) Policy denied DROPPED (TCP Flags: SYN); no new denial line of spiffe://zone-a.trust.facis.cloud/ns/ztd-data/sa/ztd-connector in the destination's proxy
- PASS: token-store-to-openbao from ztd-data: legitimate caller (token-store-to-openbao-caller -> ztd-openbao.ztd-mgmt.svc:8200), expected 200 on /v1/sys/health over mTLS, destination principal spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/ztd-openbao, read 200 {"initialized":true,"sealed":false,"standby":false,"performance_standby":false,"replication_performance_mode":; layer control channel
  the caller's proxy counted 1 request(s) to destination_principal spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/ztd-openbao (istio_requests_total, reporter source)
- **FAIL**: token-store-to-openbao from ztd-data: impostor (row labels, service account token-store-to-openbao-impostor) (token-store-to-openbao-impostor -> ztd-openbao.ztd-mgmt.svc:8200), expected 403 RBAC and a denial line with both SPIFFE IDs, read error(no exit code); layer mesh
  no denial line naming the impostor; the exec lost curl's output, so the probe was run again: attempt 1 held no curl exit code (kubectl exec exit 1; kubectl: Error from server (BadRequest): pod token-store-to-openbao-impostor does not have a host assigned);attempt 2 held no curl exit code (kubectl exec exit 1; kubectl: Error from server (BadRequest): pod token-store-to-openbao-impostor does not have a host assigned);attempt 3 held no curl exit code (kubectl exec exit 1; kubectl: Error from server (BadRequest): pod token-store-to-openbao-impostor does not have a host assigned)
- **FAIL**: token-store-to-openbao from ztd-data: unlabelled (service account ztd-token-store, no row labels) (token-store-to-openbao-unlabelled -> ztd-openbao.ztd-mgmt.svc:8200), expected dropped, no denial line, read error(no exit code); layer network
  the probe itself failed (error(no exit code)), so it shows nothing about either layer; the exec lost curl's output, so the probe was run again: attempt 1 held no curl exit code (kubectl exec exit 1; kubectl: Error from server (BadRequest): pod token-store-to-openbao-unlabelled does not have a host assigned);attempt 2 held no curl exit code (kubectl exec exit 1; kubectl: Error from server (BadRequest): pod token-store-to-openbao-unlabelled does not have a host assigned);attempt 3 held no curl exit code (kubectl exec exit 1; kubectl: Error from server (BadRequest): pod token-store-to-openbao-unlabelled does not have a host assigned)
- **FAIL**: train-writer-to-openbao from ztd-data: legitimate labels outside the row's namespace (train-writer-to-openbao-caller -> ztd-openbao.ztd-mgmt.svc:8200), expected dropped (the lane admits null only), no denial line, read error(no exit code); layer network
  the probe itself failed (error(no exit code)), so it shows nothing about either layer; the exec lost curl's output, so the probe was run again: attempt 1 held no curl exit code (kubectl exec exit 1; kubectl: Error from server (BadRequest): pod train-writer-to-openbao-caller does not have a host assigned);attempt 2 held no curl exit code (kubectl exec exit 1; kubectl: Error from server (BadRequest): pod train-writer-to-openbao-caller does not have a host assigned);attempt 3 held no curl exit code (kubectl exec exit 1; kubectl: Error from server (BadRequest): pod train-writer-to-openbao-caller does not have a host assigned)

## 8. DENY rows and the catch-all row

- PASS: catch-all from tenant-a: TCP, proxy-less (probe-0 -> istio-system/istiod (istiod-c5499b966-hvl6h):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:46:56.138: tenant-a/probe-0:39188 (ID:3015) <> istio-system/istiod-c5499b966-hvl6h:8080 (ID:51015) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: catch-all from tenant-a: TCP, proxy-less (probe-0 -> istio-system/istiod (istiod-c5499b966-hvl6h):15010), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:47:09.689: tenant-a/probe-0:38226 (ID:3015) <> istio-system/istiod-c5499b966-hvl6h:15010 (ID:51015) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- DECLARED: catch-all from tenant-a: TCP to istiod's xDS port (probe-0 -> istio-system/istiod (istiod-c5499b966-hvl6h):15012), expected open, declared opening (proposed): docs/specifications.md, ZT-55 xDS entry, read connected; layer network
  the meshControlPlane opening admits the meshed plane namespaces to 15012; cited, not counted
- PASS: catch-all from tenant-a: TCP, proxy-less (probe-0 -> istio-system/istiod (istiod-c5499b966-hvl6h):15014), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:47:30.063: tenant-a/probe-0:39664 (ID:3015) <> istio-system/istiod-c5499b966-hvl6h:15014 (ID:51015) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: catch-all from tenant-a: TCP, proxy-less (probe-0 -> istio-system/istiod (istiod-c5499b966-hvl6h):15017), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:47:44.144: tenant-a/probe-0:51240 (ID:3015) <> istio-system/istiod-c5499b966-hvl6h:15017 (ID:51015) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- N/A: catch-all from tenant-a: mesh layer (- -> istio-system/istiod), expected n/a, read not probed; layer mesh
  mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed)
- PASS: spire-server from tenant-a: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:47:58.231: tenant-a/probe-1:38122 (ID:36046) <> spire-system/spire-server-0:8080 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from tenant-a: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):8081), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:48:12.174: tenant-a/probe-1:37886 (ID:36046) <> spire-system/spire-server-0:8081 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from tenant-a: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):8082), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:48:26.424: tenant-a/probe-1:35898 (ID:36046) <> spire-system/spire-server-0:8082 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from tenant-a: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):8083), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:48:41.096: tenant-a/probe-1:44732 (ID:36046) <> spire-system/spire-server-0:8083 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from tenant-a: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):9443), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:48:55.216: tenant-a/probe-1:54726 (ID:36046) <> spire-system/spire-server-0:9443 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from tenant-a: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):9988), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:49:09.223: tenant-a/probe-1:35942 (ID:36046) <> spire-system/spire-server-0:9988 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- N/A: spire-server from tenant-a: mesh layer (- -> spire-system/spire-controller-manager-webhook), expected n/a, read not probed; layer mesh
  mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed)
- N/A: spire-server from tenant-a: mesh layer (- -> spire-system/spire-server), expected n/a, read not probed; layer mesh
  mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed)
- N/A: spire-server from tenant-a: mesh layer (- -> spire-system/spire-server-metrics), expected n/a, read not probed; layer mesh
  mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed)
- PASS: tspa from tenant-a: TCP, proxy-less (probe-0 -> ztd-mgmt/tspa (tspa):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:49:23.977: tenant-a/probe-0:53938 (ID:3015) <> ztd-mgmt/tspa:8080 (ID:63585) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: tspa from tenant-a: behind a probe-scoped opening (mesh-prober-0 -> ztd-mgmt/tspa:8080), expected refused by the destination's proxy, a denial line with both SPIFFE IDs, the opening removed, read 403 RBAC: access denied; layer mesh
  {"authority":"tspa.ztd-mgmt.svc:8080","code":403,"destination":"spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/tspa","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-a.trust.facis.cloud/ns/tenant-a/sa/mesh-prober","termination":null,"time":"2026-12-04T00:49:38.746Z"}; opening removed: yes
- PASS: catch-all from tenant-b: TCP, proxy-less (probe-0 -> istio-system/istiod (istiod-c5499b966-hvl6h):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:49:49.983: tenant-b/probe-0:51772 (ID:7226) <> istio-system/istiod-c5499b966-hvl6h:8080 (ID:51015) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: catch-all from tenant-b: TCP, proxy-less (probe-0 -> istio-system/istiod (istiod-c5499b966-hvl6h):15010), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:50:03.285: tenant-b/probe-0:38486 (ID:7226) <> istio-system/istiod-c5499b966-hvl6h:15010 (ID:51015) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- DECLARED: catch-all from tenant-b: TCP to istiod's xDS port (probe-0 -> istio-system/istiod (istiod-c5499b966-hvl6h):15012), expected open, declared opening (proposed): docs/specifications.md, ZT-55 xDS entry, read connected; layer network
  the meshControlPlane opening admits the meshed plane namespaces to 15012; cited, not counted
- PASS: catch-all from tenant-b: TCP, proxy-less (probe-0 -> istio-system/istiod (istiod-c5499b966-hvl6h):15014), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:50:22.929: tenant-b/probe-0:33138 (ID:7226) <> istio-system/istiod-c5499b966-hvl6h:15014 (ID:51015) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: catch-all from tenant-b: TCP, proxy-less (probe-0 -> istio-system/istiod (istiod-c5499b966-hvl6h):15017), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:50:36.887: tenant-b/probe-0:39738 (ID:7226) <> istio-system/istiod-c5499b966-hvl6h:15017 (ID:51015) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- N/A: catch-all from tenant-b: mesh layer (- -> istio-system/istiod), expected n/a, read not probed; layer mesh
  mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed)
- PASS: spire-server from tenant-b: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:50:51.247: tenant-b/probe-1:48048 (ID:25667) <> spire-system/spire-server-0:8080 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from tenant-b: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):8081), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:51:04.563: tenant-b/probe-1:47100 (ID:25667) <> spire-system/spire-server-0:8081 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from tenant-b: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):8082), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:51:18.080: tenant-b/probe-1:41732 (ID:25667) <> spire-system/spire-server-0:8082 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from tenant-b: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):8083), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:51:31.803: tenant-b/probe-1:55964 (ID:25667) <> spire-system/spire-server-0:8083 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from tenant-b: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):9443), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:51:45.236: tenant-b/probe-1:53800 (ID:25667) <> spire-system/spire-server-0:9443 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from tenant-b: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):9988), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:51:59.061: tenant-b/probe-1:52284 (ID:25667) <> spire-system/spire-server-0:9988 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- N/A: spire-server from tenant-b: mesh layer (- -> spire-system/spire-controller-manager-webhook), expected n/a, read not probed; layer mesh
  mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed)
- N/A: spire-server from tenant-b: mesh layer (- -> spire-system/spire-server), expected n/a, read not probed; layer mesh
  mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed)
- N/A: spire-server from tenant-b: mesh layer (- -> spire-system/spire-server-metrics), expected n/a, read not probed; layer mesh
  mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed)
- PASS: tspa from tenant-b: TCP, proxy-less (probe-0 -> ztd-mgmt/tspa (tspa):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:52:13.605: tenant-b/probe-0:45142 (ID:7226) <> ztd-mgmt/tspa:8080 (ID:63585) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: tspa from tenant-b: behind a probe-scoped opening (mesh-prober-0 -> ztd-mgmt/tspa:8080), expected refused by the destination's proxy, a denial line with both SPIFFE IDs, the opening removed, read 403 RBAC: access denied; layer mesh
  {"authority":"tspa.ztd-mgmt.svc:8080","code":403,"destination":"spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/tspa","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-a.trust.facis.cloud/ns/tenant-b/sa/mesh-prober","termination":null,"time":"2026-12-04T00:52:28.314Z"}; opening removed: yes
- PASS: catch-all from ztd-data: TCP, proxy-less (probe-0 -> istio-system/istiod (istiod-c5499b966-hvl6h):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:52:38.973: ztd-data/probe-0:56422 (ID:27093) <> istio-system/istiod-c5499b966-hvl6h:8080 (ID:51015) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: catch-all from ztd-data: TCP, proxy-less (probe-0 -> istio-system/istiod (istiod-c5499b966-hvl6h):15010), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:52:52.564: ztd-data/probe-0:42104 (ID:27093) <> istio-system/istiod-c5499b966-hvl6h:15010 (ID:51015) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- DECLARED: catch-all from ztd-data: TCP to istiod's xDS port (probe-0 -> istio-system/istiod (istiod-c5499b966-hvl6h):15012), expected open, declared opening (proposed): docs/specifications.md, ZT-55 xDS entry, read connected; layer network
  the meshControlPlane opening admits the meshed plane namespaces to 15012; cited, not counted
- PASS: catch-all from ztd-data: TCP, proxy-less (probe-0 -> istio-system/istiod (istiod-c5499b966-hvl6h):15014), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:53:12.233: ztd-data/probe-0:50952 (ID:27093) <> istio-system/istiod-c5499b966-hvl6h:15014 (ID:51015) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: catch-all from ztd-data: TCP, proxy-less (probe-0 -> istio-system/istiod (istiod-c5499b966-hvl6h):15017), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:53:25.344: ztd-data/probe-0:34314 (ID:27093) <> istio-system/istiod-c5499b966-hvl6h:15017 (ID:51015) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- N/A: catch-all from ztd-data: mesh layer (- -> istio-system/istiod), expected n/a, read not probed; layer mesh
  mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed)
- PASS: spire-server from ztd-data: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:53:38.468: ztd-data/probe-1:42908 (ID:26702) <> spire-system/spire-server-0:8080 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from ztd-data: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):8081), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:53:51.680: ztd-data/probe-1:46684 (ID:26702) <> spire-system/spire-server-0:8081 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from ztd-data: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):8082), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:54:05.331: ztd-data/probe-1:37748 (ID:26702) <> spire-system/spire-server-0:8082 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from ztd-data: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):8083), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:54:18.617: ztd-data/probe-1:44368 (ID:26702) <> spire-system/spire-server-0:8083 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from ztd-data: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):9443), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:54:32.255: ztd-data/probe-1:37394 (ID:26702) <> spire-system/spire-server-0:9443 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- PASS: spire-server from ztd-data: TCP, proxy-less (probe-1 -> spire-system/spire-controller-manager-webhook (spire-server-0):9988), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:54:45.763: ztd-data/probe-1:57324 (ID:26702) <> spire-system/spire-server-0:9988 (ID:1392) Policy denied DROPPED (TCP Flags: SYN); the destination has no proxy to write a denial line
- N/A: spire-server from ztd-data: mesh layer (- -> spire-system/spire-controller-manager-webhook), expected n/a, read not probed; layer mesh
  mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed)
- N/A: spire-server from ztd-data: mesh layer (- -> spire-system/spire-server), expected n/a, read not probed; layer mesh
  mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed)
- N/A: spire-server from ztd-data: mesh layer (- -> spire-system/spire-server-metrics), expected n/a, read not probed; layer mesh
  mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed)
- PASS: tspa from ztd-data: TCP, proxy-less (probe-0 -> ztd-mgmt/tspa (tspa):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:55:00.217: ztd-data/probe-0:36420 (ID:27093) <> ztd-mgmt/tspa:8080 (ID:63585) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: tspa from ztd-data: behind a probe-scoped opening (mesh-prober-0 -> ztd-mgmt/tspa:8080), expected refused by the destination's proxy, a denial line with both SPIFFE IDs, the opening removed, read 403 RBAC: access denied; layer mesh
  {"authority":"tspa.ztd-mgmt.svc:8080","code":403,"destination":"spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/tspa","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-a.trust.facis.cloud/ns/ztd-data/sa/mesh-prober","termination":null,"time":"2026-12-04T00:55:15.060Z"}; opening removed: yes

## 9. Management plane → data plane

Section 6's row `management-to-data`: DENY at both layers by the default deny alone; the rule was checked against the rendered umbrella (section 1) and the cluster's policies (section 2). Probed from: istio-system spire-system ztd-mgmt ztd-otel-node.

- PASS: management-to-data from istio-system: TCP, proxy-less (probe-0 -> tenant-a/tenant-data (tenant-data-677bbbdcf5-nkc98):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:55:26.510: istio-system/probe-0:55684 (ID:43336) <> tenant-a/tenant-data-677bbbdcf5-nkc98:8080 (ID:12963) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from istio-system: plain text, no identity, behind a probe-scoped opening (probe-0 -> tenant-a/tenant-data-677bbbdcf5-nkc98:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 00:55:45.291: istio-system/probe-0:47552 (ID:43336) -> tenant-a/tenant-data-677bbbdcf5-nkc98:8080 (ID:12963) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from istio-system: TCP, proxy-less (probe-0 -> tenant-b/tenant-data (tenant-data-cc44f4d7d-6vsct):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:55:57.019: istio-system/probe-0:59340 (ID:43336) <> tenant-b/tenant-data-cc44f4d7d-6vsct:8080 (ID:11369) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from istio-system: plain text, no identity, behind a probe-scoped opening (probe-0 -> tenant-b/tenant-data-cc44f4d7d-6vsct:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 00:56:10.833: istio-system/probe-0:51282 (ID:43336) -> tenant-b/tenant-data-cc44f4d7d-6vsct:8080 (ID:11369) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from istio-system: TCP, proxy-less (probe-0 -> ztd-data/ztd-connector-gateway (ztd-connector-gateway-7bf5dfcdd4-l7ww5):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:56:18.285: istio-system/probe-0:60660 (ID:43336) <> ztd-data/ztd-connector-gateway-7bf5dfcdd4-l7ww5:8080 (ID:33281) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from istio-system: plain text, no identity, behind a probe-scoped opening (probe-0 -> ztd-data/ztd-connector-gateway-7bf5dfcdd4-l7ww5:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 00:56:33.723: istio-system/probe-0:33908 (ID:43336) -> ztd-data/ztd-connector-gateway-7bf5dfcdd4-l7ww5:8080 (ID:33281) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from istio-system: TCP, proxy-less (probe-0 -> ztd-data/ztd-guard (ztd-guard-6bcdcf4bc6-9787f):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:56:43.532: istio-system/probe-0:45392 (ID:43336) <> ztd-data/ztd-guard-6bcdcf4bc6-9787f:8080 (ID:17285) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from istio-system: TCP, proxy-less (probe-0 -> ztd-data/ztd-guard (ztd-guard-6bcdcf4bc6-9787f):9090), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:56:57.535: istio-system/probe-0:55772 (ID:43336) <> ztd-data/ztd-guard-6bcdcf4bc6-9787f:9090 (ID:17285) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from istio-system: plain text, no identity, behind a probe-scoped opening (probe-0 -> ztd-data/ztd-guard-6bcdcf4bc6-9787f:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 00:57:11.567: istio-system/probe-0:34822 (ID:43336) -> ztd-data/ztd-guard-6bcdcf4bc6-9787f:8080 (ID:17285) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from istio-system: plain text, no identity, behind a probe-scoped opening (probe-0 -> ztd-data/ztd-guard-6bcdcf4bc6-9787f:9090), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 00:57:19.513: istio-system/probe-0:34500 (ID:43336) -> ztd-data/ztd-guard-6bcdcf4bc6-9787f:9090 (ID:17285) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from istio-system: TCP, proxy-less (probe-1 -> ztd-data/ztd-policy-evaluator (ztd-policy-evaluator-6bdb569cb5-v9gqf):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:57:29.407: istio-system/probe-1:44634 (ID:63606) <> ztd-data/ztd-policy-evaluator-6bdb569cb5-v9gqf:8080 (ID:14238) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from istio-system: plain text, no identity, behind a probe-scoped opening (probe-1 -> ztd-data/ztd-policy-evaluator-6bdb569cb5-v9gqf:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 00:57:47.924: istio-system/probe-1:32882 (ID:63606) -> ztd-data/ztd-policy-evaluator-6bdb569cb5-v9gqf:8080 (ID:14238) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from spire-system: TCP, proxy-less (probe-0 -> tenant-a/tenant-data (tenant-data-677bbbdcf5-nkc98):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:57:59.928: spire-system/probe-0:52896 (ID:38709) <> tenant-a/tenant-data-677bbbdcf5-nkc98:8080 (ID:12963) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from spire-system: plain text, no identity, behind a probe-scoped opening (probe-0 -> tenant-a/tenant-data-677bbbdcf5-nkc98:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 00:58:14.330: spire-system/probe-0:60944 (ID:38709) -> tenant-a/tenant-data-677bbbdcf5-nkc98:8080 (ID:12963) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from spire-system: TCP, proxy-less (probe-0 -> tenant-b/tenant-data (tenant-data-cc44f4d7d-6vsct):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:58:21.919: spire-system/probe-0:53508 (ID:38709) <> tenant-b/tenant-data-cc44f4d7d-6vsct:8080 (ID:11369) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from spire-system: plain text, no identity, behind a probe-scoped opening (probe-0 -> tenant-b/tenant-data-cc44f4d7d-6vsct:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 00:58:36.366: spire-system/probe-0:47582 (ID:38709) -> tenant-b/tenant-data-cc44f4d7d-6vsct:8080 (ID:11369) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from spire-system: TCP, proxy-less (probe-0 -> ztd-data/ztd-connector-gateway (ztd-connector-gateway-7bf5dfcdd4-l7ww5):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:58:44.104: spire-system/probe-0:46962 (ID:38709) <> ztd-data/ztd-connector-gateway-7bf5dfcdd4-l7ww5:8080 (ID:33281) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from spire-system: plain text, no identity, behind a probe-scoped opening (probe-0 -> ztd-data/ztd-connector-gateway-7bf5dfcdd4-l7ww5:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 00:58:58.218: spire-system/probe-0:39856 (ID:38709) -> ztd-data/ztd-connector-gateway-7bf5dfcdd4-l7ww5:8080 (ID:33281) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from spire-system: TCP, proxy-less (probe-0 -> ztd-data/ztd-guard (ztd-guard-6bcdcf4bc6-9787f):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:59:06.287: spire-system/probe-0:33544 (ID:38709) <> ztd-data/ztd-guard-6bcdcf4bc6-9787f:8080 (ID:17285) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from spire-system: TCP, proxy-less (probe-0 -> ztd-data/ztd-guard (ztd-guard-6bcdcf4bc6-9787f):9090), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:59:20.616: spire-system/probe-0:56078 (ID:38709) <> ztd-data/ztd-guard-6bcdcf4bc6-9787f:9090 (ID:17285) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from spire-system: plain text, no identity, behind a probe-scoped opening (probe-0 -> ztd-data/ztd-guard-6bcdcf4bc6-9787f:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 00:59:34.924: spire-system/probe-0:49072 (ID:38709) -> ztd-data/ztd-guard-6bcdcf4bc6-9787f:8080 (ID:17285) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from spire-system: plain text, no identity, behind a probe-scoped opening (probe-0 -> ztd-data/ztd-guard-6bcdcf4bc6-9787f:9090), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 00:59:42.475: spire-system/probe-0:50702 (ID:38709) -> ztd-data/ztd-guard-6bcdcf4bc6-9787f:9090 (ID:17285) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from spire-system: TCP, proxy-less (probe-1 -> ztd-data/ztd-policy-evaluator (ztd-policy-evaluator-6bdb569cb5-v9gqf):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 00:59:49.995: spire-system/probe-1:37740 (ID:2087) <> ztd-data/ztd-policy-evaluator-6bdb569cb5-v9gqf:8080 (ID:14238) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from spire-system: plain text, no identity, behind a probe-scoped opening (probe-1 -> ztd-data/ztd-policy-evaluator-6bdb569cb5-v9gqf:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 01:00:04.448: spire-system/probe-1:42866 (ID:2087) -> ztd-data/ztd-policy-evaluator-6bdb569cb5-v9gqf:8080 (ID:14238) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from ztd-mgmt: TCP, proxy-less (probe-0 -> tenant-a/tenant-data (tenant-data-677bbbdcf5-nkc98):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:00:11.993: ztd-mgmt/probe-0:45310 (ID:17545) <> tenant-a/tenant-data-677bbbdcf5-nkc98:8080 (ID:12963) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from ztd-mgmt: behind a probe-scoped opening (mesh-prober-0 -> tenant-a/tenant-data:8080), expected refused by the destination's proxy, a denial line with both SPIFFE IDs, the opening removed, read 403 RBAC: access denied; layer mesh
  {"authority":"tenant-data.tenant-a.svc:8080","code":403,"destination":"spiffe://zone-a.trust.facis.cloud/ns/tenant-a/sa/tenant-data","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/mesh-prober","termination":null,"time":"2026-12-04T01:00:25.086Z"}; opening removed: yes
- PASS: management-to-data from ztd-mgmt: TCP, proxy-less (probe-0 -> tenant-b/tenant-data (tenant-data-cc44f4d7d-6vsct):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:00:34.435: ztd-mgmt/probe-0:40298 (ID:17545) <> tenant-b/tenant-data-cc44f4d7d-6vsct:8080 (ID:11369) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from ztd-mgmt: behind a probe-scoped opening (mesh-prober-0 -> tenant-b/tenant-data:8080), expected refused by the destination's proxy, a denial line with both SPIFFE IDs, the opening removed, read 403 RBAC: access denied; layer mesh
  {"authority":"tenant-data.tenant-b.svc:8080","code":403,"destination":"spiffe://zone-a.trust.facis.cloud/ns/tenant-b/sa/tenant-data","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/mesh-prober","termination":null,"time":"2026-12-04T01:00:47.348Z"}; opening removed: yes
- PASS: management-to-data from ztd-mgmt: TCP, proxy-less (probe-0 -> ztd-data/ztd-connector-gateway (ztd-connector-gateway-7bf5dfcdd4-l7ww5):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:00:57.112: ztd-mgmt/probe-0:59116 (ID:17545) <> ztd-data/ztd-connector-gateway-7bf5dfcdd4-l7ww5:8080 (ID:33281) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from ztd-mgmt: behind a probe-scoped opening (mesh-prober-0 -> ztd-data/ztd-connector-gateway:8080), expected refused by the destination's proxy, a denial line with both SPIFFE IDs, the opening removed, read 403 RBAC: access denied; layer mesh
  {"authority":"ztd-connector-gateway.ztd-data.svc:8080","code":403,"destination":"spiffe://zone-a.trust.facis.cloud/ns/ztd-data/sa/ztd-connector-gateway","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/mesh-prober","termination":null,"time":"2026-12-04T01:01:09.917Z"}; opening removed: yes
- PASS: management-to-data from ztd-mgmt: TCP, proxy-less (probe-0 -> ztd-data/ztd-guard (ztd-guard-6bcdcf4bc6-9787f):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:01:19.896: ztd-mgmt/probe-0:39054 (ID:17545) <> ztd-data/ztd-guard-6bcdcf4bc6-9787f:8080 (ID:17285) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from ztd-mgmt: TCP, proxy-less (probe-0 -> ztd-data/ztd-guard (ztd-guard-6bcdcf4bc6-9787f):9090), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:01:33.790: ztd-mgmt/probe-0:54466 (ID:17545) <> ztd-data/ztd-guard-6bcdcf4bc6-9787f:9090 (ID:17285) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from ztd-mgmt: behind a probe-scoped opening (mesh-prober-0 -> ztd-data/ztd-guard:8080), expected refused by the destination's proxy, a denial line with both SPIFFE IDs, the opening removed, read 403 RBAC: access denied; layer mesh
  {"authority":"ztd-guard.ztd-data.svc:8080","code":403,"destination":"spiffe://zone-a.trust.facis.cloud/ns/ztd-data/sa/ztd-guard","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://zone-a.trust.facis.cloud/ns/ztd-mgmt/sa/mesh-prober","termination":null,"time":"2026-12-04T01:01:46.672Z"}; opening removed: yes
- PASS: management-to-data from ztd-mgmt: TCP, proxy-less (probe-1 -> ztd-data/ztd-policy-evaluator (ztd-policy-evaluator-6bdb569cb5-v9gqf):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:01:56.195: ztd-mgmt/probe-1:32944 (ID:37907) <> ztd-data/ztd-policy-evaluator-6bdb569cb5-v9gqf:8080 (ID:14238) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- **FAIL**: management-to-data from ztd-mgmt: behind a probe-scoped opening (mesh-prober-1 -> ztd-data/ztd-policy-evaluator:8080), expected refused by the destination's proxy, a denial line with both SPIFFE IDs, the opening removed, read error(no exit code); layer mesh
  no denial line naming the prober in any of the 1 pod(s) the Service selects; opening removed: yes; the exec lost curl's output, so the probe was run again: attempt 1 held no curl exit code (kubectl exec exit 1; kubectl: Error from server (BadRequest): pod mesh-prober-1 does not have a host assigned);attempt 2 held no curl exit code (kubectl exec exit 1; kubectl: Error from server (BadRequest): pod mesh-prober-1 does not have a host assigned);attempt 3 held no curl exit code (kubectl exec exit 1; kubectl: Error from server (BadRequest): pod mesh-prober-1 does not have a host assigned)
- PASS: management-to-data from ztd-mgmt: plain text, no identity, behind a probe-scoped opening (probe-0 -> ztd-data/ztd-guard-6bcdcf4bc6-9787f:9090), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 01:02:40.047: ztd-mgmt/probe-0:36502 (ID:17545) -> ztd-data/ztd-guard-6bcdcf4bc6-9787f:9090 (ID:17285) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from ztd-otel-node: TCP, proxy-less (probe-0 -> tenant-a/tenant-data (tenant-data-677bbbdcf5-nkc98):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:02:48.129: ztd-otel-node/probe-0:43114 (ID:3948) <> tenant-a/tenant-data-677bbbdcf5-nkc98:8080 (ID:12963) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from ztd-otel-node: plain text, no identity, behind a probe-scoped opening (probe-0 -> tenant-a/tenant-data-677bbbdcf5-nkc98:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 01:03:02.740: ztd-otel-node/probe-0:56852 (ID:3948) -> tenant-a/tenant-data-677bbbdcf5-nkc98:8080 (ID:12963) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from ztd-otel-node: TCP, proxy-less (probe-0 -> tenant-b/tenant-data (tenant-data-cc44f4d7d-6vsct):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:03:10.434: ztd-otel-node/probe-0:43048 (ID:3948) <> tenant-b/tenant-data-cc44f4d7d-6vsct:8080 (ID:11369) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from ztd-otel-node: plain text, no identity, behind a probe-scoped opening (probe-0 -> tenant-b/tenant-data-cc44f4d7d-6vsct:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 01:03:24.611: ztd-otel-node/probe-0:53614 (ID:3948) -> tenant-b/tenant-data-cc44f4d7d-6vsct:8080 (ID:11369) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from ztd-otel-node: TCP, proxy-less (probe-0 -> ztd-data/ztd-connector-gateway (ztd-connector-gateway-7bf5dfcdd4-l7ww5):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:03:32.467: ztd-otel-node/probe-0:34998 (ID:3948) <> ztd-data/ztd-connector-gateway-7bf5dfcdd4-l7ww5:8080 (ID:33281) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from ztd-otel-node: plain text, no identity, behind a probe-scoped opening (probe-0 -> ztd-data/ztd-connector-gateway-7bf5dfcdd4-l7ww5:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 01:03:46.625: ztd-otel-node/probe-0:44696 (ID:3948) -> ztd-data/ztd-connector-gateway-7bf5dfcdd4-l7ww5:8080 (ID:33281) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from ztd-otel-node: TCP, proxy-less (probe-0 -> ztd-data/ztd-guard (ztd-guard-6bcdcf4bc6-9787f):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:03:54.463: ztd-otel-node/probe-0:44000 (ID:3948) <> ztd-data/ztd-guard-6bcdcf4bc6-9787f:8080 (ID:17285) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from ztd-otel-node: TCP, proxy-less (probe-0 -> ztd-data/ztd-guard (ztd-guard-6bcdcf4bc6-9787f):9090), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:04:08.751: ztd-otel-node/probe-0:58614 (ID:3948) <> ztd-data/ztd-guard-6bcdcf4bc6-9787f:9090 (ID:17285) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from ztd-otel-node: plain text, no identity, behind a probe-scoped opening (probe-0 -> ztd-data/ztd-guard-6bcdcf4bc6-9787f:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 01:04:22.807: ztd-otel-node/probe-0:37118 (ID:3948) -> ztd-data/ztd-guard-6bcdcf4bc6-9787f:8080 (ID:17285) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from ztd-otel-node: plain text, no identity, behind a probe-scoped opening (probe-0 -> ztd-data/ztd-guard-6bcdcf4bc6-9787f:9090), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 01:04:30.695: ztd-otel-node/probe-0:35260 (ID:3948) -> ztd-data/ztd-guard-6bcdcf4bc6-9787f:9090 (ID:17285) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes
- PASS: management-to-data from ztd-otel-node: TCP, proxy-less (probe-1 -> ztd-data/ztd-policy-evaluator (ztd-policy-evaluator-6bdb569cb5-v9gqf):8080), expected dropped, read denied(28); layer network
  Hubble drop: Dec  4 01:04:38.765: ztd-otel-node/probe-1:58152 (ID:55254) <> ztd-data/ztd-policy-evaluator-6bdb569cb5-v9gqf:8080 (ID:14238) Policy denied DROPPED (TCP Flags: SYN); no new denial line in the destination's proxy
- PASS: management-to-data from ztd-otel-node: plain text, no identity, behind a probe-scoped opening (probe-1 -> ztd-data/ztd-policy-evaluator-6bdb569cb5-v9gqf:8080), expected reset by the destination's proxy (mutual TLS STRICT), the opening removed, read denied(56); layer mesh
  the network let the request through (Hubble: Dec  4 01:04:53.132: ztd-otel-node/probe-1:39218 (ID:55254) -> ztd-data/ztd-policy-evaluator-6bdb569cb5-v9gqf:8080 (ID:14238) to-overlay FORWARDED (TCP Flags: ACK, PSH)) and the destination's proxy reset it: mutual TLS STRICT refuses a caller without a certificate; mutual TLS mode in force: STRICT; opening removed: yes

## 10. Cleanup

- PASS: no fixture, prober or opening of the run remains
  none
- PASS: the zone's policies equal the snapshot taken at the start (NetworkPolicy, CiliumNetworkPolicy, AuthorizationPolicy, the admission policy's spec)
  

## The matrix

| Row | ZT-55 role | Caller's namespace | Legitimate caller | Network layer | Mesh layer | Destination |
|---|---|---|---|---|---|---|
| pdp-adapter-to-tsa | Policy Engine | tenant-a | pdp-adapter-to-tsa-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h) | legitimate labels outside the row's namespace, tsa-policy-engine.ztd-mgmt.svc:8080 denied(28) | — | stand-in |
| atls-gateway-to-cmcd | Attestation (CMC) | tenant-a | atls-gateway-to-cmcd-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h) | legitimate labels outside the row's namespace, cmcd.ztd-mgmt.svc:8080 denied(28) | — | stand-in |
| atls-gateway-to-tcr | TRAIN (resolution) | tenant-a | atls-gateway-to-tcr-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h) | legitimate labels outside the row's namespace, tcr.ztd-mgmt.svc:8080 denied(28) | — | stand-in |
| workloads-to-otel-collector | Observability stack | tenant-a | workloads-to-otel-collector-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h) | legitimate labels outside the row's namespace, otel-collector.ztd-mgmt.svc:4317 denied(28); legitimate labels outside the row's namespace, otel-collector.ztd-mgmt.svc:4318 denied(28) | — | stand-in |
| token-store-to-verification-service | OCM | tenant-a | token-store-to-verification-service-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf) | legitimate labels outside the row's namespace, verification-service.ztd-mgmt.svc:8080 denied(28) | — | stand-in |
| connector-to-openbao | Secret store | tenant-a | connector-to-openbao-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h) | legitimate labels outside the row's namespace, ztd-openbao.ztd-mgmt.svc:8200 denied(28) | — | real |
| token-store-to-openbao | Secret store | tenant-a | token-store-to-openbao-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h) | legitimate labels outside the row's namespace, ztd-openbao.ztd-mgmt.svc:8200 denied(28) | — | real |
| train-writer-to-openbao | Secret store | tenant-a | train-writer-to-openbao-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h) | legitimate labels outside the row's namespace, ztd-openbao.ztd-mgmt.svc:8200 denied(28) | — | real |
| pdp-adapter-to-tsa | Policy Engine | tenant-b | pdp-adapter-to-tsa-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h) | legitimate labels outside the row's namespace, tsa-policy-engine.ztd-mgmt.svc:8080 denied(28) | — | stand-in |
| atls-gateway-to-cmcd | Attestation (CMC) | tenant-b | atls-gateway-to-cmcd-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h) | legitimate labels outside the row's namespace, cmcd.ztd-mgmt.svc:8080 denied(28) | — | stand-in |
| atls-gateway-to-tcr | TRAIN (resolution) | tenant-b | atls-gateway-to-tcr-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h) | legitimate labels outside the row's namespace, tcr.ztd-mgmt.svc:8080 denied(28) | — | stand-in |
| workloads-to-otel-collector | Observability stack | tenant-b | workloads-to-otel-collector-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h) | legitimate labels outside the row's namespace, otel-collector.ztd-mgmt.svc:4317 denied(28); legitimate labels outside the row's namespace, otel-collector.ztd-mgmt.svc:4318 denied(28) | — | stand-in |
| token-store-to-verification-service | OCM | tenant-b | token-store-to-verification-service-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf) | legitimate labels outside the row's namespace, verification-service.ztd-mgmt.svc:8080 denied(28) | — | stand-in |
| connector-to-openbao | Secret store | tenant-b | connector-to-openbao-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h) | legitimate labels outside the row's namespace, ztd-openbao.ztd-mgmt.svc:8200 denied(28) | — | real |
| token-store-to-openbao | Secret store | tenant-b | token-store-to-openbao-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h) | legitimate labels outside the row's namespace, ztd-openbao.ztd-mgmt.svc:8200 denied(28) | — | real |
| train-writer-to-openbao | Secret store | tenant-b | train-writer-to-openbao-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h) | legitimate labels outside the row's namespace, ztd-openbao.ztd-mgmt.svc:8200 denied(28) | — | real |
| pdp-adapter-to-tsa | Policy Engine | ztd-data | pdp-adapter-to-tsa-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h): :8080 200 | unlabelled (service account ztd-policy-evaluator, no row labels), tsa-policy-engine.ztd-mgmt.svc:8080 denied(28) | impostor (row labels, service account pdp-adapter-to-tsa-impostor), tsa-policy-engine.ztd-mgmt.svc:8080 403 | stand-in |
| atls-gateway-to-cmcd | Attestation (CMC) | ztd-data | atls-gateway-to-cmcd-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h): :8080 200 | unlabelled (service account atls-gateway, no row labels), cmcd.ztd-mgmt.svc:8080 denied(28) | impostor (row labels, service account atls-gateway-to-cmcd-impostor), cmcd.ztd-mgmt.svc:8080 403 | stand-in |
| atls-gateway-to-tcr | TRAIN (resolution) | ztd-data | atls-gateway-to-tcr-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h): :8080 200 | unlabelled (service account atls-gateway, no row labels), tcr.ztd-mgmt.svc:8080 denied(28) | impostor (row labels, service account atls-gateway-to-tcr-impostor), tcr.ztd-mgmt.svc:8080 403 | stand-in |
| workloads-to-otel-collector | Observability stack | ztd-data | workloads-to-otel-collector-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h): :4317 200; :4318 200 | n/a (otel-collector.ztd-mgmt.svc): the row selects every pod of ztd-data, so no pod lacks its labels; off the row's ports, otel-collector.ztd-mgmt.svc:8080 denied(28) | n/a (otel-collector.ztd-mgmt.svc): the row admits every identity of ztd-data, so no identity is an impostor | stand-in |
| token-store-to-verification-service | OCM | ztd-data | token-store-to-verification-service-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf): :8080 200 | unlabelled (service account ztd-token-store, no row labels), verification-service.ztd-mgmt.svc:8080 denied(28) | impostor (row labels, service account token-store-to-verification-service-impostor), verification-service.ztd-mgmt.svc:8080 403 | stand-in |
| connector-to-openbao | Secret store | ztd-data | connector-to-openbao-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h): :8200 200 | unlabelled (service account ztd-connector, no row labels), ztd-openbao.ztd-mgmt.svc:8200 denied(28) | impostor (row labels, service account connector-to-openbao-impostor), ztd-openbao.ztd-mgmt.svc:8200 403 | real |
| token-store-to-openbao | Secret store | ztd-data | token-store-to-openbao-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h): :8200 200 | **FAIL** unlabelled (service account ztd-token-store, no row labels), ztd-openbao.ztd-mgmt.svc:8200 error(no | **FAIL** impostor (row labels, service account token-store-to-openbao-impostor), ztd-openbao.ztd-mgmt.svc:8200 error(no | real |
| train-writer-to-openbao | Secret store | ztd-data | train-writer-to-openbao-caller (on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-fztmf; destination on shoot--eco--zerotrust-a-worker-fvsba-z1-785f7-22p4h) | **FAIL** legitimate labels outside the row's namespace, ztd-openbao.ztd-mgmt.svc:8200 error(no | — | real |
| catch-all | any management-plane destination not listed above | tenant-a | — | TCP, proxy-less, istio-system/istiod (istiod-c5499b966-hvl6h):8080 denied(28); TCP, proxy-less, istio-system/istiod (istiod-c5499b966-hvl6h):15010 denied(28); istio-system/istiod (istiod-c5499b966-hvl6h):15012 open, declared opening (proposed); TCP, proxy-less, istio-system/istiod (istiod-c5499b966-hvl6h):15014 denied(28); TCP, proxy-less, istio-system/istiod (istiod-c5499b966-hvl6h):15017 denied(28) | n/a (istio-system/istiod): mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed) | real |
| spire-server | SPIRE control plane | tenant-a | — | TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):8080 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):8081 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):8082 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):8083 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):9443 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):9988 denied(28) | n/a (spire-system/spire-controller-manager-webhook): mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed); n/a (spire-system/spire-server): mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed); n/a (spire-system/spire-server-metrics): mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed) | real |
| tspa | TRAIN (publication) | tenant-a | — | TCP, proxy-less, ztd-mgmt/tspa (tspa):8080 denied(28) | behind a probe-scoped opening, ztd-mgmt/tspa:8080 403 | stand-in |
| catch-all | any management-plane destination not listed above | tenant-b | — | TCP, proxy-less, istio-system/istiod (istiod-c5499b966-hvl6h):8080 denied(28); TCP, proxy-less, istio-system/istiod (istiod-c5499b966-hvl6h):15010 denied(28); istio-system/istiod (istiod-c5499b966-hvl6h):15012 open, declared opening (proposed); TCP, proxy-less, istio-system/istiod (istiod-c5499b966-hvl6h):15014 denied(28); TCP, proxy-less, istio-system/istiod (istiod-c5499b966-hvl6h):15017 denied(28) | n/a (istio-system/istiod): mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed) | real |
| spire-server | SPIRE control plane | tenant-b | — | TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):8080 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):8081 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):8082 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):8083 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):9443 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):9988 denied(28) | n/a (spire-system/spire-controller-manager-webhook): mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed); n/a (spire-system/spire-server): mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed); n/a (spire-system/spire-server-metrics): mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed) | real |
| tspa | TRAIN (publication) | tenant-b | — | TCP, proxy-less, ztd-mgmt/tspa (tspa):8080 denied(28) | behind a probe-scoped opening, ztd-mgmt/tspa:8080 403 | stand-in |
| catch-all | any management-plane destination not listed above | ztd-data | — | TCP, proxy-less, istio-system/istiod (istiod-c5499b966-hvl6h):8080 denied(28); TCP, proxy-less, istio-system/istiod (istiod-c5499b966-hvl6h):15010 denied(28); istio-system/istiod (istiod-c5499b966-hvl6h):15012 open, declared opening (proposed); TCP, proxy-less, istio-system/istiod (istiod-c5499b966-hvl6h):15014 denied(28); TCP, proxy-less, istio-system/istiod (istiod-c5499b966-hvl6h):15017 denied(28) | n/a (istio-system/istiod): mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed) | real |
| spire-server | SPIRE control plane | ztd-data | — | TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):8080 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):8081 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):8082 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):8083 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):9443 denied(28); TCP, proxy-less, spire-system/spire-controller-manager-webhook (spire-server-0):9988 denied(28) | n/a (spire-system/spire-controller-manager-webhook): mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed); n/a (spire-system/spire-server): mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed); n/a (spire-system/spire-server-metrics): mesh: n/a, the destination has no proxy (the SPIRE and Istio control planes are not meshed) | real |
| tspa | TRAIN (publication) | ztd-data | — | TCP, proxy-less, ztd-mgmt/tspa (tspa):8080 denied(28) | behind a probe-scoped opening, ztd-mgmt/tspa:8080 403 | stand-in |
| management-to-data | any data-plane workload (from the management plane) | istio-system | — | TCP, proxy-less, tenant-a/tenant-data (tenant-data-677bbbdcf5-nkc98):8080 denied(28); TCP, proxy-less, tenant-b/tenant-data (tenant-data-cc44f4d7d-6vsct):8080 denied(28); TCP, proxy-less, ztd-data/ztd-connector-gateway (ztd-connector-gateway-7bf5dfcdd4-l7ww5):8080 denied(28); TCP, proxy-less, ztd-data/ztd-guard (ztd-guard-6bcdcf4bc6-9787f):8080 denied(28); TCP, proxy-less, ztd-data/ztd-guard (ztd-guard-6bcdcf4bc6-9787f):9090 denied(28); TCP, proxy-less, ztd-data/ztd-policy-evaluator (ztd-policy-evaluator-6bdb569cb5-v9gqf):8080 denied(28) | plain text, no identity, behind a probe-scoped opening, tenant-a/tenant-data-677bbbdcf5-nkc98:8080 denied(56); plain text, no identity, behind a probe-scoped opening, tenant-b/tenant-data-cc44f4d7d-6vsct:8080 denied(56); plain text, no identity, behind a probe-scoped opening, ztd-data/ztd-connector-gateway-7bf5dfcdd4-l7ww5:8080 denied(56); plain text, no identity, behind a probe-scoped opening, ztd-data/ztd-guard-6bcdcf4bc6-9787f:8080 denied(56); plain text, no identity, behind a probe-scoped opening, ztd-data/ztd-guard-6bcdcf4bc6-9787f:9090 denied(56); plain text, no identity, behind a probe-scoped opening, ztd-data/ztd-policy-evaluator-6bdb569cb5-v9gqf:8080 denied(56) | real |
| management-to-data | any data-plane workload (from the management plane) | spire-system | — | TCP, proxy-less, tenant-a/tenant-data (tenant-data-677bbbdcf5-nkc98):8080 denied(28); TCP, proxy-less, tenant-b/tenant-data (tenant-data-cc44f4d7d-6vsct):8080 denied(28); TCP, proxy-less, ztd-data/ztd-connector-gateway (ztd-connector-gateway-7bf5dfcdd4-l7ww5):8080 denied(28); TCP, proxy-less, ztd-data/ztd-guard (ztd-guard-6bcdcf4bc6-9787f):8080 denied(28); TCP, proxy-less, ztd-data/ztd-guard (ztd-guard-6bcdcf4bc6-9787f):9090 denied(28); TCP, proxy-less, ztd-data/ztd-policy-evaluator (ztd-policy-evaluator-6bdb569cb5-v9gqf):8080 denied(28) | plain text, no identity, behind a probe-scoped opening, tenant-a/tenant-data-677bbbdcf5-nkc98:8080 denied(56); plain text, no identity, behind a probe-scoped opening, tenant-b/tenant-data-cc44f4d7d-6vsct:8080 denied(56); plain text, no identity, behind a probe-scoped opening, ztd-data/ztd-connector-gateway-7bf5dfcdd4-l7ww5:8080 denied(56); plain text, no identity, behind a probe-scoped opening, ztd-data/ztd-guard-6bcdcf4bc6-9787f:8080 denied(56); plain text, no identity, behind a probe-scoped opening, ztd-data/ztd-guard-6bcdcf4bc6-9787f:9090 denied(56); plain text, no identity, behind a probe-scoped opening, ztd-data/ztd-policy-evaluator-6bdb569cb5-v9gqf:8080 denied(56) | real |
| management-to-data | any data-plane workload (from the management plane) | ztd-mgmt | — | TCP, proxy-less, tenant-a/tenant-data (tenant-data-677bbbdcf5-nkc98):8080 denied(28); TCP, proxy-less, tenant-b/tenant-data (tenant-data-cc44f4d7d-6vsct):8080 denied(28); TCP, proxy-less, ztd-data/ztd-connector-gateway (ztd-connector-gateway-7bf5dfcdd4-l7ww5):8080 denied(28); TCP, proxy-less, ztd-data/ztd-guard (ztd-guard-6bcdcf4bc6-9787f):8080 denied(28); TCP, proxy-less, ztd-data/ztd-guard (ztd-guard-6bcdcf4bc6-9787f):9090 denied(28); TCP, proxy-less, ztd-data/ztd-policy-evaluator (ztd-policy-evaluator-6bdb569cb5-v9gqf):8080 denied(28) | behind a probe-scoped opening, tenant-a/tenant-data:8080 403; behind a probe-scoped opening, tenant-b/tenant-data:8080 403; behind a probe-scoped opening, ztd-data/ztd-connector-gateway:8080 403; behind a probe-scoped opening, ztd-data/ztd-guard:8080 403; **FAIL** behind a probe-scoped opening, ztd-data/ztd-policy-evaluator:8080 error(no; plain text, no identity, behind a probe-scoped opening, ztd-data/ztd-guard-6bcdcf4bc6-9787f:9090 denied(56) | real |
| management-to-data | any data-plane workload (from the management plane) | ztd-otel-node | — | TCP, proxy-less, tenant-a/tenant-data (tenant-data-677bbbdcf5-nkc98):8080 denied(28); TCP, proxy-less, tenant-b/tenant-data (tenant-data-cc44f4d7d-6vsct):8080 denied(28); TCP, proxy-less, ztd-data/ztd-connector-gateway (ztd-connector-gateway-7bf5dfcdd4-l7ww5):8080 denied(28); TCP, proxy-less, ztd-data/ztd-guard (ztd-guard-6bcdcf4bc6-9787f):8080 denied(28); TCP, proxy-less, ztd-data/ztd-guard (ztd-guard-6bcdcf4bc6-9787f):9090 denied(28); TCP, proxy-less, ztd-data/ztd-policy-evaluator (ztd-policy-evaluator-6bdb569cb5-v9gqf):8080 denied(28) | plain text, no identity, behind a probe-scoped opening, tenant-a/tenant-data-677bbbdcf5-nkc98:8080 denied(56); plain text, no identity, behind a probe-scoped opening, tenant-b/tenant-data-cc44f4d7d-6vsct:8080 denied(56); plain text, no identity, behind a probe-scoped opening, ztd-data/ztd-connector-gateway-7bf5dfcdd4-l7ww5:8080 denied(56); plain text, no identity, behind a probe-scoped opening, ztd-data/ztd-guard-6bcdcf4bc6-9787f:8080 denied(56); plain text, no identity, behind a probe-scoped opening, ztd-data/ztd-guard-6bcdcf4bc6-9787f:9090 denied(56); plain text, no identity, behind a probe-scoped opening, ztd-data/ztd-policy-evaluator-6bdb569cb5-v9gqf:8080 denied(56) | real |

Per row (`matrix.csv`, decided as the Annex scenario decides it):


```
pdp-adapter-to-tsa green
atls-gateway-to-cmcd green
atls-gateway-to-tcr green
workloads-to-otel-collector green
token-store-to-verification-service green
connector-to-openbao green
token-store-to-openbao failed
train-writer-to-openbao failed
catch-all declared
spire-server green
tspa green
management-to-data failed
```


## Result

**17 check(s) failed.**
