# verify-mesh-identity

Evidence that the mesh identities of a zone are SPIRE's, on the local kind cluster from
`scripts/dev/kind-cilium-up.sh` (Kubernetes v1.35.8, Cilium 1.20.2 with `cni.exclusive=false`) or on
one of the two participant clusters of zone A and zone B (Kubernetes v1.34.7, Cilium 1.19.6 installed
by the provider with `cni-exclusive=false`, in tunnel mode over VXLAN). `verify.sh` installs the eight
mesh releases of the zone, not the whole zone, from an empty cluster with `scripts/install-zone/install.sh`
(named on its command line), twice, runs the stand-in pods of
`fixtures/stand-ins.yaml` and, on every node with a SPIRE agent, those of `fixtures/svid-on-node.yaml`
and `fixtures/mesh-on-node.yaml`, proves each check below on every node, and tears the zone down again (or, on a participant cluster with the keep
opt-in, records what it leaves installed).

The machinery it shares with `scripts/verify-plane-separation/verify.sh` lives in `scripts/lib/`, which
`verify.sh` sources: `proof.sh` (the CI refusal, the context guard below, the run directory and its
refusal inside the repository, the check and exit accounting, the redaction of addresses) and
`probe.sh` (placement on a node, the HTTP and TCP probes and their outcome classes, the denial log of a
proxy, reads on a node through its Cilium agent, the capture-rule lift for the proxy-less stand-ins, and
the routing check). Moving them there changed no check and no line of the record.

## The run directory

Each run writes its record, `evidence.md` and `environment.json`, to a run directory outside the
repository and prints that directory as the last line of its output, alone, so a caller takes it
with `tail -n 1`:

- `ZTD_EVIDENCE_DIR` when set: created if missing and used as given (a relative path is the
  caller's); a directory inside the repository is refused (exit 125);
- otherwise a new directory per run,
  `${XDG_STATE_HOME:-$HOME/.local/state}/ztd/verify-mesh-identity/<context>/<UTC start>/`, the start
  written `YYYYMMDDTHHMMSSZ`; a run never reuses or changes an earlier run's directory.

On a participant cluster every IPv4 and IPv6 address in the record is written as `<address>`, except
the loopbacks `127.0.0.1` and `::1` and the unspecified `::`, which are no address of the cluster.

**The repository holds no record of a run.** A record is proof of a state at a time: what one
cluster looked like when one commit was run against it. It goes with the task that asked for that
state (its ticket notes), not into the repository, which keeps what lasts: this script and the
description below of what a run shows. A run changes nothing in the repository: `git status` after
it is what it was before.

## What a run shows

`evidence.md` has one section per step, each check written `PASS` or `FAIL` with what it read:

- **Header**: the cluster kind (kind, or the participant cluster with its zone and the keep opt-in),
  the context, the zone file and its trust domain, the commit and whether the tree was dirty, the
  placement (no pod held to istiod's node or to any one node, only the per-node stand-ins and the
  callers of the cross-node refusals placed on purpose), and, for a trust domain ending in
  `.trust.invalid`, that it is interim.
- **0. Preconditions**: the cluster's Kubernetes version against the zone file's
  `zone.kubernetesVersion`, the cluster's Cilium (image and version, `cni-exclusive=false`), the
  Cilium version the zone file records (`cni.cilium.version`) against the tag of the `cilium`
  DaemonSet's image without digest and leading `v` (`cilium-version`: on a difference the check
  fails naming both and says to update the recorded version and to read section 11 as the re-check
  of the CNI chain; not compared, and said so, when the zone file sets `cni.cilium.enabled: false`;
  both values also in `environment.json`, `cluster.ciliumVersion` and `zone.ciliumVersion`), the
  routing check and the inotify limit on every node. The routing check reads `cilium-config` and
  each node's pod range: it fails when the routing mode is `native`, masquerading is on
  (`enable-ipv4-masquerade` or `enable-bpf-masquerade`) and a node's pod range lies outside
  `ipv4-native-routing-cidr`, naming each such node and its range, because a pod on that node would
  reach the pods of other nodes with the node's address, as `remote-node`. It passes in tunnel mode,
  recording `tunnel-protocol` and the masquerading flags, and in native routing whose range covers
  every node's pod range. An absent key is read as Cilium's default, and the record says so
  (`routing-mode` tunnel, `tunnel-protocol` vxlan, `enable-ipv4-masquerade` true,
  `enable-bpf-masquerade` false); a flag that is not a boolean, or a range that is not a network,
  fails the check with the value named. A `cilium-config` that cannot be read, or that holds no
  keys, fails the check with that reason; it is never read as all defaults. **A failed routing check stops the run there**, before the
  clean slate: nothing is uninstalled or installed (a zone the cluster already runs stays as found),
  the record of the preconditions is written and the run exits with the number of failed checks.
- **1. Clean slate** and **2. `install-order-idempotent`**: the zone uninstalled, then installed
  from the empty cluster as the eight mesh releases, named on the installer's command line (a
  participant zone's telemetry releases, `otel-node` and `otel-gateway`, need the demonstrator's client
  certificate and have their own proof, `scripts/verify-observability`), twice, with identical manifests
  (the bootstrap Job of `ztd-openbao` included); every pod Ready in the four namespaces, the
  management plane, the data plane, `spire-system` and `istio-system`, read by the proof itself (a
  run that names its releases does not judge the rest of the zone; a pod that has succeeded and a
  failed pod of a Job are skipped); the store's bootstrap Secret in state `configured` and the verification
  hook's log (each check, a hash of the fixture value, never a value); the installer's pairs
  coupling verdict from the first run (`pairs coupling: … allow rules of zone-policy match the …
  declared pairs`); and the eighth release installed under the mesh default deny: its
  `--wait-for-jobs` succeeded in both runs with `istio-system/default-deny` and the release's own
  rules `allow-ztd-openbao-bootstrap-to-server` and `allow-ztd-verify-openbao-to-server` in place.
- **3.** the identity-band checks of `zone-policy` on the install; **4.** the layout of the control
  planes; **5.** the stand-in pods, each that runs a proxy or fetches an SVID in a service account
  of its own named after the pod, with the capture rule's refusal of the three proxyless ones,
  the per-node SVID stand-ins (`svid-on-<node>` in `spire-system`, one per node with a SPIRE agent,
  unmeshed), the per-node meshed stand-ins (`mesh-on-<node>` in the data plane with their Services and
  their own ServiceAccounts `mesh-on-<node>`),
  each placed on its node by its own node affinity, the proof's own pairs of
  `fixtures/mesh-pairs.yaml` applied before any stand-in is called, and the node the callers of the cross-node
  refusals (`mgmt-caller`, `unregistered`) are placed on: a node with a SPIRE agent other than the
  peer's, preferably not istiod's either; and, on every cluster, a check that no pod of
  `ztd-openbao` (the server and its job pods) carries a node affinity or a node selector.
- **6.** to **12.** the checks of the table below: `svid-over-csi-socket` (with the SPIRE server's
  trust domain, the SVID's SPIFFE ID and the mesh's trust domain agreeing on the zone file's name,
  and, node by node, the SVID of the per-node stand-in in the zone's trust domain, chained to the
  SPIRE CA),
  `native-sidecar-version`, `mesh-identity-issued-by-spire`, `unregistered-workload-cut-off` (the
  refusal across nodes), `traffic-through-the-proxies` (with `mesh-on-every-node`,
  `cross-node-calls` and `stand-in-identities`, below), `default-deny-with-chained-cni` (the cross-plane denial across nodes,
  each refusal naming its layer, `mesh-default-deny` and `cilium-l7-refused-in-planes`, below)
  and
  `control-planes-under-default-deny` (with `metrics-endpoints-answer`: the SPIRE server's 9988 and
  the controller-manager's 8082 answering from the host of the server's node, beside the agents'
  loopback answer on every node).
- **13.** a declared registration without its entry failing the release.
- **14. `registration-inventory`**: the registration inventory by SPIFFE ID. A declared workload is
  a pod that runs in a plane namespace (label `ztd.facis.io/plane`) and holds a SPIFFE certificate;
  the inventory is the set of entries on the SPIRE server; nothing is declared by a written list or
  by what the charts render. The section reads the entries once (`spire-server entry show -output
  json`), then the pods once (every pod of a plane namespace, and every pod elsewhere with an
  `istio-proxy` container or a `csi.spiffe.io` volume), and reads each pod's certificate in use: from
  its proxy (`istioctl proxy-config secret`, the `default` secret; through the proxy's own admin
  endpoint when the pod is not Running) and from an unmeshed Workload API client over the mounted
  socket (`spire-agent api fetch x509`). A reader that ran and failed (the read errors or times
  out) is one failed check of its own, never taken for a pod without a certificate, unless the pod,
  looked up again by name and uid, no longer exists (deleted after the listing: its entry is then
  without a certificate in use, the pod is gone) or is terminating with the reader's container
  stopped (recorded as not running); a reader whose container is not running reads nothing; a
  terminating pod is read like any other while its reader runs (its containers keep running
  through the grace period); the reader list is tab-separated with the socket's mount path last
  and escaped, so no value a pod's author chooses can shift a field; there is no floor on the number matched, so a zone whose
  entries nothing holds, or that has none, passes. First a table of the entries: SPIFFE ID, the pod its
  `k8s:pod-uid` names, whether its namespace carries the plane label and the pod the identity
  label, the certificate read, and one outcome: **matched**; **entry without a certificate in use**
  (the pod is gone, or holds no certificate the proof can read; recorded with the reason, not
  failed); **entry outside a plane namespace** (one failed check); **entry not created by the
  registration rule** (one failed check: no `k8s:pod-uid` selector or a selector the rule does not
  write, a field the rule leaves unset (`admin`, `downstream`, `dns_names`, `federates_with`,
  `hint`, `store_svid`, the TTLs, `expires_at`), a pod without the identity label, a parent other
  than the SPIRE agent of the pod's node, or an ID other than `/ns/<namespace>/sa/<service
  account>` of that pod; an entry whose namespace cannot be told is reported here, not as outside
  a plane; the controller-manager writes one `k8s:pod-uid` selector per entry). Then the reverse list, every certificate read, with its issuer: one that no entry of its own
  pod lists (**certificate without an entry**), one outside a plane namespace (**certificate outside
  a plane namespace**) or one that does not chain to the SPIRE CA is one failed check each. Last,
  **plane pods without an identity**: every pod of a plane namespace from which no certificate was
  read, with its labels, and the control planes' own pods (the namespaces without the injection
  label) on one line; no failure. Then the OpenBao server of the release `ztd-openbao` with the
  outcome of its entry: two checks, the server is a matched declared workload, and no pod of the
  release (server, bootstrap, verification) is a plane pod without an identity; a finished job pod
  is gone to the reader, its entry one without a certificate in use. Rows of the proof's own pods (the
  label `app.kubernetes.io/part-of: verify-mesh-identity` that every fixture carries, or a pod of
  `fixtures/stand-ins.yaml`) are marked `fixture`.
- **15.** the render guards, among them the refusal of a zone file with Cilium and without
  `cni.cilium.version`, and of a version that is not bare `major.minor.patch` (`v1.19.6`).
- **16. Teardown** (kind, a participant cluster without the keep opt-in, or any failed check; 17
  when a check of the record of what remains failed):
  nothing of the zone left behind, then the cluster's CNI read again, unchanged.
- **16. What remains installed** (participant cluster with the keep opt-in and every check passed):
  the CNI read back unchanged, then the eight releases `deployed`, the OpenBao server ready, SPIRE ready on every node, one
  attested agent per node, the three metrics endpoints answering again (server 9988,
  controller-manager 8082, the agents on each node's loopback), nothing of the proof's fixtures left
  (no stand-in pod, Service or ServiceAccount in either plane or in `spire-system`, no per-node
  meshed stand-in, its Service or its ServiceAccount, no `kube-public` pod, no scratch namespace, no
  SPIRE entry for a stand-in identity and no proxy of a plane namespace holding a certificate for
  one, the per-node meshed stand-ins' included: `stand-in entries: none; stand-in certificates:
  none`; every running proxy is read, terminating pods included, and a listing or a read that fails
  is reported there, not taken for none, unless the pod is gone or terminating with its proxy
  stopped), the trust domain in use (marked interim when it ends in `.trust.invalid`). A kept zone
  on an interim trust domain is re-installed with its final
  name once that is confirmed, and is not acceptance evidence until then.
- **Result**: the number of failed checks and whether the zone was kept, and if not, why.

Records written before the `registration-inventory` section existed number the render guards 14
and the teardown or the record of what remains 15 (16 when a check of that record failed); they are
not renumbered.

### What the record proves on every node

Under section 10 two headings show the mesh on every node with a SPIRE agent, on kind and on a
participant cluster alike:

- **`mesh-on-every-node`**: one check per node, that the meshed stand-in `mesh-on-<node>` runs on
  that node and is Ready (its native-sidecar proxy ready), and that its proxy's workload certificate,
  read with `istioctl proxy-config secret`, carries that stand-in's own SPIFFE ID
  (`spiffe://<trust domain>/ns/<data plane>/sa/mesh-on-<node>`: each node's stand-in runs in its own
  service account) and is issued by the SPIRE CA, checked by the same function as `mesh-identity-issued-by-spire`. A node whose stand-in
  is not Ready or holds no SPIRE-issued certificate fails its check, naming the node.
- **`cross-node-calls`**: with the nodes in name order, the stand-in of node *i* calls the one of
  node *(i+1) mod N* through its Service, so every node is a caller and a receiver across a node
  boundary in N calls. Each call is a check that names the caller's node and the receiver's node,
  requires them to differ, records the identity the receiver saw in `X-Forwarded-Client-Cert` and
  requires it to be the caller's own SPIFFE ID, and requires both proxies to count the request as
  mutual TLS: the caller's `istio_requests_total` (reporter `source`) with the receiver's own SPIFFE
  ID as `destination_principal`, the identity the receiver presented in the handshake, and the receiver's
  (reporter `destination`) with `connection_security_policy="mutual_tls"`. With fewer than two
  nodes running a SPIRE agent the check fails, saying that two are needed: the local kind cluster
  has two workers for that reason.

The two refused paths run across nodes too: the unregistered workload's call to the peer (section 9)
and the management-plane caller's call to the peer (section 11) come from a node other than the
peer's, and each check names both nodes and requires them to differ.

### Every stand-in has an identity of its own

Every stand-in of `fixtures/stand-ins.yaml` that runs a proxy or fetches an SVID runs in a service
account of its own, named after the pod (`peer`, `caller`, `unregistered`, `unregistered-svid`,
`ztd-policy-evaluator`, `data-plain`, `pdp-impostor`, `unpaired`, `tsa-policy-engine`, `openbao-standin`,
`mgmt-caller`), so its SPIFFE
ID is `spiffe://<trust domain>/ns/<namespace>/sa/<pod>`. The two `probe` pods hold no identity and
keep their namespace's default account; the per-node SVID stand-ins share the account `stand-in` in
`spire-system`, as their check expects one ID. The caller's checks (`svid-over-csi-socket`,
`mesh-identity-issued-by-spire`, `X-Forwarded-Client-Cert`) expect the caller's own ID,
`spiffe://<trust domain>/ns/<data plane>/sa/caller`, and the identity the peer saw must equal it.

Under section 10 a third heading, **`stand-in-identities`**, has one check per meshed stand-in
(`peer`, `caller`, `ztd-policy-evaluator`, `data-plain`, `pdp-impostor`, `unpaired`, `tsa-policy-engine`,
`openbao-standin`, `mgmt-caller`): its proxy's certificate, read with `istioctl proxy-config
secret`, carries its own SPIFFE ID and is issued by the SPIRE CA. Two checks follow: the lane
`pdp-adapter-to-tsa`'s caller `ztd-policy-evaluator`, the refused caller `data-plain` and the impostor
`pdp-impostor` (the lane's pod labels, its own account) carry three different IDs, and the
management-plane stand-ins `tsa-policy-engine`, `openbao-standin` and `mgmt-caller` carry three
different ones. A missing ID never counts as a different one. The network layer enforces the lanes
by labels; the mesh layer by these identities (`mesh-default-deny`, below).

### The mesh layer: pairs, refusals and the denial log

The zone's mesh refuses every request no pair admits (`zone-policy`'s empty ALLOW policy
`default-deny` in `istio-system`). The matrix lane `pdp-adapter-to-tsa` is admitted by the zone's
own rule `allow-pdp-adapter-to-tsa`; the pairs between the proof's own stand-ins are declared in
**`fixtures/mesh-pairs.yaml`**, `AuthorizationPolicy` resources templated with `__DATA__` and
`__TD__` (the trust domain): `proof-caller-to-peer` (`caller` → `peer`, port 8080) and, rendered
once per call of the cross-node ring, `mesh-on-<node>` (the previous node's `mesh-on-<node>` →
this node's, port 8080). They are applied in section 5 before any stand-in is called and removed
with the stand-ins, by their label `app.kubernetes.io/name: verify-mesh-pairs`. No pair names
`unregistered`, `unregistered-svid`, `pdp-impostor` or `unpaired`.

Every refusal the record writes names its layer. The result is read from curl's own exit code, written
on its standard output, not from the exit status of `kubectl exec` (`scripts/lib/probe.sh`); an attempt
whose output carries none observed nothing and is run again, at most three attempts in all (the check of
that probe says so in the record, with what each such attempt returned), and a probe that never carries
one is `error(no exit code)`, never a refusal.

| Result | Layer | What happened |
|---|---|---|
| `denied(28)`, `denied(56)` | network | the default-deny NetworkPolicy or Cilium dropped or reset the connection; it never reached a proxy, so no proxy logs it |
| `403 RBAC: access denied` | mesh | the destination's proxy refused the caller's identity and wrote one denial line |
| `denied(…)` from a pod without a certificate or without a proxy | handshake | STRICT closed the connection before any identity was known; no denial line names the caller, and the listener's line for the closed connection carries its address (`filter_chain_not_found`) |

Under section 11, **`mesh-default-deny`**: `pdp-impostor` → `tsa-policy-engine` is admitted by the
lane's NetworkPolicy and answered `403 RBAC: access denied`, while `ztd-policy-evaluator` is still served;
`unpaired` → `peer` (inside `ztd-data`, open at the network layer) is answered 403, while `caller`
is served through its pair; `caller` → `peer` `/echo?…&code=403` is the application's own 403, served
by the mesh. Each refused call leaves exactly one denial line on the destination's proxy with both
identities; the served requests and the application's 403 leave none. In section 11 the
`data-plain` → `tsa-policy-engine` refusal is checked to be the network layer's (no denial line on
`tsa-policy-engine`), and in section 9 the unregistered pod's refusal the handshake's (no denial line
names it). Under section 9, **`out-of-mesh-call-blocked-and-logged`**: the proxy-less `probe` in
`ztd-data`, a workload outside the mesh, makes the call `caller` makes
(`http://peer.ztd-data.svc:8080/hostname`, open at the network layer); it is refused, the peer's proxy
writes a line without a source identity, with the probe's address and the detail
`filter_chain_not_found`, and the served call of `caller` leaves no line.

**Reading a denial line.** The destination's proxy writes it to its stdout, the `istio-proxy`
container's log: `kubectl -n <namespace> logs <pod> -c istio-proxy | grep rbac_access_denied`. One
JSON object, written by the `denial-log` provider of the `istiod` release and enabled for refusals
only by `zone-policy`'s `Telemetry` `mesh-default`:

```json
{"authority":"tsa-policy-engine.ztd-mgmt.svc:8080","code":403,"destination":"spiffe://kind.facis-ztd.local/ns/ztd-mgmt/sa/tsa-policy-engine","detail":"rbac_access_denied_matched_policy[none]","flags":"-","source":"spiffe://kind.facis-ztd.local/ns/ztd-data/sa/pdp-impostor","termination":null,"time":"2026-10-29T21:37:58.949Z"}
```

`source` is the caller's SPIFFE ID, `destination` the refusing workload's, `detail` the
authorization decision of an HTTP request (`[none]`: no ALLOW policy matched); a refused TCP
connection carries it in `termination` instead, with `code` 0. A line with an empty `source` is a
caller without an identity, whose connection STRICT closed before authorization: its `detail` is
`filter_chain_not_found`, its `flags` `NR`, and `address` is all it holds of the caller.

## Reading `environment.json`

`commit` and `dirty` describe the code that ran (the checked-out commit and whether the tree had
uncommitted changes); a run is never refused for the state of the tree. `date` and `finished` are
the UTC start and end. `host.kind` is the operator's machine; `tools` and `charts` the versions
used; `images` the images found running. `cluster` is the cluster as found: the context, `kind`
(`kind` or `provider`), the provider, the Kubernetes server version, the nodes, the CNI image and
`ciliumVersion`, the version read off that image; on kind also `kindNodeImage` and `tools.kind`.
`zone` names the zone file, its name and trust domain, `ciliumVersion` (the zone file's
`cni.cilium.version`, empty without Cilium), `trustDomainInterim`, `kept` and, when not kept,
`notKept`. `result.failures` is the failed-check
count, also the exit status. For example:

```bash
d=$(scripts/verify-mesh-identity/verify.sh | tail -n 1)
jq '{commit, dirty, kept: .zone.kept, failures: .result.failures}' "$d/environment.json"
```

## Running it

On kind:

```bash
sudo sysctl -w fs.inotify.max_user_instances=512   # kind hosts: the Istio CNI agent needs it
scripts/dev/kind-cilium-up.sh
scripts/verify-mesh-identity/verify.sh             # destructive: uninstalls the zone first
scripts/verify-mesh-identity/verify.sh --help      # usage; touches nothing
```

On a participant cluster (zone B: `zerotrust-b` and `zone-b.yaml`):

```bash
# torn down at the end, as on kind
KUBE_CONTEXT=zerotrust-a ZTD_CONFIRM_CLUSTER=zerotrust-a \
  ZONE_VALUES=deployment/helm/ztd/zones/zone-a.yaml scripts/verify-mesh-identity/verify.sh
# left installed when every check passed
KUBE_CONTEXT=zerotrust-a ZTD_CONFIRM_CLUSTER=zerotrust-a ZTD_KEEP_ZONE=zerotrust-a \
  ZONE_VALUES=deployment/helm/ztd/zones/zone-a.yaml scripts/verify-mesh-identity/verify.sh
```

The run uninstalls and reinstalls the zone, so before it reads or writes anything it refuses every
context except:

- a kind cluster: the context is named `kind-<name>` and every node's provider ID starts with
  `kind://`;
- a confirmed participant cluster: the context is `zerotrust-a` or `zerotrust-b` and four facts
  hold: `ZTD_CONFIRM_CLUSTER` equals the context name (typed for this run); the context's API
  server host begins with `api.<context>.`; every node's provider ID begins with `onmetal://`; and
  every node name contains `--<context>-`. The last three bind the local context name to the
  cluster it points at, so a renamed context is caught without any address or domain in the
  repository. The zone file's `zone.name` must also be the context's zone (`zone-a` for
  `zerotrust-a`).

**The placement, on every cluster.** No pod the proof creates is held to istiod's node. Three kinds
of placement are made on purpose, the same on kind and on a participant
cluster, with a required node affinity on `kubernetes.io/hostname`:

- the per-node SVID stand-ins (`svid-on-<node>` in `spire-system`, `fixtures/svid-on-node.yaml`), one
  per node with a SPIRE agent, so the SVID is shown on every node;
- the per-node meshed stand-ins (`mesh-on-<node>` with their Services and ServiceAccounts in the data
  plane, `fixtures/mesh-on-node.yaml`), one per node with a SPIRE agent, so the mesh is shown on every node
  and between nodes;
- the callers of the two cross-node refusals (`mgmt-caller` and `unregistered`), applied once the
  peer is scheduled, on the first node in name order with a SPIRE agent that is neither the peer's
  nor istiod's, or, when there is none, the first that is not the peer's (the record says which).
  When no node other than the peer's runs a SPIRE agent, they are left to the scheduler, and the two
  refusal checks pass only if it happens to put the caller on a node other than the peer's.

The scheduler places every other pod. The placement lives in `verify.sh` and its fixtures alone: the
chart, the policies and the zone files carry none of it. The proof needs a pod network that keeps a
pod's address between nodes, which its routing check (section 0) verifies before anything is
uninstalled or installed: a failed routing check stops the run there.

No release of the zone is placed on a node either: the installer sets no node affinity, and section
5 checks that no pod of `ztd-openbao` (the server, the bootstrap Job's and the verification Job's)
carries a node affinity or a node selector, with the server pod among them, so the check cannot pass
on no pod.

Every refusal names what was expected and exits 125; the IONOS cluster and the shared
namespace-only cluster are refused like any other name, whatever `ZTD_CONFIRM_CLUSTER` holds.

**The keep opt-in.** `ZTD_KEEP_ZONE` set to the context name leaves the zone installed on a
participant cluster, and only when every check passed: the teardown section is replaced by "What
remains installed", which records the eight releases `deployed`, the OpenBao server ready, the SPIRE server and the
controller-manager ready, the agent and CSI driver DaemonSets ready on every node, one attested
agent per node, the metrics endpoints answering (server 9988, controller-manager 8082, the agents on
each node's loopback), nothing of the proof's fixtures left in the zone, and the trust domain in use
(marked interim when it ends in `.trust.invalid`), after the cluster's CNI as found is read again.
Each of those is a check too; if one fails, the run tears the zone down after all. The zone counts
as kept only once its record is written to the run directory: an interrupt before then, or a failed
write, tears it down too. Two cases differ in what a run that does not keep the zone leaves behind.
A run that stops before section 1 (a failed routing check, or an error, INT or TERM among the
preconditions) has uninstalled and installed nothing, so it leaves the cluster as found, a zone the
cluster already runs included, kept or not. A run past section 1 that ends without the opt-in, with a
failed check, or early (an error, INT or TERM) tears down what it installed: on a participant cluster
the exit trap uninstalls the releases and deletes `ztd-system`. `zone.notKept` in `environment.json`
says which case a run was. The keep opt-in is refused on kind (exit
125), and any value other than the context name is refused. The evidence and `environment.json`
(`zone.kept`, `zone.notKept`) say whether the zone was kept and, if not, why. A zone kept on an
interim trust domain is re-installed with the final name once it is confirmed, and is not acceptance
evidence until then.

A kept zone holds the eight mesh releases only: the clean slate uninstalls the whole zone, the
telemetry releases `otel-node` and `otel-gateway` included, and so are the other releases the zone file
opts into (on zone A the guard, the attester, the TCR resolver, the revocation services and the tenants;
on zone B the attester and the TCR resolver); the proof installs the eight back, not those. `install.sh plan` lists them all. The
uninstall of the umbrella also deletes the plane namespaces, and with them the zone's telemetry client
certificate and the attester's signed material. After a kept-zone run, copy the certificate in again from the
demonstrator side, then install the two releases:

```bash
ZONE_VALUES=deployment/helm/ztd/zones/ionos.yaml KUBE_CONTEXT=<the demonstrator cluster's context> \
  TELEMETRY_ZONES=zone-a=zerotrust-a scripts/install-zone/install.sh telemetry-client-certs
KUBE_CONTEXT=zerotrust-a ZONE_VALUES=deployment/helm/ztd/zones/zone-a.yaml \
  scripts/install-zone/install.sh install otel-node otel-gateway
```

(zone B: `zone-b`, `zerotrust-b`, `zones/zone-b.yaml`). The installer refuses the two releases
while the zone file leaves `telemetryExport.entry` or `telemetryExport.revocationStatusListUrl`
empty, as before the demonstrator role is installed. After them come the zone's remaining releases. One command does not
install them all: the deleted namespaces also held the Secrets, the databases and the services they need.

- The attester and the TCR resolver, on both zones: `install ztd-estserver ztd-cmcd ztd-tcr`, with
  `ATTESTATION_MATERIAL` set to the signed material ([scripts/install-zone](../install-zone/README.md)).
- The guard, on zone A, and the token path it calls, which the clean slate removed with its namespace.
  The guard is ready only while the token path answers, and `scripts/install-token-path/install.sh`
  needs the guard's release there first. So put the guard in without waiting (`install.sh render
  ztd-guard` with `RENDER_DIR`, then `helm --kube-context <zone A's context> upgrade --install ztd-guard
  deployment/helm/guard -n ztd-data` with the values it writes and no `--wait`), not with `install ztd-guard`, which waits and rolls it back; then install the token path.
- The revocation services, on zone A: `ztd-status-list`, `ztd-verification-service` and
  `ztd-seed-credential`, each by name after the phase of `scripts/install-zone/provision-revocation.sh`
  it depends on (the script's header gives the order).
- The tenants, on zone A: `install ztd-tenant-tenant-a ztd-tenant-tenant-b`.

A kept zone is removed by hand with:

```bash
KUBE_CONTEXT=zerotrust-a ZONE_VALUES=deployment/helm/ztd/zones/zone-a.yaml scripts/install-zone/install.sh uninstall
kubectl --context zerotrust-a delete namespace ztd-system
```

A re-run of the proof on a cluster that holds a kept zone needs neither: its clean-slate section
uninstalls the zone first and proceeds as from an empty cluster.

The script reads the cluster's CNI and never writes it: the Cilium DaemonSet (image, generation)
and `cilium-config` (resource version) are read before the clean slate and checked unchanged:
with the keep opt-in, as a check of the record of what remains, before the zone is declared kept;
otherwise after the uninstall. The inotify instance limit is read on every node, through the node's
own Cilium agent (`kubectl -n kube-system exec <cilium pod> -c cilium-agent -- cat
/proc/sys/fs/inotify/max_user_instances`), and must be 512 or more everywhere; on kind every node
shares this machine's kernel, hence the `sysctl` above.

It takes no arguments: `--help` or `-h` prints the usage, any other argument prints it and exits 125,
in both cases before the cluster is touched.

| Check | What it proves |
|---|---|
| `install-order-idempotent` | the eight releases install from an empty cluster with no manual step, every pod is Ready, every SPIRE and Istio image is pinned by digest, and a second run leaves every release's manifest identical; the installer's pairs coupling held, and `ztd-openbao`'s `--wait-for-jobs` succeeds under the mesh default deny through the release's own pairs |
| `svid-over-csi-socket` | a labelled pod mounts `csi.spiffe.io` and gets over that socket the SVID of its service account in the zone's trust domain, chained to the SPIRE CA; an unlabelled pod gets no entry and no SVID; on every node with a SPIRE agent a per-node stand-in (`svid-on-<node>`, one per node, unmeshed, in `spire-system`, placed by its own node affinity) is Ready and gets over its node's socket `spiffe://<trust domain>/ns/spire-system/sa/stand-in`, chained to the SPIRE CA, one check per node |
| `native-sidecar-version` | the server is 1.33 or later; the proxy is an init container with `restartPolicy: Always` |
| `mesh-identity-issued-by-spire` | read with `istioctl proxy-config secret`: the proxy's certificate has `O = SPIRE`, the SPIRE CA as issuer, the SVID's URI SAN; its `ROOTCA` bundle is the SPIRE CA, and istiod's CA did not issue it; a pod that chooses its injection templates, brings its own proxy without the SPIRE socket, or runs Istio's agent under another container name is refused at admission; so is, under the capture rule (`capture-at-injector-defaults`), a pod that excludes an application port from the capture, switches the capture off (`NONE`), moves the status port, overrides its proxy's configuration, opts out of injection, swaps its proxy's image or brings its own `istio-proxy` container, and, under the proxy rule, an `istio-proxy` of another image on the SPIRE socket, a second proxy under another name, and an `istio-proxy` of the injector's image with its own `postStart` hook or `NET_ADMIN` (next to the same pre-set status with nothing added, admitted), and, under the socket rule, an `istio-proxy` that mounts the SPIRE socket volume with a `subPath`, while a pod annotated `prometheus.io/scrape` and `prometheus.io/port` is admitted with the injector's `ISTIO_PROMETHEUS_ANNOTATIONS`, while an ordinary pod is admitted carrying the injector's status-port exclusion and `REDIRECT`, and the istiod and `istio-cni` pods, which opt out of injection, are admitted in `istio-system` (no injection label) and refused in the data plane; a label added to a running pod is admitted (an update is checked for what it changes), an added excluded port refused, the same through the `pods/status` subresource refused, a status update that changes no annotation admitted, and the removal of `sidecar.istio.io/status` from a running injected pod refused; outside the plane namespaces istiod's 15012 is not reachable; a certificate signed with istiod's CA key for the caller's SPIFFE ID is refused by the meshed peer with a TLS alert (up to three tries, each recorded with its HTTP code, none answered: any code other than `000` fails the check, and the alert must be in curl's own error line; under TLS 1.3 the alert races the client's request, which can meet the closed connection first), the caller's SPIRE SVID accepted |
| `unregistered-workload-cut-off` | an unlabelled pod's proxy has no certificate, its application never starts, and the peer refuses a call from its network namespace, on another node than the peer's, under STRICT, in the handshake (no denial line names it: it presents no identity; the listener's line for the closed connection carries its address); the same call from the proxy-less `probe`, a workload outside the mesh, is refused and logged the same way (`out-of-mesh-call-blocked-and-logged`); the labelled pod's call succeeds and leaves no line |
| `traffic-through-the-proxies` | the peer sees the caller's own SPIFFE ID (`sa/caller`) in `X-Forwarded-Client-Cert`; `xfcc-sanitized`: a forged `X-Forwarded-Client-Cert` the caller sends is replaced by the peer's proxy (`zone-policy`'s `EnvoyFilter` `xfcc-sanitize-set`), the peer sees the caller's own ID only; `guard-admitted`: the guard chart's pods, created as a server-side dry run in the data plane, are injected and admitted by `proxy-takes-spire-socket` with `PROXY_CONFIG` `{}`; both proxies count the request, as mTLS; `mesh-on-every-node`: on every node with a SPIRE agent a meshed stand-in is Ready with a SPIRE-issued proxy certificate, one check per node; `cross-node-calls`: every node's stand-in calls the next node's, and each call crosses nodes, carries the caller's SPIFFE ID to the receiver and is counted as mTLS by both proxies; `stand-in-identities`: every meshed stand-in's proxy holds a SPIRE-issued certificate for its own service account, and the lane's caller and the refused callers carry different IDs |
| `default-deny-with-chained-cni` | the Istio plugin is chained after Cilium on every node, `cni-exclusive=false`, and the umbrella's cross-plane denial (from another node than the peer's) and matrix lane hold with the proxies in place, each refusal recorded with its layer (`data-plain` → `tsa-policy-engine` a network-layer denial without a mesh log); `mesh-default-deny`: an impostor with the lane's labels and a registered neighbour without a pair are refused by the mesh with `RBAC: access denied` and one denial line each carrying both SPIFFE IDs, while the lane's caller, the proof's pair and an application's own 403 are served with no line; `cilium-l7-refused-in-planes`: every case of `fixtures/cilium-l7.yaml` (which also holds the cases of the rule's test against a bare API server) is sent to the API server and recorded with its outcome and message: Cilium policies in the data plane and cluster-wide with an `http` rule (in `spec`, in an entry of `specs`, and as an update of an admitted L3/L4 policy), a `kafka` rule in `specs`, `l7proto`, a `listener`, `serverNames`, `terminatingTLS` and `originatingTLS`, and a CiliumEnvoyConfig in the data plane and a CiliumClusterwideEnvoyConfig, each refused by `zone-policy`'s rule `l7-owner-is-the-mesh` (naming the field; `kafka` and `l7proto` by the CRD schema instead on 1.20 CRDs, which do not define them); a policy with only a `dns` egress rule and an L3/L4 policy admitted and then deleted; an `http` policy and an Envoy configuration in `default` (no plane label), sent as server-side dry runs, not refused by the rule; and no Cilium policy or Envoy configuration of the section left |
| `control-planes-under-default-deny` | `spire-system` and `istio-system` hold only the declared openings (exactly that set; in `spire-system` also `allow-observability-scrape-ingress` when the zone file enables `networkPolicy.observabilityScrape`); no SPIRE pod has a sidecar; every agent is attested; the proxies are SYNCED; a stand-in pod's TCP probes to the SPIRE server and istiod on every port but istiod's xDS port are denied; the agents' metrics port listens on each node's loopback only and answers there with `spire_agent` samples; `metrics-endpoints-answer`: the SPIRE server's metrics (pod port 9988) answer with `spire_server_` samples and the controller-manager's (8082) with `controller_runtime_` samples, read from the host of the server pod's node through its Cilium agent (read-only `kubectl exec`, no lane, no pod), while the same ports stay denied from both planes |
| `registration-inventory` | every entry on the SPIRE server, by SPIFFE ID, next to the pod its `k8s:pod-uid` names and the certificate in use read from that pod: matched, or without a certificate in use (recorded); no entry outside a plane namespace and none not created by the registration rule (the `k8s:pod-uid` of a labelled plane pod, the agent of its node as parent, the template's ID); every certificate in use read from the pods (proxies and Workload API clients) has an entry of its own pod, sits in a plane namespace and chains to the SPIRE CA; the plane pods without an identity listed |

It also shows the identity-band checks of `zone-policy` passing on the install and failing the
release when a declared registration has no entry, the render guards (no trust domain, Kubernetes
below 1.33, no Cilium, a `planes.namespaceLabels` key the umbrella sets itself; and, for every
shipped zone file, the DNS bypass on its resolver port, the webhook relay `fromEndpoints` only where
the file names it, and its namespace labels on every namespace), and a teardown in reverse order that deletes `ztd-system` last and leaves
no plane, control-plane or release namespace, no SPIRE or Istio CRD and no admission webhook
behind. The registration-failure step labels `kube-public` (ignored by the controller-manager on
every cluster) as a plane for its duration, and unlabels and empties it again.

Needs `kind` (on kind), `kubectl`, `helm` (v4.3.0), the `cilium` CLI, `istioctl` 1.31.5, `jq`, `openssl`,
`python3` with PyYAML and `git`; the versions are recorded in `environment.json`. The umbrella's
dependencies must be built first, or release `ztd` does not render (the two `helm` commands of
"Upgrading a zone in place" in `scripts/install-zone/README.md`). It refuses to run under
CI (`CI` set): the evidence is the record of a run on a cluster, never written by a pipeline. The
exit status is 0 when every check passed, the number of failed checks (1 to 124, capped at 124)
otherwise, 125 when the run was refused or not started (an argument, `CI`, the context guard, a
run directory inside the repository: nothing written), and 130 or 143 when it was interrupted.

The stand-in pods run the images the umbrella's own verification uses (agnhost, curl) and SPIRE's
agent image as the Workload API client; nothing about them is consumed by a zone.

Three stand-ins have no proxy (`unregistered-svid` and the two `probe` pods): they opt out of
injection, which the capture rule refuses in a plane namespace. The proof shows them refused as
written, creates them with only the capture validation lifted from `proxy-takes-spire-socket`, puts
the validation back unchanged and shows them refused again, all in section 5 of the evidence. The
refusals are asked with a server-side dry-run create of a renamed copy of the three, so each is a
real admission request even once the stand-ins exist. Each API server replica takes up a policy
change on its own (a provider's control plane runs more than one), so the create is retried while
the capture rule still refuses it, and the check of the restore requires the refusal to hold five
times in a row, a second apart; the validation is lifted for at most about 45 seconds. The lift is
of the whole policy, not of the three stand-ins alone: in that window, plus the time each API server
replica takes to take up the restore, any pod created in any injected plane namespace is admitted
without a proxy (the template, socket and proxy rules stay in force), a known exposure that the restore
and the five refusals bound but do not narrow. If the run
exits while the validation is lifted (an interrupt included), its exit trap puts the validation
back, and says so on stderr when it cannot. A run killed outright (SIGKILL, out-of-memory, a reboot)
runs no trap and leaves the policy without the validation. This proof heals that itself, since
section 1 uninstalls the zone and section 2 installs it again; `verify-plane-separation`, which
installs nothing, refuses to start and names the restore (its README, "Safety and cleanup"). When the
policy holds no capture validation at the lift, the creation check fails and its detail names that
restore. Lift and restore are JSON patches, so after any run on a cluster the field manager `kubectl-patch`
owns `.spec.validations` of the policy; a later `helm upgrade` of `zone-policy` (and so
`scripts/install-zone/install.sh install`) whose chart changes a validation stops on that conflict until
the restore above, with `--force-conflicts`, takes the field back (`docs/troubleshooting.md`). The status port the
admitted-pod check expects is read from the installed `zone-policy` release
(`helm get values --all`), not from the chart's defaults.

## The CNI chain after a Cilium upgrade

The per-node reading of the CNI chain (`lib/cni-chain.sh`: each node's conflist read through its Istio
CNI agent, the Istio plugin required after Cilium) is shared with
`scripts/verify-cni-chaining-upgrade`, which proves on kind that the chain survives a Cilium upgrade.
On the participant clusters Cilium is the provider's and is upgraded without notice
([OSC environment](../../docs/environments/osc.md#1-cni-verify-the-providers-cilium)): re-running this proof
after a provider upgrade of Cilium is the re-check of the chain there (section 11,
`default-deny-with-chained-cni`).
