# Zone A's trust-list read through the attested channel, both directions, on kind

Run of 2026-12-08, 17:44 to 18:54 UTC, on a workstation: two kind clusters (`kindest/node` v1.35.8, one
control-plane and one worker each, Cilium v1.20.2 with `cni.exclusive=false`), set up by
`scripts/verify-connector-channel/kind.sh` on top of the two zones of `scripts/verify-atls-gateway/`
(participant zones through `scripts/install-zone`, both attested roles under the one service account
`atls-gateway`, the gateways' TRAIN check on); Envoy v1.36.10; images built from the working tree for
`linux/amd64`. One complete run, at commit `392faa59`, tree clean (`*/environment.json`). Four commits lie
between that commit and this record, `419b44b9`, `0533fbc4`, `50127d01` and `aaced8f4`: they change documents
and comment lines of two zone files of the connector-gateway chart, nothing the run exercised.

**Verdict: every check passed.** The attested gateway's own forty-nine checks first
(`atls-gateway/verdict.txt`, 17:44 to 18:02 UTC), A → B's eight (`a-b/verdict.txt`, 18:05 to 18:09),
B → A's twenty-three (`b-a/verdict.txt`, 18:11 to 18:33), the two measurements, then `role-rows` of the
plane-separation proof on zone A (`plane-separation-a/verdict.txt`).

Reproduce:

```
ZTD_EVIDENCE_DIR=<an empty directory outside the repository> scripts/verify-connector-channel/kind.sh
```

## Environment

| What | Value |
|---|---|
| Kubernetes | v1.35.8 (`kindest/node`), two clusters of two nodes |
| Cilium | v1.20.2, the version the kind zones are set up with (`scripts/verify-atls-gateway/verify.sh`). It is not the zones' version (1.19.6): what this record measures of the network layer is measured on 1.20.2 only |
| Envoy | v1.36.10 |
| Zone A's entry | `ztd-data`, `ztd-edge`: the allow list on, `ingress.peerAllowList.proxy` `http://ztd-connector-gateway:8081`, its one lane a selector to the zone gateway on 8081, refresh 1 minute |
| Zone A's zone gateway | `ztd-data`, `ztd-connector-gateway`: the tunnel port 8081 (`egress.tunnel`), one authority `tspa-public.kind.invalid:30444`, its caller zone A's entry; TLS 1.3 only to zone B's entry |
| Zone B's entry | `ztd-m3-b`, `ztd-edge`: the tunnel's end (`ingress.tunnel`) at the Service `ztd-train/tspa-public`; TLS 1.3 only from the zone gateways |
| Public entry stand-in | zone B, `ztd-train`: read-only, the three documents the reader requests (the list, its credential, the issuer's DID document), an access record per request; resolved in zone B only |

## Result

The checks first executed in this run (`b-a/calls.txt` holds each one's detail):

- **`tunnel-port-network-layer`**: two probe pods with zone A's entry's account `ztd-edge` and not its
  labels, one with another value of the name label, one with no name label. Each: the same pod's `GET`
  to the gateway's port 8080 answered 403 before and after, with the gateway sidecar's denial record of
  that identity from that pod; its `CONNECT` at the tunnel port `connect=000`, curl exit 56 after 10.0 s;
  no record at the tunnel's listener and no denial at the gateway's sidecar other than the 8080 ones; the
  control, a pod like the entry, answered by the listener (404, no route for its own authority, recorded).
  The live `ztd-connector-gateway-tunnel-others` (the deny, `NotIn` `ztd-edge`, port 8081) and
  `allow-intra-plane` are recorded with it, and the running Cilium, v1.20.2: the kind pin, not the zones'
  version.
- **`tunnel-port-mesh-layer`**: a probe pod with the entry's labels and the account `default` (containers
  `istio-validation`, `istio-proxy`, `probe`): `connect=000`, curl exit 56 after 0.01 s, no listener
  record, and the gateway sidecar's denial of `…/sa/default` with `termination`
  `rbac_access_denied_matched_policy[none]`; 403 at port 8080 before and after; the control answered.
- **`unlisted-connect-refused`**: a `CONNECT` for the public entry's authority at zone B's entry with the
  certificate the list does not name: `connect=403`, the decision `denied`, `CHAN-ZONE-UNKNOWN`, naming
  `did:web:connector-x.facis-ztd.local`, zone B's entry's record 403, its nonce absent from the stand-in's
  log; the control with the listed certificate `connect=200 status=200`, its nonce present.

The checks of the earlier record, run again on this base, all passed: `records-per-hop` with TLS 1.3 on
the gateway hop in both directions and for the read (`gateway-hop-tls`, `trust-list-read-tls`),
`trust-list-through-channel` and its `-detects`, `entry-no-lane-out`, `public-entry-limits`,
`trust-list-refusals`, `read-fails-channel-down` (503 `CHAN-TRUST-UNREACHABLE` with zone B's attested
ingress down, restored after), `other-role-unchanged` and its `-detects`, and the rest of
`b-a/verdict.txt`.

The reads: 35 verified by zone A's reader in the B → A part, 0.11 to 0.75 s each (median 0.26 s), and 9
failed, all while a check had cut the route or the channel; 51 tunnel records at zone A's zone gateway
(38 answered 200, 5 answered 404 while the route was removed, 4 answered 503 while the channel was down,
4 refused for another authority: the refusal check's and the three controls of the layer checks) and 29
at zone B's entry pod running at the end (27 answered 200, the unlisted certificate's 403, another
authority's 404).

The reader verifies in full at every refresh, so the stand-in is asked for the three documents about
equally. Its access log of the B → A part (875 records, counted before the file was left out of this
record): from zone B's entry pod at the end of the run, 172 reads of the credential, 172 of the list and
175 of the DID document, all 200; from the addresses written as a cluster address, 116, 116 and 117:
by their times (18:11 to 18:20 UTC, when zone B's entry pod was replaced) the reads of the entry pod
before it, which the redaction does not name, with the three reads the host made in
`public-entry-read-only`. Together 288, 288 and 292; the run this record
replaces had 215 reads of the credential against 6 of the list and 8 of the DID document. The
other 7 records are the probes of `public-entry-read-only` and `public-entry-limits`, all 404.

Two measurements, not checks:

- **`entry-open-without-list`** (`b-a/entry-open-without-list.txt`): zone A's entry upgraded with the allow
  list off answered 200 to a pod with the shared account `atls-gateway`, the egress role's labels and no
  client certificate; with the list on again the same call got no answer (curl exit 56: the TLS handshake
  ends without a client certificate)
  ([the two roles of one namespace](../../atls-gateway.md#the-two-roles-of-one-namespace)).
- **`tunnel-port-from-node`** (`b-a/tunnel-port-from-node.txt`): from the host of the zone gateway's own
  node, a TCP connection to the gateway's pod was made on the tunnel port 8081 and on 8080; from zone A's
  other node neither was answered in 10 s. The deny selects pods and names no host: the gateway's own
  node reaches the port at the network layer and is held by the mesh layer alone
  ([Through the attested channel](../../architecture.md#through-the-attested-channel)). Cilium v1.20.2.

## Findings

- **A placeholder names the wrong pod once.** The two clusters use the same pod range, and the redaction
  names an address by the zone B pod that holds it. The second network probe of zone A had the address of
  a TSPA pod of zone B, so `b-a/calls.txt` writes that probe's address as `<tspa-pod>` in its two 8080
  records. The check compared the addresses themselves before the redaction. No address and no partly
  redacted address is left in the files.
- **`plane-separation-a`**: `role-rows` passed. That proof recorded twelve failures among its other rows,
  none a check of this record: the seven of the earlier records (the attested gateway's public ingress
  policy and the rows that follow from it, the legitimate caller of `atls-gateway-to-cmcd` answered 415)
  and five attributed to the base: the rows `scenario-hooks-to-status-list` and
  `scenario-hooks-to-verification-service` have no probe fixture (two lines each), and the legitimate
  caller of `atls-gateway-to-tcr` reads 404 at the resolver stand-in's `/`. The attribution is a reading
  of the repository, not a measurement: the two rows are in the base's values
  (`deployment/helm/ztd/values.yaml`) and the base's plane-separation proof has no probe fixture for
  them, and this change touches nothing under the plane-separation proof, the attested-gateway proof, the
  zone policy chart, or the values and zone files of the umbrella, attested gateway and resolver charts.
  No run of the base alone was made.
- The second `trust-list-read-tls` line of `b-a/calls.txt` (`none`) is the `-detects` window, with the
  route removed.

The files: `*/verdict.txt`, `*/environment.json` and `*/calls.txt` per direction, `b-a/baseline.json`,
the two measurement files, `atls-gateway/verdict.txt` and `plane-separation-a/`. The per-hop records and
decisions (`.jsonl`) are the run's output and are not committed; the counts above are taken from them.
Cluster, pod and node addresses are written as placeholders.

## Limits

- The gateway and the connector are built from the tree, not pulled by the zones' digests.
- The network layer is measured on Cilium v1.20.2; the zones run 1.19.6.
- The public entry is a stand-in under a name of the `.invalid` domain, with a certificate of the run's CA,
  on its node port rather than 443. It serves the three documents the reader requests; the zones' public
  entry serves a fourth public document, the DID configuration, a fact of that entry read on the zone on
  8 Dec 2026 and not measured here. The refusals of an `http://` location and of TLS 1.2 are made by a
  reader pod beside the stand-ins, not by zone A's entry through the channel.
- Zone A's reader runs every minute here; the zones keep the chart's 5 minutes.
- Two zones on one workstation over kind's Docker network, the zones' evidence the two-zone proof's mock
  evidence, the CAs the run's own (not the two CAs of [the channel's certificates](../../channel-certificates.md)).
- The composition is not installed on the zones.
