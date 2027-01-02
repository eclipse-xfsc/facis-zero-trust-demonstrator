# Participant zones: TRAIN reads and an A→B application request through the attested channel

Records taken on the two participant zones (zone A `zerotrust-a`, zone B `zerotrust-b`, T-Systems Open
Sovereign Cloud) on 17 and 18 December 2026. Rows: ZT-03, ZT-04, ZT-14, ZT-18, ZT-19, ZT-64, ZT-65,
ZT-66, ZT-67, ZT-69, ZT-73; deviation C9.

## 1. TRAIN read on each zone (`train-zone-a/`, `train-zone-b/`)

Each zone's own Trust Content Resolver (release `ztd-tcr`, the one its attested gateway asks) was queried
for the peer zone's gateway with `scripts/train-resolve/zone-read.sh`:

```bash
KUBECONFIG=<zone A kubeconfig> KUBE_CONTEXT=zerotrust-a ZONE=a scripts/train-resolve/zone-read.sh --out train-zone-a
KUBECONFIG=<zone B kubeconfig> KUBE_CONTEXT=zerotrust-b ZONE=b scripts/train-resolve/zone-read.sh --out train-zone-b
```

`verdict.txt`, both zones: 8 checks passed, 0 failed.

| Case | Result |
| --- | --- |
| Cluster is the declared zone (mesh trust domain) | PASS |
| Peer gateway with its recorded measurement | accepted; second verification served from the verifier's cache |
| Another value presented as the peer's measurement | `CHAN-MEASUREMENT-MISMATCH` |
| Peer gateway without a measurement | `CHAN-MEASUREMENT-MISMATCH` |
| Identity in the peer's domain without an entry | `CHAN-MEASUREMENT-UNPUBLISHED` |
| Zone the framework does not declare | `CHAN-ZONE-UNKNOWN` |
| Zone outside the framework's domain | `CHAN-ZONE-UNKNOWN` |

`environment.json` names the cluster (context, `kube-system` namespace UID, Kubernetes version);
`probe.jsonl` holds one record per verification.

## 2. Attested channel A→B (`channel/`)

Both gateways run with the TRAIN check enabled and DID verification required.

- `handshake-zone-a-egress.log`, `handshake-zone-b-ingress.log`: a fresh A→B handshake. Zone A's egress
  and zone B's ingress record `decision: established`, `reason: mutual_attestation`, the same channel
  binding at both ends, TLS 1.3 (`tlsVersion` 772) and a TRAIN lookup at each end.
- `application-zone-a-egress.log`, `application-zone-b-ingress.log`: the handshakes that carried the
  application request below, again with matching bindings at both ends and mutual attestation.
- `application-zone-b-channel-entry.log`: zone B's channel entry (connector gateway behind the attested
  ingress) answered `POST /demo` with HTTP 200 over TLS 1.3 for the request with user agent
  `facis-1797553877` (request ID `80915a13-3238-49b8-85d1-af7a41aabe8f`).
- `application-zone-b-participant.log`: zone B's Participant completed the same request ID with outcome
  `success`, reason `RESOURCE_REPORT_RETURNED`.

The request was sent from a caller in zone A through zone A's connector gateway, whose egress is the
attested channel:

```bash
kubectl -n ztd-data exec deploy/ztd-caller -c caller -- \
  curl -sS -A facis-<id> -H 'Content-Type: application/json' \
  -d '{"resource":"sample-report","action":"read"}' http://ztd-connector-gateway:8080/demo
```

## Scope and limits

- Direction A→B only. B→A is not configured in the zones (deviation C9).
- Zone B keeps its direct entry alongside the channel entry; the channel entry admits only the attested
  ingress's identity.
- Refusal of a tampered channel binding is recorded on kind
  (`docs/evidences/tamper-probe-zone-gateway-kind-2026-12-10`), not in the zones.
- Software (mock) attestation on both gateways.

The address in `channel/application-zone-b-channel-entry.log` (the `upstream` of the entry) is replaced by a
documentation address (RFC 5737, `203.0.113.0/24`); nothing else is changed. That file carries no note of its
own: it is one JSON line of the application's log.
