# Zero Trust Connector routing (ZT-26) on zerotrust-b, role ingress

Run 20261211T112821Z-96935, started 2026-12-11T11:28:20Z, commit 73ca187e6862ea5921e427f33e6dc9561e54a9c3.
Zone file: deployment/helm/ztd/zones/zone-b.yaml; route namespace ztd-data; trust domain zone-b.trust.facis.cloud.

## stand-ins

- PASS: the caller (service account backend) and the impostor (route-impostor, same labels) are ready in ztd-data
  

## direct-path

- PASS: the caller's direct https attempt at <address>:443, around the gateway, is dropped by the network layer
  outcome: denied(28); probe window 2026-12-11T11:28:37Z..2026-12-11T11:28:48Z; Hubble: Dec 11 11:28:45.444: ztd-data/route-backend:55420 (ID:11296) <> <address>:443 (world) Policy denied DROPPED (TCP Flags: SYN)
- PASS: the caller cannot reach ztd-m3-b/ztd-connector:8080/http directly (dropped by the network layer)
  outcome: denied(28); probe window 2026-12-11T11:29:16Z..2026-12-11T11:29:40Z; Hubble: Dec 11 11:29:34.628: ztd-data/route-backend:51476 (ID:11296) <> ztd-m3-b/ztd-connector-7f5b8cf56d-gzdbj:8080 (ID:9004) Policy denied DROPPED (TCP Flags: SYN)
- PASS: the caller cannot reach ztd-m3-b/ztd-guard:8080/http directly (dropped by the network layer)
  outcome: denied(28); probe window 2026-12-11T11:30:08Z..2026-12-11T11:30:33Z; Hubble: Dec 11 11:30:27.204: ztd-data/route-backend:47732 (ID:11296) <> ztd-m3-b/ztd-guard-69ffdd4ff5-vxz9h:8080 (ID:41181) Policy denied DROPPED (TCP Flags: SYN)
- PASS: the caller cannot reach ztd-m3-b/ztd-participant:8080/http directly (dropped by the network layer)
  outcome: denied(28); probe window 2026-12-11T11:31:02Z..2026-12-11T11:31:26Z; Hubble: Dec 11 11:31:20.486: ztd-data/route-backend:39504 (ID:11296) <> ztd-m3-b/ztd-participant-bfcfb4ff8-zkrr9:8080 (ID:1289) Policy denied DROPPED (TCP Flags: SYN)
- PASS: the caller cannot reach ztd-m3-b/ztd-protected-resource:8080/http directly (dropped by the network layer)
  outcome: denied(28); probe window 2026-12-11T11:31:55Z..2026-12-11T11:32:20Z; Hubble: Dec 11 11:32:14.120: ztd-data/route-backend:40462 (ID:11296) <> ztd-m3-b/ztd-protected-resource-688bd9f4f7-wk8hg:8080 (ID:35979) Policy denied DROPPED (TCP Flags: SYN)
- PASS: the caller cannot reach ztd-m3-b/ztd-token-store:8080/http directly (dropped by the network layer)
  outcome: denied(28); probe window 2026-12-11T11:32:48Z..2026-12-11T11:33:13Z; Hubble: Dec 11 11:33:07.140: ztd-data/route-backend:37666 (ID:11296) <> ztd-m3-b/ztd-token-store-5ddfcd477f-mjf9q:8080 (ID:5085) Policy denied DROPPED (TCP Flags: SYN)

## entry

- PASS: the entry ztd-m3-b/ztd-edge routes every request to one upstream
  8443 {'prefix': '/'} upstream;cluster upstream ztd-participant 8080
- PASS: every port exposed outside the cluster is the entry's or a declared bypass's, and every declared one is exposed
  exposed: ztd-m3-b/ztd-edge:443/TCP ztd-train/train-zone-manager-dns:53/TCP ztd-train/train-zone-manager-dns:53/UDP ztd-train/tspa-public:443/TCP ztd-wallet/ocm-wallet-edge:443/TCP; undeclared: none; declared but absent: none
- PASS: declared entry ztd-train/train-zone-manager-dns: trust.facis.cloud SOA answers NOERROR over UDP and TCP
  UDP NOERROR, TCP NOERROR
- PASS: declared entry ztd-train/train-zone-manager-dns: example.com A answers REFUSED over UDP and TCP
  UDP REFUSED, TCP REFUSED
- PASS: declared entry ztd-train/train-zone-manager-dns is held to its declared scope
  2 assertion(s), all required
- PASS: declared entry ztd-train/tspa-public: a TLS 1.2 handshake is refused
  curl exit 35
- PASS: declared entry ztd-train/tspa-public: GET /.well-known/did.json answers 200
  answered 200
- PASS: declared entry ztd-train/tspa-public: GET the trust list of trust.facis.cloud answers 200 with a JSON or XML body
  answered 200 application/json
- PASS: declared entry ztd-train/tspa-public: GET the VC of trust.facis.cloud's trust list answers 200 with a credential valid now
  answered 200 application/json; valid from 2026-12-09T10:43:59+01:00 until 2027-01-08T10:43:59+01:00
- PASS: declared entry ztd-train/tspa-public: PUT /tspa-service/tspa/v1/trustframework/route-probe (with a body) answers 404/405
  answered 404
- PASS: declared entry ztd-train/tspa-public: DELETE /tspa-service/tspa/v1/trustframework/route-probe answers 404/405
  answered 404
- PASS: declared entry ztd-train/tspa-public: PUT /tspa-service/tspa/v1/init/json/route-probe/trust-list (with a body) answers 404/405
  answered 404
- PASS: declared entry ztd-train/tspa-public: PUT /tspa-service/tspa/v1/init/xml/route-probe/trust-list (with a body) answers 404/405
  answered 404
- PASS: declared entry ztd-train/tspa-public: PUT /tspa-service/tspa/v1/route-probe/trust-list/tsp (with a body) answers 404/405
  answered 404
- PASS: declared entry ztd-train/tspa-public: PATCH /tspa-service/tspa/v1/route-probe/trust-list/tsp/route-probe (with a body) answers 404/405
  answered 404
- PASS: declared entry ztd-train/tspa-public: DELETE /tspa-service/tspa/v1/route-probe/trust-list/tsp/route-probe answers 404/405
  answered 404
- PASS: declared entry ztd-train/tspa-public: DELETE /tspa-service/tspa/v1/route-probe/trust-list answers 404/405
  answered 404
- PASS: declared entry ztd-train/tspa-public: PUT /tspa-service/tspa/v1/route-probe/did (with a body) answers 404/405
  answered 404
- PASS: declared entry ztd-train/tspa-public: DELETE /tspa-service/tspa/v1/route-probe/did answers 404/405
  answered 404
- PASS: declared entry ztd-train/tspa-public: POST /tspa-service/tspa/v1/route-probe/trust-list (with a body) answers 404/405
  answered 404
- PASS: declared entry ztd-train/tspa-public: POST /tspa-service/tspa/v1/route-probe/vc/trust-list (with a body) answers 404/405
  answered 404
- PASS: declared entry ztd-train/tspa-public: POST /.well-known/did.json (with a body) answers 404/405
  answered 405
- PASS: declared entry ztd-train/tspa-public: GET /tspa-service/actuator/health answers 404/405
  answered 404
- PASS: declared entry ztd-train/tspa-public: GET /tspa-service/api/docs answers 404/405
  answered 404
- PASS: declared entry ztd-train/tspa-public is held to its declared scope
  18 assertion(s), all required
- PASS: declared entry ztd-wallet/ocm-wallet-edge: a TLS 1.2 handshake is refused
  curl exit 35
- PASS: declared entry ztd-wallet/ocm-wallet-edge: GET /.well-known/did.json answers 200
  answered 200
- PASS: declared entry ztd-wallet/ocm-wallet-edge: GET /.well-known/jwks.json answers 200
  answered 200
- PASS: declared entry ztd-wallet/ocm-wallet-edge: GET / answers 404
  answered 404
- PASS: declared entry ztd-wallet/ocm-wallet-edge: GET /.well-known/openid-configuration answers 404
  answered 404
- PASS: declared entry ztd-wallet/ocm-wallet-edge: POST /.well-known/did.json (with a body) answers 404/405
  answered 405
- PASS: declared entry ztd-wallet/ocm-wallet-edge is held to its declared scope
  6 assertion(s), all required

## exemptions

- PASS: DNS (declared bypass, name resolution): the caller resolves cluster names through the resolver lane
  names: kubernetes.default.svc.cluster.local
- PASS: observability export (declared bypass, ZT-26): the caller reaches a stand-in with the row's labels and identity on 4318 in ztd-mgmt
  outcome: 200 otlp-http-stand-in

Objects this run created (removed on exit): ztd-data/serviceaccount/backend ztd-data/serviceaccount/route-impostor ztd-data/pod/route-backend ztd-data/pod/route-impostor ztd-mgmt/serviceaccount/otel-collector ztd-mgmt/pod/route-otel-stand-in ztd-mgmt/service/route-otel-stand-in.

Result: 0 failed check(s).
