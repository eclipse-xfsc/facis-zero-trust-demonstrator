# atls-gateway - service
- Role: attested-channel gateway (cmd/connector-gateway), one role per pod, `--config /etc/gateway/gateway.json` (deployment/helm/atls-gateway/templates/workload.yaml:71; config shape templates/_helpers.tpl:138-160).
- Pod runs: the image entrypoint `/atls-gateway --config /etc/gateway/gateway.json`, role `ingress`.
- Test config: gateway.json (ConfigMap) with listen 0.0.0.0:8443, health 0.0.0.0:8081, target/cmcd on `*.test.invalid` names, peerIdentity spiffe://test-zone/gateway;
  fresh throwaway P-256 CA + leaf (URI SAN spiffe://test-zone/gateway) in Secret `-tls` and ConfigMap `-trust`.
  No `attestation`/`train` block: both are optional (cmd/connector-gateway/main.go:50-51, 151-155), and with them the startup check would need a live cmcd and TRAIN.
- cmcd/peer/upstream are dialled only per connection (internal/connectorgateway/gateway.go:204-210), never at start.
- Local docker (`--network none --read-only`): Running for 187 s, 0 restarts, exit code none. No log lines (the gateway logs only channel decisions; a listener or config error would exit 1 with a stderr line).
- First attempt failed with `x509: invalid ECDSA parameters` (LibreSSL explicit-curve key); fixed with named-curve keys, which is what the Secret holds.
- Expected cluster outcome: Running service (readiness /healthz:8081 would pass; not probed by the pod spec).
- Not exercised: the attested handshake and the startup attestation/TRAIN check (need cmcd + peer + TRAIN).
