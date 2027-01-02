# connector
- Real role: the zone's OAuth 2.0 connector, `connector serve` with CONNECTOR_* env, API :8080 and ops :9090 (deployment/helm/connector/templates/deployment.yaml:44-86; values from deployment/helm/values/token-path/zone-a/ztd-connector.yaml).
- Pod runs: image entrypoint `/connector serve`, env as the chart renders it (zone a, signing key connector-at v1), OpenBao token-file auth (the chart's non-kubernetes branch), no verified-presentation files.
- Test config: Secret db url pointing at postgres on a .invalid host (dummy password); Secret with four fresh random 32-byte-hex files (token-hmac, registration-hmac, registrar-secret, openbao-token).
- Local docker (--network none): Running after 126 s, 0 restarts; ops /healthz -> 200, /readyz -> 503 (expected without DB/OpenBao).
  - `"msg":"signer not ready, retrying" ... "transit: public key: request failed"`
  - `"msg":"registrar not seeded, retrying" ... "network is unreachable"` (backoff retries, services/connector/server.go:277-320)
- Expected cluster outcome: Running service (not Ready).
