# access-runner
- Real role: privileged-operations runner, a Deployment serving HTTPS :8443 with `--config=/etc/access-runner/config.json` (deployment/helm/access/templates/runner.yaml:106; config rendered at runner.yaml:72-84; cmd/access-runner/main.go).
- Pod runs: the image entrypoint `/access-runner --config=/etc/access-runner/config.json`, same mount paths as the chart.
- Test config: ConfigMap config.json (target zone-b/facis-ztd, one approver with a fresh throwaway P-256 public JWK, plane ztd-data, Keycloak/JWKS at *.invalid, kube API https://kubernetes.default.svc, no CA files); Secret with a fresh self-signed P-256 TLS cert/key and a dummy client secret. Keycloak, JWKS and the kube API are only called per request, never at startup.
- Local docker (--network none): Running after 210 s, 0 restarts; GET https://127.0.0.1:8443/healthz -> 200.
  - `"msg":"access runner listening","addr":":8443","target":"zone-b/facis-ztd"`
- Note: a cert made with macOS LibreSSL failed (`x509: invalid ECDSA parameters` -> "listener stopped"); the Secret holds an OpenSSL 3 named-curve cert.
- Expected cluster outcome: Running service.
