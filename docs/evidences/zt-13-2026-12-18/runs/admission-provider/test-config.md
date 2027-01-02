# admission-provider - service
- Role: Gatekeeper external-data provider that verifies image signatures; HTTPS :8443 (mTLS from Gatekeeper), metrics/health :9090 (deployment/helm/admission/templates/deployment.yaml:32-76; trust.yaml; services/admission-provider/main.go:27-37).
- Pod runs: `/admission-provider --request-timeout=1s` (chart default args; no plain-http registry, no registry auth), default file paths.
- Test config: Secret `-tls` (fresh throwaway P-256 server pair), ConfigMap `-client-ca` (throwaway CA cert standing in for Gatekeeper's), ConfigMap `-trust` policy.json
  {repositories: [ghcr.io/eclipse-xfsc/facis-zero-trust-demonstrator], publicKeys: fresh throwaway P-256 public key}.
- Local docker (`--network none --read-only`): Running for 90 s, 0 restarts. Logs:
  `trust policy loaded ... repositories:1 keys:1` / `TLS material loaded` / `admission-provider listening addr=:8443 metrics=:9090`.
- Expected cluster outcome: Running service. Registry lookups (its per-request work) are not exercised: no network, no requests.
