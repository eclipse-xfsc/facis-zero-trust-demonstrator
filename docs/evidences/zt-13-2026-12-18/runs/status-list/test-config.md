# status-list
- Role: zone A status-list service, `status-list serve` (helm/status-list/templates/deployment.yaml:41-48); also `init`/`issuer-key` hook Jobs (init-job.yaml:46,60), both of which need OpenBao.
- Pod: real `/status-list serve` with the chart's env (STATUS_LIST_*), test values: OpenBao URL http://127.0.0.1:8200 (nothing listens), throwaway token in Secret ztd-ic-status-list-openbao, one list participant:1024, one test SPIFFE writer.
- serve resolves the signing key lazily (services/status-list/main.go:138-148), so without OpenBao it serves and reports not ready instead of exiting.
- Local docker (--network none, no-new-privileges, read-only rootfs): Running after 72 s, 0 restarts; /healthz 200, /readyz 503 (no OpenBao, expected).
  - `{"level":"INFO","msg":"status-list serving","addr":":8080","lists":1}`
- Pod has livenessProbe /healthz only (no readinessProbe, which can never pass without OpenBao).
- Expected cluster outcome: Running service (not Ready; lists answer 503 until a transit key exists).
