# token-store
- Real roles: (1) the store server, `token-store serve` (deployment/helm/token-store/templates/deployment.yaml:48-60); (2) the schema hook `token-store migrate up` for the token store and the connector (token-store/templates/migrate-job.yaml:43; connector values schema.image). Only PostgreSQL is supported (pgx), with no sqlite/memory backend, so the migrate hook is BLOCKED without a database. The pod uses role (1).
- Pod runs: image entrypoint `/token-store serve --readiness-timeout=2s --drain-delay=5s --shutdown-timeout=10s --log-level=info` (chart defaults), runtime.enabled=false (chart default: no acquisition config).
- Test config: TOKEN_STORE_DATABASE_URL from a Secret (postgres on a .invalid host, dummy password), TOKEN_STORE_OPENBAO_URL=http://ztd-openbao.invalid:8200.
- Local docker (--network none): Running after 103 s, 0 restarts; ops /healthz -> 200, /readyz -> 503.
  - `"msg":"token store listening","addr":"[::]:8080","ops_addr":"[::]:9090"`
- Expected cluster outcome: Running service (not Ready). Migrate hook role: BLOCKED (needs PostgreSQL).
