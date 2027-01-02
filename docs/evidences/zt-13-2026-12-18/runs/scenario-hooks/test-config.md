# scenario-hooks
- Role: ORCE's scenario-hook runner, `scenario-hooks serve` (helm/scenario-hooks/templates/deployment.yaml:46-77); at start it migrates its PostgreSQL ledger and exits if it cannot (services/scenario-hooks/main.go:186-195).
- Pod: real `/scenario-hooks serve`; PostgreSQL from postgres-runtime (missing.txt digest) as a native sidecar initContainer on 127.0.0.1:5432 with pg_isready startupProbe, data in emptyDir.
- Test config: throwaway self-signed RSA TLS cert/key + random bearer token (Secret ztd-ic-scenario-hooks-in), random DB password + URL (Secret ztd-ic-scenario-hooks-db); participant/resource URLs on unused loopback ports (only called per hook request); revocation flags unset (those steps answer 503 by design).
- Local docker (--network none, no-new-privileges, read-only rootfs; hooks joined the postgres container's netns): both Running after 69 s, 0 restarts; /healthz 200, /readyz 200 (PostgreSQL answers).
  - `{"level":"INFO","msg":"scenario-hooks serving","addr":":8443","ops":":9090"}`
  - postgres: `database system is ready to accept connections`
- Note: an ECDSA key made by macOS LibreSSL was refused (`x509: invalid ECDSA parameters`); RSA used.
- Expected cluster outcome: Running service (2/2 containers, ready).
