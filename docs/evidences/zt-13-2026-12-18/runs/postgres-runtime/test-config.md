# postgres-runtime — service, Running
- Real role: the zone's ztd-postgres database, `docker-entrypoint.sh postgres` as uid 70 with POSTGRES_PASSWORD_FILE and PGDATA=/var/lib/postgresql/data/pgdata, read-only root (deployment/helm/ztd-postgres/templates/postgres.yaml:87-116).
- Pod runs the image's own entrypoint/cmd unchanged, same securityContext as the chart (uid/gid/fsGroup 70, readOnlyRootFilesystem, drop ALL).
- Test config: Secret ztd-ic-postgres-runtime-init with a throwaway random password (file /run/init/password, mode 0440); data, /var/run/postgresql and /tmp on emptyDir. No init.sql (the roles/databases script is install-time data, not needed to start).
- Local docker (--network none, --user 70:70, --read-only, cap-drop ALL, no-new-privileges, tmpfs for the three dirs, password file bind-mounted): running, 0 restarts after > 270 s.
  - `database system is ready to accept connections`
  - `listening on IPv4 address "0.0.0.0", port 5432`; `pg_isready -h 127.0.0.1 -U postgres` -> accepting connections.
- Expected cluster outcome: Running service (readiness probe pg_isready passes).
