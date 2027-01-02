# orce — service, Running
- Real role: ORCE (Node-RED) in deployment/helm/orce/templates/orce.yaml:35-60: the image entrypoint (`node .../node-red/red.js --userDir /data/ --settings /data/settings.js`), credentials from Secret via envFrom, uid/gid 1000, drop ALL.
- Earlier failure: the error at red.js:159 is the require of /data/settings.js, which throws when ORCE_ADMIN_USER, ORCE_ADMIN_PASSWORD_HASH, ORCE_HTTP_USER, ORCE_HTTP_PASSWORD_HASH or ORCE_READ_TOKEN is unset (deployment/docker/orce/settings.js:11-17, 61, 100). Settings and flows (lifecycle.json) ship in the image; nothing else is mounted.
- Test config: Secret ztd-ic-orce-credentials with throwaway values (bcrypt hashes of random unkept passwords made with the image's own bcryptjs, as scripts/dev/orce-up.sh does; random read token); LIFECYCLE_TIMEOUT=5m; no feed (chart default baseUrl "").
- Local docker (--network none, --user 1000:1000, cap-drop ALL, no-new-privileges, same env): running, 0 restarts after > 210 s.
  - `Server now running at http://127.0.0.1:1880/` / `Started flows`
  - warn only: uibuilder `Cannot find module 'undici/lib/handler/wrap-handler.js'` (upstream plugin, non-fatal).
- Expected cluster outcome: Running service (readiness tcpSocket 1880 passes).
