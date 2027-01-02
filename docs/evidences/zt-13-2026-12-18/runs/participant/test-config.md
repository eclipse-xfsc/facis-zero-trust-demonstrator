# participant
- Real role: the Participant in token mode (application-service chart; deployment/helm/values/token-path/zone-a/ztd-participant.yaml:20-28), HTTP :8085, with a Secret holding credentials.json and outcome-key.pem.
- Pod runs: image entrypoint `/app/participant` with the same PARTICIPANT_* env as the zone-a values (connector/guard at in-cluster names) and IF01_SOURCE=participant-a.
- Test config: Secret with a dummy {"client_id","client_secret"} and a fresh throwaway P-256 outcome key (PKCS#8).
- Local docker (--network none): Running after 165 s, 0 restarts; GET /health -> 200 `{"status":"ok","mode":"token","liveMode":"unavailable"}`.
  - `"msg":"participant starting","address":":8085","mode":"token"`
  - `"state":"failed_connector_unreachable","reason":"retries_exhausted"` (the bootstrap gives up; the server keeps serving, /reset retries)
- Expected cluster outcome: Running service (bootstrap state failed_connector_unreachable, as there is no connector).
