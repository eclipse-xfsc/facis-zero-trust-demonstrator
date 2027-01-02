# policy-evaluator
- Real role: the guard's PDP, Deployment ztd-policy-evaluator, `--config=/etc/runtime/config.json`, HTTP :8080 (deployment/helm/guard/templates/workloads.yaml:2,49; config from guard/templates/config.yaml:115-121; cmd/policy-evaluator/main.go).
- Pod runs: image entrypoint `/policy-evaluator --config=/etc/runtime/config.json`.
- Test config: ConfigMap config.json for the built-in M3 rules (no `tsa`): revision m3-v1, audience/host test values, guard and participant SPIFFE callers in zone-b.trust.invalid, scope_tenants report-read/report-summary, event_source policy-b. Needs no network at startup.
- Local docker (--network none): Running after 190 s, 0 restarts; GET http://127.0.0.1:8080/healthz -> 200. It writes no startup log line (it logs only decision events).
- Expected cluster outcome: Running service.
