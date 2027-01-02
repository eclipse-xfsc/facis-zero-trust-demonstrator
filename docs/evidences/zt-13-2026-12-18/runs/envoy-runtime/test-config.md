# envoy-runtime
- Role: the guard's Envoy (deployment/helm/guard/templates/workloads.yaml, container `envoy`: `-c /etc/runtime/envoy.yaml --concurrency 2`, user 65532, read-only root, /tmp emptyDir).
- Test configuration: the guard chart's rendered `envoy.yaml` as zone A's guard release holds it (ConfigMap ztd-guard-config, read without change), mounted at /etc/runtime/envoy.yaml; log level info instead of warning so the start is visible.
- Upstreams (`ztd-protected-resource:8080`, the guard on 127.0.0.1:50051) are out of reach in the isolated namespace; the listener on :8080 and the admin on 127.0.0.1:9901 start regardless.
- Local docker (--network none): running, 0 restarts after 45 s, "all dependencies initialized. starting workers", "starting main dispatch loop".
