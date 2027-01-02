# tsa-bundle
- Role: sidecar in the TSA pod, `tsa-bundle serve -config /etc/tsa-bundle/config.json` (helm/tsa-policy/templates/workload.yaml:102-123; config from templates/config.yaml:9, desired from templates/bundle.yaml:10).
- Pod: real `/tsa-bundle serve`, config.json identical in shape to the chart's (tsa_url http://127.0.0.1:8081, policy facis/guard/1.0), fresh throwaway P-256 trust-root.pub, desired.json with empty bundle ref, state on emptyDir.
- Without the TSA (third-party image, not in missing.txt) it keeps serving and retries the ledger every 2 s (cmd/tsa-bundle/main.go:193-202).
- Local docker (--network none, no-new-privileges, read-only rootfs): Running after 72 s, 0 restarts; /healthz 200, /readyz 503.
  - `{"level":"ERROR","msg":"ledger not opened","component":"tsa-bundle","reason":"tsa policies unreadable: ... dial tcp 127.0.0.1:8081: connect: connection refused"}` (repeats every 2 s)
- Pod keeps livenessProbe /healthz; readinessProbe dropped (needs an imported verified bundle).
- Expected cluster outcome: Running service (not Ready: no TSA/bundle in the test pod).
