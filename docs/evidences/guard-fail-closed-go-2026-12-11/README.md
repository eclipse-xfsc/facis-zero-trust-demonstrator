# The guard's fail-closed Go test, with the alert within 30 seconds

Run of 2026-12-11, 15:06:42 to 15:12:30 UTC, on a workstation:
`TestGuardFailsClosedPerDependency` (`services/token-store/internal/server/guard_failclosed_test.go`)
with `-v`, once with `CONNECTOR_TEST_TOKENS=opaque` and once with `CONNECTOR_TEST_TOKENS=jwt`, the two
access-token forms the connector issues. Both passed ([`go-test.txt`](go-test.txt), the test's output
as printed, each mode under its own heading).

The output names neither the commit nor the tree's state, nor the PostgreSQL, OpenBao and Prometheus
it ran against (the test needs `TOKEN_STORE_TEST_DATABASE_URL`, `TRANSIT_TEST_ADDR`,
`TRANSIT_TEST_TOKEN` and `PROMETHEUS_IMAGE`, and skips without them; it did not skip). The commit,
`31ec265d` of the integration candidate, and the times are known from the workstation's run log,
not from this record's files. The workflow `Token store`, job "Schema and store queries on an ephemeral database", runs the same
test in both modes with the pinned Prometheus image and `-race` (`.github/workflows/token-store.yml`);
this run was without `-race`. From `31ec265d` to `0aac0975`, the commit this record was added on, the
test and the code it runs are unchanged.

```
CONNECTOR_TEST_TOKENS=<opaque|jwt> TOKEN_STORE_TEST_DATABASE_URL=<url> TRANSIT_TEST_ADDR=<addr> \
TRANSIT_TEST_TOKEN=<token> PROMETHEUS_IMAGE=<the pin in scripts/tools/pins.env> \
  go test -count=1 -v -run '^TestGuardFailsClosedPerDependency$' ./services/token-store/internal/server/
```

## What it shows

The real `cmd/guard` in front of the real connector, policy evaluator and token store, on PostgreSQL
and OpenBao, with Prometheus loading `deployment/helm/guard/alerts/guard-rules.yaml`
(`guard_failclosed_test.go:265-288`); each dependency made unreachable at its network edge in turn
(new connections closed without an answer, the process kept running), requests sent to the hook as
Envoy sends them. What each subtest asserts is in [Fail-closed behaviour](../../fail-closed.md#alerts).

| Subtest | Opaque tokens | Signed tokens |
|---|---|---|
| `policy_engine_unreachable`: refused `POL-PDP-UNAVAILABLE`, readiness names it, alert, recovery | alert firing 19.7 s after the outage | 19.7 s |
| `token_store_unreachable`: refused `TOK-STORE-UNAVAILABLE`, as above | 19.9 s | 20.1 s |
| `token_store_unreachable_for_substitution_only`: refused `TOK-STORE-UNAVAILABLE`, readiness up | passed | passed |
| `connector_key_set_unreachable`: the warm guard still serves, alert; a cold guard reports only `key_set` down, refuses `TOK-KEYSET-UNAVAILABLE`, and serves once it has fetched the keys again | alert 20.0 s; the cold guard served 30.1 s after the key set returned | 20.0 s; 30.1 s |
| `guard_metrics_unreachable`: the guard stopped, `ZtdGuardScrapeFailing` fires | 19.5 s after the guard stopped | 14.6 s |

Each alert subtest fails if the alert has not fired 30 seconds after the outage
(`guard_failclosed_test.go:508-520`, `:609-621`).

## What it does not show

- An alert on a deployed zone: the demonstrator's Prometheus
  (`deployment/helm/values/prometheus.yaml`) does not load the guard's rules, and no zone sets the
  guard's `metrics.scraper` (`deployment/helm/guard/README.md`, "Dependencies"). The 30 seconds hold
  in this test, where Prometheus scrapes the guard directly.
- A mesh: the scraper's authorization, the routing around a guard that is not ready, and the protected
  resource behind the guard are not part of it; the
  [catalogue on kind of the same day](../guard-catalogue-kind-2026-12-11/README.md) shows the resource
  not reached.
- `ZtdGuardTargetAbsent` (no guard discovered at all) is not exercised.
