# verify-observability

Evidence that the observability stack ([ADR-0017](../../docs/adr/0017-central-observability-backends.md))
collects, carries, stores and alerts as specified. Four scripts:

| Script | Needs | What it proves |
|---|---|---|
| `verify.sh` | a cluster: kind with both roles, or a participant zone with the demonstrator cluster | every check below, on a running installation; writes a record outside the repository |
| `test-restore.sh` | no cluster (bash, jq, python3 with PyYAML; kubectl is a stub) | the part of `verify.sh` in `restore.sh`: the probe URL's switch and restore with a concurrent edit, a failed restart and a URL only in a comment, the objects kept, the refusals, the restores kept and counted, and the final result published after the cleanup |
| `test-alert-rules.sh` | no cluster (docker, or `promtool` on `PATH`) | the alert rules under `promtool test rules` with `alert-rules.test.yaml`, and the rendered intervals equal to the detection budget (every worst case below 30 s) |
| `check-rendered-images.sh` | no cluster | every image of the observability releases pinned by digest and under an accepted licence; no Grafana or Loki |

CI runs the last two in the chart job and `verify.sh` on kind in the job `Observability proof (kind)`;
`test-restore.sh` runs in the chart job too.

## Running `verify.sh` on kind

Both roles share the kind cluster: the kind zone (`deployment/helm/ztd/ci/values.yaml`) and the
demonstrator role (`deployment/helm/ztd/ci/demonstrator-values.yaml`), whose entry is a ClusterIP
Service reached in the cluster (transport `in-cluster`).

```bash
scripts/dev/kind-cilium-up.sh && scripts/dev/kind-cert-manager-up.sh
scripts/install-zone/install.sh install ztd spire-crds spire istio-base istiod istio-cni zone-policy ztd-openbao
ZONE_VALUES=deployment/helm/ztd/ci/demonstrator-values.yaml TELEMETRY_ZONES=kind=kind-ztd \
  scripts/install-zone/install.sh install
scripts/install-zone/install.sh install otel-node otel-gateway
docker build --platform linux/amd64 -f deployment/docker/trace-echo/Dockerfile -t ztd-proof/trace-echo:dev .
kind load docker-image ztd-proof/trace-echo:dev --name ztd
scripts/verify-observability/verify.sh
```

It installs only its fixtures (`fixtures/`: the two pairs the mesh default deny needs to serve them,
client to echo and zone gateway to the proof's status list (`mesh-pairs.yaml`), the meshed echo `tools/trace-echo`, the proof's own
status list `status-list-probe` (a static server of `features/fixtures/xfsc/status/allow.json`), a meshed data-plane client, a
stand-in with the zone gateway's labels, a probe on the demonstrator side, a reader of the exported
log files that mounts the entry's volume read-only, a probe in a scratch namespace) and removes them
at the end. Under the mesh default deny of `zone-policy`, the two calls inside one plane namespace
that only the proof makes, the client to the echo and the zone gateway to the proof's status list,
are declared as the proof's own pairs (`fixtures/mesh-pairs.yaml`: one ALLOW rule each, by the
caller's SPIFFE principal on port 8080; the client has a service account of its own); the calls into
the zone gateway use the zone's own row `workloads-to-otel-collector`. To inject failures it stops and restores components: the
SPIRE server (scaled to 0), one SPIRE agent and one node collector (a temporary `nodeSelector` that
matches no node), the zone gateway's egress (its policy deleted and the gateway restarted), the
proof's status list, and the entry (60 s, twice, then one pod deletion for `logs-exported`). Every change is undone on exit, interrupted or not;
once the cleanup has started, a further interrupt (INT or TERM, a second Ctrl-C) is ignored until it has finished.
A restore that fails stays on the list and is tried again; one still failing at the end is printed
(`NOT RESTORED (run it by hand): <command>`), listed in `evidence.md` and `record.json`
(`restoresNotDone`) and counted in the final result like a failed check.
A run that refuses to start (below) changes nothing and deletes nothing.

### The status list the proof stops

The revocation checks never stop the zone's status list. The proof installs a list of its own, the
Deployment and the Service `status-list-probe` in the management namespace, labelled
`app.kubernetes.io/name: status-list-probe`: no selector of the proof matches the zone's `status-list`
(release `ztd-status-list`), and none of the zone's matches the proof's pod. `revocation-probe-reports`
and `revocation-endpoint-alerts` scale `deploy/status-list-probe` to 0 and back to 1, and nothing else.
At the end the proof removes its objects of the management namespace by name.

An earlier version of the proof named its list like the zone's (Deployment and Service `status-list`,
labelled `app.kubernetes.io/part-of: verify-observability`) and its pair
`proof-gateway-to-status-list`. A run that finds either in the management namespace refuses to start;
the proof never deletes `deploy/status-list` or `svc/status-list`. Check that they are the proof's (the
label), remove them by hand, reinstall the zone's status list if it was replaced, then run the proof.

The zone gateway probes one URL (`telemetryExport.revocationStatusListUrl`, which the installer
writes into the gateway's configuration: the key `relay` of the ConfigMap `otel-gateway`). During the
proof that URL is `http://status-list-probe.<management namespace>.svc.cluster.local:8080/status/1`:

- on kind the zone file names it, and the proof changes nothing;
- on a zone that probes its own status list, the proof first reads the gateway's configuration,
  keeps it as found (`otel-gateway-relay.before.yaml` in the run directory), replaces the one
  occurrence of the URL and accepts the result only when the probe's target read back from it is the
  proof's URL and nothing else differs (compared path by path, so a part shared through a YAML anchor
  and its aliases counts at each of its places). It writes it with a JSON patch whose first operation tests that
  the key still holds the configuration as found (`otel-gateway-relay.probe.yaml` keeps what it
  wrote), and deletes the gateway's pods so that the new ones read it. On exit, interrupted or not, it
  reads the key again: still the proof's configuration, it patches the one it kept back, again behind a
  test, and compares the ConfigMap with it byte for byte; already the configuration as found (put back
  by someone else), it leaves it. Either way it then deletes the gateway's pods. A further INT or TERM
  during that cleanup is ignored, so the restore is never cut short. The record states both URLs; the
  cleanup then appends to `evidence.md` the restore's actual outcome (restored and compared byte for
  byte, `NOT RESTORED` or `NOT RESTARTED`).

A concurrent edit is never overwritten. If the key holds a third configuration at the end (neither
the one found nor the proof's), the run leaves it untouched, says `NOT RESTORED` and exits 125. If the
proof's configuration is still there (the patch failed) or the key cannot be read, it says `NOT
RESTORED` and exits 125 too. In each case it prints how to put the zone's URL back by hand over the
configuration in force, never over the copy taken before the run: it keeps what it read as
`otel-gateway-relay.found-at-restore.yaml`, writes `otel-gateway-relay.found-at-restore.fixed.yaml`,
the same text with the probe's target, and nothing else, back on the zone's URL (as the switch is
made: once, read back, compared path by path), and prints the JSON patch that tests the key still
holds what was read before it replaces it, so another writer's change elsewhere in it stays. Where
that cannot be done exactly, it says so and prints the commands to edit a copy by hand; where the key
could not be read, it first prints the command that fetches and saves the configuration in force,
and names no file it did not write. If the ConfigMap is back byte for byte but the gateway's restart is not
confirmed, the run says `NOT RESTARTED`, prints the command that deletes the gateway's pods and also
exits 125. In each of these cases the gateway may still probe the proof's URL, so the proof keeps its
status list and the pair that admits the gateway (Deployment and Service `status-list-probe`,
AuthorizationPolicy `proof-gateway-to-status-list-probe`, ConfigMap `status-list-fixture`) and prints
them with the command that removes them, to run once the gateway's configuration is back and its pods
are restarted.

The run counts a switch as its own only once its patch has succeeded. If the switch's own patch is
refused while the key already points the probe at the proof's URL (the same configuration, or another
that names it), or holds a configuration that cannot be read or parsed, another writer (another run of
the proof, say) made that switch, or it cannot be told who did. If the run is interrupted (INT, TERM)
while its patch is in flight, before it knows the outcome, it cannot tell either. In both cases it says
`NOT DETERMINED`, reverts nothing, leaves the configuration in force, keeps the proof's objects, prints
how to put the zone's URL back over the configuration in force once any other writer is done (as
above: `otel-gateway-relay.found-at-switch.yaml` or `found-at-cleanup.yaml` and its `.fixed.yaml`), and
exits 125.

A run that finds the gateway on the proof's URL while the zone file names another (an earlier run
was killed, with SIGKILL, before it could clean up) refuses to start, before it installs or deletes
anything. Put the zone's URL back over the configuration in force (compare it with
`otel-gateway-relay.before.yaml` of that run): save it, change only the probe's target in a copy, and
patch with a test that the key still holds what was saved, then run the proof:

```bash
kubectl --context <zone context> -n <management namespace> get configmap otel-gateway -o json | jq -j .data.relay >current.yaml
cp current.yaml fixed.yaml   # in fixed.yaml, change only the probe's target back to the zone's URL
jq -n --rawfile from current.yaml --rawfile to fixed.yaml \
    '[{op: "test", path: "/data/relay", value: $from}, {op: "replace", path: "/data/relay", value: $to}]' \
  | kubectl --context <zone context> -n <management namespace> patch configmap otel-gateway --type=json --patch-file /dev/stdin
kubectl --context <zone context> -n <management namespace> delete pod -l app.kubernetes.io/instance=otel-gateway,component=standalone-collector
```

While the proof runs, the zone's own status list is not probed, so `RevocationEndpointDown` cannot
report it. The content of the ConfigMap is the same after the run; its field `data.relay` is then
recorded under kubectl's field manager (the two patches), so a later install of the release
`otel-gateway` that changes the gateway's configuration may report a field conflict with it.

## Running it against a zone and the demonstrator cluster

```bash
ZONE_CONTEXT=zerotrust-a DEMONSTRATOR_CONTEXT=cluster-admin@ZeroTrustDemonstrator \
ZTD_CONFIRM_CLUSTER=zerotrust-a,cluster-admin@ZeroTrustDemonstrator \
ZONE_VALUES=deployment/helm/ztd/zones/zone-a.yaml ECHO_IMAGE=<the signed trace-echo image by digest> \
  scripts/verify-observability/verify.sh
```

`ZTD_CONFIRM_CLUSTER` is required because the run stops and restores the zone's SPIRE server, an
agent, a node collector and the zone gateway, and changes the gateway's probe URL for its duration
(see above). The zone's status list keeps running. Checks that need the kind host (the agents' listening
sockets read from the node) skip that part and keep the probe
from a pod. The record names the transport (`telemetryExport.entry.transport`): the contingency over
public transit until the CUG, then `cug`; after the move the proof runs again and its record is
archived next to the contingency one.

## Checks

Each check is named by what it proves; the result is `passed`, `failed` or `pending`.

| Check | What it proves |
|---|---|
| `pod-logs-collected` | a pod's plain-text line reaches the exported file of its zone with zone, namespace, pod and container; a node collector runs on every node the SPIRE agents run on |
| `if01-fields-kept` | an IF-01 event keeps `correlation_id`, `run_id` and `seq` as fields |
| `spire-agents-scraped` | every SPIRE agent is scraped (`up == 1`), labelled with its node and zone |
| `agents-stay-on-loopback` | the agents listen on `127.0.0.1:9988` only, and a pod asking a node address on 9988 is refused |
| `spire-server-scraped` | the SPIRE server and the controller-manager are scraped; their series arrive with the zone |
| `spire-lane-is-narrow` | from the zone gateway's pods 9988 and 8082 answer, the registration port 8081 is refused |
| `workload-otlp-accepted` | a data-plane workload's OTLP/HTTP span (4318) and OTLP/gRPC call (4317) are accepted and stored with the zone; another gateway port is refused |
| `correlated-trace` | one trace holds a proxy's span and the echo's span as its child |
| `silent-component-is-a-gap` | the client application of that request hands on a span ID and emits no telemetry: the stored trace names that span as a parent it does not hold, and no other; the same request with the caller's span exported leaves no missing parent |
| `revocation-probe-reports` | the probe reports the proof's status list (`status-list-probe`) up, down within one probe interval of it stopping, and up again; only the series of its URL (`http_url`) count |
| `export-buffered-while-down` | a span sent and metrics produced during a 60 s outage of the entry arrive afterwards (waiting up to 3 min for them, because the collectors reconnect with gRPC's backoff); a full queue counts what it refuses, and no container restarts |
| `unknown-client-refused` | the entry refuses no certificate, a foreign CA, another zone's certificate and TLS 1.2, and accepts the zone's own; it first waits (up to 120 s) until the entry accepts the zone's own certificate, so that it does not depend on how fast the entry came back from the outage before it |
| `zone-taken-from-listener` | a metric and a span claiming another zone are stored under the listener's zone only |
| `other-egress-refused` | the zone gateway's pods reach the entry and no other external address |
| `no-route-into-zone` | from the demonstrator side, the zone gateway and a node collector are refused (Prometheus reached as the control) |
| `query-surfaces-not-public` | only the entry can be published, on its listener ports; Prometheus and Jaeger are ClusterIP; Prometheus sends its alerts to no receiver (`/api/v1/alertmanagers` lists none) and no other Service is exposed |
| `prometheus-scrapes-no-zone` | the central Prometheus's only scrape target is itself: no address in a zone |
| `gateway-holds-svid` | the SPIRE server holds the zone gateway's entry, and its proxy is ready (only with an SVID) |
| `metrics-survive-restart` | the samples of the minute before a Prometheus restart are all there after it |
| `missing-target-alerts` | the SPIRE server, then one agent, stop: an alert naming the zone (and the node) within 30 s, resolved on recovery |
| `vanished-agent-alerts` | a node collector stops with its agent's series: an alert within 30 s |
| `silent-zone-alerts` | the zone gateway's egress is cut: a silent-zone alert within 30 s, resolved when it returns; the policy is deleted only after its snapshot (`allow-telemetry-export-egress.json` in the run directory) was read, written and verified, else the check fails and nothing is cut |
| `revocation-endpoint-alerts` | the proof's status list stops: an alert naming the zone and the proof's URL (`http_url`) within 30 s, resolved when it answers |
| `no-private-key-in-records` | no private-key material in the rendered manifests of both roles or in the record |
| `logs-exported` | the two IF-01 records of one request are found by `correlation_id` in the exported file of the zone that produced them (`/var/lib/ztd-logs/<zone>.jsonl` and its backups), each with its zone, pod and timestamp, and in no other zone's file; a record claiming another zone, sent through the zone's listener, is in the listener's zone's file only; every file is intact after the receiving collector's pod is deleted and comes back, and the export resumes into it |

An alert is a Prometheus rule in the `firing` state.
An alert counts only when it became active after the failure was injected (`activeAt`), so an alert
left from an earlier failure is never mistaken for the detection. The detection time is measured
from the injection to the rule seen `firing` in Prometheus's alerts API (`/api/v1/alerts`), and the
same alert must then be in the `ALERTS{alertstate="firing",ztd_source="collector"}` series; one above 30 s fails its check.
An alert resolves when the rule is neither pending nor firing.

`VERIFY_INJECT_FAULT=spire-lane-is-narrow` (an extra policy opening 8081 to the gateway) or
`VERIFY_INJECT_FAULT=other-egress-refused` (an extra egress to any address) opens the path the check
must find closed, to show the check fails.

## The record

`evidence.md` and `record.json` (checks, details, the transport, the clusters and, for each
injected failure, the time of the failure, the time the alert was seen firing, both in UTC, and the
difference between them), the rendered manifests of both roles (`render/`) and the run log go to
`ZTD_EVIDENCE_DIR`, or a new directory under
`${XDG_STATE_HOME:-$HOME/.local/state}/ztd/verify-observability/<context>/`, printed as the last line.
Each run writes to a directory of its own: `ZTD_EVIDENCE_DIR` may exist (CI keeps its install logs
there), but a run refuses one that holds an earlier run's `run.log`, and the default directory must be
new. A refused start writes no `run.log`, so the same directory can be used again after it. Once past
its refusals, a run reserves `run.log` with an exclusive create, before it changes anything: of two runs
given the same directory, the second refuses. The final result (`failed: <n> (<checks> checks, <restores> restores not done)`, also appended to
`evidence.md` and written to `record.json` as `failed`, `failedChecks` and `restoresNotDone`) is
published only after the cleanup. The repository holds no record of a run. Exit status: 0 when every
check passed (pending ones are listed, not counted), 1-124 the number of failed checks and restores not
done, 125 refused or not run, or the gateway's probe URL not confirmed back; an interrupted run keeps
130 or 143 unless the URL is not confirmed back.
