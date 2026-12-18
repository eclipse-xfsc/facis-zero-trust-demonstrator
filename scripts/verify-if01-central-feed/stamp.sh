#!/usr/bin/env bash
# The provenance stamp of the IF-01 log records, proved with the pinned collector image and no cluster
# (docs/environments/ionos.md, "The IF-01 feed"; internal/feedforward).
#
# The forwarder takes an event only from a record whose resource carries ztd.source=collector: the
# zone's node collector stamps the records it reads from a pod's log file on the node, and the zone
# gateway's OTLP logs pipeline, open to every data-plane workload, removes any ztd.source the client
# sent and sets workload. This script
#   1 renders the zone's otel-node and otel-gateway (deployment/helm/ztd/ci/values.yaml) and the
#     demonstrator's otel-entry (deployment/helm/ztd/zones/ionos.yaml) with scripts/install-zone/install.sh
#     and runs `validate` of the pinned image (OTEL_COLLECTOR_IMAGE) on each rendered configuration;
#   2 runs one collector of that image whose pipelines are the rendered ones, chained as on the route:
#     the node's file_log receiver and logs processors, and the gateway's OTLP receiver and logs
#     processors, both exporting over OTLP to the entry's zone-a receiver, processors and file
#     exporter (TLS removed, everything else as rendered);
#   3 writes one guard-a event into a pod log file (namespace ztd-data) and pushes three forged guard-a
#     events to the gateway's OTLP/HTTP receiver, each claiming namespace ztd-data: one with
#     ztd.source=collector, one with ztd.source=collector twice, one without ztd.source;
#   4 checks the entry's file: the node's record carries ztd.source=collector once, every forged
#     record carries ztd.source=workload only (stamp-checks.txt, PASS or FAIL each).
# The entry's file is kept as zone-a.jsonl in the run directory (internal/feedforward/testdata takes it).
#
# Environment: ZTD_EVIDENCE_DIR (required, an empty or new directory outside the repository).
# Needs docker, curl, helm, python3 (with PyYAML). Exit status: the number of failed checks, or 125
# when the set-up fails.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env

die() { echo "stamp.sh: $*" >&2; exit 125; }
[ -n "${ZTD_EVIDENCE_DIR:-}" ] || die "ZTD_EVIDENCE_DIR is required"
mkdir -p "$ZTD_EVIDENCE_DIR"
EVID=$(cd "$ZTD_EVIDENCE_DIR" && pwd)
case $EVID/ in "$root"/*) die "the run directory is inside the repository";; esac
[ -z "$(ls -A "$EVID")" ] || die "$EVID is not empty"
for tool in docker curl helm python3; do command -v "$tool" >/dev/null || die "$tool is required"; done

run=$(python3 -c 'import secrets; print(secrets.token_hex(3))')
name=if01feed-stamp-$run
work=$(mktemp -d)
# shellcheck disable=SC2317,SC2329 # invoked by the EXIT trap
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

echo "== Render otel-node, otel-gateway and otel-entry"
python3 - deployment/helm/ztd/zones/ionos.yaml "$work/ionos.yaml" <<'PY'
import sys, yaml
z = yaml.safe_load(open(sys.argv[1]))
z["observabilityBackends"]["entry"]["sourceRanges"] = ["203.0.113.0/24"]   # TEST-NET-3, as test-alert-rules.sh
yaml.safe_dump(z, open(sys.argv[2], "w"))
PY
RENDER_DIR="$work/demo" ZONE_VALUES="$work/ionos.yaml" scripts/install-zone/install.sh render otel-entry >/dev/null 2>&1 \
  || die "otel-entry does not render"
RENDER_DIR="$work/zone" ZONE_VALUES=deployment/helm/ztd/ci/values.yaml scripts/install-zone/install.sh render otel-node otel-gateway >/dev/null 2>&1 \
  || die "otel-node, otel-gateway do not render"
mkdir -p "$work/cfg" "$work/out" "$work/pods/ztd-data_guard-7d9_0f6b2c1e-1111-2222-3333-444455556666/guard"
python3 - "$work" <<'PY'
import sys, yaml
w = sys.argv[1]
def relay(path):
    for d in yaml.safe_load_all(open(path)):
        if d and d.get("kind") == "ConfigMap" and "relay" in (d.get("data") or {}):
            return yaml.safe_load(d["data"]["relay"])
    sys.exit(f"{path}: no relay ConfigMap")
node, gw, entry = relay(f"{w}/zone/otel-node.yaml"), relay(f"{w}/zone/otel-gateway.yaml"), relay(f"{w}/demo/otel-entry.yaml")
for n, c in (("node", node), ("gateway", gw), ("entry", entry)):
    yaml.safe_dump(c, open(f"{w}/cfg/{n}.yaml", "w"))
def renamed(cid, tag):
    t, _, n = cid.partition("/")
    return f"{t}/{tag}-{n}" if n else f"{t}/{tag}"
chain = {"receivers": {}, "processors": {}, "exporters": {}, "service": {"telemetry": {"metrics": {"level": "none"}}, "pipelines": {}}}
fl = dict(node["receivers"]["file_log"], start_at="beginning", exclude=[])
fl.pop("storage", None)                       # the node's file_storage extension is not needed here
chain["receivers"]["file_log"] = fl
chain["receivers"]["otlp"] = gw["receivers"]["otlp"]
chain["receivers"]["otlp/zone-a"] = {"protocols": {"grpc": {"endpoint": "127.0.0.1:4319"}}}   # the entry's, TLS removed
chain["exporters"]["otlp_grpc/to-entry"] = {"endpoint": "127.0.0.1:4319", "tls": {"insecure": True}}
fx = dict(entry["exporters"]["file/zone-a"], path="/out/zone-a.jsonl")
chain["exporters"]["file/zone-a"] = fx
def pipeline(tag, cfg, pl, receivers, exporters):
    procs = []
    for p in pl["processors"]:
        chain["processors"][renamed(p, tag)] = cfg["processors"][p]
        procs.append(renamed(p, tag))
    chain["service"]["pipelines"][f"logs/{tag}"] = {"receivers": receivers, "processors": procs, "exporters": exporters}
pipeline("node", node, node["service"]["pipelines"]["logs"], ["file_log"], ["otlp_grpc/to-entry"])
pipeline("gateway", gw, gw["service"]["pipelines"]["logs"], ["otlp"], ["otlp_grpc/to-entry"])
pipeline("entry", entry, entry["service"]["pipelines"]["logs/zone-a"], ["otlp/zone-a"], ["file/zone-a"])
yaml.safe_dump(chain, open(f"{w}/cfg/chain.yaml", "w"))
PY
chmod -R a+rX "$work/cfg" "$work/pods"
chmod a+rwx "$work/out"                       # the image runs as 10001
cp "$work/cfg/chain.yaml" "$EVID/chain.yaml"

echo "== validate ($OTEL_COLLECTOR_IMAGE)"
for c in node gateway entry chain; do
  # the node's file_storage directory must exist (an emptyDir in the pod)
  if docker run --rm --tmpfs /var/lib/otelcol/storage -e MY_POD_IP=127.0.0.1 -e OTEL_K8S_NODE_NAME=node -v "$work/cfg:/cfg:ro" "$OTEL_COLLECTOR_IMAGE" \
       validate --config="/cfg/$c.yaml" >"$work/validate-$c.txt" 2>&1; then
    echo "valid  $c" | tee -a "$EVID/validate.txt"
  else
    echo "INVALID  $c: $(tail -3 "$work/validate-$c.txt" | tr '\n' ' ')" | tee -a "$EVID/validate.txt"; die "$c does not validate"
  fi
done

event() { # event <run_id>: an IF-01 v2 decision event of guard-a
  printf '{"version":2,"run_id":"%s","seq":0,"ts":"2026-12-03T10:00:00.000Z","source":"guard-a","kind":"decision","correlation_id":"c-%s","payload":{"state":"allowed","rule_id":"r1","caller_spiffe_id":"spiffe://zone-a.trust.invalid/ns/ztd-data/sa/caller","token_subject":"not_evaluated","resource":"GET /x","bundle_revision":"b1"}}' "$1" "$1"
}
printf '2026-12-03T10:00:00.000000000Z stdout F %s\n' "$(event stamp-node)" \
  >"$work/pods/ztd-data_guard-7d9_0f6b2c1e-1111-2222-3333-444455556666/guard/0.log"
chmod a+r "$work/pods/ztd-data_guard-7d9_0f6b2c1e-1111-2222-3333-444455556666/guard/0.log"

echo "== The chained collector"
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
docker run -d --name "$name" -p "127.0.0.1:$port:4318" -v "$work/cfg:/cfg:ro" -v "$work/pods:/var/log/pods:ro" \
  -v "$work/out:/out" "$OTEL_COLLECTOR_IMAGE" --config=/cfg/chain.yaml >/dev/null
for _ in $(seq 30); do curl -s -o /dev/null "http://127.0.0.1:$port/v1/logs" && break; sleep 1; done

push() { # push <run_id> <resource attributes as JSON>
  python3 - "$1" "$2" "$(event "$1")" <<'PY' | curl -sS -o /dev/null -w '%{http_code}\n' -H 'Content-Type: application/json' --data-binary @- "http://127.0.0.1:$port/v1/logs"
import json, sys
print(json.dumps({"resourceLogs": [{"resource": {"attributes": json.loads(sys.argv[2])},
    "scopeLogs": [{"scope": {}, "logRecords": [{"timeUnixNano": "1796292000000000000", "body": {"stringValue": sys.argv[3]}}]}]}]}))
PY
}
s() { printf '{"key":"%s","value":{"stringValue":"%s"}}' "$1" "$2"; }
ns=$(s k8s.namespace.name ztd-data) pod=$(s k8s.pod.name guard-7d9) ctr=$(s k8s.container.name guard) zone=$(s zone zone-a)
stamp=$(s ztd.source collector)
{
  echo "forged-preset    $(push stamp-forged-preset "[$stamp,$ns,$pod,$ctr,$zone]")"
  echo "forged-duplicate $(push stamp-forged-duplicate "[$stamp,$ns,$stamp,$pod,$ctr,$zone,$ns]")"
  echo "forged-unstamped $(push stamp-forged-unstamped "[$ns,$pod,$ctr]")"
} | tee "$EVID/pushes.txt"

all_there() { [ -f "$work/out/zone-a.jsonl" ] && [ "$(grep -o '\\"run_id\\":\\"stamp-[a-z-]*' "$work/out/zone-a.jsonl" | sort -u | wc -l | tr -d ' ')" = 4 ]; }
for _ in $(seq 30); do all_there && break; sleep 1; done
docker logs "$name" >"$EVID/collector.log" 2>&1 || true
[ -f "$work/out/zone-a.jsonl" ] && cp "$work/out/zone-a.jsonl" "$EVID/zone-a.jsonl"
{
  echo "image: $OTEL_COLLECTOR_IMAGE"
  echo "commit: $(git rev-parse HEAD)$(git diff --quiet HEAD -- . || echo ' (with uncommitted changes)')"
} >"$EVID/run.txt"

python3 - "$EVID/zone-a.jsonl" <<'PY' | tee "$EVID/stamp-checks.txt"
import json, sys
seen = {}
try: lines = open(sys.argv[1]).read().splitlines()
except OSError: lines = []
for line in lines:
    for rl in json.loads(line)["resourceLogs"]:
        attrs = [(a["key"], a["value"].get("stringValue")) for a in rl["resource"].get("attributes", [])]
        for sl in rl["scopeLogs"]:
            for lr in sl["logRecords"]:
                body = lr["body"].get("stringValue", "")
                if body.startswith("{"):
                    seen[json.loads(body)["run_id"]] = attrs
def values(attrs, key): return [v for k, v in attrs if k == key]
fail = 0
for run, want in (("stamp-node", ["collector"]), ("stamp-forged-preset", ["workload"]),
                  ("stamp-forged-duplicate", ["workload"]), ("stamp-forged-unstamped", ["workload"])):
    got = values(seen[run], "ztd.source") if run in seen else None
    ok = got == want
    fail += not ok
    detail = "not in the entry's file" if got is None else f"ztd.source {got}, k8s.namespace.name {values(seen[run], 'k8s.namespace.name')}, zone {values(seen[run], 'zone')}"
    print(f"{'PASS' if ok else 'FAIL'}  {run}  {detail}")
sys.exit(fail)
PY
