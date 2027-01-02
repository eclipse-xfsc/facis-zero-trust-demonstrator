#!/usr/bin/env python3
"""Cross-checks one Participant run of kind.sh from its producer to the browser.

  crosswalk.py EVID ENTRY_FILE RUN SERVED_ID REFUSED_ID BUILD_ID

Reads, in EVID: producer.jsonl (container log lines), bridge-events.jsonl (/v2/events from 0 as the
ORCE pod reads it), browser-*.json (what the page showed), forwarder-checkpoint.json and
entry-file.json (the forwarder's read position and the entry file's inode), hops-before/after.jsonl,
check-startup.json, served.http, refused.http, capture.txt; and ENTRY_FILE (the central entry's
zone-b.jsonl, kept private: it holds every pod's log). Writes EVID/event-ID-crosswalk.tsv and
EVID/producer-forwarder.jsonl, prints PASS/FAIL lines and exits with the number of failures."""
import hashlib, json, os, sys

evid, entry_file, run, served, refused, build = sys.argv[1:7]
def path(name): return os.path.join(evid, name)
def jsonl(p):
    try:
        return [json.loads(l) for l in open(p) if l.strip().startswith("{")]
    except (OSError, ValueError):
        return []
def load(p, default=None):
    try:
        return json.load(open(p))
    except (OSError, ValueError):
        return default
def http(name):
    try:
        head, _, body = open(path(name)).read().partition("\n\n")
        if not body:
            head, _, body = open(path(name)).read().partition("\r\n\r\n")
        return int(head.split()[1]), json.loads(body)
    except (OSError, ValueError, IndexError):
        return None, {}

fails = 0
def check(ok, text):
    global fails
    fails += not ok
    print(("PASS  " if ok else "FAIL  ") + text)

producer = [e for e in jsonl(path("producer.jsonl")) if e.get("run_id") == run]
bridge_raw = [e for e in jsonl(path("bridge-events.jsonl")) if e.get("run_id") == run]
bridge = {e["seq"]: e for e in bridge_raw}
# The forwarder's per-event receipts (--log-events): run, seq, source, correlation id.
receipts = [l["event"] for l in jsonl(path("forwarder.log")) if l.get("msg") == "event forwarded" and (l.get("event") or {}).get("run_id") == run]
def ident(e): return (e.get("seq"), e.get("source"), e.get("correlation_id"))
def receipted(e):
    return ident(e) in {ident(r) for r in receipts}

# The entry's file: each record line's end offset, for the events of this run in it.
entry_raw, entry, raw = [], {}, open(entry_file, "rb").read() if os.path.exists(entry_file) else b""
first_line = raw[: raw.find(b"\n") + 1] if b"\n" in raw else b""
offset = 0
for line in raw.splitlines(keepends=True):
    offset += len(line)
    try:
        req = json.loads(line)
    except ValueError:
        continue
    for rl in req.get("resourceLogs", []):
        attrs = {a["key"]: a["value"].get("stringValue") for a in rl["resource"].get("attributes", [])}
        for sl in rl.get("scopeLogs", []):
            for lr in sl.get("logRecords", []):
                body = lr.get("body", {}).get("stringValue", "").strip()
                try:
                    ev = json.loads(body) if body.startswith("{") else None
                except ValueError:
                    ev = None
                # Only IF-01 events: other JSON lines may name the run too (the forwarder's own receipts).
                if ev and ev.get("run_id") == run and "seq" in ev and "payload" in ev:
                    entry_raw.append(ev)
                    entry[ev["seq"]] = (ev, attrs, offset, hashlib.sha256(line).hexdigest())

cp = (load(path("forwarder-checkpoint.json"), {}) or {}).get("zones", {}).get("zone-b", {})
inode = (load(path("entry-file.json"), {}) or {}).get("inode")

browser, shown = {}, {}
for role in ("operator", "observer"):
    b = load(path(f"browser-{role}.json"), {}) or {}
    shown[role] = b
    browser[role] = b.get("history", [])

# A row as the page writes it: sequence, observed, source, phase, state, reason, correlation.
def row(e):
    p = e["payload"]
    return [str(e["seq"]), e["ts"], e["source"], p.get("detail") if p.get("detail") in ("registration", "status", "request") else e["kind"],
            p["state"], p.get("reason_code", ""), e.get("correlation_id", "")]

cols = ["seq", "producer_ts", "phase", "state", "reason_code", "correlation_id", "entry_record_end_offset", "entry_stamp",
        "entry_zone", "entry_namespace", "forwarder_checkpoint_past_it", "forwarder_logged", "in_bridge", "browser_operator", "browser_observer"]
with open(path("event-ID-crosswalk.tsv"), "w") as tsv, open(path("producer-forwarder.jsonl"), "w") as pf:
    tsv.write("\t".join(cols) + "\n")
    for e in producer:
        s, p = e["seq"], e["payload"]
        ev, attrs, end, digest = entry.get(s, (None, {}, None, None))
        want = row(e)
        r = [s, e["ts"], p.get("detail", ""), p["state"], p.get("reason_code", ""), e.get("correlation_id", ""),
             end if ev == e else "absent", attrs.get("ztd.source", ""), attrs.get("zone", ""), attrs.get("k8s.namespace.name", ""),
             "yes" if end is not None and cp.get("offset", -1) >= end else "no", "yes" if receipted(e) else "no",
             "yes" if bridge.get(s) == e else "no"]
        r += ["yes" if want in browser[role] else "no" for role in ("operator", "observer")]
        tsv.write("\t".join(str(c) for c in r) + "\n")
        pf.write(json.dumps({"producer": e, "entry_resource": attrs or None, "entry_record_end_offset": end,
                             "entry_record_sha256": digest, "bridge": bridge.get(s)}, separators=(",", ":")) + "\n")

# The setup and the two requests.
startup = load(path("check-startup.json"), {}) or {}
check(startup.get("ready") is True and startup.get("buildId") == build and startup.get("assets") == 9,
      f"startup check: ready, flow build {build[:12]}..., 9 assets")
check("capture exit" not in (open(path("capture.txt")).read() if os.path.exists(path("capture.txt")) else "capture exit"),
      "the browser capture completed")
code, body = http("served.http")
check(code == 200 and body.get("correlationId") == served and body.get("outcome") == "success" and bool(body.get("safeData")),
      f"served request {served}: 200 success with data")
code, body = http("refused.http")
check(code == 503 and body.get("correlationId") == refused and body.get("outcome") == "unavailable" and not body.get("safeData"),
      f"refused request {refused}: 503 unavailable, no data")

# The trusted channel: receiver-side counters that grew during this run, by peer identity.
def principal(sa): return "spiffe://cluster.local/ns/ztd-m3/sa/" + sa
def delta(src, dst, code):
    def total(f):
        return sum(h["requests"] for h in jsonl(path(f)) if h.get("source") == principal(src)
                   and h.get("destination") == principal(dst) and h.get("security") == "mutual_tls" and h.get("response_code") == code)
    return total("hops-after.jsonl") - total("hops-before.jsonl")
d = {(dst, c): delta("ztd-participant", dst, c) for dst in ("ztd-connector", "ztd-guard") for c in ("200", "503")}
scraped = all(any(h.get("destination") == principal(dst) for h in jsonl(path(f)))
              for f in ("hops-before.jsonl", "hops-after.jsonl") for dst in ("ztd-connector", "ztd-guard"))
check(scraped and d[("ztd-connector", "200")] >= 1 and d[("ztd-guard", "200")] == 1 and d[("ztd-guard", "503")] == 1,
      f"during this run the Connector and the guard served the Participant's identity over mutual_tls: connector 200 x{d[('ztd-connector', '200')]}, guard 200 x{d[('ztd-guard', '200')]}, guard 503 x{d[('ztd-guard', '503')]}")

# The route: producer, entry file, forwarder, bridge.
check(len(producer) > 0 and [e["seq"] for e in producer] == list(range(len(producer))),
      f"the Participant wrote {len(producer)} IF-01 v2 events under run {run}, sequence 0..{len(producer) - 1}")
check(len(entry) == len(producer) and all(entry.get(e["seq"], (None,))[0] == e for e in producer) and all(
    a.get("ztd.source") == "collector" and a.get("zone") == "zone-b" and a.get("k8s.namespace.name") == "ztd-m3" for _, a, _, _ in entry.values()),
    "the entry's zone-b file holds each of them unchanged, stamped ztd.source=collector, zone zone-b, namespace ztd-m3")
check(bool(cp) and inode is not None and cp.get("inode") == inode and cp.get("first") == hashlib.sha256(first_line).hexdigest()
      and all(cp.get("offset", -1) >= end for _, _, end, _ in entry.values()),
      f"the forwarder's checkpoint names that file (inode {inode}) and stands at offset {cp.get('offset')}, past every record line of the run")
check(bool(producer) and all(receipted(e) for e in producer) and {ident(r) for r in receipts} <= {ident(e) for e in producer},
      f"the forwarder logged each of them as taken by the bridge (run, seq, source, correlation id; {len(receipts)} receipts)")
check(len(entry_raw) == len({e["seq"] for e in entry_raw}) and len(bridge_raw) == len({e["seq"] for e in bridge_raw}),
      "no sequence of the run appears twice in the entry's file or at the bridge")
check(all(bridge.get(e["seq"]) == e for e in producer) and len(bridge) == len(producer),
      "the bridge, read by the ORCE pod with its CA, holds each event with the producer's fields")

# The browser: the run it shows, its state, and every row in order with every cell.
want = [row(e) for e in producer][-50:]
for role in ("operator", "observer"):
    b = shown[role]
    check(b.get("shown_run") == run and b.get("status") == "Connected" and b.get("identity", "").endswith("ztd-" + role)
          and browser[role] == want,
          f"the {role}'s browser ({b.get('identity')}) shows run {b.get('shown_run')}, {b.get('status')}, and exactly the run's {len(want)} events in order, every cell equal")
for name, pred in (("registration registered", lambda e: e["payload"].get("detail") == "registration" and e["payload"]["state"] == "registered"),
                   ("status ready", lambda e: e["payload"].get("detail") == "status" and e["payload"]["state"] == "ready"),
                   ("request success", lambda e: e["payload"].get("detail") == "request" and e["payload"]["state"] == "success" and e.get("correlation_id") == served),
                   ("request unavailable", lambda e: e["payload"].get("detail") == "request" and e["payload"]["state"] == "unavailable" and e.get("correlation_id") == refused)):
    seqs = [e["seq"] for e in producer if pred(e)]
    shown_in = [role for role in ("operator", "observer") if all(row(e) in browser[role] for e in producer if pred(e))]
    check(len(seqs) == 1 and shown_in == ["operator", "observer"], f"{name}: one event (seq {seqs}), shown in both browsers")
check(not any(e.get("correlation_id") == refused and e["payload"]["state"] == "success" for e in producer + entry_raw + bridge_raw)
      and not any(r[6] == refused and r[4] == "success" for rows in browser.values() for r in rows),
      f"no success event under the refused request {refused} at the producer, the entry's file, the bridge or the browser")
sys.exit(fails)
