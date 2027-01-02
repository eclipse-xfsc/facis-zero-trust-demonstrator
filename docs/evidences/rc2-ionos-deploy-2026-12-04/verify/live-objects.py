#!/usr/bin/env python3
"""Compare a rendered chart with the live objects, read-only.

  live-objects.py <rendered.yaml> <namespace>

For every document of the render, the live object of the same apiVersion group, kind and name is
read with `kubectl get` (the cluster is the one of KUBECONFIG), and every field the render sets,
under `metadata.labels`, `metadata.annotations` and every top-level key other than apiVersion, kind,
metadata and status, must be on the live object with the same value and type. A key rendered
without a value asks nothing. Fields only the
live object has (defaults, status, what other controllers add) are not compared: this is a subset
check. A rendered empty map or list must be empty or absent on the live object, so a rendered
`podSelector: {}` does not pass for a narrower live selector (labels and annotations excepted:
others add theirs).

Limits: values are compared as rendered, so a value the API server rewrites (a quantity `1` stored
as "1", a defaulted empty map, an item it adds to a list) is reported as a difference.

Exit status: 0 every object carries the rendered fields; 1 at least one differs or is missing;
2 the check could not be made (usage, an unreadable, empty or malformed render, a kubectl failure,
any unexpected error).
Needs PyYAML and kubectl.
"""
import json
import os
import subprocess
import sys

import yaml


def differences(want, have, path):
    if want is None:  # a key rendered without a value asks nothing of the live object
        return []
    if isinstance(want, (dict, list)) and not want:
        return [] if have is None or have == {} or have == [] else [path + " (rendered empty, live not)"]
    if isinstance(want, dict):
        if not isinstance(have, dict):
            return [path]
        return [d for k, v in want.items() for d in differences(v, have.get(k), path + "." + str(k))]
    if isinstance(want, list):
        if not isinstance(have, list) or len(have) != len(want):
            return [path]
        return [d for i, v in enumerate(want) for d in differences(v, have[i], path + "[" + str(i) + "]")]
    return [] if type(want) is type(have) and want == have else [path]


def check():
    if len(sys.argv) != 3:
        print(__doc__.split("\n\n")[1].strip(), file=sys.stderr)
        return 2
    rendered, namespace = sys.argv[1:]
    if not os.environ.get("KUBECONFIG"):
        print("set KUBECONFIG to the cluster's kubeconfig", file=sys.stderr)
        return 2
    try:
        with open(rendered) as stream:
            docs = [d for d in yaml.safe_load_all(stream) if d]
    except (OSError, yaml.YAMLError) as error:
        print("cannot read the render: " + str(error), file=sys.stderr)
        return 2
    if not docs:
        print("the render holds no object", file=sys.stderr)
        return 2
    for doc in docs:
        if not (isinstance(doc, dict) and isinstance(doc.get("kind"), str) and isinstance(doc.get("apiVersion"), str)
                and isinstance(doc.get("metadata"), dict) and isinstance(doc["metadata"].get("name"), str)):
            print("the render holds a document without kind, apiVersion or metadata.name", file=sys.stderr)
            return 2
    status = 0
    for doc in docs:
        kind, name = doc["kind"], doc["metadata"]["name"]
        group = doc["apiVersion"].split("/")[0] if "/" in doc["apiVersion"] else ""
        resource = kind + ("." + group if group else "")
        ns = doc["metadata"].get("namespace") or namespace
        got = subprocess.run(["kubectl", "--request-timeout=20s", "-n", ns, "get",
                              resource, name, "-o", "json", "--show-managed-fields"], capture_output=True, text=True)
        if got.returncode:
            reason = got.stderr.strip().splitlines()[-1] if got.stderr.strip() else "kubectl exit " + str(got.returncode)
            if "NotFound" in got.stderr:
                print(f"{kind}/{name}: MISSING on the cluster")
                status = max(status, 1)
                continue
            print(f"{kind}/{name}: not read: {reason}", file=sys.stderr)
            return 2
        live = json.loads(got.stdout)
        meta = doc["metadata"]
        skip = ("apiVersion", "kind", "metadata", "status")
        want = {k: v for k, v in doc.items() if k not in skip}
        have = {k: v for k, v in live.items() if k not in skip}
        # Labels and annotations: other writers (Helm, controllers) add their own, so a rendered
        # empty map there asks nothing; elsewhere an empty map must stay empty (differences).
        for key in ("labels", "annotations"):
            if meta.get(key):
                want["metadata." + key] = meta[key]
                have["metadata." + key] = live["metadata"].get(key)
        # A key the render does not set (or sets to null) asks nothing of the live object.
        want = {k: v for k, v in want.items() if v is not None}
        diff = [d for k, v in want.items() for d in differences(v, have.get(k), "." + k)]
        size = lambda v: f"{len(v)} field(s)" if isinstance(v, (dict, list)) else "1 value"
        compared = ", ".join(f"{k} ({size(v)})" for k, v in want.items()) or "nothing (the render sets no comparable field)"
        managers = ", ".join(sorted(f"{m['manager']}/{m['operation']} {m.get('time', '?')}"
                                    for m in live["metadata"].get("managedFields", [])))
        if diff:
            print(f"{kind}/{name}: DIFFERS at {', '.join(diff)}")
            status = max(status, 1)
        else:
            print(f"{kind}/{name}: on the live object as rendered: {compared}")
        print(f"  field managers (last write): {managers}")
    print(f"{len(docs)} object(s) of the render compared")
    return status


def main():
    try:
        return check()
    except Exception as error:  # a tool or input failure is never reported as a difference
        print("the check could not be made: " + type(error).__name__ + ": " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
