#!/usr/bin/env python3
"""The keys a zone's render overlay may set, held once for its two readers: the installer
(scripts/install-zone/install.sh, ZONE_OVERLAY) and the policy checks' render path
(scripts/ci/render-zones.sh, overlay_keys).

    python3 scripts/install-zone/overlay-keys.py <overlay>

An overlay holds the facts a zone file keeps out of the repository (zones/ionos.yaml: the API
endpoint addresses and the zones' egress ranges), and nothing else: the mesh mode and every other
choice stay the zone file's own. The overlay is read as YAML, one document only, and every key path
it sets is compared, key by key, with the allowed paths below. A key that is not a string, or that
holds a ".", is refused: a key "networkPolicy.kubeApi.cidrs" is not the path networkPolicy -> kubeApi
-> cidrs. Keys a YAML merge key ("<<") brings in are judged like any other.

Exit status: 0 when the overlay sets only allowed paths (an empty overlay sets none), 1 with one line
on stderr naming what it sets otherwise, 2 for a bad argument or an overlay that cannot be read.
"""
import sys

import yaml

ALLOWED = (
    ("networkPolicy", "kubeApi", "cidrs"),
    ("observabilityBackends", "entry", "sourceRanges"),
)


def show(path):
    return ".".join(path) if path else "<the whole document>"


def problems(node, path):
    """What the node at path sets outside ALLOWED, as readable strings."""
    if path in ALLOWED:
        return []
    if not isinstance(node, dict) or not node:
        return [show(path)]
    out = []
    where = f"under {show(path)}" if path else "at the top"
    for key, value in node.items():
        if not isinstance(key, str):
            out.append(f"the key {key!r} {where} (not a string)")
        elif "." in key:
            out.append(f"the key {key!r} {where} (a key may not hold a \".\")")
        else:
            out.extend(problems(value, path + (key,)))
    return out


def main(argv):
    if len(argv) != 2:
        print("usage: overlay-keys.py <overlay>", file=sys.stderr)
        return 2
    name = argv[1]
    allowed = ", ".join(show(p) for p in ALLOWED)
    try:
        with open(name) as f:
            docs = list(yaml.safe_load_all(f))
    except (OSError, yaml.YAMLError) as e:
        print(f"the overlay {name} cannot be read: {' '.join(str(e).split())}", file=sys.stderr)
        return 2
    if len(docs) > 1:
        print(f"the overlay {name} holds {len(docs)} YAML documents; an overlay is one document "
              f"and may set only {allowed}", file=sys.stderr)
        return 1
    doc = docs[0] if docs else None
    if doc is None:
        return 0
    bad = sorted(problems(doc, ()))
    if bad:
        print(f"the overlay {name} sets {', '.join(bad)}; an overlay may set only {allowed}",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
