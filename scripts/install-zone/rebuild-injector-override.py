#!/usr/bin/env python3
"""Rebuild zone B's ztd-m3-b injector override on the istiod release's own template.

Usage: scripts/install-zone/rebuild-injector-override.py <RENDER_DIR>/istiod.yaml <proxy-runtime image ref> > patch.json
Prints a merge patch for istio-system/istio-sidecar-injector that changes data.config only: in the
sidecar template, each of the four image sites
  annotation .ObjectMeta `sidecar.istio.io/proxyImage` .Values.global.proxy[_init].image
picks the given image when the pod's namespace is ztd-m3-b, as the manual change of 2 Dec did on 1.31.4
(docs/environments/zone-window.md, "Command step 3"; scripts/install-zone/README.md, step 3).
"""
import json
import re
import sys

import yaml

render, image = sys.argv[1], sys.argv[2]
if not re.fullmatch(r"[a-z0-9./_-]+/proxy-runtime@sha256:[0-9a-f]{64}", image):
    sys.exit(f"not a proxy-runtime image by digest: {image}")
cms = [d for d in yaml.safe_load_all(open(render))
       if d and d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "istio-sidecar-injector"]
if len(cms) != 1:
    sys.exit("istio-sidecar-injector not found once in the render")
config = cms[0]["data"]["config"]
before = yaml.safe_load(config)
# The sidecar template is a block scalar under "templates:": edit only its lines in the raw text, so
# every other byte stays as rendered.
start = re.search(r"^(\s+)sidecar: \|-?\n", config, re.M)
if not start:
    sys.exit("no sidecar template block in the config")
indent = start.group(1)
end = re.compile(rf"^{indent}\S", re.M).search(config, start.end())
block = config[start.end(): end.start() if end else len(config)]
pat = re.compile(r"annotation \.ObjectMeta `sidecar\.istio\.io/proxyImage` (\.Values\.global\.(?:proxy|proxy_init)\.image)")
new_block, n = pat.subn(lambda m: f'annotation .ObjectMeta `sidecar.istio.io/proxyImage` '
                                  f'(ternary "{image}" {m.group(1)} (eq .ObjectMeta.Namespace "ztd-m3-b"))', block)
if n != 4:
    sys.exit(f"expected 4 image sites in the sidecar template, found {n}: stop, the template changed")
patched = config[:start.end()] + new_block + config[start.end() + len(block):]
after = yaml.safe_load(patched)
changed = [k for k in before["templates"] if before["templates"][k] != after["templates"][k]]
if changed != ["sidecar"] or {k: v for k, v in before.items() if k != "templates"} != {k: v for k, v in after.items() if k != "templates"}:
    sys.exit(f"the edit changed more than the sidecar template: {changed}")
if after["templates"]["sidecar"].count('(eq .ObjectMeta.Namespace "ztd-m3-b")') != 4:
    sys.exit("the patched sidecar template does not carry the four ternaries")
print(json.dumps({"data": {"config": patched}}))
