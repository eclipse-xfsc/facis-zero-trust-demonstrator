#!/usr/bin/env bash
# List the field-manager conflicts an upgrade of istiod would meet, object by object. It changes
# nothing on the cluster: every request is a server-side dry run.
#
# Each object of the manifest goes alone through
#   kubectl apply --server-side --field-manager=helm --dry-run=server
# because kubectl's conflict message does not name the object, and `helm upgrade` stops at the first.
#
# Usage:
#   KUBE_CONTEXT=<context> scripts/install-zone/check-release-conflicts.sh <manifest>
#
# <manifest> is the istiod.yaml that `install.sh render istiod` writes into RENDER_DIR
# (scripts/install-zone/README.md, "A namespace with its own proxy runtime", step 2).
#
# Needs kubectl and python3 with PyYAML. Prints one line per object. Exit status:
#   0  no object has a conflict;
#   4  the only conflict is .data.config of the ConfigMap istio-sidecar-injector in istio-system,
#      held by one other manager: the injector's manual change (not 3, which roll-proxies.sh uses
#      for a result that must not be used);
#   1  anything else: another conflict, a refused object, a manifest without the objects every
#      istiod release has, or a check that did not run to its end;
#   2  usage error.
set -euo pipefail

usage() { sed -n '2,/^set -euo pipefail$/{/^#/s/^# \{0,1\}//p;}' "$0"; }
case ${1:-} in -h | --help) usage; exit 0 ;; esac
if [ $# -ne 1 ] || [ ! -f "$1" ]; then echo "check-release-conflicts: give one manifest file (see --help)" >&2; exit 2; fi
case ${KUBE_CONTEXT:-} in '' | -*) echo "check-release-conflicts: KUBE_CONTEXT is not set to a context (see --help)" >&2; exit 2 ;; esac

work=$(mktemp -d "${TMPDIR:-/tmp}/check-release-conflicts.XXXXXX")
trap 'rm -rf "${work:?}"' EXIT

# One file per object, and one line per object in $work/list: number, namespace, kind/name.
python3 -E - "$1" "$work" <<'PY' || { echo "check-release-conflicts: could not read $1" >&2; exit 1; }
import sys
sys.path[:] = [p for p in sys.path if p != ""]
import yaml
manifest, work = sys.argv[1:]
with open(manifest) as f, open(f"{work}/list", "w") as out:
    docs = [d for d in yaml.safe_load_all(f) if d]
    if not docs:
        sys.exit("no object in the manifest")
    # A render cut short, or another release's, must not pass for the whole one. The validating
    # webhook is the last object rendered.
    have = {(d["kind"], d["metadata"]["name"]) for d in docs}
    for need in (("ConfigMap", "istio-sidecar-injector"), ("Deployment", "istiod"),
                 ("MutatingWebhookConfiguration", "istio-sidecar-injector"),
                 ("ValidatingWebhookConfiguration", "istio-validator-istio-system")):
        if need not in have:
            sys.exit(f"not a whole istiod release: no {'/'.join(need)}")
    for n, d in enumerate(docs):
        meta = d["metadata"]
        with open(f"{work}/{n}.yaml", "w") as o:
            yaml.safe_dump(d, o)
        print(n, meta.get("namespace") or "istio-system", f"{d['kind']}/{meta['name']}", file=out)
PY

only_config='^error: Apply failed with 1 conflict: conflict with "[^"]*"( using [^ :]+)?: \.data\.config$'
total=0 injector=0 other=0
while read -r n ns object; do
  total=$((total + 1))
  if kubectl --context "$KUBE_CONTEXT" -n "$ns" apply --server-side --field-manager=helm --dry-run=server \
    -f "$work/$n.yaml" >/dev/null 2>"$work/err" </dev/null; then
    echo "ok        $object"
    continue
  fi
  # kubectl's advice on conflicts follows the conflict itself.
  error=$(sed '/^Please review the fields above/,$d' "$work/err")
  if [ "$ns $object" = "istio-system ConfigMap/istio-sidecar-injector" ] && [[ $error =~ $only_config ]]; then
    injector=$((injector + 1))
    echo "injector  $object: $error"
  else
    other=$((other + 1))
    echo "STOP      $object: ${error:-kubectl failed without a message}"
  fi
done <"$work/list"

echo "$total objects: $injector with the injector's conflict only, $other with another conflict or an error"
[ "$total" -gt 0 ] && [ "$other" = 0 ] || exit 1
[ "$injector" = 0 ] || exit 4
