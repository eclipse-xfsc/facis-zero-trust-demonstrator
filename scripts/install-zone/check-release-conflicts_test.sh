#!/usr/bin/env bash
# Offline cases of check-release-conflicts.sh, with a kubectl stub that answers per object.
# Usage: scripts/install-zone/check-release-conflicts_test.sh     (needs python3 with PyYAML)
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/check-release-conflicts-test.XXXXXX")
trap 'rm -rf "${tmp:?}"' EXIT
mkdir "$tmp/bin"

# The stub fails for an object that has a file named after it in $ANSWERS, with that file as stderr.
cat >"$tmp/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$CALLS"
file=${!#}
answer=$ANSWERS/$(sed -n 's/^kind: //p' "$file").$(sed -n 's/^  name: //p' "$file")
[ ! -e "$answer" ] || { cat "$answer" >&2; exit 1; }
STUB
chmod +x "$tmp/bin/kubectl"

cat >"$tmp/manifest.yaml" <<'YAML'
---
# Source: a comment alone is no object
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: istio-sidecar-injector
  namespace: istio-system
data:
  config: x
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: istio
  namespace: istio-system
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: istiod
  namespace: istio-system
---
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  name: istio-sidecar-injector
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: istio-validator-istio-system
YAML

advice='
Please review the fields above--they currently have other managers. Here
are the ways you can resolve this warning:'
config="error: Apply failed with 1 conflict: conflict with \"hand\" using v1: .data.config$advice"
failed=0
# check <name> <exit status> <text the output must hold> [<object> <stderr>]...
check() {
  local name=$1 want=$2 text=$3 rc=0
  shift 3
  export ANSWERS=$tmp/answers CALLS=$tmp/calls
  rm -rf "${ANSWERS:?}"; mkdir "$ANSWERS"; : >"$CALLS"
  while [ $# -gt 0 ]; do printf '%s\n' "$2" >"$ANSWERS/$1"; shift 2; done
  PATH="$tmp/bin:$PATH" KUBE_CONTEXT=zone "$here/check-release-conflicts.sh" "${MANIFEST:-$tmp/manifest.yaml}" >"$tmp/out" 2>&1 || rc=$?
  if [ "$rc" = "$want" ] && grep -qF -- "$text" "$tmp/out"; then
    echo "ok   $name"
  else
    echo "FAIL $name: exit $rc, wanted $want and: $text" >&2; cat "$tmp/out" >&2; failed=1
  fi
}

check "no conflict" 0 "5 objects: 0 with"
if [ "$(grep -c -- '--context zone -n istio-system apply --server-side --field-manager=helm --dry-run=server -f' "$tmp/calls")" != 5 ]; then
  echo "FAIL every object goes through a server-side dry run" >&2; cat "$tmp/calls" >&2; failed=1
fi
check "the injector's config only" 4 "injector  ConfigMap/istio-sidecar-injector" ConfigMap.istio-sidecar-injector "$config"
check "the same field name on another ConfigMap" 1 "STOP      ConfigMap/istio:" ConfigMap.istio "$config"
check "the injector and a second object" 1 "STOP      ValidatingWebhookConfiguration/istio-validator-istio-system" \
  ConfigMap.istio-sidecar-injector "$config" \
  ValidatingWebhookConfiguration.istio-validator-istio-system 'error: Apply failed with 1 conflict: conflict with "other" using admissionregistration.k8s.io/v1: .webhooks[name="x"].failurePolicy'
check "a second field of the injector" 1 "STOP      ConfigMap/istio-sidecar-injector" ConfigMap.istio-sidecar-injector \
  "error: Apply failed with 2 conflicts: conflicts with \"hand\" using v1:
- .data.config
- .data.values$advice"
check "another field of the injector" 1 "STOP      ConfigMap/istio-sidecar-injector" ConfigMap.istio-sidecar-injector \
  'error: Apply failed with 1 conflict: conflict with "hand" using v1: .data.values'
check "a refused request" 1 "STOP      ConfigMap/istio: Error from server (Forbidden)" ConfigMap.istio 'Error from server (Forbidden): no'
printf -- '---\n# nothing\n' >"$tmp/empty.yaml"
MANIFEST=$tmp/empty.yaml check "an empty manifest" 1 "could not read"
sed '/^kind: ValidatingWebhookConfiguration/,$d' "$tmp/manifest.yaml" | sed '$d' | sed '$d' >"$tmp/cut.yaml"
MANIFEST=$tmp/cut.yaml check "a manifest cut short" 1 "not a whole istiod release" ConfigMap.istio-sidecar-injector "$config"
MANIFEST=$tmp/absent.yaml check "no manifest" 2 "give one manifest file"
rc=0; env -u KUBE_CONTEXT "$here/check-release-conflicts.sh" "$tmp/manifest.yaml" >/dev/null 2>&1 || rc=$?
if [ "$rc" != 2 ]; then echo "FAIL no context: exit $rc, wanted 2" >&2; failed=1; fi
exit "$failed"
