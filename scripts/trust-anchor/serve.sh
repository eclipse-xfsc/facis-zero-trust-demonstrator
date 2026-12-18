#!/usr/bin/env bash
# Serve the release's did.json on TRAIN's public entry: the install step of the image-signing trust
# anchor (docs/ci-cd.md, Trust anchor). One Helm release, tspa-public (deployment/helm/tspa-public),
# holds the entry's Caddyfile, its Deployment and the document; the document is given here, never kept
# in a values file.
#
#   KUBE_CONTEXT=<context> scripts/trust-anchor/serve.sh --did-json <the release's did.json> \
#       --values <values file> [--namespace ztd-train] [--dry-run]
#
# The first run on a zone is an adoption: the entry runs there already, created with kubectl, and the
# release takes its ConfigMap and Deployment over (helm --take-ownership). Before anything is written
# the step reads the zone and stops when
#   - a read fails: an object that could not be read is not taken for an object that is not there;
#   - the TSPA's own DID document, the certificate's claim or the Service is missing, or the DID
#     document is another host's (the release creates none of the three);
#   - the Caddyfile the entry runs is not one the chart rendered: what it renders without a release
#     document, what it renders with this one or, once the release exists, what one of its revisions
#     held (the chart or its values then changed, and this run applies the change). Anything else was
#     written by hand, and the run would drop it. Bring it into the chart first;
#   - at the adoption, the entry's image is not the chart's, or its Deployment differs from the chart's
#     in a field the release would overwrite. The adoption changes three things and no other: the
#     argument --watch, the document's volume and its mount. (After the adoption the chart is what the
#     entry is: a later run applies the chart's image and fields, and says so.)
# Then two dry runs. The API server is given the release's objects with dryRun set: it validates and
# admits them as it would in the release and stores nothing. Helm's own --dry-run=server follows: it
# renders against the cluster and checks the release, and sends no object (it accepts a release the
# API server would refuse on a field another manager owns). --dry-run stops after the two.
#
# Helm runs with --force-conflicts: the fields of an object edited with kubectl patch belong to that
# edit's field manager, and Helm (server-side apply) is refused on them otherwise. The lifecycle step
# (scripts/lifecycle.sh) does not pass that flag, which is why this step calls Helm itself. It is not
# rolled back on failure (rolling an adoption back would delete the adopted objects): a failed run
# is run again. The Service and the claim are read before and after and must be the same objects, with
# the same addresses.
#
# One new pod is expected at the first run (the document's mount), with the entry away while it
# starts: one replica, Recreate, because the certificate's claim is ReadWriteOnce. A later document (a
# new signing key) and a later Caddyfile reach the running pod without a restart, within the kubelet's
# sync period; scripts/trust-anchor/check.sh with WAIT says when.
#
# KUBE_CONTEXT is read from the kubeconfig in use, which must be one file: with several files in
# KUBECONFIG kubectl merges users and clusters by name, and two files that name a user alike give one
# zone the other's credential. The step does not start with several.
#
# Needs helm (v4), kubectl, jq. Exit status: 0 done, 1 stopped or failed, 64 a bad argument.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
chart=$root/deployment/helm/tspa-public
release=tspa-public
name=tspa-public   # the entry's Deployment, ConfigMap and Service

usage() { echo "serve: $1" >&2; exit 64; }
stop() { echo "serve: $1" >&2; echo "serve: nothing was changed" >&2; exit 1; }
say() { echo "serve: $1"; }
doc="" values="" ns=ztd-train dry_run=false
while [ $# -gt 0 ]; do
  case $1 in
    --dry-run) dry_run=true; shift; continue ;;
    --did-json | --values | --namespace) [ $# -ge 2 ] || usage "$1 needs a value" ;;
    *) usage "unknown argument $1" ;;
  esac
  case $1 in
    --did-json) doc=$2 ;;
    --values) values=$2 ;;
    --namespace) ns=$2 ;;
  esac
  shift 2
done
[ -n "${KUBE_CONTEXT:-}" ] || usage 'KUBE_CONTEXT names the kubectl context of the zone'
case ${KUBECONFIG:-} in
  *:*) usage 'KUBECONFIG names several files. kubectl merges their users and clusters by name, and two files that name a user alike give one zone the credential of the other: give the file of the zone alone' ;;
esac
[ -f "$doc" ] || usage '--did-json <the release'"'"'s did.json> is required'
[ -f "$values" ] || usage '--values <values file> is required (zone B: deployment/helm/tspa-public/zones/zone-b.yaml)'
[[ $ns =~ ^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$ ]] || usage '--namespace must be a DNS label'
for tool in helm kubectl jq; do command -v "$tool" >/dev/null || usage "missing tool: $tool"; done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Helm and kubectl both use the current context of their kubeconfig: one with only ours.
kubectl config view --minify --flatten --context "$KUBE_CONTEXT" >"$work/kubeconfig" 2>/dev/null \
  || usage "no kubectl context $KUBE_CONTEXT"
chmod 600 "$work/kubeconfig"
export KUBECONFIG="$work/kubeconfig"
kc() { kubectl --namespace "$ns" "$@"; }
# The document under a name of ours: Helm splits a --set-file value at a comma in the path.
cp "$doc" "$work/did.json"

# What the chart renders, without a document and with this one. A document the chart refuses (another
# DID's, a member beyond public keys) stops here, with the chart's own reason.
caddyfile_of() { awk '/^  Caddyfile: \|/ {on = 1; next} on && /^    / {print substr($0, 5); next} on && /^$/ {print ""; next} on {exit}' "$1"; }
refusal() { local r; r=$(sed -n 's/^Error: //p' "$work/render.err" | sed -n '1s/^execution error at ([^)]*): //p'); echo "${r:-$(head -1 "$work/render.err")}"; }
helm template "$release" "$chart" --namespace "$ns" --values "$values" >"$work/without.yaml" 2>"$work/render.err" \
  || { echo "serve: the chart refuses the values: $(refusal)" >&2; exit 1; }
helm template "$release" "$chart" --namespace "$ns" --values "$values" --set-file "releaseKeys.document=$work/did.json" >"$work/with.yaml" 2>"$work/render.err" \
  || { echo "serve: the chart refuses the document: $(refusal)" >&2; exit 1; }
did=$(jq -r .id "$doc")
keys_path=$(sed -n '/^kind: Deployment/,$p' "$work/with.yaml" | sed -n 's/^ *- {name: release-keys, mountPath: \/srv\/\(.*\), readOnly: true}$/\1/p')
route=/$keys_path/did.json
image=$(sed -n 's/^ *image: "\(.*\)"$/\1/p' "$work/with.yaml")
root_did_cm=$(sed -n '/^        - name: did$/{n;s/^ *configMap: {name: \(.*\)}$/\1/p;}' "$work/with.yaml")
claim=$(sed -n 's/^ *persistentVolumeClaim: {claimName: \(.*\)}$/\1/p' "$work/with.yaml")
entry_host=$(awk '/^    [a-z0-9][a-z0-9.-]* \{$/ {print $1; exit}' "$work/with.yaml")
for read_from_render in "$keys_path" "$image" "$root_did_cm" "$claim" "$entry_host"; do
  [ -n "$read_from_render" ] || { echo 'serve: the document'"'"'s path, the image, the DID ConfigMap, the claim or the host could not be read from what the chart rendered' >&2; exit 1; }
done

# ---- what is on the zone (reads only) --------------------------------------------------------
# zone <what> <file> <kubectl get arguments...>: one object into the file, as JSON. An object that is
# not there leaves the file empty; a read that fails stops the step.
zone() {
  local what=$1 file=$2
  shift 2
  kc get "$@" --ignore-not-found -o json >"$file" 2>"$work/read.err" \
    || stop "could not read $what: $(tail -1 "$work/read.err")"
}
there() { [ -s "$1" ]; }
zone "the namespace $ns" "$work/namespace.json" namespace "$ns"
there "$work/namespace.json" || stop "the namespace $ns is not there"
zone "the ConfigMap $root_did_cm" "$work/root-did.json" configmap "$root_did_cm"
root_did=$(jq -r '.data["did.json"] // empty | fromjson? | .id // empty' "$work/root-did.json" 2>/dev/null) || root_did=""
[ "$root_did" = "did:web:$entry_host" ] \
  || stop "ConfigMap $root_did_cm must hold did.json, the document of did:web:$entry_host (found: '${root_did:-none}'); the release does not create it"
zone "the claim $claim" "$work/claim.before.json" persistentvolumeclaim "$claim"
if ! there "$work/claim.before.json" || [ "$(jq -r '.status.phase' "$work/claim.before.json")" != Bound ]; then
  stop "the claim $claim, which keeps the entry's certificate, is not there or not bound; the release does not create it"
fi
zone "the Service $name" "$work/service.before.json" service "$name"
there "$work/service.before.json" \
  || stop "the Service $name, which holds the entry's public address, is not there; the release does not create it"
[ "$(jq -c '.spec.selector' "$work/service.before.json")" = '{"app.kubernetes.io/name":"tspa-public"}' ] \
  || stop "the Service $name does not select the entry's pods (app.kubernetes.io/name: tspa-public)"
zone "the Deployment $name" "$work/deployment.before.json" deployment "$name"
zone "the ConfigMap $name" "$work/configmap.before.json" configmap "$name"
zone "the ConfigMap $name-release-keys" "$work/document.before.json" configmap "$name-release-keys"
zone "the entry's pods" "$work/pods.before.json" pods -l app.kubernetes.io/name=tspa-public
pod_before=$(jq -r '[.items[].metadata.uid] | join(" ")' "$work/pods.before.json")
released=""   # the release's status, empty when there is none
if helm status "$release" --namespace "$ns" --output json >"$work/release.json" 2>"$work/read.err"; then
  released=$(jq -r '.info.status' "$work/release.json")
elif ! grep -q 'release: not found' "$work/read.err"; then
  stop "could not read the Helm release $release of $ns: $(tail -1 "$work/read.err")"
fi

# Whose the objects are: none of them another release's; a Deployment not yet ours makes the run the adoption.
for object in deployment configmap document; do
  there "$work/$object.before.json" || continue
  owner=$(jq -r '.metadata.annotations["meta.helm.sh/release-name"] // empty' "$work/$object.before.json")
  [ -z "$owner" ] || [ "$owner" = "$release" ] \
    || stop "the $(jq -r '.kind + " " + .metadata.name' "$work/$object.before.json") belongs to another Helm release, $owner"
done
adoption=false
if there "$work/deployment.before.json"; then
  [ "$(jq -r '.metadata.annotations["meta.helm.sh/release-name"] // empty' "$work/deployment.before.json")" = "$release" ] || adoption=true
  live_image=$(jq -r '.spec.template.spec.containers[] | select(.name == "caddy") | .image' "$work/deployment.before.json")
  if [ "$live_image" != "$image" ]; then
    [ "$adoption" = false ] || stop "the entry runs $live_image; the chart would run $image. Settle the image in the chart's values first"
    say "the image changes with this run: $live_image -> $image (a new pod)"
  fi
else
  say "no Deployment $name in $ns: a first install, nothing to take over"
fi

# The Caddyfile on the zone, whenever there is one, with or without a Deployment beside it.
if there "$work/configmap.before.json"; then
  live_caddyfile=$(jq -r '.data.Caddyfile // empty' "$work/configmap.before.json")
  # The revisions the release keeps: a Caddyfile that one of them held was rendered by the chart.
  held_by=""
  if [ -n "$released" ]; then
    helm history "$release" --namespace "$ns" --output json >"$work/history.json" 2>"$work/read.err" \
      || stop "could not read the history of the Helm release $release: $(tail -1 "$work/read.err")"
    for revision in $(jq -r '.[].revision' "$work/history.json"); do
      helm get manifest "$release" --namespace "$ns" --revision "$revision" >"$work/revision.yaml" 2>"$work/read.err" \
        || stop "could not read revision $revision of the Helm release $release: $(tail -1 "$work/read.err")"
      [ "$live_caddyfile" != "$(caddyfile_of "$work/revision.yaml")" ] || held_by=$revision
    done
  fi
  if [ "$live_caddyfile" = "$(caddyfile_of "$work/with.yaml")" ]; then
    say "the entry already runs the Caddyfile with the route $route"
  elif [ "$live_caddyfile" = "$(caddyfile_of "$work/without.yaml")" ]; then
    say "the entry runs the chart's Caddyfile without a release document; the route $route is added"
  elif [ -n "$held_by" ]; then
    say "the entry runs the Caddyfile of the release's revision $held_by; the chart's has changed since, and this run applies it"
  else
    # The difference from the nearer of the chart's two renderings.
    printf '%s\n' "$live_caddyfile" >"$work/caddyfile.live"
    for rendering in without with; do
      printf '%s\n' "$(caddyfile_of "$work/$rendering.yaml")" >"$work/caddyfile.$rendering"
      diff "$work/caddyfile.live" "$work/caddyfile.$rendering" >"$work/diff.$rendering" || true
    done
    nearest=without
    [ "$(wc -l <"$work/diff.with")" -ge "$(wc -l <"$work/diff.without")" ] || nearest=with
    sed 's/^/serve:   /' "$work/diff.$nearest" >&2
    stop "the Caddyfile the entry runs is not the chart's (above: '<' the zone, '>' the chart $nearest the release document). It was changed by hand; bring the change into deployment/helm/tspa-public first"
  fi
fi

# ---- the dry runs, then the release ----------------------------------------------------------
# The API server's own answer to the release's objects, stored nowhere: forced over other managers'
# fields and under Helm's manager name, as Helm applies them.
kc apply --server-side --dry-run=server --force-conflicts --field-manager=helm -f "$work/with.yaml" -o json >"$work/would-be.json" 2>"$work/apply.err" || {
  tail -8 "$work/apply.err" | sed 's/^/serve:   /' >&2
  stop "the API server refused the release's objects in a dry run (above)"
}
objects="$(grep -c '^kind: ' "$work/with.yaml") objects ($(sed -n 's/^kind: //p' "$work/with.yaml" | sort | uniq -c | awk '{printf "%s%s %s", sep, $1, $2; sep = ", "}'))"
if [ "$adoption" = true ]; then
  # What the adoption would leave of the Deployment against what runs, the three expected changes
  # and the fields the cluster writes itself taken out of both: every value left must be the same.
  # shellcheck disable=SC2016 # a jq program
  expected='del(.metadata.managedFields, .metadata.resourceVersion, .metadata.generation, .metadata.creationTimestamp, .metadata.uid, .status,
        .metadata.annotations["helm.sh/resource-policy"], .metadata.annotations["meta.helm.sh/release-name"],
        .metadata.annotations["meta.helm.sh/release-namespace"], .metadata.annotations["deployment.kubernetes.io/revision"],
        .metadata.labels["app.kubernetes.io/managed-by"])
    | .spec.template.spec.containers |= map(.args -= ["--watch"] | .volumeMounts |= map(select(.name != "release-keys")))
    | .spec.template.spec.volumes |= map(select(.name != "release-keys"))
    | [paths(scalars) as $p | {key: ($p | map(tostring) | join(".")), value: getpath($p)}] | from_entries'
  jq "$expected" "$work/deployment.before.json" >"$work/runs.json"
  jq '(.items // [.])[] | select(.kind == "Deployment")' "$work/would-be.json" | jq "$expected" >"$work/would-run.json"
  overwritten=$(jq -rn --slurpfile runs "$work/runs.json" --slurpfile would "$work/would-run.json" \
    '$runs[0] as $r | $would[0] as $w | [($r + $w | keys[]) | select($r[.] != $w[.])
       | "serve:   \(.): the zone \($r[.] | tojson), the chart \($w[.] | tojson)"] | .[]')
  if [ -n "$overwritten" ]; then
    echo "$overwritten" >&2
    stop "the Deployment the entry runs differs from the chart's where the adoption would overwrite it (above). It was changed by hand; bring the change into deployment/helm/tspa-public or its values first"
  fi
  say "the adoption changes three things on the Deployment and no other: the argument --watch, the document's volume and its mount"
fi
say "release $release in $ns of context $KUBE_CONTEXT; document of $did ($(wc -c <"$doc" | tr -d ' ') bytes) at https://$entry_host$route$([ "$adoption" = false ] || echo '; adopting the entry created with kubectl')"

helm_args=(upgrade "$release" "$chart" --install --namespace "$ns" --values "$values"
  --set-file "releaseKeys.document=$work/did.json" --take-ownership --force-conflicts)
if ! helm "${helm_args[@]}" --dry-run=server >"$work/dry-run.out" 2>&1; then
  tail -5 "$work/dry-run.out" | sed 's/^/serve:   /' >&2
  stop "Helm's dry run refused the release (above)"
fi
say "dry runs: the API server accepted $objects and stored nothing; Helm rendered the release against the cluster"
if [ "$dry_run" = true ]; then
  say "--dry-run: stopping here; nothing was changed"
  exit 0
fi
if ! helm "${helm_args[@]}" --wait=watcher --timeout "${SERVE_TIMEOUT:-5m}" >"$work/helm.out" 2>&1; then
  tail -8 "$work/helm.out" >&2
  echo "serve: helm did not reach a ready release. Not rolled back (an adoption is not): read the error, then run the step again" >&2
  exit 1
fi

# ---- what must not have moved -----------------------------------------------------------------
kc get service "$name" -o json >"$work/service.after.json"
same='{uid: .metadata.uid, type: .spec.type, clusterIP: .spec.clusterIP, loadBalancerIP: .spec.loadBalancerIP, ports: .spec.ports, selector: .spec.selector, ingress: .status.loadBalancer.ingress}'
if [ "$(jq -c "$same" "$work/service.before.json")" != "$(jq -c "$same" "$work/service.after.json")" ]; then
  echo "serve: the Service $name changed: before $(jq -c "$same" "$work/service.before.json"), after $(jq -c "$same" "$work/service.after.json")" >&2
  exit 1
fi
[ "$(kc get persistentvolumeclaim "$claim" -o jsonpath='{.metadata.uid}')" = "$(jq -r '.metadata.uid' "$work/claim.before.json")" ] \
  || { echo "serve: the claim $claim is not the object it was" >&2; exit 1; }
pod_after=$(kc get pods -l app.kubernetes.io/name=tspa-public -o jsonpath='{.items[*].metadata.uid}')
revision=$(helm status "$release" --namespace "$ns" --output json | jq .version)
say "release $release revision $revision; the Service and the claim are the objects they were; $(if [ "$pod_after" = "$pod_before" ]; then echo 'the same pod serves (the document reaches it with the kubelet'"'"'s next sync)'; else echo 'a new pod serves'; fi)"
say "next: WAIT=180 scripts/trust-anchor/check.sh --did-json $doc"
