#!/usr/bin/env bash
# The dependency checks of a complete zone (docs/environments/zone-window.md, "the dependency checks of
# 15 December"): read-only, one zone per run. It changes nothing on the zone: it reads the cluster's
# identity, its namespaces, pods, ReplicaSets, Jobs, CronJobs, workloads and Helm releases (their
# manifests, hooks and values), and each component's readiness endpoint, the last through `kubectl
# port-forward` to the pod (the API server's pod proxy does not return the bodies on the zones). A
# FAIL fails the script.
#
# What is the project's is decided by namespace: the namespaces labelled ztd.facis.io/plane (the
# umbrella's plane namespaces), those the zone is expected to have (--zone) and those named by
# --namespaces. Everything in them is judged; everything outside them is counted, never named in the
# records, and a pod not finished on an image of the demonstrator's repository, or a release of a
# chart of the reference release, outside them fails.
#
# What the zone should run is read from the commit checked out (HEAD), whatever the working tree
# holds: the charts (deployment/helm), the zone files, istiod's values, the digests pinned for a
# deployment (deployment/helm, deployment/admission, deployment/argocd, and of scripts/tools/pins.env
# those the zones' installers install), the zone's list of namespaces, image-aliases and
# chart-images.
#
#   1 release     release-manifest.json of the reference release, verified with cosign and required
#                 to be the release named by --tag; with --known, the release the known differences
#                 come from, verified the same way against --known-tag. The key is the one the
#                 manifest names, which must be one of the committed release keys (the interim key
#                 when it names none), unless PUBLIC_KEY is set. Both manifests are copied first;
#                 the copies are verified, read and hashed. (c) the project's namespaces: at least
#                 one; with --zone, each namespace the zone is expected to have exists (the plane
#                 namespaces of deployment/helm/ztd/zones/<zone>.yaml over the umbrella's defaults,
#                 and those zones/<zone>.namespaces lists beside this script), whatever runs there;
#                 each one --namespaces names exists
#   2 images      (a) every container (init and ephemeral containers included) of every pod of the
#                 project's namespaces not finished. A container of a workload that a Helm release of
#                 the project's namespaces declares (helm get manifest and helm get hooks, at the
#                 revision helm list shows, the release in that namespace or another; the pod's
#                 controller, a ReplicaSet taken as the Deployment that controls it and a Job as the
#                 CronJob that controls it, as the API says, each the object of the UID its reference
#                 gives, else a FAIL, or an INFO for a kind not read here, and the pod bound to no
#                 release; workloads of apps/v1, batch/v1 and v1 only; of two releases declaring it,
#                 the one its object's Helm annotations name, else each container FAILs) runs exactly
#                 the image the release declares for it, as the kind (container, init container,
#                 native sidecar) it declares; when the release's chart is one of this tree's (deployment/helm, no
#                 dependencies; not the Keycloak chart in mode adopt, which takes the zone's own
#                 objects), the chart is rendered (helm template) with the release's own values and
#                 the chart's image repositories, and the digests it pins beside them, put back over
#                 them, behind a random host under .invalid: the container runs as the kind the
#                 render gives; where the chart itself names the container's image (its rendered image
#                 behind that host), or chart-images beside this script names the one expected
#                 there, the container runs an image of that name or one that image-aliases beside
#                 this script accepts in its place (where neither names one, the values' name is not
#                 checked: an INFO). A container the release does not declare in that workload fails,
#                 but ephemeral ones and those the Istio injector adds where it adds them (istio-proxy
#                 as a container or a native sidecar, istio-init and istio-validation as init
#                 containers) on the proxy image expected in that namespace (mesh.namespaceProxyImages
#                 of the zone file, else global.proxy.image and global.proxy_init.image of
#                 deployment/helm/values/istiod.yaml); and a running pod of a declared workload that
#                 lacks a container its release declares fails. Then, by image: a demonstrator image
#                 (its repository holds IMAGE_REPOSITORY_MATCH, or its name is that of an image of the
#                 reference release): the digest it runs (status imageID) is that of the image of the
#                 same name in the reference manifest (PASS); with --known, a digest that the values
#                 file of one of --known-releases pins for that name, in a pod in --known-namespace of
#                 a workload that release, installed in --known-namespace, owns (it declares the
#                 workload, and the workload's Helm annotations, where it has them, name it; the
#                 pod's app.kubernetes.io/instance is not read), and that is an image of the known
#                 release, is a known difference (KNOWN, not a failure); a demonstrator image whose
#                 name is no image of the reference release (a mirror) passes in a container that a
#                 release of a chart of this tree declares on that image, at a digest that chart's
#                 values.yaml pins for it. Another image: referenced by digest, that digest is the one
#                 it runs, and it is the digest the container's chart pins for an image of that name,
#                 or, where the chart pins none, one this tree pins for a deployment. Anything else
#                 FAILs, a container that runs no image yet included. Pods already finished
#                 (Succeeded, Failed) are listed, not judged. (b) the pods outside the project's
#                 namespaces are counted; those not finished on an image of the demonstrator's
#                 repository fail. (c) the Helm releases of the project's namespaces must be deployed,
#                 and at least one of them must be of a chart of the reference release; the chart
#                 version is listed, not judged (the zones are installed from the repository, whose
#                 charts carry their Chart.yaml versions); releases outside are counted, and those of
#                 a chart of the reference release fail. Every status Helm lists is judged but
#                 uninstalled (Helm lists no release in status unknown)
#   3 readiness   (a) every container of a pod of the project's namespaces not finished, the native
#                 sidecars (init containers with restartPolicy Always) included: the pod runs, and
#                 when a demonstrator container, or one its release declares (or its chart renders) a
#                 demonstrator image for, has an HTTP readiness probe, a GET of that probe's path
#                 (which must start with / and hold no space or control character), port and scheme
#                 completes (curl exit 0) with 200 and its body, when it is one JSON object, says
#                 ready, names no dependency down and gives "ok" for every check (a body that starts
#                 with { or [ and is not one JSON object fails);
#                 otherwise (no probe, a TCP, gRPC or exec probe, another image) the kubelet says the
#                 container is ready. Where the Istio sidecar rewrote the probe
#                 (/app-health/<container>/readyz, a path judged as above first), the application's
#                 own probe is read from the sidecar's ISTIO_KUBE_APP_PROBERS. (b) every Deployment,
#                 StatefulSet and DaemonSet of the project's namespaces has all its desired replicas
#                 ready
#
# Records go to --out (default .dev/zone-dependencies-<context>, git-ignored), written only when the
# run completes: cases.md, verdict.txt, environment.json, images.tsv, releases.tsv, workloads.tsv,
# known.jsonl (with --known), chart-pins.jsonl, pins-env.txt, readyz/<namespace>.<pod>.<container>.http
# (the read, and the body's size and SHA-256), readyz/<namespace>.<pod>.<container>.json (the fields
# judged, when the body is one JSON object, each value a short word or not recorded) and the
# marker .zone-dependencies. A readiness body itself is not recorded. The namespace, pod and Helm lists, the releases' manifests, hooks and
# values (which may hold secrets) and the renders the cases are read from stay in a temporary
# directory, removed at exit: they hold every pod's environment and other projects' names. Images are
# recorded without their registry host; kubectl's and helm's error text, and the namespaces outside
# the project where an image of the demonstrator's repository runs, go to the terminal only. An --out
# that is not empty is replaced only when it holds the marker of an earlier run; anything else is
# refused.
#
#   KUBE_CONTEXT=<context> EXPECTED_CLUSTER_UID=<uid> scripts/verify-zone-dependencies/check.sh \
#     --manifest DIR --tag TAG [--zone ZONE] [--namespaces NS,...] [--out DIR] \
#     [--known VALUES_DIR --known-release DIR --known-tag TAG --known-namespace NS --known-releases R,...]
#
#   --manifest DIR        release-manifest.json and release-manifest.json.sig of the reference
#                         release (gh release download <tag> -p 'release-manifest.json*' -D DIR)
#   --tag TAG             the reference release's tag (v0.1.0-rc.5): the manifest must say it
#   --zone ZONE           the zone (zone-a, zone-b): its namespaces must all exist and are the
#                         project's, and its namespaces' proxy images are those its zone file sets
#   --namespaces NS,...   more project namespaces (a cluster with no zone list, such as kind)
#   --known VALUES_DIR    the values files (*.yaml, one per release, named after it, subdirectories
#                         read too) whose image digests are known differences on this zone (zone A:
#                         deployment/helm/values/token-path/zone-a)
#   --known-release DIR   release-manifest.json(.sig) of the release those images come from
#   --known-tag TAG       that release's tag (v0.1.0-rc.2)
#   --known-namespace NS  the namespace those releases run in (zone A: ztd-data)
#   --known-releases R,.. the releases whose pins count, each with a values file R.yaml under --known
#                         (zone A: ztd-postgres,ztd-connector,ztd-token-store,ztd-resource,ztd-participant)
#   KUBE_CONTEXT          required: the context to read
#   EXPECTED_CLUSTER_UID  required: the UID of the cluster's kube-system namespace; nothing else is
#                         read from a cluster that answers another
#   PUBLIC_KEY            a key to verify both manifests with, in place of the one they name
#   IMAGE_REPOSITORY_MATCH  what marks a demonstrator image (default /facis-zero-trust-demonstrator/)
#   READYZ_TIMEOUT        seconds for each readiness read (default 10)
# Relative paths are taken from the directory the script is started in. Needs bash 5.2, kubectl, helm,
# jq, curl, cosign, git, tar and python3 with PyYAML.
# Exit 0: every case passed; 1: a case failed; 2: the checks did not run or did not complete, and
# nothing was written to --out.
set -Eeuo pipefail
# Older bash (macOS's /bin/bash 3.2) treats an empty array as unbound and keeps the wrong exit codes.
{ [ "${BASH_VERSINFO[0]}" -gt 5 ] || { [ "${BASH_VERSINFO[0]}" -eq 5 ] && [ "${BASH_VERSINFO[1]}" -ge 2 ]; }; } \
  || { echo "check: needs bash 5.2 or later, not $BASH_VERSION" >&2; exit 2; }
# The installers are read as this bash parses them (--pretty-print, bash 5.2 or later).
"$BASH" --pretty-print /dev/null >/dev/null 2>&1 || { echo "check: needs a bash that has --pretty-print (5.2 or later), not $BASH_VERSION" >&2; exit 2; }
here="$(pwd)"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

die() { echo "check: $*" >&2; exit 2; }
abs() { local p="$1"; while [ "${#p}" -gt 1 ] && [ "${p%/}" != "$p" ]; do p="${p%/}"; done
  case "$p" in /*) printf '%s' "$p" ;; *) printf '%s/%s' "$here" "$p" ;; esac; }
# A path as the records show it: from the repository root, or only its last part when outside it.
show() { case "$1" in "$root"/*) printf '%s' "${1#"$root"/}" ;; /*) printf '%s' "${1##*/}" ;; *) printf '%s' "$1" ;; esac; }
manifest_dir="" tag="" known_values="" known_release="" known_tag="" known_ns="" known_rels="" extra_ns="" zone="" out=""
while [ $# -gt 0 ]; do
  case "$1" in
    --manifest | --tag | --known | --known-release | --known-tag | --known-namespace | --known-releases | --namespaces | --zone | --out)
      [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value"
      case "$1" in
        --manifest) manifest_dir="$(abs "$2")" ;;
        --tag) tag="$2" ;;
        --known) known_values="$(abs "$2")" ;;
        --known-release) known_release="$(abs "$2")" ;;
        --known-tag) known_tag="$2" ;;
        --known-namespace) known_ns="$2" ;;
        --known-releases) known_rels="$2" ;;
        --namespaces) extra_ns="$2" ;;
        --zone) zone="$2" ;;
        --out) out="$(abs "$2")" ;;
      esac
      shift 2 ;;
    *) die "unknown argument $1" ;;
  esac
done
[ -n "${KUBE_CONTEXT:-}" ] || die "KUBE_CONTEXT is not set"
[ -n "$manifest_dir" ] && [ -n "$tag" ] || die "--manifest and --tag are required"
# A namespace is a DNS label; a Helm release name may hold dots between labels.
label='[a-z0-9]([-a-z0-9]*[a-z0-9])?'
release_re="$label(\.$label)*"
[ -z "$extra_ns" ] || [[ "$extra_ns" =~ ^$label(,$label)*$ ]] || die "--namespaces takes namespace names separated by commas"
[ -z "$zone" ] || [[ "$zone" =~ ^$label$ ]] || die "--zone takes a zone's name (zone-a, zone-b)"
known_releases=()
if [ -n "$known_values$known_release$known_tag$known_ns$known_rels" ]; then
  [ -n "$known_values" ] && [ -n "$known_release" ] && [ -n "$known_tag" ] && [ -n "$known_ns" ] && [ -n "$known_rels" ] \
    || die "--known, --known-release, --known-tag, --known-namespace and --known-releases go together"
  [ -d "$known_values" ] || die "--known $known_values is not a directory"
  [[ "$known_ns" =~ ^$label$ ]] || die "--known-namespace takes one namespace name"
  [[ "$known_rels" =~ ^$release_re(,$release_re)*$ ]] || die "--known-releases takes release names separated by commas"
  IFS=, read -ra known_releases <<<"$known_rels"
fi
extra_namespaces=()
[ -z "$extra_ns" ] || IFS=, read -ra extra_namespaces <<<"$extra_ns"
for tool in kubectl helm jq curl cosign git tar python3; do command -v "$tool" >/dev/null || die "$tool is not on PATH"; done
match="${IMAGE_REPOSITORY_MATCH:-/facis-zero-trust-demonstrator/}"
timeout="${READYZ_TIMEOUT:-10}"
[[ "$timeout" =~ ^[1-9][0-9]*$ ]] || die "READYZ_TIMEOUT must be a positive number of seconds"
public_key=""
[ -z "${PUBLIC_KEY:-}" ] || public_key="$(abs "$PUBLIC_KEY")"
cd "$root"
out="${out:-$root/.dev/zone-dependencies-$KUBE_CONTEXT}"
marker=".zone-dependencies"
out_ok() { [ ! -e "$out" ] || { [ -d "$out" ] && { [ -z "$(ls -A "$out")" ] || [ -f "$out/$marker" ]; }; }; }
out_ok || die "$out is not an empty directory and holds no $marker of an earlier run of this script: refused"

work="$(mktemp -d)"
rec="$work/rec"
mkdir -p "$rec/readyz" "$work/readyz"
pf=""
stop_pf() { [ -z "$pf" ] || { kill "$pf" 2>/dev/null || true; wait "$pf" 2>/dev/null || true; pf=""; }; }
# A run that did not get to write its records exits 2, whatever stopped it.
complete=0
cleanup() { stop_pf; rm -rf "$work"; [ "$complete" = 1 ] || exit 2; }
trap cleanup EXIT
# Stopped by a signal: exit 2 too (the EXIT trap still cleans up).
trap 'exit 2' INT TERM HUP
# Once, from the main shell: a failure inside $(...) reaches it as the failure of the line around it.
trap '[ "$BASH_SUBSHELL" -gt 0 ] || echo "check: stopped by an unexpected error at line $LINENO: nothing was written to $out" >&2; exit 2' ERR
k() { kubectl --context "$KUBE_CONTEXT" "$@"; }
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
# An image without its registry host (a first part with a dot or a port, or localhost), which may be
# a private one.
no_registry() { local first="${1%%/*}"
  if [ "$first" != "$1" ] && { [[ "$first" == *.* ]] || [[ "$first" == *:* ]] || [ "$first" = localhost ]; }; then
    printf '%s' "${1#*/}"; else printf '%s' "$1"; fi; }

fails=0
cases="$rec/cases.md"
: >"$cases"
result() { # status id text
  printf '%-5s %s %s\n' "$1" "$2" "$3" | tee -a "$cases"
  [ "$1" != FAIL ] || fails=$((fails + 1))
}
count() { awk -v s="$1 " 'index($0, s) == 1 { n++ } END { print n + 0 }' "$cases"; }

# The cluster first: nothing else is read from another one.
uid="$(k get namespace kube-system -o jsonpath='{.metadata.uid}')" || die "context $KUBE_CONTEXT: kube-system not readable"
[ -n "${EXPECTED_CLUSTER_UID:-}" ] || die "EXPECTED_CLUSTER_UID is not set: the cluster of $KUBE_CONTEXT answers $uid"
[ "$uid" = "$EXPECTED_CLUSTER_UID" ] || die "context $KUBE_CONTEXT is not the expected cluster (kube-system UID $uid): nothing else was read"
echo "context $KUBE_CONTEXT: kube-system UID $uid"

# What the zone should run, as committed (HEAD, whatever the working tree holds): deployment/ and the
# pinned tools' digests, exported into the temporary directory and read from there only.
tree="$work/tree"
mkdir -p "$tree"
git cat-file -e HEAD:scripts/tools/pins.env 2>/dev/null || die "git cannot read HEAD:scripts/tools/pins.env in $root"
git cat-file -e HEAD:scripts/install-zone/install.sh 2>/dev/null || die "git cannot read HEAD:scripts/install-zone/install.sh in $root"
# The zones' installers, read for the pins.env images they install (2a).
installers=()
for f in scripts/install-zone scripts/install-token-path scripts/argocd/install.sh scripts/admission/install.sh; do
  ! git cat-file -e "HEAD:$f" 2>/dev/null || installers+=("$f")
done
git archive --format=tar HEAD deployment scripts/tools/pins.env "${installers[@]}" | tar -x -C "$tree" || die "git archive HEAD failed in $root"
yaml_images="$root/scripts/verify-zone-dependencies/yaml-images.py"
# The host image-defaults gives the chart's own image names behind: under .invalid, never resolved,
# and random for each run, so that no release's values can hold it.
chart_marker="chart-default-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n').ztd.invalid/"
[[ "$chart_marker" =~ ^chart-default-[0-9a-f]{16}\.ztd\.invalid/$ ]] || die "no random marker could be made"

# 1 release
# The manifest and its signature are copied before anything is read from them, and only the copies
# are verified, read and hashed: a file replaced in --manifest during the run changes nothing.
verify_manifest() { # dir copy tag id
  local dir="$1" copy="$2" want="$3" id="$4" key got f
  mkdir -p "$copy"
  for f in release-manifest.json release-manifest.json.sig; do
    { [ -f "$dir/$f" ] && cp "$dir/$f" "$copy/$f"; } \
      || { result FAIL "$id" "$(show "$dir") has no release-manifest.json and release-manifest.json.sig"; return 1; }
  done
  jq -e 'type == "object"' "$copy/release-manifest.json" >/dev/null 2>&1 \
    || { result FAIL "$id" "release-manifest.json in $(show "$dir") is not a JSON object"; return 1; }
  if [ -n "$public_key" ]; then
    key="$public_key"
  else
    # The release workflow's own choice (deploy-ionos.yml): the interim key unless the manifest names
    # another of the committed release keys.
    key="$(jq -r '.publicKey // "docs/contracts/keys/interim-cosign.pub" | tostring' "$copy/release-manifest.json")"
    case "$key" in
      docs/contracts/keys/interim-cosign.pub | docs/contracts/keys/client-cosign.pub | docs/contracts/keys/openbao-transit-cosign.pub) ;;
      *) result FAIL "$id" "the manifest names the key '$key', not one of the committed release keys"; return 1 ;;
    esac
  fi
  [ -f "$key" ] || { result FAIL "$id" "the key $(show "$key") is not there"; return 1; }
  if ! cosign verify-blob --key "$key" --signature "$copy/release-manifest.json.sig" \
      --insecure-ignore-tlog=true "$copy/release-manifest.json" >/dev/null 2>"$work/cosign.err"; then
    result FAIL "$id" "release-manifest.json in $(show "$dir") does not verify against $(show "$key") ($(tail -1 "$work/cosign.err" | cut -c1-160))"
    return 1
  fi
  got="$(jq -r '.tag // "" | tostring' "$copy/release-manifest.json")"
  [ "$got" = "$want" ] || { result FAIL "$id" "the manifest verifies against $(show "$key"), but it is that of '${got:-no tag}', not $want"; return 1; }
  jq -e '(.images | type) == "array" and (.charts | type) == "array" and
         all(.images[], .charts[]; type == "object" and (.name | type) == "string")' "$copy/release-manifest.json" >/dev/null \
    || { result FAIL "$id" "the manifest of $want has no images and charts lists of named entries"; return 1; }
  result PASS "$id" "release-manifest.json of $want verified against $(show "$key")"
}
ref="$work/manifest/release-manifest.json"
verify_manifest "$manifest_dir" "$work/manifest" "$tag" 1a || die "the reference manifest was not accepted: nothing judged"
if [ -n "$known_values" ]; then
  kref="$work/known-manifest/release-manifest.json"
  verify_manifest "$known_release" "$work/known-manifest" "$known_tag" 1b || die "the known release's manifest was not accepted: nothing judged"
  # The pins (image: {repository: ..., digest: "sha256:..."}, comments left out) of the values files
  # of the named releases only: <release>.yaml, the release that file installs.
  : >"$work/pins.txt"
  for rel in "${known_releases[@]}"; do
    found=0
    while IFS= read -r -d '' f; do
      found=1
      sed -E 's/#.*$//' "$f" | { grep -oE 'repository: *[^,}]+, *digest: *"?sha256:[0-9a-f]{64}' || true; } \
        | sed -E 's/repository: *([^,}]+), *digest: *"?(sha256:[0-9a-f]{64})/\1 \2/' \
        | while read -r repository digest; do printf '%s %s %s\n' "$rel" "$repository" "$digest"; done >>"$work/pins.txt"
    done < <(find "$known_values" -name "$rel.yaml" -type f -print0)
    [ "$found" = 1 ] || die "--known-releases names $rel, and --known $(show "$known_values") holds no $rel.yaml"
  done
  [ -s "$work/pins.txt" ] || die "the values files of --known-releases pin no image digest"
  sort -u "$work/pins.txt" | jq -R --arg ns "$known_ns" 'split(" ") | {release: .[0], namespace: $ns, name: (.[1] | split("/") | last), digest: .[2]}' \
    | jq -c --slurpfile rel "$kref" \
        '. as $k | . + {inKnownRelease: any($rel[0].images[]; .name == $k.name and .digest == $k.digest)}' >"$rec/known.jsonl"
fi

# The project's namespaces.
k get namespaces -o json >"$work/namespaces.json" || die "the namespaces could not be listed"
jq -r '.items[] | select(.metadata.labels // {} | has("ztd.facis.io/plane")) | .metadata.name' "$work/namespaces.json" | sort -u >"$work/labelled.txt"
# Expected: namespace TAB why. With --zone, the zone file's planes and the zone's list, as committed.
: >"$work/expected-ns.tsv"
zone_json='{"planes": [], "proxyImages": {}}'
if [ -n "$zone" ]; then
  zone_file="deployment/helm/ztd/zones/$zone.yaml" zone_list="scripts/verify-zone-dependencies/zones/$zone.namespaces"
  [ -f "$tree/$zone_file" ] || die "--zone $zone: HEAD has no $zone_file"
  git show "HEAD:$zone_list" >"$work/zone.namespaces" 2>/dev/null || die "--zone $zone: HEAD has no $zone_list"
  zone_json="$(python3 "$yaml_images" zone "$tree/deployment/helm/ztd/values.yaml" "$tree/$zone_file" 2>"$work/yaml.err")" \
    || die "$zone_file could not be read: $(tail -1 "$work/yaml.err")"
  jq -r --arg why "a plane of $zone_file" '.planes[] | [., $why] | @tsv' <<<"$zone_json" >>"$work/expected-ns.tsv"
  while read -r ns _ || [ -n "$ns" ]; do # a last line without a newline too
    [ -n "$ns" ] || continue
    [[ "$ns" =~ ^$label$ ]] || die "$zone_list: '$ns' is not a namespace name"
    printf '%s\tlisted in %s\n' "$ns" "$zone_list" >>"$work/expected-ns.tsv"
  done < <(sed -E 's/#.*$//' "$work/zone.namespaces")
  [ -s "$work/expected-ns.tsv" ] || die "--zone $zone: neither $zone_file nor $zone_list names a namespace"
fi
for ns in "${extra_namespaces[@]}"; do printf '%s\tnamed by --namespaces\n' "$ns" >>"$work/expected-ns.tsv"; done
: >"$work/named.txt"
: >"$work/seen.txt"
while IFS=$'\t' read -r ns why; do
  if grep -qxF -- "$ns" "$work/seen.txt"; then continue; fi
  echo "$ns" >>"$work/seen.txt"
  if jq -e --arg n "$ns" 'any(.items[]; .metadata.name == $n)' "$work/namespaces.json" >/dev/null; then
    echo "$ns" >>"$work/named.txt"
  else
    result FAIL 1c "namespace $ns, $why, does not exist"
  fi
done <"$work/expected-ns.tsv"
sort -u "$work/labelled.txt" "$work/named.txt" >"$work/members.txt"
members="$(jq -R . "$work/members.txt" | jq -sc .)"
if [ -s "$work/members.txt" ]; then
  result PASS 1c "$(wc -l <"$work/members.txt" | tr -d ' ') project namespace(s): $(paste -sd, "$work/members.txt" | sed 's/,/, /g') ($(wc -l <"$work/labelled.txt" | tr -d ' ') labelled ztd.facis.io/plane${zone:+; the expected namespaces of $zone})"
else
  result FAIL 1c "no project namespace: none is labelled ztd.facis.io/plane, and none that is expected exists"
fi
[ -z "$known_ns" ] || grep -qxF -- "$known_ns" "$work/members.txt" \
  || die "--known-namespace $known_ns is not one of the project's namespaces"

# 2 images
# The digests the charts' values.yaml pin: a mirror is taken at one of them, in its own chart's
# releases. Then every digest the tree pins for a deployment, outside comments: an image that is not
# the demonstrator's, where its chart pins no digest for it, is taken only at one of them, a sha256
# digest fixing the content whatever name it is pinned with. Those of deployment/helm (but the charts'
# ci/ test values, examples/ and Chart.lock), deployment/admission (but its tests/), deployment/argocd
# and scripts/tools/pins.env; not those of the Dockerfiles' build stages, the TRAIN measurements or a
# test fixture, nor a document's mention (Markdown). Of pins.env, only the lines of the variables a
# zone's installer uses (scripts/install-zone, scripts/install-token-path, scripts/argocd/install.sh
# and scripts/admission/install.sh, their tests left out): a word of their code as yaml-images.py
# installer-words reads it, the shell scripts as this bash parses them, so that a comment, at the
# start of a line or after a command, and a command that does nothing (`:`, `true`, `false`) do not
# count. The images pinned there for CI, kind or the tests (OPA's, the kind node's) are installed on
# no zone. The variables kept are recorded (pins-env.txt).
: >"$work/installed.txt"
if [ "${#installers[@]}" -gt 0 ]; then
  (cd "$tree" && find "${installers[@]}" -type f ! -name '*_test.sh' ! -name '*-test.sh' ! -name '*.md' -print0 \
    | CHECK_BASH="$BASH" xargs -0 python3 "$yaml_images" installer-words) >"$work/installer-words.txt" 2>"$work/yaml.err" \
    || die "the tree's installers could not be read: $(tail -1 "$work/yaml.err")"
  while IFS= read -r var; do
    ! grep -qxF -- "$var" "$work/installer-words.txt" || echo "$var" >>"$work/installed.txt"
  done < <(sed -nE 's/^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=.*/\2/p' "$tree/scripts/tools/pins.env")
fi
awk 'NR == FNR { keep[$0] = 1; next }
     { v = $0; sub(/^[[:space:]]*(export[[:space:]]+)?/, "", v) }
     match(v, /^[A-Za-z_][A-Za-z0-9_]*=/) && (substr(v, 1, RLENGTH - 1) in keep)' \
  "$work/installed.txt" "$tree/scripts/tools/pins.env" >"$work/pins.env" || die "scripts/tools/pins.env could not be read"
mv "$work/pins.env" "$tree/scripts/tools/pins.env"
sort -u "$work/installed.txt" >"$rec/pins-env.txt"
values_files=()
for f in "$tree"/deployment/helm/*/values.yaml; do [ -f "$f" ] && values_files+=("$f"); done
[ "${#values_files[@]}" -gt 0 ] || die "no chart values.yaml is committed under deployment/helm"
python3 "$yaml_images" pins "${values_files[@]}" >"$rec/chart-pins.jsonl" 2>"$work/yaml.err" \
  || die "the charts' pins could not be read from deployment/helm: $(tail -1 "$work/yaml.err")"
pin_sources=()
for f in deployment/helm deployment/admission deployment/argocd scripts/tools/pins.env; do
  [ ! -e "$tree/$f" ] || pin_sources+=("$f")
done
# Paths relative to the tree (yaml-images.py reads them under it), so that the patterns below never
# meet the temporary directory's own path.
(cd "$tree" && find "${pin_sources[@]}" -type f ! -name '*.md' ! -name Chart.lock \
    ! -path '*/ci/*' ! -path '*/examples/*' ! -path '*/tests/*' -print0) >"$work/pin-files" \
  || die "the tree's pin files could not be listed"
xargs -0 python3 "$yaml_images" digests "$tree" <"$work/pin-files" >"$work/digests.jsonl" 2>"$work/yaml.err" \
  || die "the tree's pinned digests could not be read: $(tail -1 "$work/yaml.err")"
# The images accepted where a chart names another (image-aliases beside this script, from HEAD):
# chart name -> the names accepted in its place.
aliases_file=scripts/verify-zone-dependencies/image-aliases
git show "HEAD:$aliases_file" >"$work/image-aliases" 2>/dev/null || die "HEAD has no $aliases_file"
image_name='^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$'
: >"$work/aliases.tsv"
while read -r from to extra || [ -n "$from" ]; do # a last line without a newline too
  [ -n "$from" ] || continue
  { [ -n "$to" ] && [ -z "$extra" ] && [[ "$from" =~ $image_name ]] && [[ "$to" =~ $image_name ]]; } \
    || die "$aliases_file: '$from${to:+ $to}${extra:+ $extra}' is not an image name and the one accepted in its place"
  printf '%s\t%s\n' "$from" "$to" >>"$work/aliases.tsv"
done < <(sed -E 's/#.*$//' "$work/image-aliases")
jq -R -s 'split("\n") | map(select(. != "") | split("\t")) | reduce .[] as $a ({}; .[$a[0]] += [$a[1]])' \
  "$work/aliases.tsv" >"$work/aliases.json"
# The image names expected where a chart of this tree names none itself (chart-images beside this
# script, from HEAD): chart name -> container -> the image names it may run.
chart_images_file=scripts/verify-zone-dependencies/chart-images
git show "HEAD:$chart_images_file" >"$work/chart-images" 2>/dev/null || die "HEAD has no $chart_images_file"
: >"$work/chart-images.tsv"
while read -r chart container want extra || [ -n "$chart" ]; do # a last line without a newline too
  [ -n "$chart" ] || continue
  { [ -n "$want" ] && [ -z "$extra" ] && [[ "$chart" =~ $image_name ]] && [[ "$container" =~ ^$label$ ]] && [[ "$want" =~ $image_name ]]; } \
    || die "$chart_images_file: '$chart${container:+ $container}${want:+ $want}${extra:+ $extra}' is not a chart's name, a container's and an image's"
  printf '%s\t%s\t%s\n' "$chart" "$container" "$want" >>"$work/chart-images.tsv"
done < <(sed -E 's/#.*$//' "$work/chart-images")
jq -R -s 'split("\n") | map(select(. != "") | split("\t")) | reduce .[] as $a ({}; .[$a[0]][$a[1]] += [$a[2]])' \
  "$work/chart-images.tsv" >"$work/chart-images.json"
# The injected proxies: istiod's values, and the zone's namespaces with a proxy of their own.
[ -f "$tree/deployment/helm/values/istiod.yaml" ] || die "HEAD has no deployment/helm/values/istiod.yaml"
istio_json="$(python3 "$yaml_images" istio "$tree/deployment/helm/values/istiod.yaml" 2>"$work/yaml.err")" \
  || die "deployment/helm/values/istiod.yaml could not be read: $(tail -1 "$work/yaml.err")"
# The charts of this tree, by the name their Chart.yaml gives: name TAB directory TAB whether it has
# dependencies (a chart with dependencies needs them fetched to render: not rendered here).
: >"$work/tree-charts.tsv"
for f in "$tree"/deployment/helm/*/Chart.yaml; do
  [ -f "$f" ] || continue
  n="$(sed -nE 's/^name:[[:space:]]*["'\'']?([^"'\''[:space:]]+).*/\1/p' "$f" | head -1)"
  deps=no; grep -qE '^dependencies:' "$f" && deps=yes
  [ -z "$n" ] || printf '%s\t%s\t%s\n' "$n" "$(dirname "$f")" "$deps" >>"$work/tree-charts.tsv"
done
# The Helm releases, read now for the images they declare, judged in 2c. Every status Helm
# lists: Helm 4 lists them all by default, Helm 3 only with --all; the uninstalled ones kept by
# --keep-history are left out. Helm never lists a release in status unknown. --max 0 is the server's
# default page, not everything.
v_helm="$(helm version --short)" || die "helm version failed"
helm_all=()
case "$v_helm" in v3.*) helm_all=(--all) ;; esac
helm --kube-context "$KUBE_CONTEXT" list -A "${helm_all[@]}" --max 100000 -o json >"$work/helm.json" \
  || die "the Helm releases could not be listed"
jq -c '[.[] | select(.status != "uninstalled")]' "$work/helm.json" >"$work/helm.live.json"
mv "$work/helm.live.json" "$work/helm.json"
# An image reference's name: registry[:port]/path/name[:tag][@digest] -> name.
# shellcheck disable=SC2016 # jq, not shell
iname='def iname: split("@")[0] | split("/") | last | split(":")[0];'
# chart is <name>-<version>; a version with a pre-release part (0.1.0-rc.5) holds a dash too.
# shellcheck disable=SC2016 # jq, not shell
chart_name='def cname: (capture("^(?<n>.+)-[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?(\\+[0-9A-Za-z.-]+)?$").n) // sub("-[^-]*$"; "");'
# The containers each release of the project's namespaces declares (helm get manifest and helm get
# hooks, at the revision helm list shows, read only; the manifests stay in the temporary directory;
# a release may put a workload in another namespace than its own):
# a container of one of those workloads must run the image its release declares for it. And, when
# the release's chart is one of this tree's, the images that chart names for those containers: the
# chart rendered with the release's own values (helm get values, which may hold secrets: never
# recorded) and, given after them, the chart's own image repositories and the digests it pins beside
# them, so that each container's image takes the chart's name, and its digest where the chart pins
# one (the release's elsewhere). Those repositories are given behind the host
# $chart_marker (yaml-images.py image-defaults): a rendered image behind it is one the
# chart names for that very container; any other the release's values gave, whatever chart image it
# names (the Keycloak chart's PostgreSQL given the Keycloak image is not named by the chart).
jq -r --argjson members "$members" "$chart_name"'.[] | select(.namespace as $n | any($members[]; . == $n)) |
  [.namespace, .name, (.revision | tostring), (.chart | cname)] | @tsv' "$work/helm.json" >"$work/member-releases.tsv"
: >"$work/declared.jsonl"
: >"$work/expected.jsonl"
: >"$work/rendered.tsv"
mkdir -p "$work/default-digests"
while IFS=$'\t' read -r ns rel revision cname; do
  [[ "$revision" =~ ^[1-9][0-9]*$ ]] || die "helm list gives release $ns/$rel the revision '$revision'"
  for what in manifest hooks; do
    helm --kube-context "$KUBE_CONTEXT" get "$what" "$rel" -n "$ns" --revision "$revision" >"$work/manifest.yaml" 2>"$work/helm.err" \
      || die "the $what of release $ns/$rel (revision $revision) could not be read: $(tail -1 "$work/helm.err" | cut -c1-200)"
    python3 "$yaml_images" manifest "$rel" "$ns" <"$work/manifest.yaml" >>"$work/declared.jsonl" 2>"$work/yaml.err" \
      || die "the $what of release $ns/$rel could not be read as YAML: $(tail -1 "$work/yaml.err")"
  done
  chart_row="$(awk -F'\t' -v n="$cname" '$1 == n' "$work/tree-charts.tsv" | head -1)"
  if [ -z "$chart_row" ]; then
    printf '%s\t%s\tno chart of this tree\n' "$ns" "$rel" >>"$work/rendered.tsv"; continue
  fi
  IFS=$'\t' read -r _ chart_dir deps <<<"$chart_row"
  if [ "$deps" = yes ]; then
    printf '%s\t%s\tnot rendered: the chart has dependencies\n' "$ns" "$rel" >>"$work/rendered.tsv"; continue
  fi
  helm --kube-context "$KUBE_CONTEXT" get values "$rel" -n "$ns" --revision "$revision" -o yaml >"$work/values.yaml" 2>"$work/helm.err" \
    || die "the values of release $ns/$rel (revision $revision) could not be read: $(tail -1 "$work/helm.err" | cut -c1-200)"
  # The Keycloak chart in mode adopt takes the zone's own Deployment and StatefulSet into the release
  # (lookup), and fails when they are not there, as with helm template: not rendered; its containers
  # are judged against the release's manifest and their digests as any other.
  if [ "$cname" = facis-ztd-keycloak ]; then
    mode="$(python3 "$yaml_images" value "$work/values.yaml" deployment mode 2>"$work/yaml.err")" \
      || die "the values of release $ns/$rel could not be read as YAML: $(tail -1 "$work/yaml.err")"
    if [ "$mode" = adopt ]; then
      printf '%s\t%s\tnot rendered: mode adopt takes the zone'\''s own objects\n' "$ns" "$rel" >>"$work/rendered.tsv"; continue
    fi
  fi
  python3 "$yaml_images" image-defaults "$chart_dir/values.yaml" "$chart_marker" >"$work/defaults.json" 2>"$work/yaml.err" \
    || die "$(show "$chart_dir")/values.yaml could not be read: $(tail -1 "$work/yaml.err")"
  # The digests the chart pins, each with the name of the image it pins it for (name@digest): a
  # repository's digest beside it, an image's in its reference.
  jq -r "$iname"'[.. | objects | ((select((.repository | type) == "string" and (.digest | type) == "string") |
      "\(.repository | iname)@\(.digest)"),
    (.image | strings | select(test("@sha256:[0-9a-f]{64}$")) | "\(iname)@\(capture("@(?<d>sha256:[0-9a-f]{64})$").d)"))] |
    unique | join(" ")' "$work/defaults.json" >"$work/default-digests/$ns.$rel"
  if helm template "$rel" "$chart_dir" --namespace "$ns" -f "$work/values.yaml" -f "$work/defaults.json" >"$work/render.yaml" 2>"$work/helm.err"; then
    python3 "$yaml_images" manifest "$rel" "$ns" <"$work/render.yaml" >>"$work/expected.jsonl" 2>"$work/yaml.err" \
      || die "the render of release $ns/$rel could not be read as YAML: $(tail -1 "$work/yaml.err")"
    printf '%s\t%s\trendered from %s\n' "$ns" "$rel" "${chart_dir#"$tree"/}" >>"$work/rendered.tsv"
  else
    # Helm's words may quote the values: on the terminal, not in the records.
    echo "check: helm template of release $ns/$rel: $({ grep -m1 '^Error' "$work/helm.err" || tail -1 "$work/helm.err"; } | cut -c1-300)" >&2
    printf '%s\t%s\tdoes not render\n' "$ns" "$rel" >>"$work/rendered.tsv"
    result FAIL 2a "release $ns/$rel does not render from ${chart_dir#"$tree"/} of this tree with its own values (helm's words on the terminal)"
  fi
done <"$work/member-releases.tsv"
rm -f "$work/manifest.yaml" "$work/values.yaml" "$work/render.yaml"
# The member releases with their chart's directory in this tree and whether it was rendered.
: >"$work/rels.jsonl"
while IFS=$'\t' read -r ns rel revision cname; do
  dir="$(awk -F'\t' -v n="$cname" '$1 == n { print $2; exit }' "$work/tree-charts.tsv")"
  status="$(awk -F'\t' -v ns="$ns" -v r="$rel" '$1 == ns && $2 == r { print $3; exit }' "$work/rendered.tsv")"
  digests=""
  [ ! -f "$work/default-digests/$ns.$rel" ] || digests="$(cat "$work/default-digests/$ns.$rel")"
  jq -nc --arg ns "$ns" --arg r "$rel" --arg c "$cname" --arg d "${dir##*/}" --arg s "$status" --arg digests "$digests" \
    '{namespace: $ns, release: $r, chart: $c, dir: $d, status: $s, rendered: ($s | startswith("rendered")),
      defaultPins: ($digests | split(" ") | map(select(. != "")))}' >>"$work/rels.jsonl"
done <"$work/member-releases.tsv"
: >"$work/bound.tsv"
k get pods -A -o json >"$work/pods.json" || die "the pods could not be listed"
# The pods' controllers and theirs, as the API says, known by their UID: a ReplicaSet's Deployment,
# a Job's CronJob.
k get deployments,statefulsets,daemonsets,replicasets,jobs,cronjobs -A -o json >"$work/owners.json" \
  || die "the workloads, ReplicaSets, Jobs and CronJobs could not be listed"
# A demonstrator image: its repository holds the match, or its name is that of an image of the
# release. A jq filter, applied to an image reference, with $match and $names bound.
# shellcheck disable=SC2016 # jq, not shell
is_demo='(. as $i | ($i | contains($match)) or any($names[]; . == ($i | split("@")[0] | split("/") | last | split(":")[0])))'
# One line per container of the project's pods; "-" for a value that is not there, so that no field is
# empty. Kind: main, init, sidecar (an init container with restartPolicy Always) or ephemeral. The
# workload: the pod's controller, or the Deployment that controls its ReplicaSet, or the CronJob that
# controls its Job, or the pod itself. Each controller is the object of the UID its reference gives,
# of that kind (in an API version Kubernetes served it in), name and namespace; the last field says
# "ok", or why it is not confirmed: FAIL for a kind read here (Deployment, StatefulSet, DaemonSet,
# ReplicaSet, Job, CronJob) that no object of that UID matches, or a UID of an object read here
# that the reference does not match, INFO for another kind (not read here).
jq -r --arg match "$match" --argjson members "$members" --slurpfile ref "$ref" --slurpfile owners "$work/owners.json" '
  ($ref[0].images | map(.name)) as $names |
  ["Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"] as $read |
  # The API versions Kubernetes has served each of those kinds in: one object, whichever a
  # reference names (yaml-images.py WORKLOADS, and ReplicaSet).
  {Deployment: ["apps/v1", "apps/v1beta2", "apps/v1beta1", "extensions/v1beta1"],
   StatefulSet: ["apps/v1", "apps/v1beta2", "apps/v1beta1"], DaemonSet: ["apps/v1", "apps/v1beta2", "extensions/v1beta1"],
   ReplicaSet: ["apps/v1", "apps/v1beta2", "extensions/v1beta1"], Job: ["batch/v1"],
   CronJob: ["batch/v1", "batch/v1beta1", "batch/v2alpha1"]} as $versions |
  # The release an object names as its own (Helm writes these annotations on the objects of a
  # release, not on its hooks): namespace/name, or "-" when it has neither annotation. With one of
  # them only, or one that is not a text, it names no release: "?" stands for the part it lacks.
  def helm_owner: (.metadata.annotations // {}) as $a |
    ["meta.helm.sh/release-namespace", "meta.helm.sh/release-name"] as $k |
    if ($k | any(. as $x | $a | has($x)) | not) then "-"
    else $k | map($a[.] | if type == "string" and . != "" then . else "?" end) | join("/") end;
  ($owners[0].items | map(select(.metadata.uid != null) | {key: .metadata.uid,
     value: {kind, apiVersion, namespace: .metadata.namespace, name: .metadata.name, rel: helm_owner,
             ctrl: ((.metadata.ownerReferences // []) | map(select(.controller == true)) | .[0])}}) | from_entries) as $byuid |
  def same($o; $ns): ($o.uid // "") as $u | $byuid[$u] as $x |
    $u != "" and $x != null and $x.kind == $o.kind and ($o.apiVersion | IN(($versions[$o.kind] // [])[])) and $x.name == $o.name and $x.namespace == $ns;
  # A reference to a kind read here, or to the UID of an object read here, that does not match fails:
  # the controller that does not match is not known. Any other is of a kind not read here.
  def why($o; $what): if (($o.kind | IN($read[])) and ($o.apiVersion | IN(($versions[$o.kind] // [])[]))) or $byuid[$o.uid // ""] != null
    then "FAIL:\($what) \($o.kind)/\($o.name) is not the \($o.kind) of the UID its reference gives"
    else "INFO:\($what) is a \($o.kind)/\($o.name), a kind not read here: not confirmed" end;
  .items[] | .metadata as $m | .status as $s | select(any($members[]; . == $m.namespace)) |
  ((($m.ownerReferences // []) | map(select(.controller == true)) | .[0]) as $o |
   if $o == null then ["Pod", $m.name, "ok", helm_owner]
   elif same($o; $m.namespace) | not then [$o.kind, $o.name, why($o; "its controller"), "-"]
   else $byuid[$o.uid] as $x | $x.ctrl as $up |
     if $up == null or (($o.kind == "ReplicaSet" and $up.kind == "Deployment") or ($o.kind == "Job" and $up.kind == "CronJob") | not) then
       (if $up == null or ($o.kind != "ReplicaSet" and $o.kind != "Job") then "ok"
        else why($up; "the controller of \($o.kind)/\($o.name)") end) as $w |
       [$o.kind, $o.name, $w, (if $w == "ok" then $x.rel else "-" end)]
     elif same($up; $m.namespace) then [$up.kind, $up.name, "ok", $byuid[$up.uid].rel]
     else [$up.kind, $up.name, why($up; "the controller of \($o.kind)/\($o.name)"), "-"] end end |
   # A pod being deleted may outlive its controller: said, not failed.
   (if $m.deletionTimestamp != null and (.[2] | startswith("FAIL:")) then .[2] = "INFO:\(.[2][5:]), the pod is being deleted" else . end)) as $wl |
  ((.spec.initContainers // []) | map(. + {kind: (if .restartPolicy == "Always" then "sidecar" else "init" end)})) +
  ((.spec.containers // []) | map(. + {kind: "main"})) +
  ((.spec.ephemeralContainers // []) | map(. + {kind: "ephemeral"})) | .[] | . as $c | ($c.image // "") as $image |
  ([($s.initContainerStatuses // []) + ($s.containerStatuses // []) + ($s.ephemeralContainerStatuses // []) | .[] |
    select(.name == $c.name) | .imageID // ""][0] // "") as $id |
  [$m.namespace, $m.name, $c.name, $c.kind, (if ($image | '"$is_demo"') then "demo" else "other" end), $image,
   (($id | capture("(?<d>sha256:[0-9a-f]{64})").d) // "-"),
   (($image | capture("@(?<d>sha256:[0-9a-f]{64})$").d) // "-"),
   ($s.phase // "Unknown"), $wl[0], $wl[1], $wl[2], $wl[3]] |
  # No field empty: tab is whitespace to read, which would merge it with the next.
  map(if . == "" then "-" else . end) | @tsv' \
  "$work/pods.json" | sort -u >"$work/containers.tsv"
# A pod not finished whose controller is not confirmed: FAIL for a kind read here, INFO otherwise
# (once a pod).
awk -F'\t' '$12 != "ok" && $9 != "Succeeded" && $9 != "Failed" { print $1 "\t" $2 "\t" $12 }' "$work/containers.tsv" | sort -u >"$work/controllers.tsv"
while IFS=$'\t' read -r ns pod why; do
  result "${why%%:*}" 2a "$ns/$pod: ${why#*:}"
done <"$work/controllers.tsv"
# The image the Istio injector is expected to put in a container of a namespace.
proxy_for() { # namespace container
  jq -r --arg ns "$1" --arg c "$2" --argjson istio "$istio_json" \
    '.proxyImages[$ns] // (if $c == "istio-proxy" then $istio.proxy else $istio.proxyInit end)' <<<"$zone_json"
}
# The release column: the release that owns the pod's workload (namespace/name), "-" when no one
# release is known to; not the pod's own app.kubernetes.io/instance label.
printf 'namespace\tpod\tcontainer\tkind\timage (no registry)\tdigest\tphase\trelease\tverdict\n' >"$rec/images.tsv"
awk -F'\t' '$5 == "demo" { found = 1 } END { exit !found }' "$work/containers.tsv" \
  || result FAIL 2a "no container of the project's namespaces runs a demonstrator image (repository matching $match)"
while IFS=$'\t' read -r ns pod container kind who image digest pinned phase wkind workload ctl owner; do
  # registry[:port]/path/name[:tag][@digest] -> name
  name="${image%%@*}"; name="${name##*/}"; name="${name%%:*}"
  where="$ns/$pod/$container"
  # A pod whose controller is not confirmed (2a above) is bound to no release: its controller's kind
  # and name alone could name another object, such as a StatefulSet of another API group.
  [ "$ctl" = ok ] || { wkind=-; workload=-; }
  # Bound: a release declares this workload (in the pod's namespace; the release itself may be in
  # another, its own, as the wallet's in the management plane). The images it declares for this
  # container, whether one of them is a demonstrator image, the releases declaring the workload, those
  # of them rendered from this tree's chart, the image names those renders give this container, the
  # directories of the declaring releases' charts, the names the chart itself gives (or chart-images
  # expects) and those image-aliases accepts in their place, the roles (main, init, sidecar) the
  # release declares and the render gives the container, whether the render gives it a demonstrator
  # image, and the digests the chart pins for the names it gives (name@digest).
  declared="$(jq -r -s --arg ns "$ns" --arg k "$wkind" --arg w "$workload" --arg c "$container" \
      --arg match "$match" --arg mk "$chart_marker" --slurpfile ref "$ref" --slurpfile exp "$work/expected.jsonl" --slurpfile rels "$work/rels.jsonl" \
      --arg owner "$owner" --slurpfile al "$work/aliases.json" --slurpfile ci "$work/chart-images.json" "$iname"'
    ($ref[0].images | map(.name)) as $names |
    # Where more than one release declares the workload, the one its object names (its Helm
    # annotations); where it names none of them, the conflict is said below.
    [.[] | select(.namespace == $ns and .kind == $k and .workload == $w)] as $all |
    (if $owner != "-" and any($all[]; "\(.releaseNamespace)/\(.release)" == $owner)
     then [$all[] | select("\(.releaseNamespace)/\(.release)" == $owner)] else $all end) as $wl |
    ($wl | map({ns: .releaseNamespace, r: .release}) | unique) as $by |
    [$rels[] | . as $x | select(any($by[]; .ns == $x.namespace and .r == $x.release))] as $r |
    ($r | map(select(.rendered))) as $rr |
    [$exp[] | . as $e | select(.namespace == $ns and .kind == $k and .workload == $w and .container == $c and
       any($rr[]; .namespace == $e.releaseNamespace and .release == $e.release))] as $ex |
    ($ex | map(.image | iname) | unique) as $expected |
    ($rr | map(.defaultPins[])) as $pins |
    # The names the chart gives this container itself: its rendered image behind the marker host.
    # chart-images only where the chart names none.
    ([$ex[] | select(.image | startswith($mk)) | .image | iname] | unique) as $own |
    (if ($expected | length) == 0 then [] elif ($own | length) > 0 then $own
     else [$rr[] | ($ci[0][.chart][$c] // [])[]] | unique end) as $chart |
    (if ($own | length) == 0 and ($chart | length) > 0 then "chart-images" else "" end) as $from |
    [$wl[] | select(.container == $c)] |
    [(map(.image) | unique | join(" ")), (if any(.[]; .image | '"$is_demo"') then "demo" else "other" end),
     ($by | map(.r) | unique | join(", ")), ($rr | map(.release) | unique | join(", ")), ($expected | join(" ")),
     ($r | map(select(.dir != "") | .dir) | unique | join(" ")),
     ($chart | join(" ")),
     ([$chart[] | ($al[0][.] // [])[]] | unique | join(" ")),
     (map(.role) | unique | join(" ")), ($ex | map(.role) | unique | join(" ")),
     (if any($ex[]; .image | '"$is_demo"') then "demo" else "other" end),
     ([$ex[] | select(.image | startswith($mk)) | (.image | iname) as $n | ((.image | capture("@(?<d>sha256:[0-9a-f]{64})$").d) // "") as $d |
       select($d != "" and ("\($n)@\($d)" | IN($pins[]))) | "\($n)@\($d)"] | unique | join(" ")),
     $from, ($r | map(select(.status | startswith("not rendered: mode adopt")) | .release) | join(", ")),
     (if ($by | length) > 1 then $by | map("\(.ns)/\(.r)") | join(", ") else "" end),
     # The release that owns the workload: the one release declaring it, unless the Helm annotations
     # of the object name another (a release that took the object over).
     (if ($by | length) == 1 and ($owner == "-" or "\($by[0].ns)/\($by[0].r)" == $owner) then "\($by[0].ns)/\($by[0].r)" else "" end)] | join("|")' "$work/declared.jsonl")"
  # | splits fields that may be empty (a tab would not: it is whitespace to read).
  IFS='|' read -r declared_images declared_who declared_by rendered_by expected_names chart_dirs chart_names aliased_names \
    declared_roles expected_roles expected_who chart_digests names_from adopted_by conflict owner_release <<<"$declared"
  # Where the chart itself names the container's image, or chart-images names the one expected there
  # (chart_names), the container runs an image of that name, or one image-aliases accepts in its place
  # (aliased_names). Where neither does, the release's values give the name: not confirmed, with an
  # INFO below. Read over HTTP in 3a: a container its release declares a demonstrator image for, or
  # its chart renders one for.
  if { [ -n "$declared_images" ] && [ "$declared_who" = demo ]; } || [ "$expected_who" = demo ]; then
    printf '%s\t%s\t%s\n' "$ns" "$pod" "$container" >>"$work/bound.tsv"
  fi
  # The Istio injector's containers, where it puts them: the proxy as a container or a native sidecar,
  # istio-init and istio-validation as init containers that run once.
  istio=no
  case "$container:$kind" in istio-proxy:main | istio-proxy:sidecar | istio-init:init | istio-validation:init) istio=yes ;; esac
  if [ "$phase" = Succeeded ] || [ "$phase" = Failed ]; then
    verdict=INFO; result INFO 2a "$where ($name): pod $phase, not judged"
  elif [ "$digest" = - ]; then
    verdict=FAIL; result FAIL 2a "$where ($name): runs no image yet (pod $phase)"
  elif [ -n "$conflict" ]; then
    # Each release's images and roles would pass the other's: the one responsible must be known.
    verdict=FAIL; result FAIL 2a "$where: the releases $conflict each declare $wkind/$workload in $ns, and its Helm annotations name none of them: the release responsible is not known"
  elif [ -n "$declared_by" ] && [ -z "$declared_images" ] && [ "$kind" != ephemeral ] \
      && { [ "$istio" = no ] || [ "$image" != "$(proxy_for "$ns" "$container")" ]; }; then
    # Added to the workload after its release installed it: no webhook of the zones adds it, but the
    # Istio injector, which puts the proxy image the zone expects in that namespace.
    if [ "$istio" = yes ]; then
      verdict=FAIL; result FAIL 2a "$where: runs $(no_registry "$image"), not the proxy image the Istio injector is expected to put there in $ns ($(no_registry "$(proxy_for "$ns" "$container")"))"
    else
      verdict=FAIL; result FAIL 2a "$where: runs $(no_registry "$image") in a container release $declared_by does not declare"
    fi
  elif [ -n "$declared_images" ] && [[ " $declared_images " != *" $image "* ]]; then
    verdict=FAIL; result FAIL 2a "$where: runs $(no_registry "$image"), not the image release $declared_by declares for it ($(no_registry "${declared_images%% *}"))"
  elif [ -n "$declared_roles" ] && [[ " $declared_roles " != *" $kind "* ]]; then
    # A native sidecar (an init container with restartPolicy Always) that runs once, or the reverse.
    verdict=FAIL; result FAIL 2a "$where: runs as a container of kind $kind, and release $declared_by declares it as $declared_roles"
  elif [ -n "$expected_roles" ] && [[ " $expected_roles " != *" $kind "* ]]; then
    verdict=FAIL; result FAIL 2a "$where: runs as a container of kind $kind, and its chart in this tree (deployment/helm/${chart_dirs%% *}) renders it as $expected_roles"
  elif [ -n "$declared_images" ] && [ -n "$rendered_by" ] && [ -z "$expected_names" ]; then
    verdict=FAIL; result FAIL 2a "$where: release $rendered_by declares it, and its chart in this tree (deployment/helm/${chart_dirs// /, deployment/helm/}) renders no such container"
  elif [ -n "$chart_names" ] && [[ " $chart_names $aliased_names " != *" $name "* ]]; then
    # The release's values put another image there than its chart names (or chart-images expects).
    verdict=FAIL; result FAIL 2a "$where: runs $name, not the image expected there for deployment/helm/${chart_dirs%% *} ($chart_names${names_from:+, $chart_images_file}${aliased_names:+, or in its place $aliased_names, $aliases_file})"
  elif [ "$who" = other ]; then
    # Not the demonstrator's: admitted by its digest (deployment/admission, ADM-NOT-DIGEST), so it must
    # name one and run it, and the tree must pin that digest for it.
    committed="$(jq -r -s --arg d "$digest" '[.[] | select(.digest == $d) | .file] | sort | .[0] // ""' "$work/digests.jsonl")"
    # The digests the container's chart pins for the image of this name: the one it must run, before
    # any other the tree pins (another chart's image of the same name).
    from_chart=""
    for p in $chart_digests; do [ "${p%@*}" != "$name" ] || from_chart+=" ${p#*@}"; done
    if [ "$pinned" = - ]; then
      verdict=FAIL; result FAIL 2a "$where: $(no_registry "$image") is not referenced by digest"
    elif [ "$pinned" != "$digest" ]; then
      verdict=FAIL; result FAIL 2a "$where: $name runs ${digest:7:12}, not the digest ${pinned:7:12} it is referenced by"
    elif [ -n "$from_chart" ] && [[ "$from_chart " != *" $digest "* ]]; then
      verdict=FAIL; result FAIL 2a "$where: $name@${digest:7:12} is not the digest deployment/helm/${chart_dirs%% *} pins for it ($(for d in $from_chart; do printf '%s ' "${d:7:12}"; done | sed 's/ $//'))"
    elif [ -n "$from_chart" ]; then
      verdict=PASS; result PASS 2a "$where: $name@${digest:7:12} runs the digest it is referenced by, the one deployment/helm/${chart_dirs%% *} pins for it"
    elif [ -z "$committed" ]; then
      verdict=FAIL; result FAIL 2a "$where: $name@${digest:7:12} runs the digest it is referenced by, which this tree pins for no deployment (deployment/helm, deployment/admission, deployment/argocd, the images of scripts/tools/pins.env an installer installs)"
    else
      verdict=PASS; result PASS 2a "$where: $name@${digest:7:12} runs the digest it is referenced by, pinned in $committed"
    fi
  elif jq -e --arg n "$name" --arg d "$digest" 'any(.images[]; .name == $n and .digest == $d)' "$ref" >/dev/null; then
    verdict=PASS; result PASS 2a "$where: $name@${digest:7:12} is the $tag image"
  elif [ -n "$known_values" ] && [ -n "$owner_release" ] \
      && jq -e -s --arg n "$name" --arg d "$digest" --arg r "${owner_release#*/}" --arg rns "${owner_release%%/*}" --arg ns "$ns" \
      'any(.[]; .name == $n and .digest == $d and .release == $r and .namespace == $rns and .namespace == $ns and .inKnownRelease)' "$rec/known.jsonl" >/dev/null; then
    # The release that owns the pod's workload (it declares the workload, and the workload's Helm
    # annotations, where it has them, name it), not the pod's own instance label, which whoever
    # writes the pod sets.
    verdict=KNOWN; result KNOWN 2a "$where: $name@${digest:7:12} is a known difference, pinned for release ${owner_release#*/} in ${owner_release%%/*}, which owns its workload, and an image of $known_tag"
  elif [ -n "$declared_images" ] && mirror="$(jq -r -s --arg n "$name" --arg d "$digest" --arg dirs "$chart_dirs" --slurpfile ref "$ref" \
        'if any($ref[0].images[]; .name == $n) then "" else
           ([.[] | select(.name == $n and .digest == $d and (.chart | IN($dirs | split(" ")[]))) | .chart][0] // "") end' \
        "$rec/chart-pins.jsonl")" && [ -n "$mirror" ]; then
    # Not an image of a release: a mirror of an upstream image (the TSA's nats and tsa-policy), in a
    # container a release of that chart declares on it, at the digest that chart pins and at no other.
    verdict=PASS; result PASS 2a "$where: $name@${digest:7:12} is a mirror, at the digest deployment/helm/$mirror pins"
  else
    if [ -z "$known_values" ]; then
      why="is not the $tag image"
    else
      why="is neither the $tag image nor a known difference"
      pinned_for="$(jq -r -s --arg n "$name" --arg d "$digest" '[.[] | select(.name == $n and .digest == $d) |
        "pinned for release \(.release) in \(.namespace)\(if .inKnownRelease then "" else ", not an image of the known release" end)"] | join("; ")' "$rec/known.jsonl")"
      if [ -n "$owner_release" ]; then owned="its workload is release ${owner_release#*/}'s in ${owner_release%%/*}"; else owned="no one release is known to own its workload"; fi
      [ -z "$pinned_for" ] || why="$why ($pinned_for; this pod in $ns: $owned)"
    fi
    verdict=FAIL; result FAIL 2a "$where: $name@${digest:7:12} $why"
  fi
  # Rendered, but the chart names no image for this container, the release's values giving it: the
  # name is not confirmed by the chart (said when the verdict is not already a FAIL or an INFO).
  if [ -n "$expected_names" ] && [ -z "$chart_names" ] && [ "$verdict" != FAIL ] && [ "$verdict" != INFO ]; then
    result INFO 2a "$where: deployment/helm/${chart_dirs%% *} names no image for this container, the release's values put $name there: the name is not confirmed by the chart"
  elif [ -n "$adopted_by" ] && [ -z "$rendered_by" ] && [ "$verdict" != FAIL ] && [ "$verdict" != INFO ]; then
    result INFO 2a "$where: release $adopted_by is in mode adopt and not rendered: the name $name is not confirmed by the chart"
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$ns" "$pod" "$container" "$kind" "$(no_registry "$image")" "$digest" "$phase" "${owner_release:--}" "$verdict" >>"$rec/images.tsv"
done <"$work/containers.tsv"
# A running pod of a declared workload holds every container its release declares there.
# Its controller confirmed, and of the release its object names where more than one declares it (a
# conflict is a FAIL above).
awk -F'\t' '$9 == "Running" && $12 == "ok" { print $1 "\t" $2 "\t" $10 "\t" $11 "\t" $13 }' "$work/containers.tsv" | sort -u >"$work/running.tsv"
while IFS=$'\t' read -r ns pod wkind workload owner; do
  jq -r -s --arg ns "$ns" --arg p "$pod" --arg k "$wkind" --arg w "$workload" --arg owner "$owner" --slurpfile pods "$work/pods.json" '
    ([$pods[0].items[] | select(.metadata.namespace == $ns and .metadata.name == $p) |
      ((.spec.initContainers // []) + (.spec.containers // []))[] | .name]) as $has |
    [.[] | select(.namespace == $ns and .kind == $k and .workload == $w)] as $all |
    (if $owner != "-" and any($all[]; "\(.releaseNamespace)/\(.release)" == $owner)
     then [$all[] | select("\(.releaseNamespace)/\(.release)" == $owner)] else $all end) as $wl |
    if ($wl | map("\(.releaseNamespace)/\(.release)") | unique | length) > 1 then empty else
      [$wl[] | select(.container | IN($has[]) | not)] |
      group_by(.container)[] | "\(.[0].container)\t\(map(.release) | unique | join(", "))" end' "$work/declared.jsonl" \
  | while IFS=$'\t' read -r container by; do
      printf '%s\t%s\t%s\t%s\t%s\n' "$ns" "$pod" "$container" "$by" "$wkind $workload"
    done
done <"$work/running.tsv" >"$work/missing.tsv"
while IFS=$'\t' read -r ns pod container by wl; do
  result FAIL 2a "$ns/$pod: release $by declares the container $container in $wl, and this running pod has none"
done <"$work/missing.tsv"
# Outside the project's namespaces: counted. A pod not finished there whose image's repository holds
# the match (another project's images may share a name with the release's) fails, its namespace
# named on the terminal: a namespace of the project left out, most likely.
jq -r --arg match "$match" --argjson members "$members" '
  .items[] | .metadata.namespace as $n | select(any($members[]; . == $n) | not) |
  [$n, (if (.status.phase // "") != "Succeeded" and (.status.phase // "") != "Failed" and
           any(((.spec.initContainers // []) + (.spec.containers // []) + (.spec.ephemeralContainers // []))[];
             .image // "" | contains($match)) then "demo" else "other" end)] | @tsv' "$work/pods.json" >"$work/outside.tsv"
outside="$(wc -l <"$work/outside.tsv" | tr -d ' ')"
outside_demo="$(awk -F'\t' '$2 == "demo"' "$work/outside.tsv" | wc -l | tr -d ' ')"
result INFO 2b "$outside pod(s) outside the project's namespaces, not judged"
# A demonstrator image outside: a namespace of the project left out of --namespaces, most likely.
[ "$outside_demo" = 0 ] || result FAIL 2b "$outside_demo pod(s) outside the project's namespaces run an image of the demonstrator's repository (their namespaces on the terminal)"
[ "$outside_demo" = 0 ] || echo "check: (terminal only, not recorded) namespaces outside the project where an image of the demonstrator's repository runs: $(awk -F'\t' '$2 == "demo" { print $1 }' "$work/outside.tsv" | sort -u | paste -sd, - | sed 's/,/, /g')" >&2

jq -r --argjson members "$members" '.[] | select(.namespace as $n | any($members[]; . == $n)) |
  [.namespace, .name, .chart, .status, (.revision | tostring)] | @tsv' "$work/helm.json" >"$work/releases.in"
outside_releases="$(jq --argjson members "$members" '[.[] | select(.namespace as $n | any($members[]; . == $n) | not)] | length' "$work/helm.json")"
outside_ours="$(jq --argjson members "$members" --slurpfile ref "$ref" "$chart_name"' ($ref[0].charts | map(.name)) as $charts |
  [.[] | select(.namespace as $n | any($members[]; . == $n) | not) | select(.chart | cname | IN($charts[]))] | length' "$work/helm.json")"
printf 'namespace\trelease\tchart\tstatus\trevision\tin %s\timages named by\n' "$tag" >"$rec/releases.tsv"
judged_releases=0
while IFS=$'\t' read -r ns rel chart status revision; do
  # chart is <name>-<version>; a version with a pre-release part (0.1.0-rc.5) holds a dash too.
  cname="${chart%-*}" cver="${chart##*-}"
  if [[ "$chart" =~ ^(.+)-([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?)$ ]]; then
    cname="${BASH_REMATCH[1]}" cver="${BASH_REMATCH[2]}"
  fi
  if jq -e --arg n "$cname" 'any(.charts[]; .name == $n)' "$ref" >/dev/null; then
    judged_releases=$((judged_releases + 1))
    inrel="$(jq -r --arg n "$cname" --arg v "$cver" '[.charts[] | select(.name == $n)] |
      if any(.[]; .version == $v) then "same version" else "chart \(.[0].version) in the release" end' "$ref")"
  else
    inrel="not a chart of the release"
  fi
  named_by="$(awk -F'\t' -v ns="$ns" -v r="$rel" '$1 == ns && $2 == r { print $3; exit }' "$work/rendered.tsv")"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$ns" "$rel" "$chart" "$status" "$revision" "$inrel" "${named_by:--}" >>"$rec/releases.tsv"
  if [ "$status" = deployed ]; then result PASS 2c "release $ns/$rel ($chart) deployed, revision $revision; $inrel"
  else result FAIL 2c "release $ns/$rel ($chart) is $status, revision $revision"; fi
done <"$work/releases.in"
[ "$judged_releases" -gt 0 ] || result FAIL 2c "no Helm release of a chart of $tag in the project's namespaces"
result INFO 2c "$outside_releases release(s) outside the project's namespaces, not judged"
[ "$outside_ours" = 0 ] || result FAIL 2c "$outside_ours release(s) of a chart of $tag outside the project's namespaces: a namespace of the project left out of --namespaces?"
[ "$outside_ours" = 0 ] || echo "check: (terminal only, not recorded) namespaces outside the project with a release of a chart of $tag: $(jq -r --argjson members "$members" --slurpfile ref "$ref" "$chart_name"' ($ref[0].charts | map(.name)) as $charts |
  [.[] | select(.namespace as $n | any($members[]; . == $n) | not) | select(.chart | cname | IN($charts[])) | .namespace] | unique | join(", ")' "$work/helm.json")" >&2

# 3 readiness
spec_of() { # container: its spec in $podjson, init containers included
  jq -c --arg c "$1" '[((.spec.initContainers // []) + (.spec.containers // []))[] | select(.name == $c)][0] // {}' <<<"$podjson"
}
port_of() { # container spec json, port (number or name): the port as a number
  jq -r --arg p "$2" 'if ($p | test("^[0-9]+$")) then $p else ([.ports[]? | select(.name == $p) | .containerPort][0] // empty) end' <<<"$1"
}
# A container whose readiness is not read over HTTP: the kubelet's own verdict, for a native sidecar
# from the init container statuses.
kubelet_ready() { # why
  local ready
  ready="$(jq -r --arg c "$container" '[((.status.initContainerStatuses // []) + (.status.containerStatuses // []))[] |
    select(.name == $c) | .ready][0] // false' <<<"$podjson")"
  if [ "$ready" = true ]; then result PASS 3a "$ns/$pod/$container: $1; ready by the kubelet"
  else result FAIL 3a "$ns/$pod/$container: $1; not ready by the kubelet"; fi
}
# A probe's path, nothing else: "@host:port/..." or a space would send curl elsewhere or split the
# request. Judged in the JSON, before the shell takes it: $(...) drops a trailing newline.
path_ok() { # probe json
  [ "$(jq -r '(.path // "/") | type == "string" and test("\\A/[^[:space:][:cntrl:]]*\\z")' <<<"$1")" = true ]
}
while IFS=$'\t' read -r ns pod container kind who image digest pinned phase wkind workload _; do
  # Init containers that ran to completion, and ephemeral ones, have no readiness.
  [ "$kind" = main ] || [ "$kind" = sidecar ] || continue
  case "$phase" in
    Succeeded | Failed) continue ;;
    Running) ;;
    *) result FAIL 3a "$ns/$pod/$container: pod $phase, not running"; continue ;;
  esac
  podjson="$(jq --arg ns "$ns" --arg p "$pod" '.items[] | select(.metadata.namespace == $ns and .metadata.name == $p)' "$work/pods.json")"
  side=""
  [ "$kind" = main ] || side="native sidecar, "
  # A container its release declares a demonstrator image for is the project's whatever image it runs.
  if [ "$who" = other ] && ! grep -qxF -- "$ns"$'\t'"$pod"$'\t'"$container" "$work/bound.tsv"; then
    kubelet_ready "${side}not a demonstrator image"; continue
  fi
  spec="$(spec_of "$container")"
  probe="$(jq -c '.readinessProbe.httpGet // empty' <<<"$spec")"
  if [ -z "$probe" ]; then kubelet_ready "${side}no HTTP readiness probe"; continue; fi
  # The path is judged for the probe as the pod gives it, and again for the application's probe
  # behind the sidecar.
  if ! path_ok "$probe"; then
    result FAIL 3a "$ns/$pod/$container: the readiness probe's path does not start with / or holds a space or control character"
    continue
  fi
  # The Istio sidecar rewrites the probe to its own port (/app-health/<container>/readyz) and keeps
  # the application's probe in its ISTIO_KUBE_APP_PROBERS. With native sidecars (the zones' istiod
  # sets ENABLE_NATIVE_SIDECARS) istio-proxy is an init container. The key is taken from the JSON.
  how=""
  if [ "$(jq -r '.path // "" | startswith("/app-health/")' <<<"$probe")" = true ]; then
    how=", the application's probe behind the sidecar's"
    prober="$(jq -c --argjson probe "$probe" '[((.spec.initContainers // []) + .spec.containers)[] |
      select(.name == "istio-proxy") | .env[]? | select(.name == "ISTIO_KUBE_APP_PROBERS") | .value][0] // "{}" |
      (try fromjson catch {}) | if type == "object" then .[$probe.path] // empty else empty end' <<<"$podjson")"
    [ -n "$prober" ] || { result FAIL 3a "$ns/$pod/$container: the probe is the sidecar's and the application's probe is not in ISTIO_KUBE_APP_PROBERS"; continue; }
    # The sidecar also takes over TCP and gRPC probes: those are not HTTP reads.
    probe="$(jq -c 'if type == "object" then .httpGet // empty else empty end' <<<"$prober")"
    if [ -z "$probe" ]; then kubelet_ready "${side}its readiness probe behind the sidecar is not HTTP"; continue; fi
    if ! path_ok "$probe"; then
      result FAIL 3a "$ns/$pod/$container: the application's readiness probe's path does not start with / or holds a space or control character"
      continue
    fi
  fi
  port="$(port_of "$spec" "$(jq -r '.port | tostring' <<<"$probe")")"
  path="$(jq -r '.path // "/"' <<<"$probe")"
  scheme="$(jq -r '.scheme // "HTTP"' <<<"$probe" | tr '[:upper:]' '[:lower:]')"
  [[ "$port" =~ ^[0-9]+$ ]] || { result FAIL 3a "$ns/$pod/$container: the readiness probe's port does not resolve"; continue; }
  [ "$scheme" = http ] || [ "$scheme" = https ] || { result FAIL 3a "$ns/$pod/$container: the readiness probe's scheme $scheme is neither HTTP nor HTTPS"; continue; }
  file="$rec/readyz/$ns.$pod.$container"
  # The body may say more than the case needs (an error, a connection string): read here, not recorded.
  body="$work/readyz/$ns.$pod.$container.body"
  rm -f "$body"
  pf_log="$work/pf.log"
  # kubectl itself in the background (not through k), so that $! is the process to stop.
  kubectl --context "$KUBE_CONTEXT" -n "$ns" port-forward "pod/$pod" ":$port" >"$pf_log" 2>&1 &
  pf=$!
  local_port=""
  for _ in $(seq 1 50); do
    local_port="$(sed -nE 's/^Forwarding from 127\.0\.0\.1:([0-9]+) .*/\1/p' "$pf_log" | head -1)"
    [ -z "$local_port" ] || break
    kill -0 "$pf" 2>/dev/null || break
    sleep 0.2
  done
  if [ -z "$local_port" ]; then
    stop_pf
    # kubectl's words may name the API server or a kubeconfig: on the terminal, not in the records.
    echo "check: port-forward to $ns/$pod:$port: $(tr '\n' ' ' <"$pf_log" | cut -c1-300)" >&2
    result FAIL 3a "$ns/$pod/$container: port-forward to $port did not start"
    continue
  fi
  # Read as the kubelet reads it: an HTTPS probe's certificate is not verified (-k). No curl
  # configuration file (-q, which must come first), no proxy, and every connection pinned to the
  # port-forward (--connect-to): the read goes there and nowhere else. The path is sent as the probe
  # names it (--path-as-is: no // or /../ folded), as the kubelet sends it. A read that did not complete (a timeout, a body cut short) fails whatever the
  # status line said.
  curl_rc=0
  code="$(curl -q -gsS -k --path-as-is --noproxy '*' --connect-to "::127.0.0.1:$local_port" -m "$timeout" -o "$body" -w '%{http_code}' "$scheme://127.0.0.1:$local_port$path" 2>"$file.http")" || curl_rc=$?
  stop_pf
  code="${code:-000}"
  echo "GET $scheme $path on port $port (the readiness probe$how): HTTP $code, curl exit $curl_rc" >>"$file.http"
  [ -f "$body" ] || : >"$body"
  echo "body: $(wc -c <"$body" | tr -d ' ') bytes, sha256 $(sha256 "$body")" >>"$file.http"
  problems="" checks="" parsed=0 values="" first=""
  if [ "$curl_rc" = 0 ]; then
    first="$(LC_ALL=C tr -d ' \t\r\n' <"$body")"
    first="${first#$'\xef\xbb\xbf'}"
    first="${first:0:1}"
  fi
  [ "$curl_rc" != 0 ] || values="$(jq -c . "$body" 2>/dev/null)" || parsed=$?
  if [ "$curl_rc" = 0 ] && [ "$parsed" = 0 ] && jq -e -s 'length == 1 and (.[0] | type == "object")' "$body" >/dev/null 2>&1; then
    # What the case and the record show of the body: a value only as one of the status words below
    # (a boolean, a number, null as they are), anything else by its type, and no name the body gives:
    # each check and each dependency down by its place ("check 2", "dependency 1"). A name may be a
    # host's (openbao, postgres.ztd-mgmt.svc), so that no error text, address, host name or token is
    # recorded.
    # shellcheck disable=SC2016 # jq, not shell
    shown='def other: if type == "string" then "(a text, not recorded)" else "(\(type), not recorded)" end;
      def status: if type == "boolean" or type == "number" or type == "null" then .
        elif type == "string" and (ascii_downcase | IN("ok", "up", "down", "true", "false", "yes", "no", "pass", "passed",
          "fail", "failed", "failing", "error", "degraded", "unreachable", "unavailable", "timeout", "pending", "starting",
          "ready", "not ready", "not ok", "unknown", "healthy", "unhealthy", "warn", "warning", "skipped", "disabled")) then .
        else other end;
      def kept: if . == null then null else status end;
      # "checks": false is no object of checks: not understood (// would take false for missing).
      # The checks of an object, each named by its place; the dependencies down, of a list or a text
      # (false or "" for none), null for a "down" not understood.
      def shown_entries: [to_entries | to_entries[] | {key: "check \(.key + 1)", value: .value.value}];
      def dependencies: if type == "array" then [range(0; length) | "dependency \(. + 1)"]
        elif type == "string" then (if . == "" then [] else ["dependency 1"] end) elif . == false then [] else null end;'
    jq "$shown"' {ready: (.ready | kept), draining: (.draining | kept),
                  down: (.down | if . == null then null else (dependencies // status) end),
                  checks: (.checks | if type == "object" then shown_entries | map(.value |= status) | from_entries else kept end)}
                | with_entries(select(.value != null))' "$body" >"$file.json"
    problems="$(jq -r "$shown"'[ (if .ready == false then "ready false" else empty end),
                         (if .draining == true then "draining" else empty end),
                         (.down | if . == null then empty else (dependencies as $d |
                                    if $d == null then "down not understood: \(status)" else $d[] | "down: \(.)" end) end),
                         (.checks | if . == null then {} else . end | if type == "object" then shown_entries[] | select(.value != "ok" and .value != true) |
                                            "\(.key): \(.value | status)"
                                          else "checks not understood: \(status)" end)
                       ] | join(", ")' "$body")"
    checks="$(jq -r "$shown"'.checks | if . == null then {} else . end | if type == "object" and length > 0 then " (" + (shown_entries | map("\(.key) \(.value | status)") | join(", ")) + ")" else "" end' "$body")"
  elif [[ "$first" == [\{\[] ]] || [[ "$values" == [\{\[]* ]]; then
    # It starts as a JSON object or array and is not one object (it does not parse, or more follows):
    # not a body to pass on its status.
    problems="the body is not one JSON object"
  fi
  if [ "$curl_rc" != 0 ]; then
    result FAIL 3a "$ns/$pod/$container: $path $code, the read did not complete (curl exit $curl_rc)"
  elif [ "$code" = 200 ] && [ -z "$problems" ]; then
    result PASS 3a "$ns/$pod/$container: $path 200$checks"
  else
    result FAIL 3a "$ns/$pod/$container: $path $code${problems:+ ($problems)}"
  fi
done <"$work/containers.tsv"

k get deployments,statefulsets,daemonsets -A -o json >"$work/workloads.json" || die "the workloads could not be listed"
jq -r --argjson members "$members" '.items[] | select(.metadata.namespace as $n | any($members[]; . == $n)) |
  [.kind, .metadata.namespace, .metadata.name,
   (if .kind == "DaemonSet" then .status.desiredNumberScheduled // 0 else .spec.replicas // 1 end | tostring),
   (if .kind == "DaemonSet" then .status.numberReady // 0 else .status.readyReplicas // 0 end | tostring)] | @tsv' "$work/workloads.json" >"$work/workloads.in"
printf 'kind\tnamespace\tname\tdesired\tready\n' >"$rec/workloads.tsv"
while IFS=$'\t' read -r kind ns name desired ready; do
  printf '%s\t%s\t%s\t%s\t%s\n' "$kind" "$ns" "$name" "$desired" "$ready" >>"$rec/workloads.tsv"
  if [ "$desired" -eq 0 ]; then result INFO 3b "$kind $ns/$name: scaled to 0, not judged"
  elif [ "$ready" -ge "$desired" ]; then result PASS 3b "$kind $ns/$name: $ready/$desired ready"
  else result FAIL 3b "$kind $ns/$name: $ready/$desired ready"; fi
done <"$work/workloads.in"

changes="$(git status --porcelain --untracked-files=no)" || die "git status failed in $root"
clean=true
[ -z "$changes" ] || clean=false
commit="$(git rev-parse HEAD)" || die "git rev-parse failed in $root"
v_kubectl="$(kubectl version --client -o json | jq -r .clientVersion.gitVersion)" || die "kubectl version failed"
v_cosign="$(cosign version 2>/dev/null | awk '/^GitVersion:/ { print $2 }')" || die "cosign version failed"
v_jq="$(jq --version)" || die "jq --version failed"
v_curl="$(curl --version | awk 'NR == 1 { print $2 }')" || die "curl --version failed"
known_json=null
if [ -n "$known_values" ]; then
  known_sha="$(sha256 "$kref")" || die "the known manifest could not be hashed"
  known_json="$(jq -n --arg values "$(show "$known_values")" --arg tag "$known_tag" --arg sha "$known_sha" \
    --arg ns "$known_ns" --arg releases "$known_rels" \
    '{values: $values, release: $tag, manifestSha256: $sha, namespace: $ns, releases: ($releases | split(","))}')"
fi
manifest_sha="$(sha256 "$ref")" || die "the manifest could not be hashed"
at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
jq -n --arg context "$KUBE_CONTEXT" --arg uid "$uid" --arg tag "$tag" \
  --arg manifest "$manifest_sha" --argjson known "$known_json" --argjson namespaces "$members" \
  --arg commit "$commit" --argjson clean "$clean" --arg at "$at" --arg zone "$zone" \
  --arg kubectl "$v_kubectl" --arg helm "$v_helm" --arg cosign "$v_cosign" --arg jq "$v_jq" --arg curl "$v_curl" \
  '{context: $context, clusterUid: $uid, release: $tag, manifestSha256: $manifest, knownDifferences: $known,
    zone: (if $zone == "" then null else $zone end), namespaces: $namespaces, commit: $commit, clean: $clean, at: $at,
    tools: {kubectl: $kubectl, helm: $helm, cosign: $cosign, jq: $jq, curl: $curl}}' \
  >"$rec/environment.json"
if [ "$fails" -eq 0 ]; then
  verdict="PASS: $(count PASS) pass, $(count KNOWN) known difference(s), 0 fail"
else
  verdict="FAIL: $fails fail, $(count PASS) pass, $(count KNOWN) known difference(s)"
fi
echo "$verdict" >"$rec/verdict.txt"
echo "scripts/verify-zone-dependencies/check.sh" >"$rec/$marker"

# The run is complete: its records replace those of the earlier run.
out_ok || die "$out changed during the run and holds no $marker: the records were not written"
mkdir -p "$out"
find "$out" -mindepth 1 -delete
cp -R "$rec/." "$out/"
complete=1
echo "$verdict"
[ "$fails" -eq 0 ] || exit 1
