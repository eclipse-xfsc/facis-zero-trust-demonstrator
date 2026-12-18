#!/usr/bin/env bash
# verify-release-images: the ZT-13 view of a release's image set, read only.
#
#   scripts/verify-release-images/verify.sh <release-manifest.json> <out dir> <name=kubeconfig>...
#
# For every image of the release manifest (by digest): the manifest's media type and the platform its
# configuration declares (crane). For every cluster given: whether a running container's image ID
# carries that digest, and where. Then, on each cluster given as zone-a / zone-b, the admission of a
# non-Linux image: a server-side dry run (nothing stored) of a pod with the admission fixture
# `windows` (signed and attested, os windows) and, as control, the fixture `app` (linux/amd64), in
# the admission-proof namespace ztd-adm-001; the fixtures are those of
# .github/workflows/admission-fixtures.yml (FIXTURE_WINDOWS, FIXTURE_APP: references by digest).
# Writes images.tsv, running.tsv, admission.txt and evidence.md to <out dir>. Creates nothing.
set -uo pipefail
manifest=${1:?release manifest}; out=${2:?out dir}; shift 2
: "${FIXTURE_WINDOWS:?the windows fixture by digest}" "${FIXTURE_APP:?the app fixture by digest}"
mkdir -p "$out"
images=$out/images.tsv running=$out/running.tsv adm=$out/admission.txt md=$out/evidence.md
printf 'name\treference\tmediaType\tos\tarchitecture\n' >"$images"
jq -r '.images[] | "\(.name)\t\(.reference)"' "$manifest" | while IFS=$'\t' read -r name ref; do
  mt=$(crane manifest "$ref" 2>/dev/null | jq -r '.mediaType // "unknown"')
  plat=$(crane config "$ref" 2>/dev/null | jq -r '"\(.os // "unknown")\t\(.architecture // "unknown")"')
  printf '%s\t%s\t%s\t%s\n' "$name" "$ref" "$mt" "${plat:-unknown	unknown}" >>"$images"
done

printf 'name\tdigest\tcluster\tpod\tcontainer\n' >"$running"
: >"$adm"
for pair in "$@"; do
  cluster=${pair%%=*} kc=${pair#*=}
  pods=$(KUBECONFIG=$kc kubectl get pods -A -o json) || { echo "cannot read pods of $cluster" >&2; exit 1; }
  jq -r '.images[] | "\(.name)\t\(.digest)"' "$manifest" | while IFS=$'\t' read -r name digest; do
    jq -r --arg d "$digest" --arg n "$name" --arg c "$cluster" '.items[] | select(.status.phase == "Running") | . as $p
      | ((.status.containerStatuses // []) + (.status.initContainerStatuses // []))[]
      | select(.state.running != null and (.imageID | endswith($d)))
      | "\($n)\t\($d)\t\($c)\t\($p.metadata.namespace)/\($p.metadata.name)\t\(.name)"' <<<"$pods" >>"$running"
  done
  case $cluster in zone-*) ;; *) continue;; esac
  for case_ in windows app; do
    ref=$FIXTURE_APP; [ "$case_" = windows ] && ref=$FIXTURE_WINDOWS
    pod=$(printf 'apiVersion: v1\nkind: Pod\nmetadata: {name: ztd-zt13-%s, namespace: ztd-adm-001}\nspec:\n  securityContext: {runAsNonRoot: true, runAsUser: 65532, seccompProfile: {type: RuntimeDefault}}\n  containers:\n  - name: app\n    image: "%s"\n    command: [sleep, "60"]\n    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}\n' "$case_" "$ref")
    # The provider can time out on its first call after a quiet period (ADM-PROVIDER-DOWN): up to three tries.
    for _ in 1 2 3; do
      res=$(KUBECONFIG=$kc kubectl create --dry-run=server -o name -f - <<<"$pod" 2>&1) && break
      grep -q ADM-PROVIDER-DOWN <<<"$res" || break
      sleep 5
    done
    printf '%s %s (%s): %s\n' "$cluster" "$case_" "$ref" "$(tr '\n' ' ' <<<"$res")" >>"$adm"
  done
done

{
  echo "# Release image set: platform, where it runs, admission of a non-Linux image"
  echo
  echo "Release manifest: \`$(jq -r '.tag // .version' "$manifest")\`, revision \`$(jq -r '.revision' "$manifest")\`, $(jq '.images | length' "$manifest") images; read $(date -u +%Y-%m-%dT%H:%M:%SZ)."
  echo
  echo "| Image | Manifest | Platform | Running by digest |"
  echo "|---|---|---|---|"
  tail -n +2 "$images" | while IFS=$'\t' read -r name ref mt os arch; do
    where=$(awk -F'\t' -v n="$name" '$1 == n {print $3 " " $4 " (" $5 ")"}' "$running" | paste -sd ';' - | sed 's/;/; /g')
    echo "| \`$name\` \`${ref##*@}\` | \`$mt\` | \`$os/$arch\` | ${where:-**not running on any cluster read**} |"
  done
  echo
  echo "Clusters read: $(for p in "$@"; do printf '%s ' "${p%%=*}"; done)"
  echo
  echo "## Admission of a non-Linux image (server-side dry run, nothing stored)"
  echo
  echo '```'
  cat "$adm"
  echo '```'
} >"$md"
echo "$out"
