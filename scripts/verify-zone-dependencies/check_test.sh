#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2329 # bash -c bodies take their values as arguments; helpers run through expect
# The cases of scripts/verify-zone-dependencies/check.sh against stand-ins: a kubectl that answers
# from fixture files and serves each readiness body on a loopback port (HTTP or HTTPS) for its
# port-forward, and a helm that lists fixture releases and serves their manifests,
# hooks, values and renders (one render by the real helm, of the tcr chart). The checks run from a
# committed copy of the tree with the fixtures' own pins and zone. The manifests are signed with a
# throwaway key by the real cosign, as the release workflow signs them (no transparency log). A PASS the zone has
# not earned is the failure this file looks for: an image pinned for another release or namespace
# taken as known, a container running another image than its release declares, a pod that runs nothing
# taken as ready, a probe read on the wrong path or cut short, a workload or namespace of the project
# left unjudged, a run that stopped half-way leaving records.
#
#   scripts/verify-zone-dependencies/check_test.sh
#
# Needs bash, jq, curl, cosign, openssl, git, tar, helm and python3 with PyYAML. No cluster, and no
# network beyond 127.0.0.1. The charts and their pins are the repository's deployment/helm.
# Exit status: the number of failed cases; 64 when a tool is missing.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
check=$here/check.sh
for tool in jq curl cosign openssl git tar helm python3; do command -v "$tool" >/dev/null || { echo "check_test: missing tool: $tool" >&2; exit 64; }; done
python3 -c 'import yaml' 2>/dev/null || { echo "check_test: missing tool: PyYAML for python3" >&2; exit 64; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0 cases=0
ok() { cases=$((cases + 1)); echo "ok    $1"; }
bad() { cases=$((cases + 1)); failures=$((failures + 1)); echo "FAIL  $1"; }
expect() { # what command...: one case
  local what=$1; shift
  if "$@"; then ok "$what"; else bad "$what"; fi
}
has() { grep -qF -- "$2" "$1"; }
lacks() { ! grep -qF -- "$2" "$1"; }
quiet() { "$@" >/dev/null; }
digest() { printf 'sha256:%s' "$(printf '%064d' 0 | tr 0 "$1")"; }
repo=ghcr.io/example/facis-zero-trust-demonstrator
real_helm=$(command -v helm)
# The TSA chart's mirrors (nats, tsa-policy) and the digests it pins, read as check.sh reads them.
chart_pin() { python3 "$here/yaml-images.py" pins "$here/../../deployment/helm/$1/values.yaml" | jq -r --arg n "$2" 'select(.name == $n) | .digest'; }
NATS=$(chart_pin tsa-policy nats) TSAP=$(chart_pin tsa-policy tsa-policy)
[[ "$NATS" == sha256:* ]] && [[ "$TSAP" == sha256:* ]] || { echo "check_test: the tsa-policy chart pins no nats and tsa digest" >&2; exit 64; }

# ---- the stand-ins ----------------------------------------------------------------------------
mkdir -p "$work/bin"
cat >"$work/serve.py" <<'EOF'
"""Serve one readiness body for a port-forward: {"code", "path", "scheme", "body"} from a file, and
optionally "truncate" (a Content-Length longer than the body, then the connection closed) or
"sleep" (seconds between the status line and the body). Any other path answers 404; a method
other than GET answers 501. Prints the line kubectl port-forward prints, then serves until killed."""
import http.server, json, os, ssl, sys, time

spec = json.load(open(sys.argv[1]))
seen = sys.argv[1] + ".seen"

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        # The path as sent: http.server folds a leading // in self.path.
        path = self.requestline.split(" ")[1]
        with open(seen, "a") as f:
            f.write(path + "\n")
        code = spec["code"] if path == spec["path"] else 404
        body = spec["body"].encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body) + (100 if spec.get("truncate") else 0)))
        self.end_headers()
        self.wfile.flush()
        time.sleep(spec.get("sleep", 0))
        self.wfile.write(body)
    def log_message(self, *a):
        pass

srv = http.server.HTTPServer(("127.0.0.1", 0), H)
if spec.get("scheme", "http") == "https":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.environ["FAKE_CERT"], os.environ["FAKE_KEY"])
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print("Forwarding from 127.0.0.1:%d -> %s" % (srv.server_address[1], sys.argv[2]), flush=True)
srv.serve_forever()
EOF
cat >"$work/bin/kubectl" <<'EOF'
#!/usr/bin/env bash
[ "$1" = --context ] && shift 2
case "$*" in
  "get namespace kube-system -o jsonpath={.metadata.uid}") cat "$FAKE/uid"; exit ;;
  "get namespaces -o json") cat "$FAKE/namespaces.json"; exit ;;
  "get pods -A -o json")
    [ ! -f "$FAKE/pods.down" ] || { echo "error: the server is down" >&2; exit 1; }
    # Someone replaces the manifest once it has been verified.
    [ -z "${FAKE_SWAP_FROM:-}" ] || cp "$FAKE_SWAP_FROM" "$FAKE_SWAP_TO"
    cat "$FAKE/pods.json"; exit ;;
  "get deployments,statefulsets,daemonsets -A -o json") cat "$FAKE/workloads.json"; exit ;;
  "get deployments,statefulsets,daemonsets,replicasets,jobs,cronjobs -A -o json")
    # The objects of owners.json, and, unless owners.exact says otherwise, one of each controller the
    # pods and those objects name that is not there, with the UID uid:<namespace>/<kind>/<name>.
    [ ! -f "$FAKE/owners.exact" ] || { cat "$FAKE/owners.json"; exit; }
    jq --slurpfile pods "$FAKE/pods.json" '.items as $have |
      [($pods[0].items + $have)[] | .metadata.namespace as $ns | (.metadata.ownerReferences // [])[] | select(.controller == true) |
        {ns: $ns, kind, name}] | unique |
      map(select(.kind | IN("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob")) | . as $r |
        select(any($have[]; .kind == $r.kind and .metadata.namespace == $r.ns and .metadata.name == $r.name) | not) |
        {kind, apiVersion: (if .kind | IN("Job", "CronJob") then "batch/v1" else "apps/v1" end),
         metadata: {namespace: .ns, name, uid: "uid:\(.ns)/\(.kind)/\(.name)"}}) | {items: ($have + .)}' "$FAKE/owners.json"; exit ;;
  "version --client -o json") echo '{"clientVersion":{"gitVersion":"v0.0.0-stand-in"}}'; exit ;;
esac
if [ "$1" = -n ] && [ "$3" = port-forward ]; then
  body="$FAKE/bodies/$2.${4#pod/}.${5#:}"
  [ -f "$body" ] || { echo "error: unable to forward port ${5#:}: nothing listens" >&2; exit 1; }
  exec python3 "$FAKE_SERVE" "$body" "${5#:}"
fi
echo "kubectl stand-in: unexpected $*" >&2; exit 99
EOF
cat >"$work/bin/helm" <<'EOF'
#!/usr/bin/env bash
[ "$1" != --kube-context ] || shift 2
case "$1 $2" in
  "version --short") echo "${FAKE_HELM_VERSION:-v4.0.0-stand-in}" ;;
  "get manifest" | "get hooks" | "get values")
    [ ! -f "$FAKE/manifest.down" ] || { echo "Error: the release storage is down" >&2; exit 1; }
    echo "$*" >>"$FAKE/get.args"
    # get WHAT RELEASE -n NAMESPACE --revision N [-o yaml]
    case "$2" in
      manifest) f="$FAKE/manifests/$5.$3.yaml" ;;
      hooks) f="$FAKE/hooks/$5.$3.yaml" ;;
      values) f="$FAKE/values/$5.$3.yaml"; [ -f "$f" ] || { echo null; exit 0; } ;;
    esac
    [ ! -f "$f" ] || cat "$f" ;;
  "template "*)
    # template RELEASE CHART --namespace NAMESPACE -f VALUES -f DEFAULTS: the release's manifest, as its
    # chart would render it, unless the zone gives another render, a failure or the real helm.
    # Not the real helm: an image that starts with a repository the chart names (DEFAULTS, behind
    # the marker host) is given behind that host, as the chart's defaults would render it.
    echo "$*" >>"$FAKE/template.args"
    if [ -f "$FAKE/renders/$5.$2.fail" ]; then printf 'Error: execution error: a required value is missing\nUse --debug flag to render out invalid YAML\n' >&2; exit 1
    elif [ -f "$FAKE/renders/$5.$2.real" ]; then exec "$REAL_HELM" "$@"
    elif [ -f "$FAKE/renders/$5.$2.yaml" ]; then python3 "$FAKE_MARK" "$9" <"$FAKE/renders/$5.$2.yaml"
    else cat "$FAKE/manifests/$5.$2.yaml" "$FAKE/hooks/$5.$2.yaml" 2>/dev/null | python3 "$FAKE_MARK" "$9"
    fi ;;
  # As Helm does: no flag lists a release in status unknown.
  "list "*) echo "$*" >"$FAKE/helm.args"; jq '[.[] | select(.status != "unknown")]' "$FAKE/helm.json" ;;
  *) echo "helm stand-in: unexpected $*" >&2; exit 99 ;;
esac
EOF
chmod +x "$work/bin/kubectl" "$work/bin/helm"
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost -days 1 \
  -keyout "$work/tls.key" -out "$work/tls.crt" >/dev/null 2>&1 || { echo "check_test: openssl could not make a certificate" >&2; exit 64; }
(cd "$work" && COSIGN_PASSWORD="" cosign generate-key-pair >/dev/null 2>&1) || { echo "check_test: cosign could not make a key pair" >&2; exit 64; }

# ---- the releases -------------------------------------------------------------------------------
# rc.5, the reference: connector D1, participant D2, token-store D3, tsa-git G, tcr T, envoy-runtime
# E. rc.2, the known release: connector K1, participant K2, token-store K3. P and Q: third-party
# digests. W01..W06: third-party digests that only the tree's non-deployment files hold (W06 Argo CD's).
D1=$(digest 1) D2=$(digest 2) D3=$(digest 3) G=$(digest 4) T=$(digest 5) K1=$(digest a) K2=$(digest b) K3=$(digest c) KX=$(digest d)
Q=$(digest f) X=$(digest 9) R=$(digest 8) S=$(digest 7) U=$(digest 6) V=$(digest e) E=$(digest 0)
w() { printf 'sha256:%062d%s' 0 "$1"; }
W01=$(w 01) W02=$(w 02) W03=$(w 03) W04=$(w 04) W05=$(w 05) W06=$(w 06) W07=$(w 07) W08=$(w 08) W09=$(w 09) W10=$(w 10)
W11=$(w 11) W12=$(w 12) W13=$(w 13) W14=$(w 14) W15=$(w 15) W16=$(w 16) W17=$(w 17) W18=$(w 18) W19=$(w 19) W20=$(w 20) W21=$(w 21) W22=$(w 22)
W23=$(w 23) W24=$(w 24) W25=$(w 25) W26=$(w 26) W27=$(w 27) W28=$(w 28) W29=$(w 29) W30=$(w 30) W31=$(w 31) W32=$(w 32) W33=$(w 33) W34=$(w 34) W35=$(w 35) W36=$(w 36) W37=$(w 37)
manifest() { # dir tag images-json [publicKey]
  mkdir -p "$1"
  jq -n --arg tag "$2" --argjson images "$3" --arg key "${4:-}" \
    '{tag: $tag, version: ($tag | ltrimstr("v")), images: $images,
      charts: [{name: "connector", version: "0.1.0-rc.5"}, {name: "token-store", version: "0.1.0-rc.5"}]}
     + (if $key == "" then {} else {publicKey: $key} end)' >"$1/release-manifest.json"
  (cd "$work" && COSIGN_PASSWORD="" cosign sign-blob --yes --key cosign.key --tlog-upload=false --new-bundle-format=false \
    --output-signature "$1/release-manifest.json.sig" "$1/release-manifest.json" >/dev/null 2>&1)
}
manifest "$work/rc5" v9.9.9-rc.5 "[{\"name\":\"connector\",\"digest\":\"$D1\"},{\"name\":\"participant\",\"digest\":\"$D2\"},{\"name\":\"token-store\",\"digest\":\"$D3\"},{\"name\":\"tsa-git\",\"digest\":\"$G\"},{\"name\":\"tcr\",\"digest\":\"$T\"},{\"name\":\"proxy-runtime\",\"digest\":\"$R\"},{\"name\":\"envoy-runtime\",\"digest\":\"$E\"}]"
manifest "$work/rc2" v9.9.9-rc.2 "[{\"name\":\"connector\",\"digest\":\"$K1\"},{\"name\":\"participant\",\"digest\":\"$K2\"},{\"name\":\"token-store\",\"digest\":\"$K3\"}]"
mkdir -p "$work/known/sub"
cat >"$work/known/ztd-connector.yaml" <<EOF
image: {repository: $repo/connector, digest: "$K1"}
# image: {repository: $repo/token-store, digest: "$K3"}
EOF
cat >"$work/known/ztd-resource.yaml" <<EOF
image: {repository: $repo/protected-resource, digest: "$KX"}
EOF
cat >"$work/known/sub/ztd-participant.yaml" <<EOF
image: {repository: $repo/participant, digest: "$K2"}
EOF
# A release of the known release's images that is not one of --known-releases.
cat >"$work/known/verification-postgres.yaml" <<EOF
image: {repository: $repo/token-store, digest: "$K3"}
EOF
echo "pins nothing" >"$work/known/README.md"

cat >"$work/mark.py" <<'EOF'
"""The stand-in render: the manifest's images whose name (the last part of the repository) is that
of an image the chart names (the image-defaults file, each behind the run's marker host) are given
behind that host, as a render with the chart's repositories put back would give them (the fixtures'
images sit in other registries than the charts'). By name: a fixture's render cannot put the chart's
image in another of its containers; the Keycloak case, rendered by the real helm, does."""
import json, re, sys
defaults = json.load(open(sys.argv[1]))
def markers(node):
    if isinstance(node, dict):
        for v in node.values():
            yield from markers(v)
    elif isinstance(node, str):
        m = re.match(r"chart-default-[0-9a-f]{16}\.ztd\.invalid/", node)
        if m:
            yield m.group(0)
MARKER = next(markers(defaults), "-")
def name(image):
    return image.split("@")[0].split("/")[-1].split(":")[0]
def walk(node):
    if isinstance(node, dict):
        for v in node.values():
            yield from walk(v)
    elif isinstance(node, str) and node.startswith(MARKER):
        yield name(node)
names = set(walk(defaults))
def mark(m):
    image = m.group(2)
    if name(image) in names:
        image = MARKER + image
    return m.group(1) + json.dumps(image)
for line in sys.stdin:
    sys.stdout.write(re.sub(r'^(\s*(?:-\s+)?"?image"?:\s*)"?([^",\s]+)"?', mark, line))
EOF

# ---- the tree -----------------------------------------------------------------------------------
# The checks run from a committed copy of the script, the image aliases, the charts, the pinned
# tools' digests and the zone lists, with the fixtures' third-party digests pinned (and others held
# only by a Dockerfile, a chart's ci/ and examples/, the admission tests and the TRAIN measurements;
# one by Argo CD's values) and a zone of their own (zone-t: the data plane in ztd, a plane namespace
# that is missing, ztd-train and ztd-m3 listed, ztd-m3 with its own proxy).
tree() { # dir: an uncommitted copy
  mkdir -p "$1/scripts/verify-zone-dependencies" "$1/scripts/tools" "$1/deployment"
  cp "$here/check.sh" "$here/yaml-images.py" "$here/image-aliases" "$here/chart-images" "$1/scripts/verify-zone-dependencies/"
  mkdir -p "$1/scripts/argocd"
  cp -R "$here/../install-zone" "$here/../install-token-path" "$1/scripts/"
  cp "$here/../argocd/install.sh" "$1/scripts/argocd/"
  cp -R "$here/zones" "$1/scripts/verify-zone-dependencies/"
  cp "$here/../tools/pins.env" "$1/scripts/tools/"
  # pins.env images: one an installer names only in a comment, one only a test of the installer uses
  # (neither installed), one exported and one on a line with a # inside a string (both installed).
  # Then images named only after a command, in commands that do nothing (with their here-document),
  # and in a Python installer's comment and in a statement that is only a string.
  printf '\nFIXTURE_COMMENTED_IMAGE=docker.io/library/fixture-a:1@%s\nFIXTURE_TESTED_IMAGE=docker.io/library/fixture-b:1@%s\nexport FIXTURE_USED_IMAGE=docker.io/library/fixture-c:1@%s\n  FIXTURE_HASH_IMAGE=docker.io/library/fixture-d:1@%s\n' \
    "$W07" "$W08" "$W09" "$W10" >>"$1/scripts/tools/pins.env"
  printf 'FIXTURE_TRAILING_IMAGE=docker.io/library/fixture-e:1@%s\nFIXTURE_NOOP_IMAGE=docker.io/library/fixture-f:1@%s\nFIXTURE_TRUE_IMAGE=docker.io/library/fixture-g:1@%s\nFIXTURE_BLOCK_IMAGE=docker.io/library/fixture-h:1@%s\nFIXTURE_PY_IMAGE=docker.io/library/fixture-i:1@%s\n' \
    "$W11" "$W12" "$W13" "$W14" "$W15" >>"$1/scripts/tools/pins.env"
  printf '  # FIXTURE_COMMENTED_IMAGE, named in a comment\nfixture_args=(--set "a=$FIXTURE_USED_IMAGE")\necho "step #2"; fixture_args+=(--set "b=$FIXTURE_HASH_IMAGE")\n' >>"$1/scripts/install-zone/install.sh"
  printf 'fixture_args+=(--set c=1) # FIXTURE_TRAILING_IMAGE\n: "${FIXTURE_NOOP_IMAGE:?}"\ntrue "$FIXTURE_TRUE_IMAGE" && fixture_args+=(--set d=1)\n: <<'"'"'EOF'"'"'\nfixture_args+=(--set "e=$FIXTURE_BLOCK_IMAGE")\nEOF\n' >>"$1/scripts/install-zone/install.sh"
  printf '\n# FIXTURE_PY_IMAGE\n"FIXTURE_PY_IMAGE"\n' >>"$1/scripts/install-zone/overlay-keys.py"
  # A no-op after a command substitution, a comment line in a here-document (neither installed), and
  # a here-document with an apostrophe in a command substitution inside double quotes (installed).
  printf 'FIXTURE_SUBNOOP_IMAGE=docker.io/library/fixture-j:1@%s\nFIXTURE_DOCCOMMENT_IMAGE=docker.io/library/fixture-k:1@%s\nFIXTURE_DOC_IMAGE=docker.io/library/fixture-l:1@%s\n' \
    "$W16" "$W17" "$W18" >>"$1/scripts/tools/pins.env"
  printf 'x=$(date); true "$FIXTURE_SUBNOOP_IMAGE"\ncat <<'"'"'PY'"'"' >/dev/null\n# FIXTURE_DOCCOMMENT_IMAGE\nPY\nif [ -z "$(cat <<'"'"'PY'"'"'\nprint("don'"'"'t $FIXTURE_DOC_IMAGE")\nPY\n)" ]; then fixture_args+=(--set f=1); fi\n' \
    >>"$1/scripts/install-zone/install.sh"
  # A no-op's ${NAME:=word} in single quotes (not expanded), and a no-op after an assignment of its own.
  printf 'FIXTURE_SQ_IMAGE=docker.io/library/fixture-m:1@%s\nFIXTURE_PREFIX_IMAGE=docker.io/library/fixture-n:1@%s\n' \
    "$W19" "$W20" >>"$1/scripts/tools/pins.env"
  printf 'true '"'"'${FIXTURE_SQ_IMAGE:=x}'"'"'\nFOO=1 true "$FIXTURE_PREFIX_IMAGE"\n' >>"$1/scripts/install-zone/install.sh"
  # A no-op's ${NAME:=word} behind a backslash (not expanded), and a no-op behind env and its options.
  printf 'FIXTURE_ESC_IMAGE=docker.io/library/fixture-o:1@%s\nFIXTURE_ENV_IMAGE=docker.io/library/fixture-p:1@%s\n' \
    "$W21" "$W22" >>"$1/scripts/tools/pins.env"
  printf ': "\\${FIXTURE_ESC_IMAGE:=x}"\nenv -iu HOME -P /bin true "$FIXTURE_ENV_IMAGE"\n' >>"$1/scripts/install-zone/install.sh"
  # A no-op's ${NAME:=word} whose word names an image as literal text (not installed), and words
  # that read it, after an expansion of their own, in arithmetic and in its older $[...] (installed).
  printf 'FIXTURE_LITERAL_IMAGE=docker.io/library/fixture-q:1@%s\nFIXTURE_READ_IMAGE=docker.io/library/fixture-r:1@%s\nFIXTURE_ARITH_IMAGE=docker.io/library/fixture-s:1@%s\nFIXTURE_OLDARITH_IMAGE=docker.io/library/fixture-t:1@%s\n' \
    "$W23" "$W24" "$W25" "$W26" >>"$1/scripts/tools/pins.env"
  printf ': "${fixture_lit:=FIXTURE_LITERAL_IMAGE}" "${fixture_read:=${fixture_x}-${FIXTURE_READ_IMAGE}}" "${fixture_n:=$((FIXTURE_ARITH_IMAGE + 0))}" "${fixture_o:=$[FIXTURE_OLDARITH_IMAGE + 0]}"\nfixture_args+=(--set "g=$fixture_lit" --set "h=$fixture_read")\n' \
    >>"$1/scripts/install-zone/install.sh"
  # Reads after a default nested twice, and after arithmetic with a group and a nested default.
  printf 'FIXTURE_NESTED_IMAGE=docker.io/library/fixture-u:1@%s\nFIXTURE_GROUPED_IMAGE=docker.io/library/fixture-v:1@%s\n' \
    "$W27" "$W28" >>"$1/scripts/tools/pins.env"
  printf ': "${fixture_u:=${fixture_y:-${fixture_z:-d}}-$FIXTURE_NESTED_IMAGE}" "${fixture_v:=$(( ${fixture_w:-${fixture_k:-1}} + (2) ))-$FIXTURE_GROUPED_IMAGE}"\nfixture_args+=(--set "i=$fixture_u" --set "j=$fixture_v")\n' \
    >>"$1/scripts/install-zone/install.sh"
  # A no-op's unquoted ${NAME:=word} whose word names an image as literal text in parentheses (not
  # installed), and a no-op whose argument is a backquoted command that reads one (installed).
  printf 'FIXTURE_UNQLIT_IMAGE=docker.io/library/fixture-w:1@%s\nFIXTURE_BQ_IMAGE=docker.io/library/fixture-x:1@%s\n' \
    "$W29" "$W30" >>"$1/scripts/tools/pins.env"
  printf ': ${fixture_lw:=(FIXTURE_UNQLIT_IMAGE) x}\n: `printf %%s "$FIXTURE_BQ_IMAGE"`\n' >>"$1/scripts/install-zone/install.sh"
  # As literal text: after quotes and a ; in a double-quoted no-op's assignment, in a no-op's command
  # substitution in a no-op's here-document, and after $$ (the shell's process ID); none installed.
  # Then $${, which bash reads as $$ and a {.
  printf 'FIXTURE_DQLIT_IMAGE=docker.io/library/fixture-y:1@%s\nFIXTURE_HDNOOP_IMAGE=docker.io/library/fixture-z:1@%s\nFIXTURE_PID_IMAGE=docker.io/library/fixture-aa:1@%s\n' \
    "$W31" "$W32" "$W33" >>"$1/scripts/tools/pins.env"
  printf ': "${fixture_dq:=";"FIXTURE_DQLIT_IMAGE}"\n: <<EOF\n${fixture_hd:=$(: FIXTURE_HDNOOP_IMAGE)}\nEOF\n: ${fixture_pid:=$$FIXTURE_PID_IMAGE}\necho $${ >/dev/null\n' \
    >>"$1/scripts/install-zone/install.sh"
  # A no-op run by a command substitution in single quotes in a double-quoted no-op's default (bash
  # runs it, and it reads nothing; not installed), and a read glued to a backquoted command and a
  # literal suffix (installed).
  printf 'FIXTURE_SQCMD_IMAGE=docker.io/library/fixture-ab:1@%s\nFIXTURE_JOIN_IMAGE=docker.io/library/fixture-ac:1@%s\n' \
    "$W34" "$W35" >>"$1/scripts/tools/pins.env"
  printf ': "${fixture_sqd:='"'"'$( : FIXTURE_SQCMD_IMAGE )'"'"'}"\nfixture_args+=(--set "k=$FIXTURE_JOIN_IMAGE`printf x`debug")\n' \
    >>"$1/scripts/install-zone/install.sh"
  # A read after a no-op whose single quotes in a double-quoted default end in \' (text there, not
  # an escape; installed), and one read only by true glued to a command substitution (not installed).
  printf 'FIXTURE_BSQ_IMAGE=docker.io/library/fixture-ad:1@%s\nFIXTURE_GLUED_IMAGE=docker.io/library/fixture-ae:1@%s\n' \
    "$W36" "$W37" >>"$1/scripts/tools/pins.env"
  # shellcheck disable=SC1003 # the backslash is the fixture's own text, before its closing quote
  printf ': "${fixture_bs:='"'"'x\\'"'"'}"; fixture_args+=(--set "l=$FIXTURE_BSQ_IMAGE")\ntrue$(:) "$FIXTURE_GLUED_IMAGE"\n' \
    >>"$1/scripts/install-zone/install.sh"
  echo ': "$FIXTURE_TESTED_IMAGE"' >>"$1/scripts/install-zone/tcr_test.sh"
  # A chart-images entry for a container its chart names itself: not taken.
  printf 'tcr tcr connector\n' >>"$1/scripts/verify-zone-dependencies/chart-images"
  cp -R "$here/../../deployment/helm" "$1/deployment/"
  mkdir -p "$1/docs/contracts"; cp -R "$here/../../docs/contracts/keys" "$1/docs/contracts/"
  printf '%s\n' "docker.io/library/postgres:16@$Q" "docker.io/library/busybox:1@$Q" "docker.io/envoyproxy/envoy:v1@$Q" \
    "docker.io/library/redis:7@$Q" "# docker.io/library/busybox:2@$V, in a comment" >"$1/deployment/helm/values/fixture-pins.txt"
  # As the SPIRE and OpenBao values pin theirs: a tag@digest, the repository the upstream chart's.
  printf 'server:\n  image: {tag: "1.2.3@%s"}\n' "$S" >"$1/deployment/helm/values/fixture-values.yaml"
  mkdir -p "$1/deployment/docker/fixture" "$1/deployment/helm/tcr/ci" "$1/deployment/helm/tcr/examples" \
    "$1/deployment/admission/tests" "$1/deployment/train" "$1/deployment/argocd"
  echo "FROM docker.io/library/golang:1.27@$W01 AS build" >"$1/deployment/docker/fixture/Dockerfile"
  echo "image: docker.io/library/mongo:7@$W02" >"$1/deployment/helm/tcr/ci/fixture.yaml"
  echo "image: docker.io/library/haproxy:3@$W03" >"$1/deployment/admission/tests/fixture.yaml"
  echo "image: docker.io/library/mysql:8@$W04" >"$1/deployment/helm/tcr/examples/fixture.yaml"
  echo "{\"image\": \"docker.io/library/traefik:3@$W05\"}" >"$1/deployment/train/fixture.json"
  echo "image: docker.io/library/caddy:2@$W06" >"$1/deployment/argocd/fixture.yaml"
  printf 'planes:\n  data: {namespace: ztd}\n  extra:\n    - {name: ztd-plane-x}\nmesh:\n  namespaceProxyImages:\n    ztd-m3: %s\n' \
    "$repo/proxy-runtime@$R" >"$1/deployment/helm/ztd/zones/zone-t.yaml"
  # Both read with their last line not ended by a newline.
  printf '# the fixtures\nztd-train\nztd-m3  # its own proxy\nztd-gone' >"$1/scripts/verify-zone-dependencies/zones/zone-t.namespaces"
  printf '%s' "$(cat "$here/image-aliases")" >"$1/scripts/verify-zone-dependencies/image-aliases"
}
commit() { git -C "$1" add -A && git -C "$1" -c user.name=t -c user.email=t@example.invalid commit -qm "${2:-tree}"; }
tree "$work/repo"; git -C "$work/repo" init -q; commit "$work/repo"
check=$work/repo/scripts/verify-zone-dependencies/check.sh

# ---- the zones ----------------------------------------------------------------------------------
# [NS=namespace] [OWNER=Kind/name [HASH=pod-template-hash] [OUID=uid] [OAPI=apiVersion]] pod NAME RELEASE PHASE IMAGE IMAGE_ID PROBE
# [INIT_CONTAINERS] [PORTS] [READY]: one pod, in namespace ztd unless NS says, with no instance label
# when RELEASE is empty, controlled by OWNER when set; the container is ready by the kubelet when it runs an image in a
# running pod, unless READY says. The controller's UID is uid:<namespace>/<Kind>/<name> unless OUID
# says. An init container's status takes its image (or its "x-id") as its
# imageID and, with restartPolicy Always, is ready in a running pod unless its "x-ready" says.
pod() {
  jq -n --arg ns "${NS:-ztd}" --arg n "$1" --arg r "$2" --arg phase "$3" --arg image "$4" --arg id "$5" --argjson probe "$6" \
    --argjson init "${7:-[]}" --argjson ports "${8:-[]}" --arg ready "${9:-}" --arg owner "${OWNER:-}" --arg hash "${HASH:-}" --arg ouid "${OUID:-}" --arg oapi "${OAPI:-}" '
    {metadata: ({namespace: $ns, name: $n,
                 labels: ((if $r == "" then {} else {"app.kubernetes.io/instance": $r} end) + (if $hash == "" then {} else {"pod-template-hash": $hash} end))}
                + (if $owner == "" then {} else {ownerReferences: [{kind: ($owner | split("/")[0]), name: ($owner | split("/")[1]), controller: true,
                                                                    uid: (if $ouid == "" then "uid:\($ns)/\($owner)" else $ouid end),
                                                                    apiVersion: (if $oapi != "" then $oapi elif ($owner | test("^(Cron)?Job/")) then "batch/v1"
                                                                                 elif ($owner | test("^(Deployment|StatefulSet|DaemonSet|ReplicaSet)/")) then "apps/v1"
                                                                                 else "example.io/v1" end)}]} end)),
     spec: {initContainers: $init,
            containers: [{name: "app", image: $image, ports: $ports} + (if $probe == null then {} else {readinessProbe: {httpGet: $probe}} end)]},
     status: ({phase: $phase,
              initContainerStatuses: [$init[] | {name, imageID: (.["x-id"] // .image),
                ready: (if has("x-ready") then .["x-ready"] else (.restartPolicy == "Always" and $phase == "Running") end)}],
              containerStatuses: [{name: "app", imageID: $id,
                                   ready: (if $ready == "" then ($phase == "Running" and $id != "") else $ready == "true" end)}]})}'
}
# The injected proxy istiod's values pin, P its digest; R the proxy runtime of a zone's namespace.
proxy=$(python3 "$here/yaml-images.py" istio "$here/../../deployment/helm/values/istiod.yaml" | jq -r .proxy)
P=${proxy##*@}
[[ "$P" == sha256:* ]] || { echo "check_test: deployment/helm/values/istiod.yaml pins no proxy" >&2; exit 64; }
# A native sidecar (an init container that keeps running) holding the application's probes.
sidecar() { # application probe path port
  jq -nc --arg p "$1" --argjson port "$2" --arg image "$proxy" '[{name: "istio-proxy", image: $image, restartPolicy: "Always",
    env: [{name: "ISTIO_KUBE_APP_PROBERS", value: ({"/app-health/app/readyz": {httpGet: {path: $p, port: $port, scheme: "HTTP"}, timeoutSeconds: 1}} | tojson)}]}]'
}
# The same sidecar over a TCP probe, as Istio stores it.
tcp_sidecar() { # port
  jq -nc --argjson port "$1" --arg image "$proxy" '[{name: "istio-proxy", image: $image, restartPolicy: "Always",
    env: [{name: "ISTIO_KUBE_APP_PROBERS", value: ({"/app-health/app/readyz": {tcpSocket: {port: $port}, timeoutSeconds: 1}} | tojson)}]}]'
}
rewritten='{"path":"/app-health/app/readyz","port":15020,"scheme":"HTTP"}'
body() { # zone pod port code path scheme body [extra-json]
  mkdir -p "$1/bodies"
  jq -n --argjson code "$4" --arg path "$5" --arg scheme "$6" --arg body "$7" --argjson extra "${8:-{\}}" \
    '{code: $code, path: $path, scheme: $scheme, body: $body} + $extra' >"$1/bodies/ztd.$2.$3"
}
zone() { # dir: an empty zone, UID uid-1, with the namespaces ztd (data plane), ztd-mgmt (management
  # plane), ztd-train (the project's, no label) and theirs (another project's)
  mkdir -p "$1"
  printf uid-1 >"$1/uid"
  jq -n '{items: [{metadata: {name: "ztd", labels: {"ztd.facis.io/plane": "data"}}},
                  {metadata: {name: "ztd-mgmt", labels: {"ztd.facis.io/plane": "management"}}},
                  {metadata: {name: "ztd-train"}}, {metadata: {name: "theirs", labels: {team: "x"}}},
                  {metadata: {name: "kube-system"}}]}' >"$1/namespaces.json"
  echo '{"items":[]}' >"$1/pods.json"
  echo '{"items":[]}' >"$1/workloads.json"
  echo '{"items":[]}' >"$1/owners.json"
  echo '[]' >"$1/helm.json"
}
owns() { # [UID_OF=uid] [CUID=uid] zone namespace Kind/name OwnerKind/name: the API's controller of a
  # ReplicaSet or Job; the UIDs uid:<namespace>/<Kind>/<name> unless UID_OF and CUID say
  jq --arg ns "$2" --arg o "$3" --arg c "$4" --arg uid "${UID_OF:-}" --arg cuid "${CUID:-}" '
    def api: if test("^(Cron)?Job/") then "batch/v1" elif test("^(Deployment|StatefulSet|DaemonSet|ReplicaSet)/") then "apps/v1"
      else "example.io/v1" end;
    .items += [{kind: ($o | split("/")[0]), apiVersion: ($o | api),
    metadata: {namespace: $ns, name: ($o | split("/")[1]), uid: (if $uid == "" then "uid:\($ns)/\($o)" else $uid end),
    ownerReferences: [{kind: ($c | split("/")[0]), apiVersion: ($c | api), name: ($c | split("/")[1]), controller: true,
                       uid: (if $cuid == "" then "uid:\($ns)/\($c)" else $cuid end)}]}}]' "$1/owners.json" >"$1/owners.json.new"
  mv "$1/owners.json.new" "$1/owners.json"
}
pods() { jq -s '{items: .}' >"$1/pods.json"; }
named() { jq --arg c "$1" '.spec.containers[0].name = $c | .status.containerStatuses[0].name = $c'; } # pod json: its container's name
declares() { # [AS=hooks|renders] [OBJNS=namespace] [API=apiVersion] zone namespace release kind workload container image [container
  # image]...: what helm get manifest prints (helm get hooks, or the chart's render, with AS) for a release
  # of that namespace, the workload in OBJNS when set; a container named init:NAME or sidecar:NAME is an
  # init container (a sidecar with restartPolicy Always)
  local zone=$1 ns=$2 rel=$3 kind=$4 wl=$5 as=${AS:-manifests}; shift 5
  mkdir -p "$zone/$as"
  { echo "---"; echo "# Source: chart/templates/x.yaml"
    jq -n --arg k "$kind" --arg w "$wl" --arg objns "${OBJNS:-}" --arg api "${API:-}" --args '
      [$ARGS.positional | range(0; length; 2) as $i | {name: .[$i], image: .[$i + 1]}] as $all |
      [$all[] | select(.name | test("^(init|sidecar):")) |
        {name: (.name | sub("^[a-z]+:"; "")), image} + (if .name | startswith("sidecar:") then {restartPolicy: "Always"} else {} end)] as $init |
      ({containers: [$all[] | select(.name | test("^(init|sidecar):") | not)]} + (if $init == [] then {} else {initContainers: $init} end)) as $spec |
      {apiVersion: (if $api != "" then $api elif $k == "Pod" then "v1" elif ($k | IN("Job", "CronJob")) then "batch/v1" else "apps/v1" end),
       kind: $k, metadata: ({name: $w} + (if $objns == "" then {} else {namespace: $objns} end))} +
      (if $k == "Pod" then {spec: $spec}
       elif $k == "CronJob" then {spec: {jobTemplate: {spec: {template: {spec: $spec}}}}}
       else {spec: {template: {spec: $spec}}} end)' "$@"
  } >>"$zone/$as/$ns.$rel.yaml"
}
deployment() { # [NS=namespace] name replicas ready image
  jq -n --arg ns "${NS:-ztd}" --arg n "$1" --argjson want "$2" --argjson ready "$3" --arg image "$4" \
    '{kind: "Deployment", metadata: {namespace: $ns, name: $n}, spec: {replicas: $want, template: {spec: {containers: [{name: "app", image: $image}]}}},
      status: {readyReplicas: $ready}}'
}
daemonset() { # name desired ready image
  jq -n --arg n "$1" --argjson want "$2" --argjson ready "$3" --arg image "$4" \
    '{kind: "DaemonSet", metadata: {namespace: "ztd", name: $n}, spec: {template: {spec: {containers: [{name: "app", image: $image}]}}},
      status: {desiredNumberScheduled: $want, numberReady: $ready}}'
}

# A zone that passes: two rc.2 images where their releases pin them, behind native sidecars, one on a
# named port with a plain-text body; an rc.5 token-store on HTTPS /healthz behind a registry with a
# port; a TSA-like pod with a git native sidecar and a migration init container; a third-party
# database by digest; a finished Job on an unknown image; a pod in a namespace named by --namespaces;
# containers named after their chart's image keys running those images, the TSA's mirrors among
# them; another project's pod and release.
good=$work/good
zone "$good"
{
  # The two rc.2 images, in Deployments their own releases declare; the participant's pod labelled
  # as another release's, its Deployment declared by two releases, its Helm annotations naming its own.
  OWNER=ReplicaSet/ztd-connector-5c HASH=5c pod p-conn ztd-connector Running "$repo/connector@$K1" "$repo/connector@$K1" "$rewritten" "$(sidecar /readyz 8080)"
  OWNER=ReplicaSet/ztd-participant-6d HASH=6d pod p-part ztd-relabelled Running "$repo/participant@$K2" "$repo/participant@$K2" "$rewritten" "$(sidecar /health '"http"')" '[{"name":"http","containerPort":8085}]'
  pod p-ts ztd-token-store Running "localhost:5000/example/facis-zero-trust-demonstrator/token-store:0.1@$D3" "localhost:5000/example/facis-zero-trust-demonstrator/token-store@$D3" \
    '{"path":"/healthz","port":8443,"scheme":"HTTPS"}'
  pod p-job ztd-connector Succeeded "$repo/connector@$X" "$repo/connector@$X" null
  pod p-failed ztd-connector Failed "$repo/connector@$X" "$repo/connector@$X" null
  pod p-gw ztd-connector Running "$repo/connector@$D1" "$repo/connector@$D1" "$rewritten" "$(tcp_sidecar 9443)"
  pod p-plain ztd-connector Running "$repo/connector@$D1" "$repo/connector@$D1" null \
    | jq --arg image "docker.io/library/busybox:1@$Q" --arg id "docker.io/library/busybox@$Q" \
        '.spec.ephemeralContainers = [{name: "debugger", image: $image}] | .status.ephemeralContainerStatuses = [{name: "debugger", imageID: $id}]'
  pod p-side ztd-feed Running "$repo/connector@$D1" "$repo/connector@$D1" null \
    "[{\"name\":\"feed\",\"image\":\"$repo/participant@$D2\",\"restartPolicy\":\"Always\",\"readinessProbe\":{\"httpGet\":{\"path\":\"/readyz\",\"port\":9090}}}]"
  pod p-dslash ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"//127.0.0.1:1/readyz","port":8080}'
  pod p-dots ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/x/../readyz","port":8080}'
  pod p-tsa ztd-tsa Running "$repo/connector@$D1" "$repo/connector@$D1" null \
    "[{\"name\":\"migrate\",\"image\":\"$repo/token-store@$D3\"},{\"name\":\"git\",\"image\":\"$repo/tsa-git@$G\",\"restartPolicy\":\"Always\",\"startupProbe\":{\"exec\":{\"command\":[\"true\"]}}}]"
  pod p-pg ztd-postgres Running "docker.io/library/postgres:16@$Q" "docker.io/library/postgres@$Q" null
  NS=ztd-train pod p-train ztd-train Running "$repo/tcr@$T" "$repo/tcr@$T" null
  NS=theirs pod p-other secret-project Running "docker.io/library/nginx:1" "docker.io/library/nginx@$X" null
  NS=theirs pod p-lookalike secret-project Running "docker.io/someone/connector:1" "docker.io/someone/connector@$X" null
  NS=theirs pod p-oldjob secret-project Succeeded "$repo/connector@$X" "$repo/connector@$X" null
  # As the charts render them: no instance label, a Deployment's pod (tcr's), bound by its release's manifest.
  OWNER=ReplicaSet/ztd-tcr-7f9c HASH=7f9c pod p-tcr "" Running "$repo/tcr@$T" "$repo/tcr@$T" '{"path":"/readyz","port":8080}' "$(sidecar /readyz 8080)" | named tcr
  OWNER=Job/ztd-puller-29001234 pod p-cron "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
  NS=ztd-mgmt OWNER=ReplicaSet/ztd-tcr-7f9c HASH=7f9c pod p-tcr2 "" Running "docker.io/library/postgres:16@$Q" "docker.io/library/postgres@$Q" null | named tcr
  OWNER=ReplicaSet/ztd-guard-1a HASH=1a pod p-guard "" Running "$repo/envoy-runtime@$E" "$repo/envoy-runtime@$E" null | named envoy
  # A chart that names no image (application-service): the release's values give it.
  OWNER=ReplicaSet/ztd-app-1 pod p-app "" Running "$repo/participant@$D2" "$repo/participant@$D2" null | named app
  OWNER=ReplicaSet/ztd-tenant-2b HASH=2b pod p-tenant "" Running "docker.io/envoyproxy/envoy:v1@$Q" "docker.io/envoyproxy/envoy@$Q" '{"path":"/ready","port":8080}' | named data
  OWNER=StatefulSet/ztd-tsa-policy pod p-tsap "" Running "$repo/tsa-policy@$TSAP" "$repo/tsa-policy@$TSAP" null \
    "[{\"name\":\"nats\",\"image\":\"$repo/nats@$NATS\",\"restartPolicy\":\"Always\"}]" | named tsa
  # A third-party image pinned as a tag@digest, with no repository beside it.
  pod p-spire spire Running "ghcr.io/spiffe/spire-server:1.2.3@$S" "ghcr.io/spiffe/spire-server@$S" null
  # A running Helm hook's pod (a Job of helm get hooks).
  OWNER=Job/ztd-tcr-migrate pod p-hook "" Running "$repo/tcr@$T" "$repo/tcr@$T" null | named migrate
} | pods "$good"
owns "$good" ztd ReplicaSet/ztd-connector-5c Deployment/ztd-connector
owns "$good" ztd ReplicaSet/ztd-participant-6d Deployment/ztd-participant
declares "$good" ztd ztd-connector Deployment ztd-connector app "$repo/connector@$K1"
declares "$good" ztd ztd-participant Deployment ztd-participant app "$repo/participant@$K2"
declares "$good" ztd ztd-shadow Deployment ztd-participant app "$repo/participant@$K2"
jq '.items += [{kind: "Deployment", apiVersion: "apps/v1", metadata: {namespace: "ztd", name: "ztd-participant", uid: "uid:ztd/Deployment/ztd-participant",
  annotations: {"meta.helm.sh/release-name": "ztd-participant", "meta.helm.sh/release-namespace": "ztd"}}}]' "$good/owners.json" >"$good/owners.json.new"
mv "$good/owners.json.new" "$good/owners.json"
owns "$good" ztd ReplicaSet/ztd-tcr-7f9c Deployment/ztd-tcr
owns "$good" ztd-mgmt ReplicaSet/ztd-tcr-7f9c Deployment/ztd-tcr
owns "$good" ztd ReplicaSet/ztd-guard-1a Deployment/ztd-guard
owns "$good" ztd ReplicaSet/ztd-app-1 Deployment/ztd-app
owns "$good" ztd ReplicaSet/ztd-tenant-2b Deployment/ztd-tenant
owns "$good" ztd Job/ztd-puller-29001234 CronJob/ztd-puller
AS=hooks declares "$good" ztd ztd-tcr Job ztd-tcr-migrate migrate "$repo/tcr@$T"
mkdir -p "$good/values"; echo "password: s3cret-value-123" >"$good/values/ztd.ztd-tcr.yaml"
declares "$good" ztd ztd-tcr Deployment ztd-tcr tcr "$repo/tcr@$T"
declares "$good" ztd ztd-puller CronJob ztd-puller app "$repo/connector@$D1"
declares "$good" ztd ztd-guard Deployment ztd-guard envoy "$repo/envoy-runtime@$E"
# The guard chart names the Envoy mirror for envoy; the values put envoy-runtime, which image-aliases
# accepts in its place.
AS=renders declares "$good" ztd ztd-guard Deployment ztd-guard envoy "$repo/envoy@$E"
declares "$good" ztd ztd-app Deployment ztd-app app "$repo/participant@$D2"
AS=renders declares "$good" ztd ztd-app Deployment ztd-app app "$repo/participant@$D2"
declares "$good" ztd ztd-tenant Deployment ztd-tenant data "docker.io/envoyproxy/envoy:v1@$Q"
declares "$good" ztd ztd-tsa-policy StatefulSet ztd-tsa-policy tsa "$repo/tsa-policy@$TSAP" sidecar:nats "$repo/nats@$NATS"
body "$good" p-conn 8080 200 /readyz http '{"ready":true,"checks":{"database":"ok","openbao":true}}'
body "$good" p-part 8085 200 /health http 'OK'
body "$good" p-ts 8443 200 /healthz https '{"ready":true,"down":[]}'
body "$good" p-side 9090 200 /readyz http '{"ready":true}'
body "$good" p-dslash 8080 200 //127.0.0.1:1/readyz http '{"ready":true}'
body "$good" p-dots 8080 200 /x/../readyz http '{"ready":true}'
body "$good" p-tcr 8080 200 /readyz http '{"ready":true}'
{
  deployment connector 1 1 "$repo/connector@$K1"
  deployment postgres 1 1 "docker.io/library/postgres:16@$Q"
  NS=theirs deployment nginx 2 0 docker.io/library/nginx:1
  daemonset feed 3 3 "$repo/connector@$D1"
} | jq -s '{items: .}' >"$good/workloads.json"
jq -n '[{namespace: "ztd", name: "ztd-connector", chart: "connector-0.1.0-rc.5", status: "deployed", revision: 3},
        {namespace: "ztd", name: "ztd-participant", chart: "participant-0.1.0-rc.2", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-shadow", chart: "shadow-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-token-store", chart: "token-store-0.1.0", status: "deployed", revision: "1"},
        {namespace: "ztd-mgmt", name: "ztd-mesh", chart: "istio-base-1.31.4", status: "deployed", revision: 2},
        {namespace: "ztd", name: "ztd-gone", chart: "connector-0.1.0-rc.4", status: "uninstalled", revision: 4},
        {namespace: "ztd", name: "ztd-tcr", chart: "tcr-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-tsa-policy", chart: "tsa-policy-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-guard", chart: "guard-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-app", chart: "application-service-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-tenant", chart: "tenant-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-puller", chart: "policy-puller-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd-mgmt", name: "ztd-umbrella", chart: "ztd-0.5.0", status: "deployed", revision: 7},
        {namespace: "theirs", name: "secret-project", chart: "nginx-1.2.3", status: "failed", revision: 1}]' >"$good/helm.json"

run() { # zone out args...: runs the check from $work, relative paths; sets rc and log
  local zone_dir=$1 out_dir=$2; shift 2
  log=$work/run-$((cases + 1)).log
  (cd "$work" && PATH="$work/bin:$PATH" FAKE="$zone_dir" FAKE_SERVE="$work/serve.py" FAKE_MARK="$work/mark.py" FAKE_CERT="$work/tls.crt" FAKE_KEY="$work/tls.key" \
    KUBE_CONTEXT=stand-in EXPECTED_CLUSTER_UID=${UID_WANTED:-uid-1} PUBLIC_KEY=${KEY-cosign.pub} READYZ_TIMEOUT=5 REAL_HELM="$real_helm" \
    bash "$check" --out "$out_dir" "$@") >"$log" 2>&1
  rc=$?
}
# shellcheck disable=SC2054 # the commas are one argument's
known=(--known known/ --known-release rc2 --known-tag v9.9.9-rc.2 --known-namespace ztd --known-releases ztd-connector,ztd-participant,ztd-resource)

# ---- a zone that passes -------------------------------------------------------------------------
run "$good" out-good --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
o=$work/out-good
expect "a zone that passes: exit 0" [ "$rc" = 0 ]
expect "a zone that passes: the verdict says PASS with two known differences" has "$o/verdict.txt" "PASS: "
expect "  two KNOWN" has "$o/verdict.txt" "2 known difference(s)"
expect "the project's namespaces: labelled and named" has "$o/cases.md" "PASS  1c 3 project namespace(s): ztd, ztd-mgmt, ztd-train (2 labelled ztd.facis.io/plane)"
expect "an rc.2 image pinned for its own release, in the known namespace, is KNOWN" has "$o/cases.md" "KNOWN 2a ztd/p-conn/app: connector@aaaaaaaaaaaa is a known difference, pinned for release ztd-connector in ztd, which owns its workload"
expect "a pin in a subdirectory counts, for a pod labelled as another release's, of a workload two releases declare and its annotations give to one" \
  has "$o/cases.md" "KNOWN 2a ztd/p-part/app: participant@bbbbbbbbbbbb is a known difference, pinned for release ztd-participant in ztd, which owns its workload"
expect "  images.tsv gives the release that owns the workload, not the pod's label" \
  awk -F'\t' '$2 == "p-part" && $3 == "app" { found = 1; ok = ($8 == "ztd/ztd-participant") } END { exit !(found && ok) }' "$o/images.tsv"
expect "the image name is taken after a registry with a port" has "$o/cases.md" "PASS  2a ztd/p-ts/app: token-store@333333333333 is the v9.9.9-rc.5 image"
expect "a finished pod is listed, not judged" has "$o/cases.md" "INFO  2a ztd/p-job/app (connector): pod Succeeded, not judged"
expect "  a failed one too" has "$o/cases.md" "INFO  2a ztd/p-failed/app (connector): pod Failed, not judged"
expect "a third-party image that runs its digest, pinned in the tree, passes" has "$o/cases.md" "PASS  2a ztd/p-pg/app: postgres@ffffffffffff runs the digest it is referenced by, pinned in deployment/helm/values/fixture-pins.txt"
expect "  the sidecar's image too" has "$o/cases.md" "PASS  2a ztd/p-conn/istio-proxy: proxyv2@${P:7:12} runs the digest it is referenced by, pinned in deployment/"
expect "an init container runs a demonstrator image: judged" has "$o/cases.md" "PASS  2a ztd/p-tsa/migrate: token-store@333333333333 is the v9.9.9-rc.5 image"
expect "  and has no readiness" lacks "$o/cases.md" "3a ztd/p-tsa/migrate"
expect "a native sidecar on a demonstrator image is judged in 2a" has "$o/cases.md" "PASS  2a ztd/p-tsa/git: tsa-git@444444444444 is the v9.9.9-rc.5 image"
expect "  and its readiness is the kubelet's, from the init container statuses" has "$o/cases.md" "PASS  3a ztd/p-tsa/git: native sidecar, no HTTP readiness probe; ready by the kubelet"
expect "the Istio sidecar's readiness is the kubelet's" has "$o/cases.md" "PASS  3a ztd/p-conn/istio-proxy: native sidecar, not a demonstrator image; ready by the kubelet"
expect "a third-party container's readiness is the kubelet's" has "$o/cases.md" "PASS  3a ztd/p-pg/app: not a demonstrator image; ready by the kubelet"
expect "a namespace named by --namespaces is judged" has "$o/cases.md" "PASS  2a ztd-train/p-train/app: tcr@555555555555 is the v9.9.9-rc.5 image"
expect "a TCP probe behind the sidecar is the kubelet's verdict, not a failure" has "$o/cases.md" "PASS  3a ztd/p-gw/app: its readiness probe behind the sidecar is not HTTP; ready by the kubelet"
expect "no HTTP probe: the kubelet's verdict" has "$o/cases.md" "PASS  3a ztd/p-plain/app: no HTTP readiness probe; ready by the kubelet"
expect "a DaemonSet with every pod ready passes" has "$o/cases.md" "PASS  3b DaemonSet ztd/feed: 3/3 ready"
expect "the registry host stays out of the records" lacks "$o/images.tsv" "localhost:5000"
expect "  docker.io's too" lacks "$o/images.tsv" "docker.io/"
expect "native sidecar: the application's probe is read behind it" has "$o/cases.md" "PASS  3a ztd/p-conn/app: /readyz 200 (check 1 ok, check 2 true)"
expect "native sidecar, named port, /health, plain body" has "$o/cases.md" "PASS  3a ztd/p-part/app: /health 200"
expect "  the stand-in was asked /health" has "$good/bodies/ztd.p-part.8085.seen" "/health"
expect "an HTTPS probe is read over HTTPS on its path" has "$o/cases.md" "PASS  3a ztd/p-ts/app: /healthz 200"
expect "  the read is recorded with curl's exit" has "$o/readyz/ztd.p-ts.app.http" "HTTP 200, curl exit 0"
expect "pods outside the project are counted: a finished one, or another project's image of the same name, fails nothing" \
  bash -c '[ "$2" = 0 ] && grep -qF "INFO  2b 3 pod(s) outside the project'"'"'s namespaces, not judged" "$1"' _ "$o/cases.md" "$rc"
expect "  not judged" lacks "$o/cases.md" "p-other"
expect "a container on the image its release declares for it passes, with no instance label" has "$o/cases.md" "PASS  2a ztd/p-tcr/tcr: tcr@555555555555 is the v9.9.9-rc.5 image"
expect "  and its readiness is read" has "$o/cases.md" "PASS  3a ztd/p-tcr/tcr: /readyz 200"
expect "  the sidecar the Istio injector adds to it, on the proxy istiod's values pin, passes" has "$o/cases.md" "PASS  2a ztd/p-tcr/istio-proxy: proxyv2@${P:7:12} runs the digest it is referenced by"
expect "a digest pinned as a tag@digest passes, whatever name it is pinned with" has "$o/cases.md" "PASS  2a ztd/p-spire/app: spire-server@777777777777 runs the digest it is referenced by, pinned in deployment/helm/values/fixture-values.yaml"
expect "the image image-aliases accepts where the chart names another passes" has "$o/cases.md" "PASS  2a ztd/p-guard/envoy: envoy-runtime@000000000000 is the v9.9.9-rc.5 image"
expect "  with no INFO" lacks "$o/cases.md" "INFO  2a ztd/p-guard/envoy"
expect "where the chart names no image, the values' name is not confirmed: INFO" has "$o/cases.md" "INFO  2a ztd/p-app/app: deployment/helm/application-service names no image for this container, the release's values put participant there: the name is not confirmed by the chart"
expect "  and the image is judged against the release" has "$o/cases.md" "PASS  2a ztd/p-app/app: participant@222222222222 is the v9.9.9-rc.5 image"
expect "  a third-party image where the chart names that third-party image is checked, no INFO" lacks "$o/cases.md" "INFO  2a ztd/p-tenant/data"
expect "image-defaults: a repository with no digest or tag beside it (a policy bundle's) is not an image" \
  bash -c 'python3 "$1" image-defaults "$2" chart-default-0123456789abcdef.ztd.invalid/ | jq -e "has(\"bundle\") | not" >/dev/null' _ "$here/yaml-images.py" "$here/../../deployment/helm/tsa-policy/values.yaml"
expect "a running Helm hook's pod is bound to the hook" has "$o/cases.md" "PASS  2a ztd/p-hook/migrate: tcr@555555555555 is the v9.9.9-rc.5 image"
expect "helm get manifest, hooks and values are asked at the revision helm list shows" \
  bash -c 'grep -qxF "get manifest ztd-connector -n ztd --revision 3" "$1" && grep -qxF "get hooks ztd-connector -n ztd --revision 3" "$1" && grep -qxF "get values ztd-connector -n ztd --revision 3 -o yaml" "$1"' _ "$good/get.args"
expect "a chart of this tree is rendered from the committed copy, the release's values first and the chart's image names after" \
  bash -c 'grep -qE "^template ztd-tcr [^ ]+/tree/deployment/helm/tcr --namespace ztd -f [^ ]+/values.yaml -f [^ ]+/defaults.json$" "$1"' _ "$good/template.args"
expect "  a chart with dependencies is not rendered, and releases.tsv says so" \
  awk -F'\t' '$2 == "ztd-umbrella" && $7 == "not rendered: the chart has dependencies" { f = 1 } END { exit !f }' "$o/releases.tsv"
expect "  nor is another product's chart" awk -F'\t' '$2 == "ztd-mesh" && $7 == "no chart of this tree" { f = 1 } END { exit !f }' "$o/releases.tsv"
expect "  the releases' values stay out of the records" bash -c '! grep -rqF "s3cret-value-123" "$1"' _ "$o"
expect "a CronJob's pod is bound through its Job, as the API says" has "$o/cases.md" "PASS  2a ztd/p-cron/app: connector@111111111111 is the v9.9.9-rc.5 image"
expect "a release declares the workloads of its own namespace: one of that name elsewhere is not bound" has "$o/cases.md" "PASS  2a ztd-mgmt/p-tcr2/tcr: postgres@ffffffffffff runs the digest it is referenced by"
expect "a third-party image the release declares is judged as third-party" has "$o/cases.md" "PASS  2a ztd/p-tenant/data: envoy@ffffffffffff runs the digest it is referenced by"
expect "  its readiness is the kubelet's" has "$o/cases.md" "PASS  3a ztd/p-tenant/data: not a demonstrator image; ready by the kubelet"
expect "a mirror at the digest its chart pins passes" has "$o/cases.md" "PASS  2a ztd/p-tsap/tsa: tsa-policy@${TSAP:7:12} is a mirror, at the digest deployment/helm/tsa-policy pins"
expect "  in a native sidecar too" has "$o/cases.md" "PASS  2a ztd/p-tsap/nats: nats@${NATS:7:12} is a mirror, at the digest deployment/helm/tsa-policy pins"
expect "the charts' pins are recorded, without registry hosts" \
  quiet jq -e -s 'any(.[]; .chart == "tsa-policy" and .name == "nats") and all(.[]; has("repository") | not)' "$o/chart-pins.jsonl"
expect "the releases of the reference charts are judged" has "$o/cases.md" "PASS  2c release ztd/ztd-token-store (token-store-0.1.0) deployed, revision 1; chart 0.1.0-rc.5 in the release"
expect "another release of the project's namespaces is judged too" has "$o/cases.md" "PASS  2c release ztd-mgmt/ztd-mesh (istio-base-1.31.4) deployed, revision 2; not a chart of the release"
expect "other projects' releases are counted, failed or not" has "$o/cases.md" "INFO  2c 1 release(s) outside the project's namespaces, not judged"
expect "  nor named in any record, nor their namespace" bash -c '! grep -rqE "secret-project|p-other|p-lookalike|p-oldjob|theirs" "$1"' _ "$o"
expect "helm is asked for every status (Helm 4: no status filter), past the default page" \
  bash -c 'grep -qF -- "list -A --max 100000" "$1" && ! grep -qE -- "--(deployed|failed|pending|superseded|uninstalling|uninstalled)" "$1"' _ "$good/helm.args"
expect "an uninstalled release kept in history is not judged" lacks "$o/cases.md" "ztd-gone"
expect "a path starting with // is read on the port-forward, as the path it is" \
  bash -c 'grep -qF "PASS  3a ztd/p-dslash/app: //127.0.0.1:1/readyz 200" "$1" && grep -qxF "//127.0.0.1:1/readyz" "$2"' _ "$o/cases.md" "$good/bodies/ztd.p-dslash.8080.seen"
expect "  a path with a dot segment is sent unfolded, as the kubelet sends it" has "$o/cases.md" "PASS  3a ztd/p-dots/app: /x/../readyz 200"
expect "an ephemeral container is judged in 2a" has "$o/cases.md" "PASS  2a ztd/p-plain/debugger: busybox@ffffffffffff runs the digest it is referenced by"
expect "  and has no readiness" lacks "$o/cases.md" "3a ztd/p-plain/debugger"
expect "a native sidecar on a demonstrator image with an HTTP probe is read over HTTP" has "$o/cases.md" "PASS  3a ztd/p-side/feed: /readyz 200"
expect "every workload of the project's namespaces is judged" has "$o/cases.md" "PASS  3b Deployment ztd/connector: 1/1 ready"
expect "  a third-party one too" has "$o/cases.md" "PASS  3b Deployment ztd/postgres: 1/1 ready"
expect "  another project's not" lacks "$o/cases.md" "nginx"
expect "the namespace, pod and Helm lists stay out of the records" \
  bash -c '[ ! -e "$1/pods.json" ] && [ ! -e "$1/helm.json" ] && [ ! -e "$1/namespaces.json" ] && ! grep -rq ISTIO_KUBE_APP_PROBERS "$1"' _ "$o"
expect "the records carry the marker" [ -f "$o/.zone-dependencies" ]
expect "environment.json names both releases, the namespaces and the known scope, not local paths" \
  quiet jq -e '.release == "v9.9.9-rc.5" and .knownDifferences.release == "v9.9.9-rc.2" and .knownDifferences.values == "known"
    and .knownDifferences.namespace == "ztd" and .knownDifferences.releases == ["ztd-connector", "ztd-participant", "ztd-resource"]
    and .namespaces == ["ztd", "ztd-mgmt", "ztd-train"] and (.clean | type) == "boolean" and .tools.helm != null' "$o/environment.json"
expect "  no absolute path in the records" bash -c '! grep -rqF "$2" "$1"' _ "$o" "$work"
expect "known.jsonl holds the pins of --known-releases only" \
  bash -c '[ "$(jq -s "map(.release) | unique" "$1/known.jsonl" -c)" = "[\"ztd-connector\",\"ztd-participant\",\"ztd-resource\"]" ]' _ "$o"

FAKE_HELM_VERSION=v3.19.0+g1234567 run "$good" out-helm3 --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
expect "Helm 3 is asked for --all" bash -c '[ "$2" = 0 ] && grep -qF -- "list -A --all --max 100000" "$1"' _ "$good/helm.args" "$rc"

# A second run into the same records replaces them.
echo stale >"$o/stale"
run "$good" out-good --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
expect "a second run replaces the records of the first" bash -c '[ "$2" = 0 ] && [ ! -e "$1/stale" ] && [ -f "$1/verdict.txt" ]' _ "$o" "$rc"

# The readiness reads go to the port-forward only: no proxy from the environment, no curl
# configuration file (one that turns every read into a HEAD, which the stand-in answers 501).
mkdir -p "$work/curlhome"; echo head >"$work/curlhome/.curlrc"
http_proxy=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9 CURL_HOME="$work/curlhome" \
  run "$good" out-proxy --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
expect "a proxy in the environment and a .curlrc change nothing" bash -c '[ "$2" = 0 ] && grep -qF "PASS  3a ztd/p-conn/app: /readyz 200" "$1/cases.md"' _ "$work/out-proxy" "$rc"

# The manifest is replaced after it was verified: the run goes on with what it verified.
cp -R "$work/rc5" "$work/rc5-swap"
jq '.images[0].digest = "'"$X"'"' "$work/rc5/release-manifest.json" >"$work/swapped.json"
FAKE_SWAP_FROM="$work/swapped.json" FAKE_SWAP_TO="$work/rc5-swap/release-manifest.json" \
  run "$good" out-swap --manifest rc5-swap --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
expect "a manifest replaced during the run: the verified copy is judged" bash -c '[ "$2" = 0 ] && grep -qF "PASS  2a ztd/p-plain/app: connector@111111111111" "$1/cases.md"' _ "$work/out-swap" "$rc"
expect "  the replacement did happen" has "$work/rc5-swap/release-manifest.json" "$X"
expect "  and the hash recorded is the verified one's" \
  bash -c '[ "$(jq -r .manifestSha256 "$1/environment.json")" = "$( (sha256sum "$2" 2>/dev/null || shasum -a 256 "$2") | cut -d" " -f1)" ]' _ "$work/out-swap" "$work/rc5/release-manifest.json"

# Without --namespaces, the namespace with no label is outside: its demonstrator image fails the run.
run "$good" out-nons --manifest rc5 --tag v9.9.9-rc.5 "${known[@]}"
expect "a namespace of the project left out of --namespaces fails the run" \
  bash -c '[ "$2" = 1 ] && grep -qF "FAIL  2b 1 pod(s) outside the project'"'"'s namespaces run an image of the demonstrator" "$1/cases.md"' _ "$work/out-nons" "$rc"
expect "  its pods are counted, not judged" bash -c 'grep -qF "INFO  2b 4 pod(s) outside" "$1" && ! grep -qF "p-train" "$1"' _ "$work/out-nons/cases.md"
expect "  the namespace is named on the terminal only" bash -c 'grep -qF "repository runs: ztd-train" "$1" && ! grep -rqF "ztd-train" "$2"' _ "$log" "$work/out-nons"
# Another project's pod on a demonstrator image, and its release of a chart of the release: both
# fail the run (a namespace of the project left out, most likely), named on the terminal only.
cp -R "$good" "$work/outside"
{ jq -c '.items[]' "$good/pods.json"; NS=theirs pod p-coincident their-connector Running "$repo/connector@$X" "$repo/connector@$X" null; } | pods "$work/outside"
jq '. + [{namespace: "theirs", name: "their-connector", chart: "connector-1.0.0-rc.1", status: "failed", revision: 1}]' "$good/helm.json" >"$work/outside/helm.json"
run "$work/outside" out-outside --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
o=$work/out-outside
expect "a demonstrator image outside the project's namespaces fails" \
  bash -c '[ "$2" = 1 ] && grep -qF "FAIL  2b 1 pod(s) outside the project'"'"'s namespaces run an image of the demonstrator" "$1/cases.md"' _ "$o" "$rc"
expect "  a release of a chart of the release outside them too, counted apart from the others" \
  bash -c 'grep -qF "FAIL  2c 1 release(s) of a chart of v9.9.9-rc.5 outside the project'"'"'s namespaces" "$1" && grep -qF "INFO  2c 2 release(s) outside" "$1"' _ "$o/cases.md"
expect "  their namespace is named on the terminal only" \
  bash -c 'grep -qF "repository runs: theirs" "$1" && grep -qF "chart of v9.9.9-rc.5: theirs" "$1"' _ "$log"
expect "  and in no record, nor their names" bash -c '! grep -rqE "secret-project|their-connector|p-coincident|p-other|p-lookalike|theirs" "$1"' _ "$o"

# ---- a zone that fails --------------------------------------------------------------------------
badz=$work/bad
zone "$badz"
{
  # Labelled as the connector's pods, in workloads the connector release does not own: another
  # release's, one in another namespace, and none.
  OWNER=ReplicaSet/ztd-other-1 pod q-conn ztd-connector Running "$repo/connector@$K1" "$repo/connector@$K1" null
  NS=ztd-mgmt OWNER=ReplicaSet/ztd-connector-1 pod q-ns ztd-connector Running "$repo/connector@$K1" "$repo/connector@$K1" null
  pod q-label ztd-connector Running "$repo/connector@$K1" "$repo/connector@$K1" null
  # A workload only the connector release declares, its Helm annotations naming another release.
  OWNER=ReplicaSet/ztd-conn2-1 pod q-taken ztd-connector Running "$repo/connector@$K1" "$repo/connector@$K1" null
  # One whose only Helm annotation, its release's namespace, names another namespace.
  OWNER=ReplicaSet/ztd-conn3-1 pod q-nsonly ztd-connector Running "$repo/connector@$K1" "$repo/connector@$K1" null
  # One whose only Helm annotation names its release's own namespace: half an owner, none.
  OWNER=ReplicaSet/ztd-conn4-1 pod q-nsself ztd-connector Running "$repo/connector@$K1" "$repo/connector@$K1" null
  NS=ztd-mgmt pod q-vp verification-postgres Running "$repo/token-store@$K3" "$repo/token-store@$K3" null
  pod q-vp2 verification-postgres Running "$repo/token-store@$K3" "$repo/token-store@$K3" null
  pod q-ts ztd-token-store Running "$repo/token-store@$K3" "$repo/token-store@$K3" null
  pod q-pend ztd-participant Pending "$repo/participant@$D2" "" '{"path":"/readyz","port":8080}'
  pod q-down ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-arr ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-404 ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/health","port":8080}'
  pod q-nosc ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" "$rewritten"
  pod q-gone ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-drain ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-said ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-chkf ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-downt ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-dns ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-cut ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-slow ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  OWNER=ReplicaSet/ztd-resource-1 pod q-res ztd-resource Running "$repo/protected-resource@$KX" "$repo/protected-resource@$KX" null
  pod q-init ztd-token-store Running "$repo/token-store@$D3" "$repo/token-store@$D3" null "[{\"name\":\"migrate\",\"image\":\"$repo/token-store@$X\"}]"
  pod q-unready ztd-token-store Running "$repo/token-store@$D3" "$repo/token-store@$D3" null '[]' '[]' false
  pod q-git ztd-tsa Running "$repo/connector@$D1" "$repo/connector@$D1" null \
    "[{\"name\":\"git\",\"image\":\"$repo/tsa-git@$G\",\"restartPolicy\":\"Always\",\"x-ready\":false}]"
  pod q-tag ztd-cache Running "docker.io/library/redis:7" "docker.io/library/redis@$Q" null
  pod q-other ztd-cache Running "docker.io/library/redis:7@$Q" "docker.io/library/redis@$X" null
  pod q-mirror ztd-connector Running "mirror.example/connector@$X" "mirror.example/connector@$X" null
  pod q-cpin ztd-connector Running "$repo/token-store@$K3" "$repo/token-store@$K3" null
  pod q-escape ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"@127.0.0.1:1/readyz","port":8080}'
  pod q-trail ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-trail2 ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-trail3 ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-trail4 ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-eph ztd-connector Running "$repo/connector@$D1" "$repo/connector@$D1" null \
    | jq '.spec.ephemeralContainers = [{name: "debugger", image: "docker.io/library/busybox:1"}] | .status.ephemeralContainerStatuses = [{name: "debugger", imageID: "docker.io/library/busybox@'"$Q"'"}]'
  pod q-pgdown ztd-postgres Running "docker.io/library/postgres:16@$Q" "docker.io/library/postgres@$Q" null '[]' '[]' false
  OWNER=ReplicaSet/ztd-tcr-7f9c HASH=7f9c pod q-swap "" Running "docker.io/library/postgres:16@$Q" "docker.io/library/postgres@$Q" '{"path":"/readyz","port":8080}' | named tcr
  OWNER=ReplicaSet/ztd-tcr-7f9c HASH=7f9c pod q-demo "" Running "$repo/connector@$D1" "$repo/connector@$D1" null | named tcr
  OWNER=ReplicaSet/ztd-tcr-abcd HASH=7f9c pod q-hash "" Running "docker.io/library/postgres:16@$Q" "docker.io/library/postgres@$Q" null | named tcr
  OWNER=StatefulSet/ztd-store pod q-sts "" Running "$repo/participant@$D2" "$repo/participant@$D2" null
  OWNER=ReplicaSet/ztd-tcr-7f9c HASH=7f9c pod q-extra "" Running "$repo/tcr@$T" "$repo/tcr@$T" null \
    "[{\"name\":\"extra\",\"image\":\"docker.io/library/busybox:1@$Q\",\"restartPolicy\":\"Always\"},
      {\"name\":\"istio-init\",\"image\":\"$proxy\"},{\"name\":\"istio-validation\",\"image\":\"$proxy\"}]" | named tcr
  OWNER=Job/ztd-puller-29001234 pod q-cron "" Running "docker.io/library/busybox:1@$Q" "docker.io/library/busybox@$Q" null
  pod q-nats "" Running "$repo/nats@$X" "$repo/nats@$X" null | named nats
  OWNER=StatefulSet/ztd-tsa-policy pod q-natsx "" Running "$repo/nats@$NATS" "$repo/nats@$NATS" null | named tsa
  # A mirror at its pinned digest in an ephemeral container of the chart's own workload: declared nowhere.
  OWNER=StatefulSet/ztd-tsa-policy pod q-natse "" Running "$repo/tsa-policy@$TSAP" "$repo/tsa-policy@$TSAP" null "[{\"name\":\"nats\",\"image\":\"$repo/nats@$NATS\",\"restartPolicy\":\"Always\"}]" \
    | named tsa | jq --arg image "$repo/nats@$NATS" '.spec.ephemeralContainers = [{name: "debugger", image: $image}] | .status.ephemeralContainerStatuses = [{name: "debugger", imageID: $image}]'
  pod q-nl ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz\n","port":8080}'
  # The sidecar's rewritten probe path, ending in a newline: judged before the application's probe is looked up.
  pod q-nlside ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/app-health/app/readyz\n","port":15020}' \
    "$(jq -c '.[0].env[0].value |= (fromjson | . + {"/app-health/app/readyz\n": .["/app-health/app/readyz"]} | tojson)' <<<"$(sidecar /readyz 8080)")"
  # Behind the sidecar, an application probe path that is not a path.
  pod q-inner ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" "$rewritten" "$(sidecar @127.0.0.1:1/readyz 8080)"
  # A third-party image at a digest the tree does not pin.
  pod q-unpinned ztd-cache Running "docker.io/library/memcached:1@$X" "docker.io/library/memcached@$X" null
  # A digest the tree holds only in a comment.
  pod q-comment ztd-cache Running "docker.io/library/busybox:2@$V" "docker.io/library/busybox@$V" null
  # A ReplicaSet whose pod has no pod-template-hash label: the API says which Deployment controls it.
  OWNER=ReplicaSet/ztd-tcr-zz pod q-nohash "" Running "docker.io/library/postgres:16@$Q" "docker.io/library/postgres@$Q" null | named tcr
  # An Istio container on another proxy than the one the injector is expected to put there.
  OWNER=ReplicaSet/ztd-tcr-7f9c HASH=7f9c pod q-istio "" Running "$repo/tcr@$T" "$repo/tcr@$T" null \
    "[{\"name\":\"istio-proxy\",\"image\":\"docker.io/library/busybox:1@$Q\",\"restartPolicy\":\"Always\"}]" | named tcr
  # A running pod that lacks a container its release declares.
  OWNER=ReplicaSet/ztd-two-5d pod q-two "" Running "$repo/tcr@$T" "$repo/tcr@$T" null
  # Values that put another image of the release where the chart names tcr.
  OWNER=ReplicaSet/ztd-tcrv-1 pod q-values "" Running "$repo/connector@$D1" "$repo/connector@$D1" null | named tcr
  # A declared container the chart's render does not have.
  OWNER=ReplicaSet/ztd-tcrx-1 pod q-norender "" Running "$repo/tcr@$T" "$repo/tcr@$T" null | named tcr
  # A mirror at its pinned digest, unbound, and in a release of another chart.
  pod q-natsu "" Running "$repo/nats@$NATS" "$repo/nats@$NATS" null | named nats
  OWNER=ReplicaSet/ztd-tcrn-1 pod q-natsc "" Running "$repo/nats@$NATS" "$repo/nats@$NATS" null | named nats
  # A release image the values put where the chart names the Envoy mirror: not the one image-aliases
  # accepts there.
  OWNER=ReplicaSet/ztd-guard-1 pod q-guard "" Running "$repo/participant@$D2" "$repo/participant@$D2" null | named envoy
  # Third-party digests the tree holds outside the pins of a deployment, and one Argo CD's values pin.
  pod q-src-docker ztd-cache Running "docker.io/library/golang:1.27@$W01" "docker.io/library/golang@$W01" null
  pod q-src-ci ztd-cache Running "docker.io/library/mongo:7@$W02" "docker.io/library/mongo@$W02" null
  pod q-src-adm ztd-cache Running "docker.io/library/haproxy:3@$W03" "docker.io/library/haproxy@$W03" null
  pod q-src-ex ztd-cache Running "docker.io/library/mysql:8@$W04" "docker.io/library/mysql@$W04" null
  pod q-src-train ztd-cache Running "docker.io/library/traefik:3@$W05" "docker.io/library/traefik@$W05" null
  pod q-src-argo ztd-cache Running "docker.io/library/caddy:2@$W06" "docker.io/library/caddy@$W06" null
  # Where the chart names no image (application-service): an image that fails is not also an INFO.
  OWNER=ReplicaSet/ztd-app-1 pod q-app "" Running "$repo/participant@$D1" "$repo/participant@$D1" null | named app
  # A running Helm hook's pod on another image than the hook declares.
  OWNER=Job/ztd-tcr-migrate pod q-hook "" Running "$repo/connector@$D1" "$repo/connector@$D1" null | named migrate
} | pods "$badz"
owns "$badz" ztd ReplicaSet/ztd-other-1 Deployment/ztd-other
owns "$badz" ztd ReplicaSet/ztd-resource-1 Deployment/ztd-resource
owns "$badz" ztd ReplicaSet/ztd-conn2-1 Deployment/ztd-conn2
owns "$badz" ztd ReplicaSet/ztd-conn3-1 Deployment/ztd-conn3
owns "$badz" ztd ReplicaSet/ztd-conn4-1 Deployment/ztd-conn4
jq '.items += [{kind: "Deployment", apiVersion: "apps/v1", metadata: {namespace: "ztd", name: "ztd-conn3", uid: "uid:ztd/Deployment/ztd-conn3",
  annotations: {"meta.helm.sh/release-namespace": "ztd-mgmt"}}},
  {kind: "Deployment", apiVersion: "apps/v1", metadata: {namespace: "ztd", name: "ztd-conn4", uid: "uid:ztd/Deployment/ztd-conn4",
  annotations: {"meta.helm.sh/release-namespace": "ztd"}}}]' "$badz/owners.json" >"$badz/owners.json.new"
mv "$badz/owners.json.new" "$badz/owners.json"
jq '.items += [{kind: "Deployment", apiVersion: "apps/v1", metadata: {namespace: "ztd", name: "ztd-conn2", uid: "uid:ztd/Deployment/ztd-conn2",
  annotations: {"meta.helm.sh/release-name": "ztd-taker", "meta.helm.sh/release-namespace": "ztd"}}}]' "$badz/owners.json" >"$badz/owners.json.new"
mv "$badz/owners.json.new" "$badz/owners.json"
owns "$badz" ztd-mgmt ReplicaSet/ztd-connector-1 Deployment/ztd-connector
owns "$badz" ztd ReplicaSet/ztd-tcr-7f9c Deployment/ztd-tcr
owns "$badz" ztd ReplicaSet/ztd-tcr-zz Deployment/ztd-tcr
owns "$badz" ztd Job/ztd-puller-29001234 CronJob/ztd-puller
owns "$badz" ztd ReplicaSet/ztd-two-5d Deployment/ztd-two
owns "$badz" ztd ReplicaSet/ztd-tcrv-1 Deployment/ztd-tcrv
owns "$badz" ztd ReplicaSet/ztd-tcrx-1 Deployment/ztd-tcrx
owns "$badz" ztd ReplicaSet/ztd-tcrn-1 Deployment/ztd-tcrn
owns "$badz" ztd ReplicaSet/ztd-broken-1 Deployment/ztd-broken
owns "$badz" ztd ReplicaSet/ztd-guard-1 Deployment/ztd-guard
owns "$badz" ztd ReplicaSet/ztd-app-1 Deployment/ztd-app
body "$badz" q-drain 8080 200 /readyz http '{"ready":true,"draining":true}'
# A body that says more than the case needs: a connection string in a check, a text after "ready".
body "$badz" q-chkf 8080 200 /readyz http '{"ready":true,"checks":false}'
body "$badz" q-downt 8080 200 /readyz http '{"ready":true,"down":true}'
# Names that are a host's (internal DNS names, short ones too) beside names that are not.
body "$badz" q-dns 8080 200 /readyz http '{"ready":false,"checks":{"pg.ztd-mgmt.svc":"down","cache.ztd":"ok","cache":"ok"},"down":["db.ztd","openbao"]}'
body "$badz" q-said 8080 200 /readyz http '{"ready":"yes\nSAID-SECRET-1","checks":{"db":"postgres://u:SAID-SECRET-2@db/x","cache":"ok"},"down":["SAID SECRET 3 is a long text past forty chars"],"note":"SAID-SECRET-4"}'
body "$badz" q-down 8080 503 /readyz http '{"ready":false,"down":["postgres"],"checks":{"postgres":"unreachable"}}'
body "$badz" q-arr 8080 200 /readyz http '{"checks":["postgres"]}'
body "$badz" q-404 8080 200 /readyz http '{"ready":true}'
body "$badz" q-cut 8080 200 /readyz http '{"ready":true}' '{"truncate":true}'
body "$badz" q-slow 8080 200 /readyz http '{"ready":true}' '{"sleep":7}'
body "$badz" q-escape 8080 200 /readyz http '{"ready":true}'
body "$badz" q-swap 8080 200 /readyz http '{"ready":false}'
body "$badz" q-nl 8080 200 /readyz http '{"ready":true}'
body "$badz" q-inner 8080 200 @127.0.0.1:1/readyz http '{"ready":true}'
body "$badz" q-trail 8080 200 /readyz http '{"ready":false} 5'
body "$badz" q-trail2 8080 200 /readyz http '{"ready":false}x'
body "$badz" q-trail3 8080 200 /readyz http ' {"ready":false'
body "$badz" q-trail4 8080 200 /readyz http "$(printf '\xef\xbb\xbf')"'[{ready:false}]'
{
  deployment connector 2 1 "$repo/connector@$D1"
  deployment postgres 1 0 "docker.io/library/postgres:16@$Q"
  daemonset feed 3 2 "$repo/connector@$D1"
} | jq -s '{items: .}' >"$badz/workloads.json"
jq -n '[{namespace: "ztd", name: "ztd-connector", chart: "connector-0.1.0-rc.5", status: "failed", revision: 2},
        {namespace: "ztd", name: "ztd-other", chart: "other-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-resource", chart: "protected-resource-0.1.0-rc.2", status: "deployed", revision: 1},
        {namespace: "ztd-mgmt", name: "ztd-mesh", chart: "istio-base-1.31.4", status: "pending-upgrade", revision: 3},
        {namespace: "ztd-mgmt", name: "ztd-lost", chart: "token-store-0.1.0-rc.5", status: "unknown", revision: 1},
        {namespace: "ztd", name: "ztd-tcr", chart: "tcr-0.1.0-rc.5", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-tsa-policy", chart: "tsa-policy-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-store", chart: "token-store-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-puller", chart: "policy-puller-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-two", chart: "two-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-tcrv", chart: "tcr-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-tcrx", chart: "tcr-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-tcrn", chart: "tcr-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-broken", chart: "tcr-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-guard", chart: "guard-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-app", chart: "application-service-0.1.0", status: "deployed", revision: 1}]' >"$badz/helm.json"
declares "$badz" ztd ztd-other Deployment ztd-other app "$repo/connector@$K1"
declares "$badz" ztd ztd-resource Deployment ztd-resource app "$repo/protected-resource@$KX"
OBJNS=ztd-mgmt declares "$badz" ztd ztd-connector Deployment ztd-connector app "$repo/connector@$K1"
declares "$badz" ztd ztd-connector Deployment ztd-conn2 app "$repo/connector@$K1"
declares "$badz" ztd ztd-connector Deployment ztd-conn3 app "$repo/connector@$K1"
declares "$badz" ztd ztd-connector Deployment ztd-conn4 app "$repo/connector@$K1"
declares "$badz" ztd ztd-tcr Deployment ztd-tcr tcr "$repo/tcr@$T"
declares "$badz" ztd ztd-tsa-policy StatefulSet ztd-tsa-policy tsa "$repo/tsa-policy@$TSAP" nats "$repo/nats@$NATS"
declares "$badz" ztd ztd-store StatefulSet ztd-store app "$repo/token-store@$D3"
declares "$badz" ztd ztd-puller CronJob ztd-puller app "$repo/connector@$D1"
declares "$badz" ztd ztd-two Deployment ztd-two app "$repo/tcr@$T" helper "$repo/tcr@$T"
declares "$badz" ztd ztd-tcrv Deployment ztd-tcrv tcr "$repo/connector@$D1"
AS=renders declares "$badz" ztd ztd-tcrv Deployment ztd-tcrv tcr "$repo/tcr@$D1"
declares "$badz" ztd ztd-tcrx Deployment ztd-tcrx tcr "$repo/tcr@$T"
AS=renders declares "$badz" ztd ztd-tcrx Deployment ztd-tcrx other "$repo/tcr@$T"
declares "$badz" ztd ztd-tcrn Deployment ztd-tcrn nats "$repo/nats@$NATS"
declares "$badz" ztd ztd-broken Deployment ztd-broken app "$repo/tcr@$T"
mkdir -p "$badz/renders"; touch "$badz/renders/ztd.ztd-broken.fail"
declares "$badz" ztd ztd-guard Deployment ztd-guard envoy "$repo/participant@$D2"
AS=renders declares "$badz" ztd ztd-guard Deployment ztd-guard envoy "$repo/envoy@$D2"
declares "$badz" ztd ztd-app Deployment ztd-app app "$repo/participant@$D1"
AS=renders declares "$badz" ztd ztd-app Deployment ztd-app app "$repo/participant@$D1"
AS=hooks declares "$badz" ztd ztd-tcr Job ztd-tcr-migrate migrate "$repo/tcr@$T"
run "$badz" out-bad --manifest rc5 --tag v9.9.9-rc.5 "${known[@]}"
o=$work/out-bad
expect "a zone that fails: exit 1" [ "$rc" = 1 ]
expect "  the verdict says FAIL" has "$o/verdict.txt" "FAIL: "
expect "an rc.2 image pinned for another release than the one owning the workload is not KNOWN, whatever the pod's label" has "$o/cases.md" "FAIL  2a ztd/q-conn/app: connector@aaaaaaaaaaaa is neither the v9.9.9-rc.5 image nor a known difference (pinned for release ztd-connector in ztd; this pod in ztd: its workload is release ztd-other's in ztd)"
expect "a workload of a known release outside the known namespace is not KNOWN" has "$o/cases.md" "FAIL  2a ztd-mgmt/q-ns/app: connector@aaaaaaaaaaaa is neither the v9.9.9-rc.5 image nor a known difference (pinned for release ztd-connector in ztd; this pod in ztd-mgmt: its workload is release ztd-connector's in ztd)"
expect "a pod no release owns is not KNOWN, its label naming a known release" has "$o/cases.md" "FAIL  2a ztd/q-label/app: connector@aaaaaaaaaaaa is neither the v9.9.9-rc.5 image nor a known difference (pinned for release ztd-connector in ztd; this pod in ztd: no one release is known to own its workload)"
expect "a workload of a known release whose Helm annotations name another is not KNOWN" has "$o/cases.md" "FAIL  2a ztd/q-taken/app: connector@aaaaaaaaaaaa is neither the v9.9.9-rc.5 image nor a known difference (pinned for release ztd-connector in ztd; this pod in ztd: no one release is known to own its workload)"
expect "  nor one whose only annotation names another namespace" has "$o/cases.md" "FAIL  2a ztd/q-nsonly/app: connector@aaaaaaaaaaaa is neither the v9.9.9-rc.5 image nor a known difference (pinned for release ztd-connector in ztd; this pod in ztd: no one release is known to own its workload)"
expect "  nor one whose only annotation names its own release's namespace" has "$o/cases.md" "FAIL  2a ztd/q-nsself/app: connector@aaaaaaaaaaaa is neither the v9.9.9-rc.5 image nor a known difference (pinned for release ztd-connector in ztd; this pod in ztd: no one release is known to own its workload)"
expect "a release with a values file that is not one of --known-releases is not KNOWN" has "$o/cases.md" "FAIL  2a ztd-mgmt/q-vp/app: token-store@cccccccccccc is neither the v9.9.9-rc.5 image nor a known difference"
expect "  in the known namespace too" has "$o/cases.md" "FAIL  2a ztd/q-vp2/app: token-store@cccccccccccc is neither the v9.9.9-rc.5 image nor a known difference"
expect "a release whose values file --known-releases does not name gets no known difference" has "$o/cases.md" "FAIL  2a ztd/q-ts/app: token-store@cccccccccccc is neither the v9.9.9-rc.5 image nor a known difference"
expect "a pin in a comment is no pin, in the pod's own release" has "$o/cases.md" "FAIL  2a ztd/q-cpin/app: token-store@cccccccccccc is neither the v9.9.9-rc.5 image nor a known difference"
expect "  and their lines name no pin" lacks "$o/cases.md" "token-store@cccccccccccc is neither the v9.9.9-rc.5 image nor a known difference ("
expect "a probe path that is not a path fails, and nothing is read" \
  bash -c 'grep -qF "FAIL  3a ztd/q-escape/app: the readiness probe'"'"'s path does not start with /" "$1" && [ ! -e "$2" ]' _ "$o/cases.md" "$badz/bodies/ztd.q-escape.8080.seen"
expect "a probe path ending in a newline fails, and nothing is read" \
  bash -c 'grep -qF "FAIL  3a ztd/q-nl/app: the readiness probe'"'"'s path does not start with /" "$1" && [ ! -e "$2" ]' _ "$o/cases.md" "$badz/bodies/ztd.q-nl.8080.seen"
expect "a sidecar's rewritten probe path ending in a newline fails before the lookup, and nothing is read" \
  bash -c 'grep -qF "FAIL  3a ztd/q-nlside/app: the readiness probe'"'"'s path does not start with /" "$1" && [ ! -e "$2" ]' _ "$o/cases.md" "$badz/bodies/ztd.q-nlside.8080.seen"
expect "behind the sidecar, an application probe path that is not a path fails, and nothing is read" \
  bash -c 'grep -qF "FAIL  3a ztd/q-inner/app: the application'"'"'s readiness probe'"'"'s path does not start with /" "$1" && [ ! -e "$2" ]' _ "$o/cases.md" "$badz/bodies/ztd.q-inner.8080.seen"
expect "a third-party image at a digest the tree does not pin fails" has "$o/cases.md" "FAIL  2a ztd/q-unpinned/app: memcached@999999999999 runs the digest it is referenced by, which this tree pins for no deployment"
expect "  a digest in a comment is no pin" has "$o/cases.md" "FAIL  2a ztd/q-comment/app: busybox@eeeeeeeeeeee runs the digest it is referenced by, which this tree pins for no deployment"
expect "a ReplicaSet's Deployment is the API's, with no pod-template-hash label" has "$o/cases.md" "FAIL  2a ztd/q-nohash/tcr: runs library/postgres:16@$Q, not the image release ztd-tcr declares for it"
expect "an Istio container on another proxy than expected fails" has "$o/cases.md" "FAIL  2a ztd/q-istio/istio-proxy: runs library/busybox:1@$Q, not the proxy image the Istio injector is expected to put there in ztd (istio/proxyv2@$P)"
expect "a running pod without a container its release declares fails" has "$o/cases.md" "FAIL  2a ztd/q-two: release ztd-two declares the container helper in Deployment ztd-two, and this running pod has none"
expect "  its declared container passes" has "$o/cases.md" "PASS  2a ztd/q-two/app: tcr@555555555555 is the v9.9.9-rc.5 image"
expect "values that put another image of the release where the chart names its own fail" has "$o/cases.md" "FAIL  2a ztd/q-values/tcr: runs connector, not the image expected there for deployment/helm/tcr (tcr)"
expect "a release image where the chart names the Envoy mirror, not the image image-aliases accepts there, fails" has "$o/cases.md" "FAIL  2a ztd/q-guard/envoy: runs participant, not the image expected there for deployment/helm/guard (envoy, or in its place envoy-runtime, scripts/verify-zone-dependencies/image-aliases)"
expect "  with no INFO" lacks "$o/cases.md" "INFO  2a ztd/q-guard/envoy"
expect "where the chart names no image, an image that fails" has "$o/cases.md" "FAIL  2a ztd/q-app/app: participant@111111111111 is neither the v9.9.9-rc.5 image"
expect "  is not also an INFO" lacks "$o/cases.md" "INFO  2a ztd/q-app/app"
for c in docker:golang:Dockerfile ci:mongo:"a chart's ci/" adm:haproxy:"the admission tests" ex:mysql:"a chart's examples/" train:traefik:"the TRAIN measurements"; do
  IFS=: read -r pod img what <<<"$c"
  expect "a third-party digest only $what holds is no pin" has "$o/cases.md" "FAIL  2a ztd/q-src-$pod/app: $img@000000000000 runs the digest it is referenced by, which this tree pins for no deployment"
done
expect "  Argo CD's values are a deployment's pins" has "$o/cases.md" "PASS  2a ztd/q-src-argo/app: caddy@000000000000 runs the digest it is referenced by, pinned in deployment/argocd/fixture.yaml"
expect "a declared container the chart's render lacks fails" has "$o/cases.md" "FAIL  2a ztd/q-norender/tcr: release ztd-tcrx declares it, and its chart in this tree (deployment/helm/tcr) renders no such container"
expect "a release that does not render from this tree's chart fails, helm's words on the terminal only" \
  bash -c 'grep -qF "FAIL  2a release ztd/ztd-broken does not render from deployment/helm/tcr of this tree with its own values" "$1/cases.md" && grep -qF "a required value is missing" "$2" && ! grep -rqF "a required value" "$1"' _ "$o" "$log"
expect "  releases.tsv says how each release's images were named" \
  awk -F'\t' '$2 == "ztd-broken" && $7 == "does not render" { a = 1 } $2 == "ztd-tcrv" && $7 == "rendered from deployment/helm/tcr" { b = 1 }
    $2 == "ztd-two" && $7 == "no chart of this tree" { c = 1 } END { exit !(a && b && c) }' "$o/releases.tsv"
expect "a mirror at its pinned digest in no declared container fails" has "$o/cases.md" "FAIL  2a ztd/q-natsu/nats: nats@${NATS:7:12} is neither the v9.9.9-rc.5 image"
expect "  in a release of another chart too" has "$o/cases.md" "FAIL  2a ztd/q-natsc/nats: nats@${NATS:7:12} is neither the v9.9.9-rc.5 image"
expect "a running hook's pod on another image than the hook declares fails" has "$o/cases.md" "FAIL  2a ztd/q-hook/migrate: runs example/facis-zero-trust-demonstrator/connector@$D1, not the image release ztd-tcr declares for it"
expect "a container running another image than its release declares for it fails" has "$o/cases.md" "FAIL  2a ztd/q-swap/tcr: runs library/postgres:16@$Q, not the image release ztd-tcr declares for it (example/facis-zero-trust-demonstrator/tcr@$T)"
expect "  even a third-party image by its own digest; and its readiness is read over HTTP" has "$o/cases.md" "FAIL  3a ztd/q-swap/tcr: /readyz 200 (ready false)"
expect "  another image of the release too" has "$o/cases.md" "FAIL  2a ztd/q-demo/tcr: runs example/facis-zero-trust-demonstrator/connector@$D1, not the image release ztd-tcr declares for it"
expect "  a StatefulSet's pod too" has "$o/cases.md" "FAIL  2a ztd/q-sts/app: runs example/facis-zero-trust-demonstrator/participant@$D2, not the image release ztd-store declares for it"
expect "a container added to a declared workload fails" has "$o/cases.md" "FAIL  2a ztd/q-extra/extra: runs library/busybox:1@$Q in a container release ztd-tcr does not declare"
expect "  its declared container still passes" has "$o/cases.md" "PASS  2a ztd/q-extra/tcr: tcr@555555555555 is the v9.9.9-rc.5 image"
expect "  the Istio injector's init containers are judged by their image alone" \
  bash -c 'grep -qF "PASS  2a ztd/q-extra/istio-init: proxyv2@${2:7:12} runs the digest" "$1" && grep -qF "PASS  2a ztd/q-extra/istio-validation: proxyv2@${2:7:12} runs the digest" "$1"' _ "$o/cases.md" "$P"
expect "a CronJob's pod on another image than its release declares fails" has "$o/cases.md" "FAIL  2a ztd/q-cron/app: runs library/busybox:1@$Q, not the image release ztd-puller declares for it"
expect "a ReplicaSet no Deployment controls (by the API) binds nothing" has "$o/cases.md" "PASS  2a ztd/q-hash/tcr: postgres@ffffffffffff runs the digest it is referenced by"
expect "a mirror at a digest no chart pins fails" has "$o/cases.md" "FAIL  2a ztd/q-nats/nats: nats@999999999999 is neither the v9.9.9-rc.5 image nor a known difference"
expect "a mirror at its pinned digest in an ephemeral container fails" has "$o/cases.md" "FAIL  2a ztd/q-natse/debugger: nats@${NATS:7:12} is neither the v9.9.9-rc.5 image"
expect "a mirror in a container its release declares another image for fails" has "$o/cases.md" "FAIL  2a ztd/q-natsx/tsa: runs example/facis-zero-trust-demonstrator/nats@$NATS, not the image release ztd-tsa-policy declares for it"
expect "a 200 whose JSON object has more after it fails" has "$o/cases.md" "FAIL  3a ztd/q-trail/app: /readyz 200 (the body is not one JSON object)"
expect "  text after it too" has "$o/cases.md" "FAIL  3a ztd/q-trail2/app: /readyz 200 (the body is not one JSON object)"
expect "  a body that starts as an object and does not parse too" has "$o/cases.md" "FAIL  3a ztd/q-trail3/app: /readyz 200 (the body is not one JSON object)"
expect "  one that starts as an array after a byte order mark too" has "$o/cases.md" "FAIL  3a ztd/q-trail4/app: /readyz 200 (the body is not one JSON object)"
expect "an ephemeral container by tag fails" has "$o/cases.md" "FAIL  2a ztd/q-eph/debugger: library/busybox:1 is not referenced by digest"
expect "a release in status unknown is not listed by Helm, so not judged (a limit)" lacks "$o/cases.md" "ztd-lost"
expect "a pending pod runs no image: FAIL in 2a" has "$o/cases.md" "FAIL  2a ztd/q-pend/app (participant): runs no image yet (pod Pending)"
expect "  and in 3a" has "$o/cases.md" "FAIL  3a ztd/q-pend/app: pod Pending, not running"
expect "a dependency down fails" has "$o/cases.md" "FAIL  3a ztd/q-down/app: /readyz 503 (ready false, down: dependency 1, check 1: unreachable)"
expect "checks it does not understand fail" has "$o/cases.md" 'FAIL  3a ztd/q-arr/app: /readyz 200 (checks not understood: (array, not recorded))'
expect "a body's longer texts are not shown in the case" has "$o/cases.md" "FAIL  3a ztd/q-said/app: /readyz 200 (down: dependency 1, check 1: (a text, not recorded))"
expect "  no readiness body is recorded" bash -c '! ls "$1"/readyz/*.body >/dev/null 2>&1' _ "$o"
expect "  nor what it says past the fields judged" bash -c '! grep -rqF SAID-SECRET "$1" && ! grep -rqF "SAID SECRET" "$1"' _ "$o"
expect "  the fields judged are, each value a short word or not recorded" bash -c 'jq -e ". == {ready: \"(a text, not recorded)\", down: [\"dependency 1\"], checks: {\"check 1\": \"(a text, not recorded)\", \"check 2\": \"ok\"}}" "$1/readyz/ztd.q-said.app.json"' _ "$o"
expect "down true is not understood" has "$o/cases.md" "FAIL  3a ztd/q-downt/app: /readyz 200 (down not understood: true)"
expect "checks false is not understood, not taken for no checks" has "$o/cases.md" "FAIL  3a ztd/q-chkf/app: /readyz 200 (checks not understood: false)"
expect "no name a body gives is shown in the case, a host's (openbao, dotted or not) included" has "$o/cases.md" "FAIL  3a ztd/q-dns/app: /readyz 200 (ready false, down: dependency 1, down: dependency 2, check 1: down)"
expect "  nor in the record, each by its place, so that none hides another's status" bash -c '! grep -rqE "pg\.ztd-mgmt|db\.ztd|cache\.ztd" "$1" && ! grep -qE "openbao|cache" "$1/readyz/ztd.q-dns.app.json" && ! grep -F ztd/q-dns/ "$1/cases.md" | grep -qE "openbao|cache" && jq -e ". == {ready: false, down: [\"dependency 1\", \"dependency 2\"], checks: {\"check 1\": \"down\", \"check 2\": \"ok\", \"check 3\": \"ok\"}}" "$1/readyz/ztd.q-dns.app.json"' _ "$o"
expect "  and the body's size and hash" grep -qE "^body: [0-9]+ bytes, sha256 [0-9a-f]{64}$" "$o/readyz/ztd.q-said.app.http"
expect "the probe's own path is asked, and a 404 fails" has "$o/cases.md" "FAIL  3a ztd/q-404/app: /health 404"
expect "a sidecar probe with no application probe behind it fails" has "$o/cases.md" "FAIL  3a ztd/q-nosc/app: the probe is the sidecar's"
expect "a port-forward that does not start fails" has "$o/cases.md" "FAIL  3a ztd/q-gone/app: port-forward to 8080 did not start"
expect "a 200 with its body cut short fails" has "$o/cases.md" "FAIL  3a ztd/q-cut/app: /readyz 200, the read did not complete (curl exit 18)"
expect "a 200 whose body does not come in time fails" has "$o/cases.md" "FAIL  3a ztd/q-slow/app: /readyz 200, the read did not complete (curl exit 28)"
expect "a release not deployed fails" has "$o/cases.md" "FAIL  2c release ztd/ztd-connector (connector-0.1.0-rc.5) is failed, revision 2"
expect "  another release of the project's namespaces too" has "$o/cases.md" "FAIL  2c release ztd-mgmt/ztd-mesh (istio-base-1.31.4) is pending-upgrade, revision 3"
expect "a workload short of replicas fails" has "$o/cases.md" "FAIL  3b Deployment ztd/connector: 1/2 ready"
expect "  a third-party one too" has "$o/cases.md" "FAIL  3b Deployment ztd/postgres: 0/1 ready"
expect "  a DaemonSet too" has "$o/cases.md" "FAIL  3b DaemonSet ztd/feed: 2/3 ready"
expect "draining fails" has "$o/cases.md" "FAIL  3a ztd/q-drain/app: /readyz 200 (draining)"
expect "a pin for the right release that is no image of the known release is not KNOWN" has "$o/cases.md" "FAIL  2a ztd/q-res/app: protected-resource@dddddddddddd is neither the v9.9.9-rc.5 image nor a known difference (pinned for release ztd-resource in ztd, not an image of the known release; this pod in ztd: its workload is release ztd-resource's in ztd)"
expect "an init container on another digest fails" has "$o/cases.md" "FAIL  2a ztd/q-init/migrate: token-store@999999999999 is neither"
expect "not ready by the kubelet fails" has "$o/cases.md" "FAIL  3a ztd/q-unready/app: no HTTP readiness probe; not ready by the kubelet"
expect "a native sidecar not ready fails" has "$o/cases.md" "FAIL  3a ztd/q-git/git: native sidecar, no HTTP readiness probe; not ready by the kubelet"
expect "a third-party container not ready fails" has "$o/cases.md" "FAIL  3a ztd/q-pgdown/app: not a demonstrator image; not ready by the kubelet"
expect "a third-party image by tag fails" has "$o/cases.md" "FAIL  2a ztd/q-tag/app: library/redis:7 is not referenced by digest"
expect "a third-party image running another digest fails" has "$o/cases.md" "FAIL  2a ztd/q-other/app: redis runs 999999999999, not the digest ffffffffffff it is referenced by"
expect "an image named as one of the release's, from another repository, is judged against the release" has "$o/cases.md" "FAIL  2a ztd/q-mirror/app: connector@999999999999 is neither"
expect "kubectl's own words stay out of the records" lacks "$o/cases.md" "nothing listens"
manifest "$work/rc5n" v9.9.9-rc.5 "$(jq -c --arg d "$D1" '.images + [{name: "nats", digest: $d}]' "$work/rc5/release-manifest.json")"
run "$good" out-rc5n --manifest rc5n --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
expect "an image of the release is judged against it, never as a mirror" \
  bash -c '[ "$2" = 1 ] && grep -qF "FAIL  2a ztd/p-tsap/nats: nats@${3:7:12} is neither the v9.9.9-rc.5 image" "$1/cases.md"' _ "$work/out-rc5n" "$rc" "$NATS"
run "$badz" out-bad-nokn --manifest rc5 --tag v9.9.9-rc.5
expect "without --known an rc.2 image fails" has "$work/out-bad-nokn/cases.md" "FAIL  2a ztd/q-conn/app: connector@aaaaaaaaaaaa is not the v9.9.9-rc.5 image"
run "$good" out-nsmissing --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train,ztd-nowhere "${known[@]}"
expect "a namespace named by --namespaces that does not exist fails" \
  bash -c '[ "$2" = 1 ] && grep -qF "FAIL  1c namespace ztd-nowhere, named by --namespaces, does not exist" "$1/cases.md"' _ "$work/out-nsmissing" "$rc"
cp -R "$good" "$work/nolabel"; jq '.items |= map(del(.metadata.labels["ztd.facis.io/plane"]))' "$good/namespaces.json" >"$work/nolabel/namespaces.json"
run "$work/nolabel" out-nolabel --manifest rc5 --tag v9.9.9-rc.5
expect "no project namespace at all fails" \
  bash -c '[ "$2" = 1 ] && grep -qF "FAIL  1c no project namespace" "$1/cases.md" && grep -qF "FAIL  2a no container of the project" "$1/cases.md"' _ "$work/out-nolabel" "$rc"

# ---- a zone and its expected namespaces and proxies -----------------------------------------------
# zone-t (the tree above): ztd-plane-x and ztd-gone are missing; ztd-m3's proxy is the proxy runtime.
zoned=$work/zoned
cp -R "$good" "$zoned"
jq '.items += [{metadata: {name: "ztd-m3"}}]' "$good/namespaces.json" >"$zoned/namespaces.json"
{
  jq -c '.items[]' "$good/pods.json"
  NS=ztd-m3 OWNER=ReplicaSet/ztd-m3app-1 pod p-m3 "" Running "$repo/tcr@$T" "$repo/tcr@$T" null \
    "[{\"name\":\"istio-proxy\",\"image\":\"$repo/proxy-runtime@$R\",\"restartPolicy\":\"Always\"}]"
  NS=ztd-m3 OWNER=ReplicaSet/ztd-m3app-1 pod q-m3 "" Running "$repo/tcr@$T" "$repo/tcr@$T" null \
    "[{\"name\":\"istio-proxy\",\"image\":\"$proxy\",\"restartPolicy\":\"Always\"}]"
} | pods "$zoned"
owns "$zoned" ztd-m3 ReplicaSet/ztd-m3app-1 Deployment/ztd-m3app
jq '. + [{namespace: "ztd-m3", name: "ztd-m3app", chart: "m3app-0.1.0", status: "deployed", revision: 1}]' "$good/helm.json" >"$zoned/helm.json"
declares "$zoned" ztd-m3 ztd-m3app Deployment ztd-m3app app "$repo/tcr@$T"
run "$zoned" out-zoned --manifest rc5 --tag v9.9.9-rc.5 --zone zone-t "${known[@]}"
o=$work/out-zoned
expect "--zone: the zone's expected namespaces are the project's" \
  bash -c '[ "$2" = 1 ] && grep -qF "PASS  1c 4 project namespace(s): ztd, ztd-m3, ztd-mgmt, ztd-train (2 labelled ztd.facis.io/plane; the expected namespaces of zone-t)" "$1/cases.md"' _ "$o" "$rc"
expect "  a listed namespace that is missing fails, whatever runs there" has "$o/cases.md" "FAIL  1c namespace ztd-gone, listed in scripts/verify-zone-dependencies/zones/zone-t.namespaces, does not exist"
expect "  a plane namespace of the zone file that is missing fails" has "$o/cases.md" "FAIL  1c namespace ztd-plane-x, a plane of deployment/helm/ztd/zones/zone-t.yaml, does not exist"
expect "  a namespace's own proxy passes" has "$o/cases.md" "PASS  2a ztd-m3/p-m3/istio-proxy: proxy-runtime@888888888888 is the v9.9.9-rc.5 image"
expect "  the global proxy there fails" has "$o/cases.md" "FAIL  2a ztd-m3/q-m3/istio-proxy: runs istio/proxyv2@$P, not the proxy image the Istio injector is expected to put there in ztd-m3 (example/facis-zero-trust-demonstrator/proxy-runtime@$R)"
expect "  the global proxy elsewhere still passes" has "$o/cases.md" "PASS  2a ztd/p-tcr/istio-proxy: proxyv2@${P:7:12}"
expect "  environment.json names the zone" quiet jq -e '.zone == "zone-t"' "$o/environment.json"
expect "the committed zone lists name ztd-network-check, and only namespace names" \
  bash -c 'for z in zone-a zone-b; do grep -qx ztd-network-check "$1/$z.namespaces" || exit 1
    sed -E "s/#.*$//" "$1/$z.namespaces" | awk "NF" | grep -vqE "^[a-z0-9]([-a-z0-9]*[a-z0-9])?\$" && exit 1; done; exit 0' _ "$here/zones"

# ---- the real helm: a values file that swaps the chart's image ------------------------------------
# The tcr chart, rendered by the real helm with the CI values: in ztd, the values put the connector
# image where the chart names tcr; in ztd-train, tcr itself.
realz=$work/realz
zone "$realz"
mkdir -p "$realz/values" "$realz/manifests" "$realz/renders"
for ns in ztd ztd-train; do
  name=connector d=$D1; [ "$ns" = ztd ] || { name=tcr d=$T; }
  { cat "$here/../../deployment/helm/tcr/ci/values.yaml"; echo; echo "image: {repository: $repo/$name, digest: \"$d\"}"; } >"$realz/values/$ns.ztd-tcr.yaml"
  "$real_helm" template ztd-tcr "$here/../../deployment/helm/tcr" --namespace "$ns" -f "$realz/values/$ns.ztd-tcr.yaml" >"$realz/manifests/$ns.ztd-tcr.yaml"
  touch "$realz/renders/$ns.ztd-tcr.real"
  owns "$realz" "$ns" ReplicaSet/ztd-tcr-1 Deployment/ztd-tcr
done
{
  OWNER=ReplicaSet/ztd-tcr-1 pod p-real "" Running "$repo/connector@$D1" "$repo/connector@$D1" null | named tcr
  NS=ztd-train OWNER=ReplicaSet/ztd-tcr-1 pod p-real2 "" Running "$repo/tcr@$T" "$repo/tcr@$T" null | named tcr
} | pods "$realz"
jq -n '[{namespace: "ztd", name: "ztd-tcr", chart: "tcr-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd-train", name: "ztd-tcr", chart: "tcr-0.1.0", status: "deployed", revision: 1}]' >"$realz/helm.json"
run "$realz" out-realz --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train
o=$work/out-realz
expect "the real chart's render: values that swap its image fail" has "$o/cases.md" "FAIL  2a ztd/p-real/tcr: runs connector, not the image expected there for deployment/helm/tcr (tcr)"
expect "  its own image at the release's digest passes" has "$o/cases.md" "PASS  2a ztd-train/p-real2/tcr: tcr@555555555555 is the v9.9.9-rc.5 image"

# ---- the fourth review --------------------------------------------------------------------------
# A release in the management plane with its workload in ztd (the wallet's edge); the TSA chart
# rendered by the real helm with upstream NATS in its values; pins.env images that no installer
# installs; the Keycloak chart in modes adopt and new; Istio's containers in the wrong place; a
# native sidecar run once; controllers whose UID does not match; a container the chart renders on a
# demonstrator image and the release runs on another.
four=$work/four
zone "$four"
mkdir -p "$four/values" "$four/manifests" "$four/renders"
pin_of() { sed -nE "s/^$1=.*@(sha256:[0-9a-f]{64}).*/\1/p" "$here/../tools/pins.env"; }
OPA=$(pin_of OPA_IMAGE) GK=$(pin_of GATEKEEPER_IMAGE)
KC=$(python3 "$here/yaml-images.py" value "$here/../../deployment/helm/facis-ztd-keycloak/values.yaml" keycloak image); KCD=${KC##*@}
[[ "$OPA" == sha256:* ]] && [[ "$GK" == sha256:* ]] && [[ "$KC" == *@sha256:* ]] \
  || { echo "check_test: pins.env pins no OPA or Gatekeeper image, or the Keycloak chart no image" >&2; exit 64; }
proxy_init=$(python3 "$here/yaml-images.py" istio "$here/../../deployment/helm/values/istiod.yaml" | jq -r .proxyInit)
# The TSA chart, rendered with its CI values and upstream NATS: at another digest in ztd, at the
# chart's own in ztd-train.
for ns in ztd ztd-train; do
  d=$Q; [ "$ns" = ztd ] || d=$NATS
  python3 -c 'import sys, yaml; v = yaml.safe_load(open(sys.argv[1])); v["images"]["nats"] = {"repository": "docker.io/library/nats", "digest": sys.argv[2]}
print(yaml.safe_dump(v))' "$here/../../deployment/helm/tsa-policy/ci/values.yaml" "$d" >"$four/values/$ns.ztd-tsa.yaml"
  "$real_helm" template ztd-tsa "$here/../../deployment/helm/tsa-policy" --namespace "$ns" -f "$four/values/$ns.ztd-tsa.yaml" >"$four/manifests/$ns.ztd-tsa.yaml"
  touch "$four/renders/$ns.ztd-tsa.real"
  owns "$four" "$ns" ReplicaSet/tsa-policy-engine-1 Deployment/tsa-policy-engine
done
echo "deployment: {mode: adopt}" >"$four/values/ztd.ztd-kc.yaml"; touch "$four/renders/ztd.ztd-kc.fail"
echo "deployment: {mode: new}" >"$four/values/ztd.ztd-kcn.yaml"; touch "$four/renders/ztd.ztd-kcn.fail"
echo "deployment: {mode: adopt}" >"$four/values/ztd.ztd-adoptx.yaml"; touch "$four/renders/ztd.ztd-adoptx.fail"
echo "deployment: {mode: new}" >"$four/values/ztd.ztd-kcp.yaml"
declares "$four" ztd ztd-kc Deployment keycloak keycloak "$KC"
declares "$four" ztd ztd-kcp StatefulSet kc-postgres postgres "docker.io/library/postgres:16@$Q"
declares "$four" ztd ztd-kcp StatefulSet kc-mysql postgres "docker.io/library/mysql:8@$Q"
OBJNS=ztd declares "$four" ztd-mgmt ztd-edge Deployment ztd-edge envoy "docker.io/library/nginx:1@$Q"
OBJNS=ztd AS=renders declares "$four" ztd-mgmt ztd-edge Deployment ztd-edge envoy "$repo/envoy@$Q"
OBJNS=ztd declares "$four" ztd-mgmt ztd-edge Deployment ztd-edge2 envoy "$repo/envoy-runtime@$E"
OBJNS=ztd AS=renders declares "$four" ztd-mgmt ztd-edge Deployment ztd-edge2 envoy "$repo/envoy@$E"
# Its chart renders no ztd-edge3; a release of the same name in another namespace renders one, and
# that render is not this release's.
OBJNS=ztd declares "$four" ztd-mgmt ztd-edge Deployment ztd-edge3 envoy "docker.io/library/nginx:1@$Q"
echo "x: 1" >"$four/values/ztd-train.ztd-edge.yaml"
OBJNS=ztd-train declares "$four" ztd-train ztd-edge Deployment ztd-edge-other envoy "$repo/envoy@$E"
OBJNS=ztd AS=renders declares "$four" ztd-train ztd-edge Deployment ztd-edge3 envoy "$repo/envoy@$E"
declares "$four" ztd ztd-sc Deployment ztd-sc app "$repo/connector@$D1" sidecar:side "$repo/participant@$D2"
AS=renders declares "$four" ztd ztd-sc Deployment ztd-sc app "$repo/tcr@$T" sidecar:side "$repo/participant@$D2"
declares "$four" ztd ztd-sc Deployment ztd-sc2 app "$repo/connector@$D1" init:side2 "$repo/participant@$D2"
AS=renders declares "$four" ztd ztd-sc Deployment ztd-sc2 app "$repo/tcr@$T" sidecar:side2 "$repo/participant@$D2"
declares "$four" ztd ztd-r Deployment ztd-r tcr "docker.io/library/busybox:1@$Q"
AS=renders declares "$four" ztd ztd-r Deployment ztd-r tcr "$repo/tcr@$T"
owns "$four" ztd ReplicaSet/ztd-edge-1 Deployment/ztd-edge
owns "$four" ztd ReplicaSet/ztd-edge2-1 Deployment/ztd-edge2
owns "$four" ztd ReplicaSet/ztd-edge3-1 Deployment/ztd-edge3
owns "$four" ztd ReplicaSet/ztd-sc-1 Deployment/ztd-sc
owns "$four" ztd ReplicaSet/ztd-sc2-1 Deployment/ztd-sc2
owns "$four" ztd ReplicaSet/ztd-r-1 Deployment/ztd-r
CUID=uid:forged owns "$four" ztd ReplicaSet/ztd-h2-1 Deployment/ztd-h2
owns "$four" ztd ReplicaSet/ztd-h4-1 Rollout/ztd-h4
UID_OF=uid:h5 owns "$four" ztd Job/ztd-h5 CronJob/ztd-h5c
# Keycloak in mode new with its PostgreSQL on the Keycloak image, rendered by the real helm.
# In ztd-train: its Deployment has the name of ztd-kc's in ztd.
printf 'deployment: {mode: new}\nkeycloak: {publicUrl: "https://keycloak.example.org"}\nui: {origin: "https://orce.example.org"}\npostgresql: {image: "%s"}\n' "$KC" >"$four/values/ztd-train.ztd-kcq.yaml"
"$real_helm" template ztd-kcq "$here/../../deployment/helm/facis-ztd-keycloak" --namespace ztd-train -f "$four/values/ztd-train.ztd-kcq.yaml" >"$four/manifests/ztd-train.ztd-kcq.yaml"
touch "$four/renders/ztd-train.ztd-kcq.real"
KCQ_STS=$(python3 "$here/yaml-images.py" manifest ztd-kcq ztd-train <"$four/manifests/ztd-train.ztd-kcq.yaml" | jq -r 'select(.kind == "StatefulSet" and .container == "postgres") | .workload')
[ -n "$KCQ_STS" ] || { echo "check_test: the Keycloak chart in mode new renders no StatefulSet with a postgres container" >&2; exit 64; }
API=apps.kruise.io/v1beta1 declares "$four" ztd ztd-h6r StatefulSet ztd-h6 app "$repo/participant@$D2"
declares "$four" ztd ztd-h6r StatefulSet ztd-h7 app "$repo/participant@$D2" extra "$repo/tcr@$T"
declares "$four" ztd ztd-h6r StatefulSet ztd-h8 app "$repo/participant@$D2" extra "$repo/tcr@$T"
API=batch/v1beta1 declares "$four" ztd ztd-h6r CronJob ztd-h9 app "$repo/participant@$D2"
declares "$four" ztd ztd-h6r StatefulSet ztd-h10 app "$repo/participant@$D2"
owns "$four" ztd Job/ztd-h9-1 CronJob/ztd-h9
for w in ztd-dup ztd-dupw ztd-dupx; do
  declares "$four" ztd ztd-dup1 Deployment "$w" app "$repo/connector@$D1"
  declares "$four" ztd ztd-dup2 Deployment "$w" app "$repo/participant@$D2" extra "$repo/tcr@$T"
  owns "$four" ztd "ReplicaSet/$w-1" "Deployment/$w"
done
# Their Deployments, with the Helm annotations of the release they name (ztd-dup's none).
for d in ztd-dup: ztd-dupw:ztd-dup1 ztd-dupx:ztd-dup2; do
  jq --arg w "${d%%:*}" --arg r "${d#*:}" '.items += [{kind: "Deployment", apiVersion: "apps/v1", metadata: ({namespace: "ztd", name: $w, uid: "uid:ztd/Deployment/\($w)"}
    + (if $r == "" then {} else {annotations: {"meta.helm.sh/release-name": $r, "meta.helm.sh/release-namespace": "ztd"}} end))}]' \
    "$four/owners.json" >"$four/owners.json.new" && mv "$four/owners.json.new" "$four/owners.json"
done
tsa_pod() { # pod nats-image
  OWNER=ReplicaSet/tsa-policy-engine-1 pod "$1" "" Running "$repo/tsa-policy@$TSAP" "$repo/tsa-policy@$TSAP" null \
    "[{\"name\":\"nats\",\"image\":\"$2\",\"restartPolicy\":\"Always\"}]" | named tsa
}
{
  OWNER=ReplicaSet/ztd-edge-1 pod a-edge "" Running "docker.io/library/nginx:1@$Q" "docker.io/library/nginx@$Q" null | named envoy
  OWNER=ReplicaSet/ztd-edge2-1 pod a-edge2 "" Running "$repo/envoy-runtime@$E" "$repo/envoy-runtime@$E" null | named envoy
  OWNER=ReplicaSet/ztd-edge3-1 pod a-edge3 "" Running "docker.io/library/nginx:1@$Q" "docker.io/library/nginx@$Q" null | named envoy
  tsa_pod b-tsa "docker.io/library/nats@$Q"
  NS=ztd-train tsa_pod b-tsa2 "docker.io/library/nats@$NATS"
  pod c-opa "" Running "docker.io/openpolicyagent/opa:0.58.0-static@$OPA" "docker.io/openpolicyagent/opa@$OPA" null
  pod c-gk "" Running "openpolicyagent/gatekeeper:v3.23.1@$GK" "openpolicyagent/gatekeeper@$GK" null
  pod c-fixa "" Running "docker.io/library/fixture-a:1@$W07" "docker.io/library/fixture-a@$W07" null
  pod c-fixb "" Running "docker.io/library/fixture-b:1@$W08" "docker.io/library/fixture-b@$W08" null
  pod c-fixc "" Running "docker.io/library/fixture-c:1@$W09" "docker.io/library/fixture-c@$W09" null
  pod c-fixd "" Running "docker.io/library/fixture-d:1@$W10" "docker.io/library/fixture-d@$W10" null
  for f in e:$W11 f:$W12 g:$W13 h:$W14 i:$W15 j:$W16 k:$W17 l:$W18 m:$W19 n:$W20 o:$W21 p:$W22 q:$W23 r:$W24 s:$W25 t:$W26 u:$W27 v:$W28 w:$W29 x:$W30 y:$W31 z:$W32 aa:$W33 ab:$W34 ac:$W35 ad:$W36 ae:$W37; do
    pod "c-fix${f%%:*}" "" Running "docker.io/library/fixture-${f%%:*}:1@${f#*:}" "docker.io/library/fixture-${f%%:*}@${f#*:}" null
  done
  # The Keycloak chart in mode new, its PostgreSQL given the Keycloak image by the release's values.
  NS=ztd-train OWNER=StatefulSet/$KCQ_STS pod e-kcq "" Running "$KC" "quay.io/keycloak/keycloak@$KCD" null | named postgres
  # A StatefulSet of apps/v1 whose release declares one of the same name in another API group.
  OWNER=StatefulSet/ztd-h6 pod h-group "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
  # A StatefulSet of another API group controls it (not confirmed); a release declares one of apps/v1
  # with that name.
  OWNER=StatefulSet/ztd-h7 OAPI=apps.kruise.io/v1beta1 OUID=uid:kruise pod h-unconf "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
  # Its reference names the UID, kind, name and namespace of an apps/v1 StatefulSet, in another API group.
  OWNER=StatefulSet/ztd-h8 OAPI=apps.kruise.io/v1beta1 pod h-api "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
  # Its reference names its apps/v1 StatefulSet in apps/v1beta2, an earlier version of the same kind.
  OWNER=StatefulSet/ztd-h10 OAPI=apps/v1beta2 pod h-legacy "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
  # A CronJob's Job; the release declares the CronJob in batch/v1beta1.
  OWNER=Job/ztd-h9-1 pod h-beta "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
  # Workloads two releases declare: their objects name neither, the first, the second.
  OWNER=ReplicaSet/ztd-dup-1 pod l-dup "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
  OWNER=ReplicaSet/ztd-dupw-1 pod l-dupw "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
  OWNER=ReplicaSet/ztd-dupx-1 pod l-dupx "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
  OWNER=ReplicaSet/ztd-r-1 pod j-empty "" Running "$repo/connector@$D1" "$repo/connector@$D1" null | named tcr \
    | jq '.metadata.labels["app.kubernetes.io/instance"] = ""'
  OWNER=Deployment/keycloak pod d-kc "" Running "$KC" "quay.io/keycloak/keycloak@${KC##*@}" null | named keycloak
  OWNER=Deployment/keycloak pod d-kc2 "" Running "quay.io/keycloak/keycloak:26@$Q" "quay.io/keycloak/keycloak@$Q" null | named keycloak
  OWNER=StatefulSet/kc-postgres pod e-pg "" Running "docker.io/library/postgres:16@$Q" "docker.io/library/postgres@$Q" null | named postgres
  OWNER=StatefulSet/kc-mysql pod e-my "" Running "docker.io/library/mysql:8@$Q" "docker.io/library/mysql@$Q" null | named postgres
  OWNER=ReplicaSet/ztd-sc-1 pod f-val "" Running "$repo/connector@$D1" "$repo/connector@$D1" null \
    "[{\"name\":\"side\",\"image\":\"$repo/participant@$D2\",\"restartPolicy\":\"Always\"},{\"name\":\"istio-validation\",\"image\":\"$proxy_init\"}]" \
    | jq --arg image "$proxy_init" '.spec.containers += [{name: "istio-proxy", image: $image}]
        | .status.containerStatuses += [{name: "istio-proxy", imageID: $image, ready: true}]'
  OWNER=ReplicaSet/ztd-sc-1 pod f-main "" Running "$repo/connector@$D1" "$repo/connector@$D1" null \
    "[{\"name\":\"side\",\"image\":\"$repo/participant@$D2\",\"restartPolicy\":\"Always\"}]" \
    | jq --arg image "$proxy_init" '.spec.containers += [{name: "istio-validation", image: $image}]
        | .status.containerStatuses += [{name: "istio-validation", imageID: $image, ready: true}]'
  OWNER=ReplicaSet/ztd-sc-1 pod g-once "" Running "$repo/connector@$D1" "$repo/connector@$D1" null \
    "[{\"name\":\"side\",\"image\":\"$repo/participant@$D2\"},{\"name\":\"istio-proxy\",\"image\":\"$proxy\"}]"
  OWNER=ReplicaSet/ztd-sc2-1 pod g-once2 "" Running "$repo/connector@$D1" "$repo/connector@$D1" null \
    "[{\"name\":\"side2\",\"image\":\"$repo/participant@$D2\"}]"
  OWNER=ReplicaSet/ztd-h-1 OUID=uid:forged pod h-uid "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
  OWNER=ReplicaSet/ztd-h2-1 pod h-up "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
  OWNER=Rollout/ztd-h3 pod h-cr "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
  OWNER=ReplicaSet/ztd-h4-1 pod h-rs "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
  OWNER=StatefulSet/ztd-h5 OUID=uid:h5 pod h-kind "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
  OWNER=ReplicaSet/ztd-r-1 pod i-r "" Running "docker.io/library/busybox:1@$Q" "docker.io/library/busybox@$Q" '{"path":"/readyz","port":8080}' | named tcr
} | pods "$four"
body "$four" i-r 8080 200 /readyz http '{"ready":true}'
jq -n '[{namespace: "ztd-mgmt", name: "ztd-edge", chart: "guard-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd-train", name: "ztd-edge", chart: "guard-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-tsa", chart: "tsa-policy-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-tsa.digests", chart: "tcr-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd-train", name: "ztd-tsa", chart: "tsa-policy-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-kc", chart: "facis-ztd-keycloak-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-kcn", chart: "facis-ztd-keycloak-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-kcp", chart: "facis-ztd-keycloak-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd-train", name: "ztd-kcq", chart: "facis-ztd-keycloak-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-h6r", chart: "kruise-app-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-dup1", chart: "dup-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-dup2", chart: "dup-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-adoptx", chart: "tcr-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-sc", chart: "tcr-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-r", chart: "tcr-0.1.0", status: "deployed", revision: 1}]' >"$four/helm.json"
run "$four" out-four --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train
o=$work/out-four
expect "a release in another namespace than its workload: the chart's image is still required" has "$o/cases.md" "FAIL  2a ztd/a-edge/envoy: runs nginx, not the image expected there for deployment/helm/guard (envoy, or in its place envoy-runtime, scripts/verify-zone-dependencies/image-aliases)"
expect "  the image it accepts passes" has "$o/cases.md" "PASS  2a ztd/a-edge2/envoy: envoy-runtime@000000000000 is the v9.9.9-rc.5 image"
expect "  and no INFO for it: the chart names its image" lacks "$o/cases.md" "INFO  2a ztd/a-edge"
expect "  a release of the same name in another namespace does not render it" has "$o/cases.md" "FAIL  2a ztd/a-edge3/envoy: release ztd-edge declares it, and its chart in this tree (deployment/helm/guard) renders no such container"
expect "upstream NATS at another digest the tree pins, where the TSA chart pins its own, fails" has "$o/cases.md" "FAIL  2a ztd/b-tsa/nats: nats@ffffffffffff is not the digest deployment/helm/tsa-policy pins for it (${NATS:7:12})"
expect "  the TSA chart renders with the release's values and its own images" lacks "$o/cases.md" "release ztd/ztd-tsa does not render"
expect "  at the chart's own digest it passes" has "$o/cases.md" "PASS  2a ztd-train/b-tsa2/nats: nats@${NATS:7:12} runs the digest it is referenced by, the one deployment/helm/tsa-policy pins for it"
expect "pins.env's OPA image, which no installer installs, fails" has "$o/cases.md" "FAIL  2a ztd/c-opa/app: opa@${OPA:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  Gatekeeper's, which the zone's installer installs, passes" has "$o/cases.md" "PASS  2a ztd/c-gk/app: gatekeeper@${GK:7:12} runs the digest it is referenced by, pinned in scripts/tools/pins.env"
expect "  one an installer names in a comment only fails" has "$o/cases.md" "FAIL  2a ztd/c-fixa/app: fixture-a@${W07:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  an exported one an installer uses passes" has "$o/cases.md" "PASS  2a ztd/c-fixc/app: fixture-c@${W09:7:12} runs the digest it is referenced by, pinned in scripts/tools/pins.env"
expect "  one on a line with a # in a string passes" has "$o/cases.md" "PASS  2a ztd/c-fixd/app: fixture-d@${W10:7:12} runs the digest it is referenced by, pinned in scripts/tools/pins.env"
expect "  the variables counted are recorded" bash -c 'grep -qx GATEKEEPER_IMAGE "$1" && grep -qx FIXTURE_USED_IMAGE "$1" && ! grep -q OPA_IMAGE "$1"' _ "$o/pins-env.txt"
expect "  one named only in a comment after a command fails" has "$o/cases.md" "FAIL  2a ztd/c-fixe/app: fixture-e@${W11:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one named only by : fails" has "$o/cases.md" "FAIL  2a ztd/c-fixf/app: fixture-f@${W12:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one named only by true, before a command that does something, fails" has "$o/cases.md" "FAIL  2a ztd/c-fixg/app: fixture-g@${W13:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one named only in the here-document of : fails" has "$o/cases.md" "FAIL  2a ztd/c-fixh/app: fixture-h@${W14:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one named only in a Python installer's comment and a string statement fails" has "$o/cases.md" "FAIL  2a ztd/c-fixi/app: fixture-i@${W15:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one named only by a no-op after a command substitution fails" has "$o/cases.md" "FAIL  2a ztd/c-fixj/app: fixture-j@${W16:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one named only on a comment line of a here-document fails" has "$o/cases.md" "FAIL  2a ztd/c-fixk/app: fixture-k@${W17:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one in a here-document inside a quoted command substitution passes" has "$o/cases.md" "PASS  2a ztd/c-fixl/app: fixture-l@${W18:7:12} runs the digest it is referenced by, pinned in scripts/tools/pins.env"
expect "  one named only by a no-op's assignment in single quotes fails" has "$o/cases.md" "FAIL  2a ztd/c-fixm/app: fixture-m@${W19:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one named only by a no-op after an assignment of its own fails" has "$o/cases.md" "FAIL  2a ztd/c-fixn/app: fixture-n@${W20:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one named only by a no-op's assignment behind a backslash fails" has "$o/cases.md" "FAIL  2a ztd/c-fixo/app: fixture-o@${W21:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one named only by a no-op behind env and its options fails" has "$o/cases.md" "FAIL  2a ztd/c-fixp/app: fixture-p@${W22:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one named only as literal text in a no-op's assignment fails" has "$o/cases.md" "FAIL  2a ztd/c-fixq/app: fixture-q@${W23:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one a no-op's assignment reads, after an expansion of its own, passes" has "$o/cases.md" "PASS  2a ztd/c-fixr/app: fixture-r@${W24:7:12} runs the digest it is referenced by, pinned in scripts/tools/pins.env"
expect "  one it reads in arithmetic too" has "$o/cases.md" "PASS  2a ztd/c-fixs/app: fixture-s@${W25:7:12} runs the digest it is referenced by, pinned in scripts/tools/pins.env"
expect "  and in \$[...]" has "$o/cases.md" "PASS  2a ztd/c-fixt/app: fixture-t@${W26:7:12} runs the digest it is referenced by, pinned in scripts/tools/pins.env"
expect "  and after a default nested twice" has "$o/cases.md" "PASS  2a ztd/c-fixu/app: fixture-u@${W27:7:12} runs the digest it is referenced by, pinned in scripts/tools/pins.env"
expect "  and after arithmetic with a group and a nested default" has "$o/cases.md" "PASS  2a ztd/c-fixv/app: fixture-v@${W28:7:12} runs the digest it is referenced by, pinned in scripts/tools/pins.env"
expect "  one named only as literal text in parentheses in a no-op's unquoted assignment fails" has "$o/cases.md" "FAIL  2a ztd/c-fixw/app: fixture-w@${W29:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one a backquoted command in a no-op's arguments reads passes" has "$o/cases.md" "PASS  2a ztd/c-fixx/app: fixture-x@${W30:7:12} runs the digest it is referenced by, pinned in scripts/tools/pins.env"
expect "  one named only after quotes and a ; in a double-quoted no-op's assignment fails" has "$o/cases.md" "FAIL  2a ztd/c-fixy/app: fixture-y@${W31:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one named only by a no-op in a no-op's here-document fails" has "$o/cases.md" "FAIL  2a ztd/c-fixz/app: fixture-z@${W32:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one named only after \$\$ fails" has "$o/cases.md" "FAIL  2a ztd/c-fixaa/app: fixture-aa@${W33:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one named only by a no-op that single quotes in a double-quoted no-op's default run fails" has "$o/cases.md" "FAIL  2a ztd/c-fixab/app: fixture-ab@${W34:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  one read just before a backquoted command and a literal suffix passes" has "$o/cases.md" "PASS  2a ztd/c-fixac/app: fixture-ac@${W35:7:12} runs the digest it is referenced by, pinned in scripts/tools/pins.env"
expect "  one read after single quotes ending in \\' in a no-op's double-quoted default passes" has "$o/cases.md" "PASS  2a ztd/c-fixad/app: fixture-ad@${W36:7:12} runs the digest it is referenced by, pinned in scripts/tools/pins.env"
expect "  one named only by true glued to a command substitution fails" has "$o/cases.md" "FAIL  2a ztd/c-fixae/app: fixture-ae@${W37:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "  none of those is recorded as counted" bash -c '! grep -qE "FIXTURE_(TRAILING|NOOP|TRUE|BLOCK|PY|COMMENTED|TESTED|SUBNOOP|DOCCOMMENT|SQ|PREFIX|ESC|ENV|LITERAL|UNQLIT|DQLIT|HDNOOP|PID|SQCMD|GLUED)_IMAGE" "$1"' _ "$o/pins-env.txt"
expect "a release named <release>.digests changes nothing of the TSA's chart digests" has "$o/cases.md" "FAIL  2a ztd/b-tsa/nats: nats@ffffffffffff is not the digest"
expect "an empty instance label still binds the pod to its release" has "$o/cases.md" "FAIL  2a ztd/j-empty/tcr: runs example/facis-zero-trust-demonstrator/connector@$D1, not the image release ztd-r declares for it"
expect "  one only an installer's test uses fails" has "$o/cases.md" "FAIL  2a ztd/c-fixb/app: fixture-b@${W08:7:12} runs the digest it is referenced by, which this tree pins for no deployment"
expect "Keycloak in mode adopt is not rendered, and no FAIL for it" lacks "$o/cases.md" "release ztd/ztd-kc does not render"
expect "  releases.tsv says why" has "$o/releases.tsv" "not rendered: mode adopt takes the zone's own objects"
expect "  its containers' names are said to be unconfirmed" has "$o/cases.md" "INFO  2a ztd/d-kc/keycloak: release ztd-kc is in mode adopt and not rendered: the name keycloak is not confirmed by the chart"
expect "  its container is judged by its manifest and digest" has "$o/cases.md" "PASS  2a ztd/d-kc/keycloak: keycloak@${KCD:7:12} runs the digest it is referenced by, pinned in deployment/helm/facis-ztd-keycloak/values.yaml"
expect "  another image than its manifest's still fails" has "$o/cases.md" "FAIL  2a ztd/d-kc2/keycloak: runs keycloak/keycloak:26@$Q, not the image release ztd-kc declares for it"
expect "Keycloak in mode new that does not render still fails" has "$o/cases.md" "FAIL  2a release ztd/ztd-kcn does not render"
expect "  so does another chart whose values say mode adopt" has "$o/cases.md" "FAIL  2a release ztd/ztd-adoptx does not render"
expect "Keycloak's PostgreSQL in mode new: the expected image passes" has "$o/cases.md" "PASS  2a ztd/e-pg/postgres: postgres@ffffffffffff runs the digest it is referenced by"
expect "  with no INFO: chart-images names it" lacks "$o/cases.md" "INFO  2a ztd/e-pg/postgres"
expect "  another image fails" has "$o/cases.md" "FAIL  2a ztd/e-my/postgres: runs mysql, not the image expected there for deployment/helm/facis-ztd-keycloak (postgres, scripts/verify-zone-dependencies/chart-images)"
expect "  the Keycloak image, which the chart names for another container, fails there" has "$o/cases.md" "FAIL  2a ztd-train/e-kcq/postgres: runs keycloak, not the image expected there for deployment/helm/facis-ztd-keycloak (postgres, scripts/verify-zone-dependencies/chart-images)"
expect "  the release renders from the real chart" bash -c 'awk -F"\t" "\$1 == \"ztd-train\" && \$2 == \"ztd-kcq\" && \$7 == \"rendered from deployment/helm/facis-ztd-keycloak\" { f = 1 } END { exit !f }" "$1"' _ "$o/releases.tsv"
expect "istio-validation and istio-proxy where the injector puts them pass" has "$o/cases.md" "PASS  2a ztd/f-val/istio-validation: proxyv2@"
expect "  istio-proxy as a container too" has "$o/cases.md" "PASS  2a ztd/f-val/istio-proxy: proxyv2@"
expect "istio-validation among the containers is not exempt" has "$o/cases.md" "FAIL  2a ztd/f-main/istio-validation: runs istio/proxyv2@${proxy_init##*@} in a container release ztd-sc does not declare"
expect "istio-proxy as an init container that runs once is not exempt" has "$o/cases.md" "FAIL  2a ztd/g-once/istio-proxy: runs istio/proxyv2@${proxy##*@} in a container release ztd-sc does not declare"
expect "a declared native sidecar that runs once fails" has "$o/cases.md" "FAIL  2a ztd/g-once/side: runs as a container of kind init, and release ztd-sc declares it as sidecar"
expect "  the declared native sidecar passes" has "$o/cases.md" "PASS  2a ztd/f-val/side: participant@222222222222 is the v9.9.9-rc.5 image"
expect "an init container the chart renders as a native sidecar fails" has "$o/cases.md" "FAIL  2a ztd/g-once2/side2: runs as a container of kind init, and its chart in this tree (deployment/helm/tcr) renders it as sidecar"
expect "a controller of another UID fails" has "$o/cases.md" "FAIL  2a ztd/h-uid: its controller ReplicaSet/ztd-h-1 is not the ReplicaSet of the UID its reference gives"
expect "  a ReplicaSet's Deployment of another UID too" has "$o/cases.md" "FAIL  2a ztd/h-up: the controller of ReplicaSet/ztd-h2-1 Deployment/ztd-h2 is not the Deployment of the UID its reference gives"
expect "  an object of that UID, name and namespace but another kind too" has "$o/cases.md" "FAIL  2a ztd/h-kind: its controller StatefulSet/ztd-h5 is not the StatefulSet of the UID its reference gives"
expect "a controller of a kind not read here is said, not confirmed" has "$o/cases.md" "INFO  2a ztd/h-cr: its controller is a Rollout/ztd-h3, a kind not read here: not confirmed"
expect "  a ReplicaSet's too" has "$o/cases.md" "INFO  2a ztd/h-rs: the controller of ReplicaSet/ztd-h4-1 is a Rollout/ztd-h4, a kind not read here: not confirmed"
expect "  confirmed controllers say nothing" lacks "$o/cases.md" "2a ztd/a-edge: "
expect "a StatefulSet of another API group in a release is not the pod's apps/v1 StatefulSet" lacks "$o/cases.md" "ztd/h-group/app: runs"
expect "  the pod is judged by its image" has "$o/cases.md" "PASS  2a ztd/h-group/app: connector@111111111111 is the v9.9.9-rc.5 image"
expect "a pod whose controller is not confirmed is bound to no release of that kind and name" has "$o/cases.md" "PASS  2a ztd/h-unconf/app: connector@111111111111 is the v9.9.9-rc.5 image"
expect "  its controller is said" has "$o/cases.md" "INFO  2a ztd/h-unconf: its controller is a StatefulSet/ztd-h7, a kind not read here: not confirmed"
expect "  and the release's other container is not required of it" lacks "$o/cases.md" "ztd/h-unconf: release"
expect "a reference naming the UID of an object read here in another API group fails" has "$o/cases.md" "FAIL  2a ztd/h-api: its controller StatefulSet/ztd-h8 is not the StatefulSet of the UID its reference gives"
expect "  not as a kind not read here" lacks "$o/cases.md" "INFO  2a ztd/h-api:"
expect "a reference in an earlier version of the same kind is its controller, bound to its release" has "$o/cases.md" "FAIL  2a ztd/h-legacy/app: runs example/facis-zero-trust-demonstrator/connector@$D1, not the image release ztd-h6r declares for it"
expect "a CronJob a release declares in batch/v1beta1 is read" has "$o/cases.md" "FAIL  2a ztd/h-beta/app: runs example/facis-zero-trust-demonstrator/connector@$D1, not the image release ztd-h6r declares for it"
expect "two releases declaring a workload its object names neither of fail" has "$o/cases.md" "FAIL  2a ztd/l-dup/app: the releases ztd/ztd-dup1, ztd/ztd-dup2 each declare Deployment/ztd-dup in ztd, and its Helm annotations name none of them"
expect "  the release the object names is the one bound: its image passes" has "$o/cases.md" "PASS  2a ztd/l-dupw/app: connector@111111111111 is the v9.9.9-rc.5 image"
expect "  and the other's container is not required" lacks "$o/cases.md" "ztd/l-dupw: release"
expect "  named the other way, the other's image is required" has "$o/cases.md" "FAIL  2a ztd/l-dupx/app: runs example/facis-zero-trust-demonstrator/connector@$D1, not the image release ztd-dup2 declares for it"
expect "  and its container too" has "$o/cases.md" "FAIL  2a ztd/l-dupx: release ztd-dup2 declares the container extra in Deployment ztd-dupx, and this running pod has none"
expect "  a conflict says nothing of a missing container" lacks "$o/cases.md" "ztd/l-dup: release"
expect "a container its chart renders on a demonstrator image is read over HTTP, whatever image its release declares" has "$o/cases.md" "PASS  3a ztd/i-r/tcr: /readyz 200"

# Controllers missing from the API's lists (owners.exact: none listed): a finished pod is not judged,
# a pod being deleted is said, a same-named kind of another API group is not read here.
gone=$work/gone
zone "$gone"; touch "$gone/owners.exact"
{
  OWNER=Job/ztd-old-1 pod k-done "" Succeeded "$repo/connector@$D1" "$repo/connector@$D1" null
  OWNER=ReplicaSet/ztd-old-2 pod k-del "" Running "$repo/connector@$D1" "$repo/connector@$D1" null | jq '.metadata.deletionTimestamp = "2026-12-15T10:00:00Z"'
  OWNER=ReplicaSet/ztd-old-3 pod k-gone "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
  OWNER=StatefulSet/ztd-kruise OAPI=apps.kruise.io/v1beta1 pod k-kruise "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
} | pods "$gone"
run "$gone" out-gone --manifest rc5 --tag v9.9.9-rc.5
o=$work/out-gone
expect "a finished pod whose Job is gone is not judged" lacks "$o/cases.md" "2a ztd/k-done: "
expect "a pod being deleted whose ReplicaSet is gone is said, not failed" has "$o/cases.md" "INFO  2a ztd/k-del: its controller ReplicaSet/ztd-old-2 is not the ReplicaSet of the UID its reference gives, the pod is being deleted"
expect "a running pod whose ReplicaSet is gone fails" has "$o/cases.md" "FAIL  2a ztd/k-gone: its controller ReplicaSet/ztd-old-3 is not the ReplicaSet of the UID its reference gives"
expect "a StatefulSet of another API group is not read here" has "$o/cases.md" "INFO  2a ztd/k-kruise: its controller is a StatefulSet/ztd-kruise, a kind not read here: not confirmed"

# ---- runs that must not judge -------------------------------------------------------------------
stopped() { # what out: exit 2 and nothing written to out
  expect "$1: exit 2" [ "$rc" = 2 ]
  expect "  and no records" [ ! -e "$work/$2" ]
}
UID_WANTED=uid-2 run "$good" out-uid --manifest rc5 --tag v9.9.9-rc.5
stopped "another cluster" out-uid
expect "  it says so" has "$log" "is not the expected cluster"
cp -R "$work/rc5" "$work/rc5-tampered"
jq '.images[0].digest = "'"$X"'"' "$work/rc5/release-manifest.json" >"$work/rc5-tampered/release-manifest.json"
run "$good" out-tamper --manifest rc5-tampered --tag v9.9.9-rc.5
stopped "a tampered manifest" out-tamper
run "$good" out-tag --manifest rc5 --tag v9.9.9-rc.4
stopped "a manifest of another release than --tag" out-tag
expect "  it says which" has "$log" "it is that of 'v9.9.9-rc.5', not v9.9.9-rc.4"
run "$good" out-ktag --manifest rc5 --tag v9.9.9-rc.5 --known known --known-release rc2 --known-tag v9.9.9-rc.1 --known-namespace ztd --known-releases ztd-connector
stopped "a known release other than --known-tag" out-ktag
manifest "$work/rc5-evil" v9.9.9-rc.5 '[]' docs/contracts/keys/evil.pub
KEY="" run "$good" out-key --manifest rc5-evil --tag v9.9.9-rc.5
stopped "a manifest naming a key that is not a release key" out-key
expect "  it says so" has "$log" "not one of the committed release keys"
KEY="" run "$good" out-interim --manifest rc5 --tag v9.9.9-rc.5
stopped "a manifest naming no key, verified against the interim key" out-interim
expect "  the interim key was the one tried" has "$log" "does not verify against docs/contracts/keys/interim-cosign.pub"
run "$good" out-args --manifest rc5 --tag v9.9.9-rc.5 --known known --known-release rc2 --known-tag v9.9.9-rc.2 --known-releases ztd-connector
stopped "--known without --known-namespace" out-args
run "$good" out-args3 --manifest rc5 --tag v9.9.9-rc.5 --known known --known-release rc2 --known-tag v9.9.9-rc.2 --known-namespace ztd
stopped "--known without --known-releases" out-args3
run "$good" out-args4 --manifest rc5 --tag v9.9.9-rc.5 --known known --known-release rc2 --known-tag v9.9.9-rc.2 --known-namespace ztd --known-releases 'ztd-connector,ztd-*'
stopped "--known-releases with a pattern" out-args4
run "$good" out-norel-file --manifest rc5 --tag v9.9.9-rc.5 --known known --known-release rc2 --known-tag v9.9.9-rc.2 --known-namespace ztd --known-releases ztd-connector,ztd-postgres
stopped "--known-releases naming a release with no values file" out-norel-file
expect "  it says which" has "$log" "holds no ztd-postgres.yaml"
run "$good" out-kns --manifest rc5 --tag v9.9.9-rc.5 --known known --known-release rc2 --known-tag v9.9.9-rc.2 --known-namespace theirs --known-releases ztd-connector
stopped "--known-namespace outside the project's namespaces" out-kns
run "$good" out-nsarg --manifest rc5 --tag v9.9.9-rc.5 --namespaces 'ztd-train,Other'
stopped "--namespaces with a name that is no namespace name" out-nsarg
run "$good" out-nozone --manifest rc5 --tag v9.9.9-rc.5 --zone zone-x
stopped "a zone this tree has no file for" out-nozone
expect "  it says so" has "$log" "--zone zone-x: HEAD has no deployment/helm/ztd/zones/zone-x.yaml"
run "$good" out-args2 --manifest rc5
stopped "no --tag" out-args2
cp -R "$good" "$work/down"; touch "$work/down/pods.down"
run "$work/down" out-down --manifest rc5 --tag v9.9.9-rc.5
stopped "the pods could not be listed" out-down
cp -R "$good" "$work/broken"; echo '{"items": [' >"$work/broken/workloads.json"
run "$work/broken" out-broken --manifest rc5 --tag v9.9.9-rc.5
stopped "an unexpected error half-way (a workload list that is not JSON)" out-broken
expect "  it says it stopped" has "$log" "stopped by an unexpected error"
cp -R "$good" "$work/norel"; jq '[.[] | select(.namespace == "theirs" or .name == "ztd-mesh")]' "$good/helm.json" >"$work/norel/helm.json"
run "$work/norel" out-norel --manifest rc5 --tag v9.9.9-rc.5 "${known[@]}"
expect "no release of the reference charts in the project's namespaces fails, whatever runs elsewhere" \
  bash -c '[ "$2" = 1 ] && grep -qF "FAIL  2c no Helm release of a chart of v9.9.9-rc.5 in the project" "$1/cases.md"' _ "$work/out-norel" "$rc"
check_real=$check
tree "$work/norepo"; check=$work/norepo/scripts/verify-zone-dependencies/check.sh
run "$good" out-norepo --manifest rc5 --tag v9.9.9-rc.5 "${known[@]}"
stopped "a tree git cannot read" out-norepo
expect "  it says so" has "$log" "git cannot read HEAD:scripts/tools/pins.env"
tree "$work/repo3"; printf '\nenvoy envoy-runtime other\n' >>"$work/repo3/scripts/verify-zone-dependencies/image-aliases"
git -C "$work/repo3" init -q; commit "$work/repo3"; check=$work/repo3/scripts/verify-zone-dependencies/check.sh
run "$good" out-alias --manifest rc5 --tag v9.9.9-rc.5 "${known[@]}"
stopped "an image alias line with a third name" out-alias
expect "  it says so" has "$log" "scripts/verify-zone-dependencies/image-aliases: 'envoy envoy-runtime other' is not an image name and the one accepted in its place"
tree "$work/repo2"; echo "The image docker.io/library/ldap:1@$U, named in a document." >"$work/repo2/deployment/helm/NOTES.md"
git -C "$work/repo2" init -q; commit "$work/repo2"; check=$work/repo2/scripts/verify-zone-dependencies/check.sh
# A chart that is not committed pins nothing.
mkdir -p "$work/repo2/deployment/helm/zz-local"; echo "image: {repository: $repo/evil, digest: \"$X\"}" >"$work/repo2/deployment/helm/zz-local/values.yaml"
cp -R "$good" "$work/evil"; { jq -c '.items[]' "$good/pods.json"; pod p-evil "" Running "$repo/evil@$X" "$repo/evil@$X" null; } | pods "$work/evil"
run "$work/evil" out-evil --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
expect "a chart's pin that is not committed is no mirror" \
  bash -c '[ "$2" = 1 ] && grep -qF "FAIL  2a ztd/p-evil/app: evil@999999999999 is neither" "$1/cases.md"' _ "$work/out-evil" "$rc"
# Nor one staged and not committed: the pins are HEAD's; nor a third-party digest, nor a zone list.
echo "evil2: {repository: $repo/evil2, digest: \"$X\"}" >>"$work/repo2/deployment/helm/tcr/values.yaml"
echo "docker.io/library/memcached:1@$X" >>"$work/repo2/deployment/helm/values/fixture-pins.txt"
printf '\nenvoy participant\n' >>"$work/repo2/scripts/verify-zone-dependencies/image-aliases"
printf '\nztd-staged\n' >>"$work/repo2/scripts/verify-zone-dependencies/zones/zone-t.namespaces"
git -C "$work/repo2" add -A
cp -R "$good" "$work/evil2"; { jq -c '.items[]' "$good/pods.json"; pod p-evil2 "" Running "$repo/evil2@$X" "$repo/evil2@$X" null
  pod p-memc ztd-cache Running "docker.io/library/memcached:1@$X" "docker.io/library/memcached@$X" null
  pod p-doc ztd-cache Running "docker.io/library/ldap:1@$U" "docker.io/library/ldap@$U" null
  OWNER=ReplicaSet/ztd-guard2-1 pod p-gswap "" Running "$repo/participant@$D2" "$repo/participant@$D2" null | named envoy; } | pods "$work/evil2"
owns "$work/evil2" ztd ReplicaSet/ztd-guard2-1 Deployment/ztd-guard2
jq '. + [{namespace: "ztd", name: "ztd-guard2", chart: "guard-0.1.0", status: "deployed", revision: 1}]' "$good/helm.json" >"$work/evil2/helm.json"
declares "$work/evil2" ztd ztd-guard2 Deployment ztd-guard2 envoy "$repo/participant@$D2"
AS=renders declares "$work/evil2" ztd ztd-guard2 Deployment ztd-guard2 envoy "$repo/envoy@$D2"
run "$work/evil2" out-evil2 --manifest rc5 --tag v9.9.9-rc.5 --zone zone-t --namespaces ztd-train "${known[@]}"
expect "  nor a pin staged and not committed" \
  bash -c '[ "$2" = 1 ] && grep -qF "FAIL  2a ztd/p-evil2/app: evil2@999999999999 is neither" "$1/cases.md"' _ "$work/out-evil2" "$rc"
expect "  nor a third-party digest" has "$work/out-evil2/cases.md" "FAIL  2a ztd/p-memc/app: memcached@999999999999 runs the digest it is referenced by, which this tree pins for no deployment"
expect "  nor a digest a document names" has "$work/out-evil2/cases.md" "FAIL  2a ztd/p-doc/app: ldap@666666666666 runs the digest it is referenced by, which this tree pins for no deployment"
expect "  nor a namespace of a zone list" lacks "$work/out-evil2/cases.md" "ztd-staged"
expect "  nor an image alias" has "$work/out-evil2/cases.md" "FAIL  2a ztd/p-gswap/envoy: runs participant, not the image expected there for deployment/helm/guard (envoy, or in its place envoy-runtime,"
echo 'image: [' >"$work/repo2/deployment/helm/tcr/values.yaml"
commit "$work/repo2" broken
run "$good" out-nocharts --manifest rc5 --tag v9.9.9-rc.5 "${known[@]}"
check=$check_real
stopped "charts whose values cannot be read" out-nocharts
expect "  it says so" has "$log" "the charts' pins could not be read from deployment/helm"
cp -R "$good" "$work/nomanifest"; touch "$work/nomanifest/manifest.down"
run "$work/nomanifest" out-nomanifest --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
stopped "a release whose manifest cannot be read" out-nomanifest
expect "  it says which" has "$log" "the manifest of release ztd/ztd-connector (revision 3) could not be read"
cp -R "$good" "$work/badmanifest"; echo 'kind: [' >"$work/badmanifest/manifests/ztd.ztd-tcr.yaml"
run "$work/badmanifest" out-badmanifest --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
stopped "a release manifest that is not YAML" out-badmanifest
expect "  it says which" has "$log" "the manifest of release ztd/ztd-tcr could not be read as YAML"
mkdir -p "$work/out-theirs"; echo keep >"$work/out-theirs/theirs"; echo PASS >"$work/out-theirs/verdict.txt"
run "$good" out-theirs --manifest rc5 --tag v9.9.9-rc.5
expect "an --out with someone else's files is refused (exit 2)" [ "$rc" = 2 ]
expect "  and left as it was" has "$work/out-theirs/theirs" keep

echo "$((cases - failures))/$cases cases passed"
exit "$failures"
