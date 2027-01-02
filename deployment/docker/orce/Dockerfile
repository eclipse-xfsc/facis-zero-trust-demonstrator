# First-party ORCE image for the FACIS ZTD deployment workflow: upstream ORCE plus the pinned
# Helm (built from source) and kubectl the lifecycle Builder Node needs, the node itself, its
# flow, the lifecycle script with the TRAIN publication step it calls, and the lifecycle fixture
# chart. Built with the repository root as the context:
#
#   docker build --platform linux/amd64 -f deployment/docker/orce/Dockerfile .
#
# Unlike the upstream image it does not run as root, removes the unauthenticated file browser
# rather than starting it, takes the Alpine security updates, and has no built-in credentials
# (see settings.js).

# Helm is built from its tagged source on a pinned Go toolchain (the first-party services'
# or a later patch of it), not from the release archive: a release binary carries the Go standard
# library of its release day until the next Helm release, and the image scan fails on every
# standard-library CVE fixed in between. Here a Go fix is a change of this one pin. The stage
# runs on the build host's platform and cross-compiles for linux/amd64.
# Override x/net to v0.65.0 to address the tagged Helm source's vulnerable version.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS helm

ARG HELM_VERSION=v4.3.2
ARG HELM_COMMIT=8346aaa55e7161f7c547212d0a87f01367976727

# The clone is checked against the commit the tag names; the linker flags are those of Helm's
# own Makefile for a tagged, clean tree, so `helm version` reports the release as upstream's does.
RUN set -eux; \
    git clone --depth 1 --branch "${HELM_VERSION}" https://github.com/helm/helm.git /src; \
    cd /src; \
    [ "$(git rev-parse HEAD)" = "${HELM_COMMIT}" ]; \
    go get golang.org/x/net@v0.65.0; \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
      -ldflags "-w -s \
        -X helm.sh/helm/v4/internal/version.version=${HELM_VERSION} \
        -X helm.sh/helm/v4/internal/version.metadata= \
        -X helm.sh/helm/v4/internal/version.gitCommit=${HELM_COMMIT} \
        -X helm.sh/helm/v4/internal/version.gitTreeState=clean" \
      -o /out/helm ./cmd/helm

FROM ecofacis/xfsc-orce:2.0.15@sha256:cd1ca5f52fb3f907daebc5e1de0dc2032b14d1541b246cedde79b03a47a30973 AS orce

ARG KUBECTL_VERSION=v1.35.10
ARG KUBECTL_SHA256=c49a28f1f4efc4d475ed05f47f2ce8e563bf7bef69ed77fe1b924ea6d83b6327

USER root
COPY --from=helm /out/helm /usr/local/bin/helm
RUN set -eux; \
    cd /tmp; \
    curl -fsSLo kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl"; \
    echo "${KUBECTL_SHA256}  kubectl" | sha256sum -c -; \
    install -m 0755 kubectl /usr/local/bin/kubectl; \
    rm -f /tmp/kubectl; \
    apk upgrade --no-cache; \
    # lifecycle.sh depends on jq; the Alpine 3.23 base ships the fixed 1.8.2 (CVE-2025-48060).
    apk info -e jq; \
    rm -rf /usr/local/bin/filebrowser /data/filebrowser; \
    # ORCE 2.0.15 ships basic-auth 3, an ES module that exports parse() and no longer the function
    # Node-RED's Basic-auth middleware calls: every flow endpoint behind httpNodeAuth answered 500
    # (TypeError: basicAuth is not a function), the lifecycle command included. The middleware's one
    # require is adapted to parse(), which reads the same header the old function read. The build
    # fails when the line is not there to adapt, or the package no longer has parse().
    red=/opt/maestro/MBE/packages/node_modules/node-red/red.js; \
    grep -qF "var basicAuth = require('basic-auth');" "$red"; \
    (cd "$(dirname "$red")" && node -e "if (typeof require('basic-auth').parse !== 'function') process.exit(1)"); \
    sed -i "s|var basicAuth = require('basic-auth');|var basicAuthParse = require('basic-auth').parse; var basicAuth = function (req) { var header = req \&\& req.headers \&\& req.headers.authorization; return typeof header === 'string' ? basicAuthParse(header) : undefined; };|" "$red"; \
    grep -qF "var basicAuthParse = require('basic-auth').parse;" "$red"; \
    # The upstream image also copies in a Docker engine (not an Alpine package) that nothing in ORCE
    # uses; it goes, with its vulnerable Go binaries.
    rm -rf /usr/bin/docker /usr/bin/dockerd /usr/bin/docker-proxy /usr/bin/containerd \
           /usr/bin/containerd-shim-runc-v2 /usr/bin/runc /usr/libexec/docker; \
    # The upstream demo flows carry a live cloud API token, and their encrypted credentials ship
    # with the key that decrypts them (.config.runtime.json). This image loads its own flow file,
    # and ORCE generates a fresh runtime key at first start. Upstream sessions, user settings and
    # caches go too.
    rm -f /data/flows.json /data/.flows.json.backup /data/flows_cred.json /data/.flows_cred.json.backup \
          /data/.config.runtime.json /data/.config.runtime.json.backup /data/.sessions.json \
          /data/.config.users.json /data/.config.users.json.backup; \
    rm -rf /data/.npm; \
    mv /data/settings.js /data/settings.upstream.js; \
    # The upstream settings stay as the base of ours, without their fixed or sample password hashes.
    sed -i -E 's/((password|pass): *")[$]2[aby][$][^"]*"/\1"/g' /data/settings.upstream.js; \
    # Guard: no credential store, session or password hash is left under /data outside node_modules.
    # Each check is a command substitution, so an error in find or grep fails the build (set -e)
    # instead of reading as "nothing found".
    left="$(find /data -maxdepth 1 \( -name '*cred*' -o -name '.sessions.json' -o -name '.config.runtime.json*' \))"; \
    [ -z "$left" ]; \
    hits="$(grep -rlE '[$]2[aby][$][0-9]{2}[$]|_credentialSecret' /data || [ $? -eq 1 ])"; \
    [ -z "$(printf '%s\n' "$hits" | grep -v '^/data/node_modules/' || true)" ]

COPY deployment/docker/orce/settings.js /data/settings.js
COPY flows/lifecycle.json /data/lifecycle.json
COPY ui/nodes/ztd-lifecycle/ /data/nodes/ztd-lifecycle/
COPY scripts/lifecycle.sh /opt/ztd/scripts/lifecycle.sh
# The publisher the lifecycle script runs when LIFECYCLE_PUBLISH_RECORD is set (docs/train-publish.md);
# it needs bash, curl, jq, python3 and sha256sum, and the script's own identity check openssl, all in the
# upstream image.
COPY scripts/train-publish/publish.sh scripts/train-publish/entry.tmpl.json /opt/ztd/scripts/train-publish/
COPY features/fixtures/charts/lifecycle-fixture/ /opt/ztd/charts/lifecycle-fixture/
# The tamper scenario hook (docs/scenarios.md, "Tamper"): its node behind POST /scenario/tamper, the
# worker the node runs once the viewer's operator role is checked, and the worker's kubectl probe.
# The worker writes through the publisher above and needs nothing the lifecycle script does not.
COPY ui/nodes/ztd-scenario-tamper/ /data/nodes/ztd-scenario-tamper/
COPY scripts/scenario-tamper/tamper.sh scripts/scenario-tamper/probe-kubectl.sh /opt/ztd/scripts/scenario-tamper/

RUN chown -R node-red:node-red /data && chmod 0755 /opt/ztd/scripts/lifecycle.sh /opt/ztd/scripts/train-publish/publish.sh \
      /opt/ztd/scripts/scenario-tamper/tamper.sh /opt/ztd/scripts/scenario-tamper/probe-kubectl.sh

# Flatten: deleting files in a layer leaves them readable in the layers below, and the upstream
# layers carry the demo flows' live credential. Only the cleaned filesystem is shipped.
FROM scratch
COPY --from=orce / /
ENV PATH=/usr/src/node-red/node_modules/.bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    NODE_PATH=/usr/src/node-red/node_modules:/data/node_modules \
    HOME=/data
WORKDIR /data
USER node-red
EXPOSE 1880
ENTRYPOINT ["node", "/opt/maestro/MBE/packages/node_modules/node-red/red.js", "--userDir", "/data/", "--settings", "/data/settings.js"]
CMD []
