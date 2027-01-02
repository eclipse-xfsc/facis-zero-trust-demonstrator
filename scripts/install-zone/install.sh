#!/usr/bin/env bash
# Install one cluster of the demonstrator from its zone file, as a sequence of Helm releases, each
# through the deployment lifecycle step (scripts/lifecycle.sh: server-side dry run, then helm upgrade
# --install --wait with rollback on failure), each waiting on the previous. The zone file's zone.role
# and mesh.mode choose the sequence:
#   participant, mesh.mode sidecar (or absent)   the sidecar path below (zone A, zone B, kind)
#   participant, mesh.mode ambient               the ambient path below
#   demonstrator, mesh.mode none                 the demonstrator releases below (kind)
#   demonstrator, mesh.mode ambient              the demonstrator cluster (IONOS, ADR-0018): the
#                                                ambient path's releases 1-6 (its umbrella is ztd),
#                                                then the demonstrator releases 2-5
#
# The sidecar path (mesh.mode sidecar, or absent: the participant zones and the kind zone, ADR-0009),
# ten releases, eleven with the admission release:
#   1 ztd          ztd-system    the umbrella: plane namespaces (with spire-system and istio-system),
#                                default deny, declared openings, allow matrix
#   2 spire-crds   spire-system  the SPIRE controller-manager's CRDs        (upstream, pinned)
#   3 spire        spire-system  server, agents, CSI driver, controller-manager (upstream, pinned)
#   4 istio-base   istio-system  Istio's CRDs                                (upstream, pinned)
#   5 istiod       istio-system  the mesh control plane, sidecar mode, SPIRE as certificate source
#   6 istio-cni    istio-system  the Istio CNI plugin, chained behind the cluster's CNI
#   7 zone-policy  istio-system  ClusterSPIFFEID, STRICT PeerAuthentication, the mesh default deny,
#                                one allow rule per allow-matrix row and intra-plane pair, the
#                                denial log, identity-band checks
#   8 ztd-openbao  ztd-mgmt      OpenBao, its bootstrap Job and verification hook, and the allow
#                                rules of its own pairs (project chart wrapping the upstream openbao
#                                chart, built from its Chart.lock, pinned by digest); after
#                                zone-policy, so its pods are created with a sidecar and an SVID
#   9 otel-node    ztd-otel-node the node collectors: a host-network DaemonSet that reads every pod's
#                                logs and scrapes its node's SPIRE agent on the loopback (upstream
#                                OpenTelemetry Collector chart, pinned)
#  10 otel-gateway ztd-mgmt      the zone gateway: OTLP from the workloads and the proxies, the SPIRE
#                                server and controller-manager scrapes, node readiness, the
#                                revocation probe (same chart); meshed, with an SVID
# Both telemetry releases export to the demonstrator cluster's entry (telemetryExport.entry) with the
# zone's client certificate, the Secret telemetryExport.clientSecret in ztd-otel-node and in the
# management namespace, which the demonstrator role's step telemetry-client-certs creates; `install`
# stops before otel-node when that Secret is missing (install the umbrella first, so the namespaces
# exist, then run telemetry-client-certs from the demonstrator side, then install again).
#  11 ztd-guard    guard.namespace  only when the zone file sets guard.install (participant role): the
#                                namespace guard, its policy evaluator and their identity and network
#                                controls (deployment/helm/guard), from the zone file's guard.values,
#                                with zone.trustDomain; the namespace is the umbrella's or the slice's
#     ztd-tenant-<name>  <name>  one per tenant when the zone file sets tenants.install (participant
#                                role, ZT-53): the tenant's identities, credentials, policy ownership
#                                and data service (deployment/helm/tenant), from tenants.values, each
#                                tenant's Participant opened to the other tenants' guards; the
#                                namespace is the zone file's planes.extra entry of that name
#     ztd-guard-<name>   <name>  after each, when the zone file also sets tenants.guard.install: the
#                                tenant's guard and policy evaluator (deployment/helm/guard, tenant
#                                mode) from tenants.guard.values: target tenant <name>, its policy's
#                                member that tenant's Participant, the other tenants' denied by policy
#     ztd-estserver  estserver.namespace  only when the zone file sets estserver.install (participant
#                                role), which it must when it installs the attester: the zone's
#                                enrolment server, CMC's estserver, serving the attester its signed
#                                reference metadata (deployment/helm/estserver), from estserver.values;
#                                its namespace is the attester's
#     ztd-cmcd     cmcd.namespace   only when the zone file sets cmcd.install (participant role): the
#                                zone's attester, CMC's cmcd with the software driver, over the zone's
#                                provisioned material and the metadata it fetches from the enrolment
#                                server (deployment/helm/cmcd), from cmcd.values
# The attester runs over the zone's signed material: the Secret cmcd.values.materialSecret (the
# measurement log, the metadata CA, the enrolment server's certificate) and the signed metadata the
# enrolment server serves from the ConfigMap estserver.values.metadataConfigMap. The step
# attestation-material writes both from the pipeline's output after verifying it against the metadata
# CA and the zone's configuration in Git, and creates the enrolment server's TLS Secret
# (estserver.values.tlsSecret, self-signed) when the zone has none (docs/attestation-provisioning.md).
# With ATTESTATION_MATERIAL set, `install` runs that step before ztd-estserver. Without it, `install` takes the material already in
# the zone as it is, without verifying it again: it says what the Secret records (zone, signing time,
# end of validity), and stops before ztd-estserver when the Secret or the metadata ConfigMap is
# missing, cannot be read, was delivered for another zone, or its material has expired.
#     ztd-tcr      tcr.namespace    only when the zone file sets tcr.install (participant role): the
#                                zone's TRAIN Trust Content Resolver (deployment/helm/tcr), from
#                                tcr.values, in the management plane (tcr.namespace must be its
#                                namespace: the destination of the lane atls-gateway-to-tcr), before
#                                the gateway; while it is installed, a gateway whose train check is on
#                                must ask it, at http://tcr.<tcr.namespace>.svc.cluster.local:<port>
#     ztd-atls-gateway  atlsGateway.namespace  only when the zone file sets atlsGateway.install
#                                (participant role): the attested-channel gateway, its roles, policies
#                                and startup check (deployment/helm/atls-gateway), from
#                                atlsGateway.values, with zone.trustDomain and the zone's attestation
#                                configuration from deployment/attestation/<zone.name>.json
#     ztd-status-list, ztd-verification-service, ztd-seed-credential, ztd-scenario-hooks
#                                <block>.namespace  each only when the zone file sets statusList,
#                                verificationService, seedCredential or scenarioHooks .install
#                                (participant role), in that order: the live revocation and reset of the
#                                scenario hooks (docs/scenario-hooks.md), from each block's values with the
#                                zone's one demonstrator issuer, key and list (demonstrator) and the
#                                canonical status-list URI derived from them; stops without
#                                demonstrator.issuer and demonstrator.statusList
#  12 gatekeeper   gatekeeper-system  only when the zone file sets admission.install (either role, after
#                                its last release): the admission release of the umbrella chart -
#                                Gatekeeper, the image-verification provider, the admission policy and
#                                the admission pool
#
# The admission release is the umbrella chart installed a second time, into Gatekeeper's namespace,
# with Gatekeeper's values (deployment/admission/gatekeeper-values.yaml), its image pins
# (scripts/tools/pins.env) and the ztd-webhook-scope post-renderer, which limits both Gatekeeper
# webhooks to the namespaces labelled facis.ztd/admission-proof=true. On a first install it goes in
# four stages, each a deploy of the same release waiting on the one before: Gatekeeper; the provider,
# the constraint templates and the exemptions; the constraints, once Gatekeeper has generated their
# CRDs; the admission pool, once every Ready webhook replica enforces every constraint. A stage whose
# successor's condition already holds is skipped, so an upgrade is one deploy. Admission objects that
# scripts/admission/install.sh installed (releases gatekeeper, admission, admission-pool) are adopted
# only with ADMISSION_ADOPT=1 (helm --take-ownership, docs/umbrella-chart.md); the records of the old
# releases are dropped afterwards, their objects kept.
#
# The demonstrator cluster (zone.role demonstrator: IONOS; on kind ci/demonstrator-values.yaml, in
# the same cluster as the kind zone) without a mesh is five releases and one step, all into the
# backends' namespace (observabilityBackends.namespace) except the umbrella. In ambient mode (IONOS)
# the ambient path's six releases come first, its umbrella `ztd` rendering the plane namespaces and
# the backends' namespace together, and releases 2-5 below follow them:
#   1 ztd-demonstrator  ztd-system   the umbrella in its demonstrator role: the backends' namespace,
#                                    its default deny and the entry's listeners. Named so only
#                                    without a mesh, where on kind it shares the cluster with the kind
#                                    zone's `ztd`; in ambient mode the umbrella is `ztd`
#   2 telemetry-issuers              the telemetry CA as cert-manager resources: root, server
#                                    certificate, one intermediate and one client certificate per zone
#                                    (project chart deployment/helm/telemetry-issuers; needs
#                                    cert-manager on the cluster)
#   3 otel-entry                     the receiving collector: one mutual-TLS listener per zone
#   4 prometheus                     metrics by remote write, the alert rules (upstream, pinned);
#                                    a rule in the firing state is the alert
#   5 jaeger                         traces, Badger on a persistent volume (upstream, pinned)
#     telemetry-client-certs         copies each zone's client certificate into that zone, when
#                                    TELEMETRY_ZONES names the zones (also a command of its own)
# The logs of every zone end in files on the entry's volume (otel-entry-logs, one file per zone,
# rotated by size); no log query service is installed.
#
# The ambient path (mesh.mode ambient: the demonstrator cluster on Calico, without SPIRE, ADR-0018),
# six releases, Istio from its own pin (ISTIO_AMBIENT_VERSION), no SPIRE and no OpenBao:
#   1 ztd          ztd-system    the umbrella, with the declared CNI derogation (cni.derogation); on
#                                the demonstrator cluster also the backends' namespace
#   2 istio-base   istio-system  Istio's CRDs
#   3 istiod       istio-system  the mesh control plane, ambient profile, istiod's own CA
#   4 istio-cni    istio-system  the Istio CNI agent, ambient on, chained behind the cluster's CNI
#   5 ztunnel      istio-system  the ambient data plane, one per node
#   6 zone-policy  istio-system  the STRICT PeerAuthentication, no injected proxy in the planes, the
#                                allow-matrix lanes' ports enforced by ztunnel (spire.enabled false;
#                                the zone's allow matrix as lanePorts), the mesh default deny, one
#                                allow rule per allow-matrix row and intra-plane pair (L7 owner
#                                none), the denial log; no mesh tracing (tracing.enabled false)
#
# Last on every path and in either role, only when the zone file sets admission.install:
#     gatekeeper   gatekeeper-system  the admission release of the umbrella chart - Gatekeeper, the
#                                image-verification provider, the admission policy and the admission pool
#
# The admission release is the umbrella chart installed a second time, into Gatekeeper's namespace,
# with Gatekeeper's values (deployment/admission/gatekeeper-values.yaml), its image pins
# (scripts/tools/pins.env) and the ztd-webhook-scope post-renderer, which limits both Gatekeeper
# webhooks to the namespaces labelled facis.ztd/admission-proof=true. On a first install it goes in
# four stages, each a deploy of the same release waiting on the one before: Gatekeeper; the provider,
# the constraint templates and the exemptions; the constraints, once Gatekeeper has generated their
# CRDs; the admission pool, once every Ready webhook replica enforces every constraint. A stage whose
# successor's condition already holds is skipped, so an upgrade is one deploy. Admission objects that
# scripts/admission/install.sh installed (releases gatekeeper, admission, admission-pool) are adopted
# only with ADMISSION_ADOPT=1 (helm --take-ownership, docs/umbrella-chart.md); the records of the old
# releases are dropped afterwards, their objects kept.
#
# Usage:
#   scripts/install-zone/install.sh install [release...]
#                                                    install or upgrade the zone (idempotent); with
#                                                    release names, only those, in plan order
#   scripts/install-zone/install.sh plan             list the steps; touches no cluster
#   scripts/install-zone/install.sh render [release...]
#                                                    render the releases from the pinned charts and
#                                                    the merged values; touches no cluster (CI);
#                                                    an unknown release name is an error
#   scripts/install-zone/install.sh uninstall        uninstall in reverse order (the last release
#                                                    first: gatekeeper when installed); before
#                                                    spire, waits for the pods that are ending with
#                                                    a SPIFFE CSI volume mounted
#   scripts/install-zone/install.sh telemetry-client-certs
#                                                    demonstrator role: copy each zone's client
#                                                    certificate into that zone (TELEMETRY_ZONES)
#   scripts/install-zone/install.sh attestation-material
#                                                    participant role: verify the zone's signed
#                                                    attestation material, deliver it to the
#                                                    zone's attester (ATTESTATION_MATERIAL) and
#                                                    restart an attester that is running
#   scripts/install-zone/install.sh help             this text (also -h, --help)
#
# Environment:
#   ZONE_VALUES   zone file             (default: deployment/helm/ztd/ci/values.yaml, the kind zone)
#   ZONE_VALUES_EXTRA  an install-time values file layered over the zone file, for the values that
#                 exist only on the day of an install and stay out of Git (the attested gateway's
#                 tlsSecret, trustCaCert, ingress.sourceRanges, egress.enabled, egress.peer.address,
#                 loadBalancerIP, atlsGateway.install). Merged once, before anything reads the zone
#                 file, as Helm merges two -f files: maps merge key by key, anything else (a list, a
#                 scalar, null) replaces; every value keeps its text and quoting. Every step then
#                 reads the merged document. The run names the file and the keys it set, never their
#                 values; a file that is missing, unreadable, not YAML or not a map stops the run.
#                 Read once, so <(...) works. Unset or empty: the zone file alone, as before.
#   ZONE_OVERLAY  a second file deep-merged over the zone file (its lists replace the zone file's),
#                 for facts kept out of the repository: CI renders zones/ionos.yaml with
#                 deployment/helm/ztd/ci/ionos.overlay.yaml (documentation-range addresses, the
#                 API endpoints' and the zones' egress range); the
#                 operator installs the demonstrator cluster from a local, uncommitted copy of
#                 zones/ionos.yaml that holds the API endpoint addresses and the zones' egress ranges.
#                 It may set networkPolicy.kubeApi.cidrs and observabilityBackends.entry.sourceRanges
#                 only; an overlay that sets any other key (mesh.mode among them) is refused.
#                 The restriction is the overlay's alone: ZONE_VALUES_EXTRA, layered after it, is
#                 not limited to these keys (mesh.mode and mesh.revision stay refused by zone_mesh),
#                 and CI renders neither the local copy nor that file.
#   KUBE_CONTEXT  kubectl context       (default: kind-ztd)
#   STEP_TIMEOUT  timeout per release   (default: 10m)
#   RENDER_DIR    with `render`, write each release's manifest there as <release>.yaml, and the
#                 values it was rendered with as <release>.values.yaml
#   INSTALL_ZONE_CACHE  where the pinned charts and the built OpenBao dependency are kept
#                       (default: ~/.cache/ztd-install-zone)
#   ADMISSION_ADOPT=1   let the admission release adopt the objects of scripts/admission/install.sh
#   TELEMETRY_ZONES     demonstrator role: the zones whose client certificate telemetry-client-certs
#                       copies, as <zone>=<kubectl context>[,...] (kind: kind=kind-ztd); each
#                       certificate goes into ztd-otel-node and the management namespace
#                       (TELEMETRY_ZONE_MGMT_NAMESPACE, default ztd-mgmt) of that context; the key
#                       passes through a temporary directory that is removed, never the repository
#   ATTESTATION_MATERIAL  participant role: the directory of the pipeline's signed attestation
#                       material, one sub-directory per zone as scripts/attestation-provision/sign.sh
#                       writes it (a release's attestation-<zone>.tar.gz unpacked there, or sign.sh's
#                       own output); the zone's is <dir>/<zone.name>
#   ATTESTATION_CA        the metadata CA certificate the material must be signed under, which the
#                       attester verifies against and, unless the zone file gives one
#                       (atlsGateway.values.attestation.metadataCaCert), the gateway too
#                       (default: docs/contracts/keys/interim-metadata-ca.crt, which is in the
#                       repository once the key ceremony's certificates are committed; give the same
#                       value on every later install of the gateway)
#   ATTESTATION_CONFIG_DIR  the zones' attestation configuration (default: deployment/attestation)
#   ATTESTATION_PROVISION   the attestation-provision command, as words (default: the command
#                       built from this repository's cmd/attestation-provision, which needs go)
#   LIFECYCLE_PUBLISH_RECORD, LIFECYCLE_VERIFY_RECORD  the attested gateway's measurement record, one of
#                       the two for every install of ztd-atls-gateway (scripts/lifecycle.sh, ZT-35):
#                       this run publishes it into TRAIN, or proves that the framework's writer has,
#                       with a publication no earlier install used; no other release gets the record;
#                       with the publisher's variables (scripts/train-publish/publish.sh)
# These paths, and ZONE_VALUES_EXTRA, are taken from the directory the installer is called from.
#
# Mesh settings: the installer installs the default, unrevisioned istiod, in sidecar mode (with the
# Istio CNI plugin with ambient off) or in ambient mode (with ztunnel). It refuses, before it renders
# or installs anything, a participant zone file whose mesh.mode is anything but sidecar (absent
# counts as sidecar) or ambient, a demonstrator zone file whose mesh.mode is anything but none or
# ambient, and a zone file whose mesh.revision is set: the umbrella would label the plane namespaces
# for an injector this installer never installs. On the sidecar path it also refuses, before it
# renders istiod or zone-policy, a zone-policy whose proxySocketPolicy.proxyImage or statusPort
# differs from istiod's global.proxy.image or statusPort: the admission policy would refuse every
# injected plane pod. The ambient path injects no proxy and renders no such policy, so the check
# does not apply. And it refuses, once zone-policy is rendered (either path), a zone whose allow
# rules are not exactly one per row of the umbrella's allowMatrix and intraPlanePairs, each with the
# row's namespaces, selector, principal (or source namespace for a whole-plane source) and ports
# (pairs_coupling): the mesh layer must render what the network layer declares, and nothing else.
#
# The umbrella reads the whole zone file. The other releases read their upstream values file under
# deployment/helm/values/ (zone-policy and ztd-openbao: their chart defaults) merged with the zone
# facts they need, a scalar or a structured value (zone-policy's `pairs`: the merged allowMatrix rows
# followed by the intraPlanePairs, in the pair shape of zone-policy), written into the generated
# values file of the release, never with --set. The zone facts are read from the umbrella's defaults
# (deployment/helm/ztd/values.yaml) with the zone file on top, so a fact the umbrella defaults (the
# management namespace, the Cilium switch) needs no repeating; a fact the umbrella leaves empty
# (zone.trustDomain, zone.name, zone.storageClass) and the zone file does not state stops the run
# before anything is rendered. ztd-openbao goes into the management namespace of the same merge.
# The umbrella creates the plane namespaces the releases install into; this script creates only the
# umbrella's own release namespace, which holds only the release record and its verification job,
# and gatekeeper-system, the admission release's (Gatekeeper's own namespace), each when its release
# is wanted, both before the first release. A namespace the zone owns, such as the attested gateway's
# (atlsGateway.namespace, which the umbrella writes its lanes into even with atlsGateway.install
# false), is created by the zone's operator before the install: install
# checks, after rendering and before it changes the cluster, that every other namespace the run's
# releases write into exists or is a Namespace of the umbrella rendered in this run, and otherwise
# stops, naming the namespace and the release, with nothing changed.
# The admission release's dependencies are taken from deployment/helm/ztd/charts: run `helm
# dependency build deployment/helm/ztd` after a change to deployment/helm/admission or
# admission-pool. Needs helm, kubectl, jq, curl, python3 with PyYAML, and sha256sum or shasum;
# delivering attestation material also needs go, to build the verifier, unless ATTESTATION_PROVISION
# names a built attestation-provision.
# No release is placed on a node: the scheduler places every pod, ztd-openbao's included.
#
# The telemetry releases need two zone facts: the entry (telemetryExport.entry.address, or
# .inCluster on kind) and the revocation status-list URL (telemetryExport.revocationStatusListUrl).
# A participant zone file without either is refused before anything is rendered, whenever the run
# includes otel-node or otel-gateway. A demonstrator zone file on a cluster with a LoadBalancer is
# refused while observabilityBackends.entry.sourceRanges is empty.
set -euo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
ZONE_VALUES=${ZONE_VALUES:-$REPO/deployment/helm/ztd/ci/values.yaml}
KUBE_CONTEXT=${KUBE_CONTEXT:-kind-ztd}
STEP_TIMEOUT=${STEP_TIMEOUT:-10m}
CACHE=${INSTALL_ZONE_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/ztd-install-zone}
VALUES_DIR=$REPO/deployment/helm/values
# The attestation paths are the caller's: made absolute here, once, so that what is verified, what
# is hashed and what is delivered are the same files wherever a step runs from.
caller_path() { case $1 in /*) printf '%s\n' "$1" ;; *) printf '%s/%s\n' "$PWD" "$1" ;; esac; }
ATTESTATION_CA=$(caller_path "${ATTESTATION_CA:-$REPO/docs/contracts/keys/interim-metadata-ca.crt}")
ATTESTATION_CONFIG_DIR=$(caller_path "${ATTESTATION_CONFIG_DIR:-$REPO/deployment/attestation}")
[ -z "${ATTESTATION_MATERIAL:-}" ] || ATTESTATION_MATERIAL=$(caller_path "$ATTESTATION_MATERIAL")
[ -z "${LIFECYCLE_PUBLISH_RECORD:-}" ] || LIFECYCLE_PUBLISH_RECORD=$(caller_path "$LIFECYCLE_PUBLISH_RECORD")
[ -z "${LIFECYCLE_VERIFY_RECORD:-}" ] || LIFECYCLE_VERIFY_RECORD=$(caller_path "$LIFECYCLE_VERIFY_RECORD")
# The digest of the material in the zone, once a step knows it (material_digest).
MATERIAL_DIGEST=""
# The digest of the enrolment server's TLS certificate in the zone, once a step knows it: a new
# certificate must start new pods of both the server and the attester, like new material.
ESTSERVER_CERT_DIGEST=""

# ---- Pins (docs/dependencies.md). An upgrade changes a version and its digest here, then reruns
# ---- scripts/verify-mesh-identity/verify.sh; every Istio minor also reruns the ADR-0009 check.
# ---- The observability charts and images are pinned in scripts/tools/pins.env (exported for the
# ---- derived values below); an upgrade there reruns scripts/verify-observability/verify.sh.
set -a
# shellcheck source-path=SCRIPTDIR source=../tools/pins.env
. "$REPO/scripts/tools/pins.env"
set +a
# shellcheck source=scripts/admission/checks.sh
. "$REPO/scripts/admission/checks.sh"
SPIRE_REPO=https://spiffe.github.io/helm-charts-hardened/
SPIRE_CRDS_VERSION=0.6.1
SPIRE_CRDS_SHA256=ce982e63fc375e392b014fc99e621a55442ab886052413e9bb052f72d66580a8
SPIRE_VERSION=0.30.4   # SPIRE v1.15.5
SPIRE_SHA256=a0a442d8b03fa9b7ba733326700e64a6184a466a84ae5a07eda4332a0afd69ae
# The CSI driver the spire release runs on every node (spiffe-csi-driver in
# deployment/helm/values/spire.yaml). A volume of it is unmounted through it, so the pods that are
# ending with one mounted go before the release does (uninstall, spiffe_volumes_released).
SPIFFE_CSI_DRIVER=csi.spiffe.io
# Istio's charts come from the release archive, under manifests/charts, which is pinned by its
# published sha256: one digest covers the three charts. Istio's OCI registry
# (oci://ghcr.io/istio/release/charts) serves the same charts at 1.31.5; its Helm repository's index
# stopped at 1.31.0-rc.0 (last modified 2026-09-21).
ISTIO_VERSION=1.31.5
ISTIO_ARCHIVE_URL=https://github.com/istio/istio/releases/download/$ISTIO_VERSION/istio-$ISTIO_VERSION-linux-amd64.tar.gz
ISTIO_ARCHIVE_SHA256=043cd2de1613a7e17a9bc8337b9b382c7901ed8d4d83dc88325b816bedd8f17f
# The ambient path's own Istio (the demonstrator cluster, ADR-0018): 1.31.4 or later, the release of
# the security advisory of 6 Nov 2026, from the release archive like the zones' pin above, kept
# apart from it: the ambient mesh on the demonstrator cluster was proved on this release, and the
# zones' release moves on its own (rerunning scripts/verify-mesh-identity/verify.sh on the zones).
# It is below the zones' security floor (docs/dependencies.md). An upgrade of this pin changes the version,
# the sha256 and the image digests of deployment/helm/values/*-ambient.yaml and ztunnel.yaml, then
# reruns scripts/verify-ambient-mesh/verify.sh.
ISTIO_AMBIENT_VERSION=1.31.4
ISTIO_AMBIENT_ARCHIVE_URL=https://github.com/istio/istio/releases/download/$ISTIO_AMBIENT_VERSION/istio-$ISTIO_AMBIENT_VERSION-linux-amd64.tar.gz
ISTIO_AMBIENT_ARCHIVE_SHA256=956421eb4934c10029622b6cd96442c904548d12eadbe874fb1d1a38d5d58ccc
# The upstream openbao chart of ztd-openbao: its version in the project chart's Chart.lock, its
# archive's sha256 in deployment/helm/ztd-openbao/dependencies.sha256 (build_openbao_chart).

# ---- The steps: release, namespace, chart, values file, zone facts (<values key>=<zone key>,...),
# ---- extra lifecycle settings. "zone" as values file means the zone file itself; no values file
# ---- means the chart's defaults. A zone key written "<key>+<key>" is the concatenation of those
# ---- lists in the pair shape of zone-policy (merged_values); an empty list is a fact, not a gap. A
# ---- fact written <values key>=!<YAML> sets that literal value instead of a zone fact
# ---- (spire.enabled=!false is the boolean false).
# The sidecar path of a participant zone.
PARTICIPANT_STEPS=(
  "ztd|ztd-system|umbrella|zone||"
  "spire-crds|spire-system|spire-crds|$VALUES_DIR/spire-crds.yaml||"
  "spire|spire-system|spire|$VALUES_DIR/spire.yaml|global.spire.trustDomain=zone.trustDomain,global.spire.clusterName=zone.name,global.spire.persistence.storageClass=zone.storageClass,global.spire.caSubject.commonName=zone.trustDomain|"
  "istio-base|istio-system|istio-base|$VALUES_DIR/istio-base.yaml||"
  "istiod|istio-system|istiod|$VALUES_DIR/istiod.yaml|meshConfig.trustDomain=zone.trustDomain|"
  "istio-cni|istio-system|istio-cni|$VALUES_DIR/istio-cni.yaml||"
  "zone-policy|istio-system|zone-policy||trustDomain=zone.trustDomain,planes.management.namespace=planes.management.namespace,planes.data.namespace=planes.data.namespace,pairs=allowMatrix+intraPlanePairs,proxySocketPolicy.namespaceProxyImages=mesh.namespaceProxyImages|wait-for-jobs"
  "ztd-openbao|=planes.management.namespace|ztd-openbao||managementNamespace=planes.management.namespace,openbao.global.namespace=planes.management.namespace,openbao.server.dataStorage.storageClass=zone.storageClass,cilium.enabled=cni.cilium.enabled,cilium.kubeApi.ports=networkPolicy.kubeApi.ports,trustDomain=zone.trustDomain,mesh.mode=mesh.mode,bootstrap.serviceTokens=openbaoServiceTokens,kubernetesAuth=openbaoKubernetesAuth,openbao.server.authDelegator.enabled=openbaoKubernetesAuth.enabled|wait-for-jobs"
  "otel-node|ztd-otel-node|otel-collector|$VALUES_DIR/otel-node.yaml||"
  "otel-gateway|=planes.management.namespace|otel-collector|$VALUES_DIR/otel-gateway.yaml||"
)
# The demonstrator role: the backends. With mesh.mode ambient, the ambient path's six releases,
# umbrella `ztd` first, replace the umbrella ztd-demonstrator (select_path).
DEMONSTRATOR_STEPS=(
  "ztd-demonstrator|ztd-system|umbrella|zone||"
  "telemetry-issuers|=observabilityBackends.namespace|telemetry-issuers||serverName=observabilityBackends.entry.serverName,zones=observabilityBackends.entry.zones|"
  "otel-entry|=observabilityBackends.namespace|otel-collector|$VALUES_DIR/otel-entry.yaml||"
  "prometheus|=observabilityBackends.namespace|prometheus|$VALUES_DIR/prometheus.yaml|server.retention=observabilityBackends.retention,server.retentionSize=observabilityBackends.retentionSize,server.persistentVolume.size=observabilityBackends.volumes.prometheus,server.persistentVolume.storageClass=zone.storageClass|"
  "jaeger|=observabilityBackends.namespace|jaeger|$VALUES_DIR/jaeger.yaml||"
)
# The ambient path: no SPIRE, no OpenBao; Istio from the ambient pin, with ztunnel. zone-policy gets
# the pairs of the allow matrix as on the sidecar path (its mesh default deny holds in ambient mode
# too, enforced by ztunnel; every allow rule's L7 owner is none) and the lane ports, and no mesh
# tracing: the path has no zone gateway, and istiod-ambient.yaml defines the denial-log provider
# only.
AMBIENT_STEPS=(
  "ztd|ztd-system|umbrella|zone||"
  "istio-base|istio-system|istio-base|$VALUES_DIR/istio-base.yaml||"
  "istiod|istio-system|istiod|$VALUES_DIR/istiod-ambient.yaml|meshConfig.trustDomain=zone.trustDomain|"
  "istio-cni|istio-system|istio-cni|$VALUES_DIR/istio-cni-ambient.yaml||"
  "ztunnel|istio-system|ztunnel|$VALUES_DIR/ztunnel.yaml||"
  "zone-policy|istio-system|zone-policy||trustDomain=zone.trustDomain,spire.enabled=!false,tracing.enabled=!false,planes.management.namespace=planes.management.namespace,planes.data.namespace=planes.data.namespace,pairs=allowMatrix+intraPlanePairs,lanePorts.allowMatrix=allowMatrix,lanePorts.namespaces.management=planes.management.namespace,lanePorts.namespaces.data=planes.data.namespace|"
)
# The releases of the zone file's role and mesh mode (select_path, once the zone file is known).
STEPS=()
TELEMETRY_RELEASES=" otel-node otel-gateway "
# A namespace written "=<zone key>" is that zone fact (the management namespace of ztd-openbao and
# otel-gateway, the backends' namespace of the demonstrator releases).

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

say() { printf '%s\n' "$*"; }
die() { printf 'install-zone: %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,/^set -euo pipefail$/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }

# zone_file: the zone file must exist before anything reads it. With ZONE_OVERLAY, the zone file
# from here on is the zone file with the overlay deep-merged on top (lists replaced), written once
# into the run's work directory; ZONE_LABEL keeps the names for the output. With ZONE_VALUES_EXTRA,
# the install-time values file is then layered over it (zone_extra). Then the releases
# (load_steps).
ZONE_LABEL=
zone_file() {
  [ -n "$ZONE_LABEL" ] && return 0
  [ -f "$ZONE_VALUES" ] || die "zone file not found: $ZONE_VALUES"
  ZONE_LABEL=${ZONE_VALUES#"$REPO"/}
  if [ -n "${ZONE_OVERLAY:-}" ]; then
    [ -f "$ZONE_OVERLAY" ] || die "zone overlay not found: $ZONE_OVERLAY"
    # The only keys an overlay may set (scripts/install-zone/overlay-keys.py, which the policy checks'
    # render path runs too): the facts zones/ionos.yaml keeps out of the repository, so the mesh mode
    # and every other choice stay the zone file's own, and the path chosen here (mesh_mode) and the
    # zone file agree.
    local refusal
    refusal=$(python3 "$REPO/scripts/install-zone/overlay-keys.py" "$ZONE_OVERLAY" 2>&1) \
      || die "$refusal (the facts kept out of the repository). Nothing was rendered or installed."
    python3 - "$ZONE_VALUES" "$ZONE_OVERLAY" "$work/zone.yaml" <<'PY' || exit 1
import sys, yaml
def merge(base, top):
    if isinstance(base, dict) and isinstance(top, dict):
        out = dict(base)
        for k, v in top.items():
            out[k] = merge(base[k], v) if k in base else v
        return out
    return top
base = yaml.safe_load(open(sys.argv[1])) or {}
top = yaml.safe_load(open(sys.argv[2])) or {}
yaml.safe_dump(merge(base, top), open(sys.argv[3], "w"), sort_keys=False)
PY
    ZONE_LABEL="$ZONE_LABEL + ${ZONE_OVERLAY#"$REPO"/}"
    ZONE_VALUES=$work/zone.yaml
  fi
  zone_extra
  load_steps
}

# zone_extra: once per run, merge ZONE_VALUES_EXTRA over the zone file into one document in the
# run's directory, and point ZONE_VALUES at it, so that every reader after this - the zone facts,
# the umbrella's values, the admission release, the checks - reads the same merged zone. ZONE_FILE
# keeps the zone file as given, for what the run prints. The merge is Helm's for two -f files
# (mergeMaps): a map over a map merges key by key; any other value, a list or null included,
# replaces. It is done on the YAML nodes, not on loaded values: every scalar keeps its text and its
# quoting, so Helm reads from the merged document exactly what it reads from the two files (a quoted
# "y" stays a string, a plain 12:30 is not turned into a number). Only key paths are printed, never
# a value. The file is read once, so a process substitution (<(...)) works and leaves nothing on disk.
ZONE_FILE=$ZONE_VALUES
ZONE_EXTRA=""
zone_extra() {
  if [ -z "${ZONE_VALUES_EXTRA:-}" ] || [ -n "$ZONE_EXTRA" ]; then return 0; fi
  local extra keys
  extra=$(caller_path "$ZONE_VALUES_EXTRA")
  if [ ! -e "$extra" ] || [ -d "$extra" ]; then die "install-time values file not found: $extra (ZONE_VALUES_EXTRA)"; fi
  [ -r "$extra" ] || die "install-time values file not readable: $extra (ZONE_VALUES_EXTRA)"
  keys=$(python3 - "$ZONE_VALUES" "$extra" "$work/zone-effective.yaml" <<'PY'
import sys, yaml
from yaml.nodes import MappingNode, ScalarNode
zone_path, extra_path, out_path = sys.argv[1:]
def load(path, what):
    try:
        with open(path, encoding="utf-8") as f:
            node = yaml.compose(f, Loader=yaml.SafeLoader)
    except (OSError, yaml.YAMLError) as e:
        sys.exit(f"install-zone: {what} {path} cannot be read as YAML: {type(e).__name__}")
    if node is None:
        return MappingNode("tag:yaml.org,2002:map", [])
    if not isinstance(node, MappingNode):
        sys.exit(f"install-zone: {what} {path} is not a map of values")
    return node
def name(key):
    return key.value if isinstance(key, ScalarNode) else None
def fresh(key):
    # A key shared through an alias would carry the alias's anchor into the output; a copy does not.
    return ScalarNode(key.tag, key.value, style=key.style) if isinstance(key, ScalarNode) else key
def merge(a, b, path, keys):
    pairs = [(fresh(k), v) for k, v in a.value]
    at = {name(k): i for i, (k, _) in enumerate(pairs) if name(k) is not None}
    for k, v in b.value:
        n = name(k)
        p = f"{path}.{n}" if path else str(n)
        i = at.get(n) if n is not None else None
        if i is not None and isinstance(v, MappingNode) and isinstance(pairs[i][1], MappingNode):
            pairs[i] = (pairs[i][0], merge(pairs[i][1], v, p, keys))
            continue
        if i is None:
            at[n] = len(pairs)
            pairs.append((fresh(k), v))
        else:
            pairs[i] = (pairs[i][0], v)
        keys.append(p)
    return MappingNode(a.tag, pairs, flow_style=False)
zone = load(zone_path, "the zone file")
extra = load(extra_path, "the install-time values file")
keys = []
merged = merge(zone, extra, "", keys)
with open(out_path, "w", encoding="utf-8") as f:
    yaml.serialize(merged, f, Dumper=yaml.SafeDumper, allow_unicode=True)
print(" ".join(keys))
PY
  ) || exit 1
  ZONE_VALUES=$work/zone-effective.yaml
  ZONE_EXTRA=$extra
  printf 'install-zone: layered the install-time values file %s over the zone file %s; keys set: %s\n' \
    "$extra" "${ZONE_FILE#"$REPO"/}" "${keys:-none}" >&2
}

# load_steps: the zone file's role (zone.role; participant when absent), then its releases by role
# and mesh mode (select_path).
ROLE=""
load_steps() {
  [ -n "$ROLE" ] && return 0
  ROLE=$(zone_fact zone.role) || exit 1
  case ${ROLE:-participant} in
    participant) ROLE=participant ;;
    demonstrator) ;;
    *) die "the zone file sets zone.role \"$ROLE\"; it is participant or demonstrator" ;;
  esac
  select_path
  # The releases below take their identity from SPIRE and their caller from the sidecars' sanitised
  # XFCC (ADR-0009): only the sidecar path has both. A participant zone file in ambient mode that opts into one is
  # refused before anything is rendered or installed.
  if [ "$ROLE" = participant ] && [ "$MESH_PATH" = ambient ]; then
    local opted="" block
    for block in guard estserver cmcd tcr atlsGateway statusList verificationService seedCredential scenarioHooks tenants; do
      if [ "$(zone_fact "$block.install")" = true ]; then opted="$opted $block.install"; fi
    done
    [ -z "$opted" ] || die "the zone file sets$opted with mesh.mode $MESH_PATH: these releases need the sidecar path (SPIRE identities, the sidecars' XFCC sanitising; ADR-0009), which the $MESH_PATH path does not provide"
  fi
  # The guard, when a participant zone file opts in; "guard" as values file means the zone file's
  # guard.values (merged_values).
  if [ "$ROLE" = participant ] && [ "$(zone_fact guard.install)" = true ]; then
    STEPS+=("ztd-guard|=guard.namespace|guard|guard|trustDomain=zone.trustDomain|")
  fi
  # The zone's attester and the attested-channel gateway (docs/atls-gateway.md), when a participant
  # zone file opts in: cmcd first, in the management plane, then the gateway, in the data plane, whose
  # startup check asks cmcd for the zone's evidence. "cmcd" and "atls-gateway" as values file mean the
  # zone file's cmcd.values and atlsGateway.values (merged_values).
  # The attester fetches its signed metadata from the zone's enrolment server when it starts: a zone
  # that installs the attester installs the server too, first, in the attester's namespace (the pair
  # cmcd-to-estserver of the umbrella is inside one plane namespace).
  if [ "$ROLE" = participant ] && [ "$(zone_fact cmcd.install)" = true ]; then
    [ "$(zone_fact estserver.install)" = true ] \
      || die "the zone file installs the attester (cmcd.install) without its enrolment server (estserver.install), from which it fetches its metadata"
    [ "$(zone_fact estserver.namespace)" = "$(zone_fact cmcd.namespace)" ] \
      || die "estserver.namespace ($(zone_fact estserver.namespace)) must be cmcd.namespace ($(zone_fact cmcd.namespace)): the attester reaches its enrolment server inside one plane namespace"
    # The server's port is the one the mesh rule of the pair cmcd-to-estserver opens: another port
    # would render and install, and the mesh would then refuse every fetch.
    local ports
    ports=$(zone_py <<'PY'
doc = zone_doc()
server = (fact(doc, "estserver.values") or {}).get("port") or 9000
pair = [p for p in (doc.get("intraPlanePairs") or []) if p.get("name") == "cmcd-to-estserver"]
opened = [str(x.get("port")) for p in pair for x in ((p.get("to") or {}).get("ports") or [])]
print(server, " ".join(opened) if pair else "none")
PY
    ) || exit 1
    case " ${ports#* } " in
      " none ") die "the zone file installs the attester, but intraPlanePairs has no pair cmcd-to-estserver: the mesh would refuse its metadata fetch" ;;
      *" ${ports%% *} "*) ;;
      *) die "the enrolment server listens on port ${ports%% *} (estserver.values.port), but the pair cmcd-to-estserver opens ${ports#* }: the mesh would refuse the attester's fetch" ;;
    esac
  fi
  if [ "$ROLE" = participant ] && [ "$(zone_fact estserver.install)" = true ]; then
    STEPS+=("ztd-estserver|=estserver.namespace|estserver|estserver||")
  fi
  if [ "$ROLE" = participant ] && [ "$(zone_fact cmcd.install)" = true ]; then
    STEPS+=("ztd-cmcd|=cmcd.namespace|cmcd|cmcd||")
  fi
  # The zone's TRAIN resolver, before the gateway whose train check asks it. The lane
  # atls-gateway-to-tcr ends in the management plane, so the resolver goes there and nowhere else; and
  # a gateway that checks TRAIN in a zone that installs the resolver asks this one, by its Service:
  # another origin would install, and every handshake would then be refused as TRAIN unreachable.
  if [ "$ROLE" = participant ] && [ "$(zone_fact tcr.install)" = true ]; then
    local tcr_check
    tcr_check=$(zone_py <<'PY'
doc = zone_doc()
ns, mgmt = fact(doc, "tcr.namespace") or "", fact(doc, "planes.management.namespace") or ""
port = (fact(doc, "tcr.values") or {}).get("port") or 8087
origin = f"http://tcr.{ns}.svc.cluster.local:{port}"
train = (fact(doc, "atlsGateway.values") or {}).get("train") or {}
if ns != mgmt:
    print(f"tcr.namespace ({ns}) must be the management plane's namespace ({mgmt}): the lane atls-gateway-to-tcr ends there, and the mesh would refuse every resolution")
elif train.get("enabled") is True and str(train.get("tcr") or "").rstrip("/") != origin:
    print(f"atlsGateway.values.train.tcr is \"{train.get('tcr') or ''}\", but the zone's resolver answers at {origin} (tcr.namespace, tcr.values.port): every handshake would be refused as TRAIN unreachable")
PY
    ) || exit 1
    [ -z "$tcr_check" ] || die "$tcr_check"
    STEPS+=("ztd-tcr|=tcr.namespace|tcr|tcr||")
  fi
  if [ "$ROLE" = participant ] && [ "$(zone_fact atlsGateway.install)" = true ]; then
    STEPS+=("ztd-atls-gateway|=atlsGateway.namespace|atls-gateway|atls-gateway|trustDomain=zone.trustDomain|")
  fi
  # The live revocation and reset of the scenario hooks (docs/scenario-hooks.md), each when the zone
  # file opts in, in this order: the status list (its init Job creates the issuer's key and the
  # lists), the verification service, the seeded credential (signed with that key, naming that list),
  # then the runner. "revocation:<chart>" as values file is the block's values with the zone's one
  # demonstrator issuer, its key and the canonical status-list URI derived in (merged_values).
  local block release
  for block in statusList:status-list verificationService:verification-service seedCredential:seed-credential scenarioHooks:scenario-hooks; do
    release=${block#*:}
    if [ "$ROLE" = participant ] && [ "$(zone_fact "${block%%:*}.install")" = true ]; then
      [ -n "$(zone_fact demonstrator.issuer)" ] && [ -n "$(zone_fact demonstrator.statusList.name)" ] \
        || die "the zone file installs ${block%%:*} without demonstrator.issuer and demonstrator.statusList: the releases would not share one issuer and list"
      STEPS+=("ztd-$release|=${block%%:*}.namespace|$release|revocation:$release||")
    fi
  done
  # One release per tenant (ZT-53), into the tenant's namespace, which the zone file declares as a
  # data-plane entry of planes.extra; "tenant:<name>" as values file is the zone file's tenants.values
  # for that tenant (merged_values).
  if [ "$ROLE" = participant ] && [ "$(zone_fact tenants.install)" = true ]; then
    local tenant
    for tenant in $(zone_py <<'PY'
print(" ".join(fact(zone_doc(), "tenants.names") or []))
PY
    ); do
      STEPS+=("ztd-tenant-$tenant|$tenant|tenant|tenant:$tenant|trustDomain=zone.trustDomain|")
      if [ "$(zone_fact tenants.guard.install)" = true ]; then
        STEPS+=("ztd-guard-$tenant|$tenant|guard|tenant-guard:$tenant|trustDomain=zone.trustDomain|")
      fi
    done
  fi
  # The admission release, in either role, when the zone file opts in; "admission" as values file means
  # the zone file with Gatekeeper's values and the stage settings (merged_values).
  if [ "$(zone_fact admission.install)" = true ]; then
    STEPS+=("gatekeeper|$admission_ns|umbrella|admission||")
  fi
}

# telemetry_facts [release...]: the zone facts the telemetry releases need, refused before anything
# is rendered. Participant: when the run includes otel-node or otel-gateway (all releases of the
# path when none is named), the entry (address or inCluster), the revocation status-list URL, the
# node collectors' namespace without the mesh, and the SPIRE metrics lane. Demonstrator: on a cluster with a
# LoadBalancer, the zones' egress addresses.
telemetry_facts() {
  local want=" $* " r s include=false
  # The admission release alone publishes no telemetry path (IONOS can take it before its entry, from
  # the operator's copy of its zone file or with ZONE_OVERLAY: the committed file lacks the API addresses).
  [ "$(admission_only "$@")" != admission-only ] || return 0
  if [ "$ROLE" = participant ]; then
    if [ $# -eq 0 ]; then
      # Every release of the path: the ambient path has no telemetry release.
      for s in "${STEPS[@]}"; do [[ "$TELEMETRY_RELEASES" == *" ${s%%|*} "* ]] && include=true; done
    else
      for r in $TELEMETRY_RELEASES; do [[ "$want" == *" $r "* ]] && include=true; done
    fi
    [ "$include" = true ] || return 0
  fi
  zone_py "$ROLE" <<'PY' || exit 1
role = ARGS[0]
doc = zone_doc()
missing = []
if role == "participant":
    te = fact(doc, "telemetryExport") or {}
    entry = te.get("entry") or {}
    inc = entry.get("inCluster") or {}
    if not str(entry.get("address") or "").strip() and not inc.get("namespace"):
        missing.append("telemetryExport.entry.address (the demonstrator cluster's entry as a /32 CIDR; "
                       "telemetryExport.entry.inCluster on kind)")
    if not str(te.get("revocationStatusListUrl") or "").strip():
        missing.append("telemetryExport.revocationStatusListUrl (the revocation status list the zone gateway probes)")
    extra = (fact(doc, "planes") or {}).get("extra") or []
    if not any(e.get("name") == "ztd-otel-node" and str(e.get("mesh")).lower() == "false" for e in extra):
        missing.append("planes.extra entry ztd-otel-node with mesh: false (the node collectors' namespace)")
    if not (fact(doc, "networkPolicy.observabilityScrape") or {}).get("enabled"):
        missing.append("networkPolicy.observabilityScrape.enabled: true (the zone gateway's SPIRE metrics lane)")
else:
    lb = fact(doc, "zone.loadBalancer.type")
    if lb and lb != "none" and not (fact(doc, "observabilityBackends.entry.sourceRanges") or []):
        missing.append("observabilityBackends.entry.sourceRanges (the zones' egress addresses; the entry "
                       "is never published on a LoadBalancer without them)")
if missing:
    sys.exit(f"install-zone: the zone file {ZONE_LABEL} does not state, for the telemetry releases: "
             + "; ".join(missing) + ". Nothing was rendered or installed.")
PY
}

# mesh_mode <role> [admission-only]: the zone file's mesh path (sidecar, ambient or none) on stdout,
# after its checks. The mesh settings must be ones this installer installs for its role: on a
# participant zone sidecar mode (absent counts as sidecar) or ambient mode, on the demonstrator
# cluster none or ambient mode (ADR-0018; never sidecar), with the default, unrevisioned istiod;
# anything else is refused before anything is rendered or installed. Read with PyYAML, as
# merged_values reads the zone facts. With "admission-only" (the run installs or renders release
# gatekeeper alone, which labels no plane namespace) only the admission switches are checked, so any
# zone can take the admission release; they are checked on every run.
MESH_PATH=
mesh_mode() {
  python3 - "$ZONE_VALUES" "$1" "${2:-}" <<'PY'
import sys, yaml
zone_file, role, scope_only = sys.argv[1], sys.argv[2], sys.argv[3] == "admission-only"
zone = yaml.safe_load(open(zone_file)) or {}
mesh = zone.get("mesh") if isinstance(zone, dict) else None
mesh = mesh if isinstance(mesh, dict) else {}
mode = mesh.get("mode")
revision = mesh.get("revision")
if not scope_only:
    if role == "demonstrator":
        scope = ("on the demonstrator cluster this installer installs no mesh (none) or the default, "
                 "unrevisioned istiod in ambient mode (ADR-0018) only")
        if str(mode) not in ("none", "ambient"):
            sys.exit(f'install-zone: the zone file sets mesh.mode "{mode if mode is not None else "sidecar (absent)"}", '
                     f'but {scope}; state mesh.mode none or ambient')
    else:
        scope = ("this installer installs the default, unrevisioned istiod in sidecar mode (the zones) or "
                 "in ambient mode (ADR-0018) only")
        if mode is not None and str(mode) not in ("sidecar", "ambient"):
            sys.exit(f'install-zone: the zone file sets mesh.mode "{mode}", but {scope}; '
                     'another mesh mode needs its own installer support (a zone without a mesh installs '
                     'the umbrella alone through scripts/lifecycle.sh)')
    if revision is not None and str(revision).strip() != "":
        sys.exit(f'install-zone: the zone file sets mesh.revision "{revision}" with mesh.mode '
                 f'"{mode or "sidecar"}", but {scope}; a revisioned mesh needs its own installer support')
# The switches of the admission release are the installer's: a zone file that set them would render
# the admission stack into release ztd, or skip a stage.
owned = [f"{k}.{f}" for k, f in [("gatekeeper", "enabled"), ("admissionProvider", "enabled"),
         ("admissionPool", "enabled"), ("admissionPolicy", "templates"), ("admissionPolicy", "constraints")]
         if isinstance(zone, dict) and isinstance(zone.get(k), dict) and f in zone[k]]
if owned:
    sys.exit(f'install-zone: the zone file sets {", ".join(owned)}, which the installer sets for the '
             'admission release; set admission.install instead')
print("ambient" if str(mode) == "ambient" else ("none" if str(mode) == "none" else "sidecar"))
PY
}
# zone_mesh [admission-only]: the checks of mesh_mode for this run, before anything is rendered or
# installed (the path itself is selected once, by select_path).
zone_mesh() {
  mesh_mode "$ROLE" "${1:-}" >/dev/null || exit 1
}
# select_path: the path of the zone file's role and mesh mode (MESH_PATH), its releases (STEPS) and its
# Istio pin (ISTIO_SEL_*), once per run. A mode the role does not take selects the role's own releases
# here and is refused by zone_mesh before anything is rendered or installed.
select_path() {
  [ -n "$MESH_PATH" ] && return 0
  MESH_PATH=$(mesh_mode "$ROLE" admission-only) || exit 1
  case "$ROLE/$MESH_PATH" in
    participant/ambient) STEPS=("${AMBIENT_STEPS[@]}") ;;
    participant/*) STEPS=("${PARTICIPANT_STEPS[@]}") ;;
    # The ambient path, its umbrella `ztd` holding the planes and the backends' namespace (the
    # release the demonstrator cluster already holds, upgraded in place), then the backends.
    demonstrator/ambient) STEPS=("${AMBIENT_STEPS[@]}" "${DEMONSTRATOR_STEPS[@]:1}") ;;
    # A demonstrator without the ambient mesh runs none (a mode it does not take is refused by zone_mesh).
    demonstrator/*) STEPS=("${DEMONSTRATOR_STEPS[@]}"); MESH_PATH=none ;;
  esac
  if [ "$MESH_PATH" = ambient ]; then
    ISTIO_SEL_VERSION=$ISTIO_AMBIENT_VERSION
    ISTIO_SEL_ARCHIVE_URL=$ISTIO_AMBIENT_ARCHIVE_URL
    ISTIO_SEL_ARCHIVE_SHA256=$ISTIO_AMBIENT_ARCHIVE_SHA256
  else
    ISTIO_SEL_VERSION=$ISTIO_VERSION
    ISTIO_SEL_ARCHIVE_URL=$ISTIO_ARCHIVE_URL
    ISTIO_SEL_ARCHIVE_SHA256=$ISTIO_ARCHIVE_SHA256
  fi
}

# path_label: the selected path, for the output.
path_label() {
  case $MESH_PATH in
    ambient) echo "ambient (Istio $ISTIO_SEL_VERSION, istiod's CA, no SPIRE; ADR-0018)" ;;
    none) echo "none (no mesh: the central observability backends only)" ;;
    *) echo "sidecar (Istio $ISTIO_SEL_VERSION, SPIRE; ADR-0009)" ;;
  esac
}

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

# The zone document: the umbrella's defaults with the zone file deep-merged on top (the zone file
# wins), the one source of every release's zone facts and of the plane namespaces. zone_py runs a
# Python program, read from stdin, after the definitions below; its arguments follow the umbrella's
# values file and the zone file, which the program finds as UMBRELLA and ZONE.
UMBRELLA_VALUES=$REPO/deployment/helm/ztd/values.yaml
# zone_label: the zone file as the facts' messages name it - empty (the zone file's own path) without
# an overlay or an install-time file, otherwise the zone file and what was layered over it.
zone_label() {
  if [ -n "${ZONE_OVERLAY:-}" ]; then printf '%s' "$ZONE_LABEL${ZONE_EXTRA:+ + install-time values $ZONE_EXTRA}"
  elif [ -n "$ZONE_EXTRA" ]; then printf '%s' "$ZONE_FILE + install-time values $ZONE_EXTRA"
  fi
}
zone_py() {
  { cat <<'PY'
import os, sys, yaml
UMBRELLA, ZONE = sys.argv[1], sys.argv[2]
# What messages call the zone: the zone file as given, with the install-time values file when one
# is layered (ZONE is then the run's merged copy, gone when the run ends).
ZONE_LABEL = os.environ.get("ZONE_LABEL") or ZONE
ARGS = sys.argv[3:]
def merge(base, top):
    if isinstance(base, dict) and isinstance(top, dict):
        out = dict(base)
        for k, v in top.items():
            out[k] = merge(base[k], v) if k in base else v
        return out
    return top
def zone_doc():
    return merge(yaml.safe_load(open(UMBRELLA)) or {}, yaml.safe_load(open(ZONE)) or {})
def fact(doc, key):
    for k in key.split("."):
        doc = doc.get(k) if isinstance(doc, dict) else None
    return doc
PY
    cat; } | ZONE_LABEL=$(zone_label) python3 - "$UMBRELLA_VALUES" "$ZONE_VALUES" "$@"
}

# zone_fact <key>: one fact of the zone document, empty when absent; booleans print as true/false.
zone_fact() {
  zone_py "$1" <<'PY'
v = fact(zone_doc(), ARGS[0])
print("" if v is None else (str(v).lower() if isinstance(v, bool) else v))
PY
}

# step_ns <namespace>: a step's namespace; "=<zone key>" is that zone fact, refused when empty.
step_ns() {
  case $1 in
    =*) local ns; ns=$(zone_fact "${1#=}") || exit 1
        [ -n "$ns" ] || die "the zone fact ${1#=} is empty: no namespace to install into"
        echo "$ns" ;;
    *) echo "$1" ;;
  esac
}

# MESH_SCOPE: "admission-only" while a run renders or installs release gatekeeper alone (zone_mesh).
MESH_SCOPE=
plan() {
  zone_file
  zone_mesh "$MESH_SCOPE"
  say "Zone file: $ZONE_LABEL${ZONE_EXTRA:+ + install-time values $ZONE_EXTRA}   role: $ROLE   context: $KUBE_CONTEXT"
  say "Mesh path: $(path_label)"
  local i=0 step release ns chart values facts extra label
  for step in "${STEPS[@]}"; do
    IFS='|' read -r release ns chart values facts extra <<<"$step"
    ns=$(step_ns "$ns")
    i=$((i + 1))
    if [ "$values" = zone ]; then label="the zone file"
    elif [ "$values" = admission ]; then label="the zone file + deployment/admission/gatekeeper-values.yaml, staged"
    elif [ -n "$values" ]; then label=${values#"$REPO"/}
    else label="chart defaults"; fi
    printf '  %d/%d  %-17s into %-17s chart %-12s values %s%s%s\n' "$i" "${#STEPS[@]}" "$release" "$ns" \
      "$(chart_label "$chart")" "$label" "${facts:+ + zone facts ${facts//,/ }}" "${extra:+ ($extra)}"
  done
  if [ "$ROLE" = participant ] && [[ " ${STEPS[*]} " == *" ztd-estserver|"* ]]; then
    if [ -n "${ATTESTATION_MATERIAL:-}" ]; then
      say "  before ztd-estserver attestation-material: $ATTESTATION_MATERIAL/$(zone_fact zone.name), verified against $ATTESTATION_CA"
      [[ " ${STEPS[*]} " != *" ztd-atls-gateway|"* ]] \
        || say "  in a run that also installs ztd-atls-gateway, the material, ztd-estserver and ztd-cmcd go in from inside its step, once TRAIN has proven its measurement again"
    else
      say "  before ztd-estserver attestation-material: not run (ATTESTATION_MATERIAL is empty); the material already in the zone is used, not verified again"
    fi
  fi
  if [ "$ROLE" = demonstrator ]; then
    say "  then telemetry-client-certs: ${TELEMETRY_ZONES:-not run (TELEMETRY_ZONES is empty)}"
    say "  the logs of every zone are exported to files on the volume otel-entry-logs; no log query service is installed"
  fi
}

chart_label() {
  case $1 in
    umbrella) echo "deployment/helm/ztd" ;;
    zone-policy) echo "deployment/helm/zone-policy" ;;
    ztd-openbao) echo "deployment/helm/ztd-openbao" ;;
    guard) echo "deployment/helm/guard" ;;
    tenant) echo "deployment/helm/tenant" ;;
    estserver) echo "deployment/helm/estserver" ;;
    cmcd) echo "deployment/helm/cmcd" ;;
    atls-gateway) echo "deployment/helm/atls-gateway" ;;
    tcr) echo "deployment/helm/tcr" ;;
    status-list|verification-service|seed-credential|scenario-hooks) echo "deployment/helm/$1" ;;
    spire-crds) echo "spire-crds $SPIRE_CRDS_VERSION" ;;
    spire) echo "spire $SPIRE_VERSION" ;;
    istio-base) echo "base $ISTIO_SEL_VERSION" ;;
    istiod) echo "istiod $ISTIO_SEL_VERSION" ;;
    istio-cni) echo "cni $ISTIO_SEL_VERSION" ;;
    ztunnel) echo "ztunnel $ISTIO_SEL_VERSION" ;;
    telemetry-issuers) echo "deployment/helm/telemetry-issuers" ;;
    otel-collector) echo "opentelemetry-collector $OTEL_COLLECTOR_CHART_VERSION" ;;
    prometheus) echo "prometheus $PROMETHEUS_CHART_VERSION" ;;
    jaeger) echo "jaeger $JAEGER_CHART_VERSION" ;;
  esac
}

# fetch <url-or-repo-chart> ...: the pinned charts into the cache, verified by digest.
fetch_spire_chart() { # fetch_spire_chart <chart> <version> <sha256>
  local file="$CACHE/$1-$2.tgz"
  if [ ! -f "$file" ] || [ "$(sha256 "$file")" != "$3" ]; then
    mkdir -p "$CACHE"
    helm pull "$1" --repo "$SPIRE_REPO" --version "$2" --destination "$work" >/dev/null \
      || die "could not fetch chart $1 $2 from $SPIRE_REPO"
    mv "$work/$1-$2.tgz" "$file"
  fi
  [ "$(sha256 "$file")" = "$3" ] || die "chart $1 $2: digest $(sha256 "$file") is not the pinned $3"
  echo "$file"
}

# fetch_chart <repo> <chart> <version> <sha256>: an upstream chart of pins.env into the cache,
# verified by the digest its repository's index publishes.
fetch_chart() {
  local file="$CACHE/$2-$3.tgz"
  if [ ! -f "$file" ] || [ "$(sha256 "$file")" != "$4" ]; then
    mkdir -p "$CACHE"
    helm pull "$2" --repo "$1" --version "$3" --destination "$work" >/dev/null \
      || die "could not fetch chart $2 $3 from $1"
    mv "$work/$2-$3.tgz" "$file"
  fi
  [ "$(sha256 "$file")" = "$4" ] || die "chart $2 $3: digest $(sha256 "$file") is not the pinned $4"
  echo "$file"
}

# fetch_istio: the charts of the selected path's Istio release (select_path), from its archive,
# verified by its pinned sha256.
fetch_istio() {
  local v=$ISTIO_SEL_VERSION
  local dir="$CACHE/istio-$v" archive="$CACHE/istio-$v-linux-amd64.tar.gz"
  if [ ! -f "$dir/.verified" ]; then
    mkdir -p "$CACHE"
    if [ ! -f "$archive" ] || [ "$(sha256 "$archive")" != "$ISTIO_SEL_ARCHIVE_SHA256" ]; then
      curl -fsSL -o "$archive" "$ISTIO_SEL_ARCHIVE_URL" || die "could not fetch $ISTIO_SEL_ARCHIVE_URL"
    fi
    [ "$(sha256 "$archive")" = "$ISTIO_SEL_ARCHIVE_SHA256" ] \
      || die "Istio archive: digest $(sha256 "$archive") is not the pinned $ISTIO_SEL_ARCHIVE_SHA256"
    rm -rf "$dir"; mkdir -p "$dir"
    tar -xzf "$archive" -C "$dir" --strip-components=3 "istio-$v/manifests/charts"
    touch "$dir/.verified"
  fi
  echo "$dir"
}

# build_openbao_chart: deployment/helm/ztd-openbao with its upstream dependency built from the
# committed Chart.lock. `helm dependency build` refuses a lock whose digest does not match the
# chart's dependencies; that digest covers the list of dependencies, not the archive's bytes, so
# the built archive is checked against the sha256 committed in the chart's dependencies.sha256
# (scripts/ci/verify-chart-dependencies.sh) on every run, as the SPIRE and Istio downloads are
# checked against their pins above. The build runs once per Chart.yaml and Chart.lock, into the
# cache, with a repository configuration of the installer's own (the user's Helm repositories are
# neither read nor changed). Each run copies the chart from the checkout into its work directory,
# copies the cached archives into it (their bytes: -L copies the target of a symbolic link, not the
# link), and only then verifies them: what is checked is the copy in
# the run's own work directory that Helm installs, not the cache, which could change between a
# check and a later copy. Nothing but the pinned archives may be there (no unpacked chart
# directory either), so the chart's templates and values are always the checkout's.
build_openbao_chart() {
  local src=$REPO/deployment/helm/ztd-openbao out=$work/chart-ztd-openbao key dir url
  if [ -f "$out/.ready" ]; then echo "$out"; return; fi
  key=$(cat "$src/Chart.yaml" "$src/Chart.lock" >"$work/openbao-chart-key"; sha256 "$work/openbao-chart-key" | cut -c1-16)
  dir=$CACHE/ztd-openbao-deps-$key
  if [ ! -f "$dir/.built" ]; then
    rm -rf "$dir"; mkdir -p "$dir/chart"
    cp "$src/Chart.yaml" "$src/Chart.lock" "$dir/chart/"
    url=$(sed -n 's/^ *repository: *"\{0,1\}\(https:[^"]*\)"\{0,1\}$/\1/p' "$src/Chart.yaml" | head -1)
    if ! { HELM_REPOSITORY_CONFIG=$dir/repositories.yaml HELM_REPOSITORY_CACHE=$dir/repository \
             helm repo add ztd-openbao-dependency "$url" \
           && HELM_REPOSITORY_CONFIG=$dir/repositories.yaml HELM_REPOSITORY_CACHE=$dir/repository \
             helm dependency build "$dir/chart"; } >"$work/openbao-deps.log" 2>&1; then
      cat "$work/openbao-deps.log" >&2
      die "chart ztd-openbao: its dependency was not built from Chart.lock (a lock out of sync with Chart.yaml, or $url unreachable)"
    fi
    touch "$dir/.built"
  fi
  rm -rf "$out"; cp -R "$src" "$out"; rm -rf "$out/charts"; cp -RL "$dir/chart/charts" "$out/charts"
  "$REPO/scripts/ci/verify-chart-dependencies.sh" "$src" "$out/charts" >/dev/null \
    || die "chart ztd-openbao: the dependency built from Chart.lock into $dir does not match the committed deployment/helm/ztd-openbao/dependencies.sha256 (or $dir/chart/charts holds more than the pinned archives); remove $dir and rerun, and if it fails again, do not install (the repository serves other bytes for the pinned version)"
  touch "$out/.ready"
  echo "$out"
}

chart_path() {
  case $1 in
    umbrella) echo "$REPO/deployment/helm/ztd" ;;
    zone-policy) echo "$REPO/deployment/helm/zone-policy" ;;
    ztd-openbao) build_openbao_chart ;;
    guard) echo "$REPO/deployment/helm/guard" ;;
    tenant) echo "$REPO/deployment/helm/tenant" ;;
    estserver) echo "$REPO/deployment/helm/estserver" ;;
    cmcd) echo "$REPO/deployment/helm/cmcd" ;;
    atls-gateway) echo "$REPO/deployment/helm/atls-gateway" ;;
    tcr) echo "$REPO/deployment/helm/tcr" ;;
    status-list|verification-service|seed-credential|scenario-hooks) echo "$REPO/deployment/helm/$1" ;;
    spire-crds) fetch_spire_chart spire-crds "$SPIRE_CRDS_VERSION" "$SPIRE_CRDS_SHA256" ;;
    spire) fetch_spire_chart spire "$SPIRE_VERSION" "$SPIRE_SHA256" ;;
    istio-base) echo "$(fetch_istio)/base" ;;
    istiod) echo "$(fetch_istio)/istio-control/istio-discovery" ;;
    istio-cni) echo "$(fetch_istio)/istio-cni" ;;
    telemetry-issuers) echo "$REPO/deployment/helm/telemetry-issuers" ;;
    otel-collector) fetch_chart "$OTEL_COLLECTOR_CHART_REPO" opentelemetry-collector "$OTEL_COLLECTOR_CHART_VERSION" "$OTEL_COLLECTOR_CHART_SHA256" ;;
    prometheus) fetch_chart "$PROMETHEUS_CHART_REPO" prometheus "$PROMETHEUS_CHART_VERSION" "$PROMETHEUS_CHART_SHA256" ;;
    jaeger) fetch_chart "$JAEGER_CHART_REPO" jaeger "$JAEGER_CHART_VERSION" "$JAEGER_CHART_SHA256" ;;
    ztunnel) echo "$(fetch_istio)/ztunnel" ;;
  esac
}

# merged_values <release> <values> <facts> <out>: the values file with the zone facts set, each read
# from the zone document (the umbrella's defaults with the zone file on top); refuses when a fact is
# empty there, so a fact the umbrella leaves empty (zone.trustDomain, zone.name, zone.storageClass)
# must be stated by the zone file. A fact "<key>+<key>" (zone-policy's pairs) is the concatenation of
# those lists of rows, each turned into zone-policy's pair shape: the caller's plane or namespace
# with its serviceAccount, or wholePlane when its podSelector is {} (the row's selector, enforcedBy
# and the destination's serviceAccount stay in the umbrella); the destination's plane or namespace,
# podSelector and ports; and the row's l7Owner when it has one (every allowMatrix row; an
# intraPlanePairs entry has none and zone-policy defaults it to sidecar). Then the derived values of
# the observability releases: the pinned images of scripts/tools/pins.env, and what follows from the
# zone file beyond a single fact (the collectors' exporter, the entry's listeners per zone, the
# silent-zone rules per zone, the volumes). A source written !<YAML>
# is that literal value, not a zone fact. Paths travel as arguments, never inside the source.
# "admission": the zone file over Gatekeeper's values and pins, with the switches of stage
# $ADMISSION_STAGE (default 4, everything).
# Then the derived values of the observability releases: the pinned images of
# scripts/tools/pins.env, and what follows from the zone file beyond a single fact (the collectors'
# exporter, the entry's listeners per zone, the silent-zone rules per zone, the volumes). A source
# written !<YAML> is that literal value, not a zone fact.
merged_values() {
  if [ "$2" = zone ]; then cp "$ZONE_VALUES" "$4"; return; fi
  if [ "$2" = guard ]; then
    zone_py "$work/$1.guard-values.yaml" <<'PY'
yaml.safe_dump(fact(zone_doc(), "guard.values") or {}, open(ARGS[0], "w"), sort_keys=False)
PY
    merged_values "$1" "$work/$1.guard-values.yaml" "$3" "$4"
    return
  fi
  if [ "$2" = tcr ]; then
    # The resolver's values, and the resolvers it asks (dns.hosts) when they do not give them: the
    # cluster DNS Service's address, read from the zone's cluster, so that no cluster address is kept
    # in the zone file. The Service is the one whose pods the resolver's egress rule names (kube-system,
    # k8s-app=kube-dns, the chart's egress.dns default); it must return DNSSEC records.
    local dns_ip=""
    if [ -z "$(zone_py <<'PY'
print(" ".join(((fact(zone_doc(), "tcr.values") or {}).get("dns") or {}).get("hosts") or []))
PY
    )" ]; then
      dns_ip=$(kctx -n kube-system get service kube-dns -o jsonpath='{.spec.clusterIP}' 2>"$work/$1.dns.err") && [ -n "$dns_ip" ] \
        || die "tcr.values.dns.hosts is empty and the cluster DNS Service kube-system/kube-dns could not be read from $KUBE_CONTEXT ($(head -1 "$work/$1.dns.err")): give the resolvers in the zone file or a context that reaches the zone"
    fi
    zone_py "$work/$1.tcr-values.yaml" "$dns_ip" <<'PY'
values = dict(fact(zone_doc(), "tcr.values") or {})
if ARGS[1]:
    values["dns"] = dict(values.get("dns") or {}, hosts=[ARGS[1]])
yaml.safe_dump(values, open(ARGS[0], "w"), sort_keys=False)
PY
    merged_values "$1" "$work/$1.tcr-values.yaml" "$3" "$4"
    return
  fi
  if [ "$2" = cmcd ] || [ "$2" = estserver ]; then
    # The attester's or the enrolment server's values, and the digest of the zone's material as a pod
    # annotation: cmcd reads its metadata once, at start, and the server mounts it file by file, so
    # new material must start new pods of both, and the same material must not. The digest is the
    # delivered material's (MATERIAL_DIGEST, set by the install step) or, where nothing was delivered
    # or read from the zone (render), that of the material this run names. The attester is also given
    # where its server serves the metadata (metadataUrl) and the pinned image of the container that
    # waits for it (wait.image, CURL_IMAGE), each unless the zone file gives it.
    local digest=$MATERIAL_DIGEST
    if [ -z "$digest" ] && [ -n "${ATTESTATION_MATERIAL:-}" ]; then
      digest=$(material_digest "$ATTESTATION_MATERIAL/$(zone_fact zone.name)") || return 1
    fi
    zone_py "$work/$1.$2-values.yaml" "$digest" "$2" "${CURL_IMAGE:-}" "$ESTSERVER_CERT_DIGEST" <<'PY' || return 1
doc = zone_doc()
values = dict(fact(doc, ARGS[2] + ".values") or {})
annotations = dict(values.get("podAnnotations") or {})
if ARGS[1]:
    annotations["ztd.facis.io/material-sha256"] = ARGS[1]
if ARGS[4]:
    annotations["ztd.facis.io/estserver-cert-sha256"] = ARGS[4]
if annotations:
    values["podAnnotations"] = annotations
if ARGS[2] == "cmcd":
    if not values.get("metadataUrl"):
        port = (fact(doc, "estserver.values") or {}).get("port") or 9000
        values["metadataUrl"] = f"https://estserver.{fact(doc, 'estserver.namespace')}.svc.cluster.local:{port}/metadata-signed"
    wait = dict(values.get("wait") or {})
    image = dict(wait.get("image") or {})
    if not image.get("digest") and "@" in ARGS[3]:
        ref, digest = ARGS[3].split("@", 1)
        name = ref.rsplit("/", 1)[-1]
        image = {"repository": ref.rsplit(":", 1)[0] if ":" in name else ref, "digest": digest}
        wait["image"] = image
        values["wait"] = wait
yaml.safe_dump(values, open(ARGS[0], "w"), sort_keys=False)
PY
    merged_values "$1" "$work/$1.$2-values.yaml" "$3" "$4"
    return
  fi
  if [[ $2 == revocation:* ]]; then
    # The block's values, and what the four releases must share, from the zone file's demonstrator
    # block and zone.trustDomain: one issuer, one signing key, one list and its canonical URI.
    zone_py "$work/$1.revocation-values.yaml" "${2#revocation:}" <<'PY' || return 1
doc, chart = zone_doc(), ARGS[1]
block = {"status-list": "statusList", "verification-service": "verificationService",
         "seed-credential": "seedCredential", "scenario-hooks": "scenarioHooks"}[chart]
values = dict(fact(doc, f"{block}.values") or {})
demo = fact(doc, "demonstrator") or {}
lst = demo.get("statusList") or {}
ns = fact(doc, "statusList.namespace") or fact(doc, "planes.management.namespace")
base = f"http://status-list.{ns}.svc.cluster.local:8080"
uri = f"{base}/lists/{lst['name']}.jwt"
td = fact(doc, "zone.trustDomain")
def sub(key):
    values[key] = dict(values.get(key) or {})
    return values[key]
if chart == "status-list":
    values["issuer"] = demo["issuer"]
    values["lists"] = [{"name": lst["name"], "size": lst.get("size", 1024)}]
    sub("openbao")["signingKey"] = demo.get("signingKey", "demonstrator-issuer")
    sub("openbao")["keyVersion"] = demo.get("keyVersion", 1)
    # The issuer's key beside the kid, in the lists and the credential alike (the W-Stack reads it).
    sub("openbao")["headerJWK"] = demo.get("headerJWK", False)
    sub("mesh")["trustDomain"] = td
elif chart == "verification-service":
    values["statusPrefixes"] = [f"{base}/lists/"]
    sub("mesh")["trustDomain"] = td
elif chart == "seed-credential":
    values["issuer"] = demo["issuer"]
    sub("openbao")["signingKey"] = demo.get("signingKey", "demonstrator-issuer")
    # One pinned version for the list and the credential: a rotated key must not reissue the
    # credential under a kid the list and the verifiers' issuer keys do not carry.
    sub("openbao")["keyVersion"] = demo.get("keyVersion", 1)
    sub("openbao")["headerJWK"] = demo.get("headerJWK", False)
    c = sub("credential")
    c["statusURI"], c["statusIndex"] = uri, lst.get("index", 0)
    sub("mesh")["trustDomain"] = td
    # The rotation endpoint exists for the scenario-hook runner, and only where the zone installs one.
    if fact(doc, "scenarioHooks.install"):
        runner = ((fact(doc, "scenarioHooks.values") or {}).get("serviceAccount") or {}).get("name") or "scenario-hooks"
        sub("rotation").update(enabled=True, caller=f"spiffe://{td}/ns/{fact(doc, 'scenarioHooks.namespace')}/sa/{runner}")
    # The endpoint trusts its proxy for the caller's identity: only the planes are sure to inject one.
    mgmt = fact(doc, "planes.management.namespace")
    if (values.get("rotation") or {}).get("enabled") and fact(doc, "seedCredential.namespace") != mgmt:
        sys.exit(f"install-zone: seedCredential.namespace must be {mgmt}: its rotation endpoint needs the management plane's proxy")
else:
    r = sub("revocation")
    r.update(profile=demo["profile"], route=demo["route"], issuer=demo["issuer"], statusListURL=base,
             statusListName=lst["name"], statusListIndex=lst.get("index", 0),
             rotationURL=f"http://seed-credential.{fact(doc, 'seedCredential.namespace')}.svc.cluster.local:8080")
yaml.safe_dump(values, open(ARGS[0], "w"), sort_keys=False)
PY
    merged_values "$1" "$work/$1.revocation-values.yaml" "$3" "$4"
    return
  fi
  if [ "$2" = atls-gateway ]; then
    # The gateway's values, and the zone's attestation configuration from Git
    # (ATTESTATION_CONFIG_DIR/<zone.name>.json) as attestation.zone and the metadata CA
    # (ATTESTATION_CA) as attestation.metadataCaCert, each when the values do not give it.
    zone_py "$work/$1.atls-gateway-values.yaml" "$ATTESTATION_CONFIG_DIR" "$ATTESTATION_CA" <<'PY' || return 1
import json, os
doc = zone_doc()
values = dict(fact(doc, "atlsGateway.values") or {})
attestation = dict(values.get("attestation") or {})
if attestation.get("enabled", True):
    path = os.path.join(ARGS[1], f"{fact(doc, 'zone.name')}.json")
    if not attestation.get("zone") and os.path.isfile(path):
        attestation["zone"] = json.load(open(path))
        values["attestation"] = attestation
    if not attestation.get("metadataCaCert") and os.path.isfile(ARGS[2]):
        attestation["metadataCaCert"] = open(ARGS[2]).read()
        values["attestation"] = attestation
yaml.safe_dump(values, open(ARGS[0], "w"), sort_keys=False)
PY
    merged_values "$1" "$work/$1.atls-gateway-values.yaml" "$3" "$4"
    return
  fi
  if [[ $2 == tenant-guard:* ]]; then
    # The tenant's guard: tenants.guard.values in tenant mode, its route, its scope routes and the
    # resource from the tenant's name, the other tenants as the callers its policy denies.
    zone_py "$work/$1.tenant-guard-values.yaml" "${2#tenant-guard:}" <<'PY'
doc, t = zone_doc(), ARGS[1]
values = dict(fact(doc, "tenants.guard.values") or {})
values["config"] = dict(values.get("config") or {}, published_base_url=f"http://ztd-guard.{t}:8080",
                        scope_tenants={"report:read": f"{t}-read", "report:summary": f"{t}-summary"})
values["resourceName"] = "tenant-data"
values["tenant"] = {"enabled": True, "callerNamespaces": [o for o in fact(doc, "tenants.names") or [] if o != t]}
yaml.safe_dump(values, open(ARGS[0], "w"), sort_keys=False)
PY
    merged_values "$1" "$work/$1.tenant-guard-values.yaml" "$3" "$4"
    return
  fi
  if [[ $2 == tenant:* ]]; then
    # The tenant's values: tenants.values, and the other tenants' guards as its guardNamespaces.
    zone_py "$work/$1.tenant-values.yaml" "${2#tenant:}" <<'PY'
doc = zone_doc()
values = dict(fact(doc, "tenants.values") or {})
values["guardNamespaces"] = [t for t in fact(doc, "tenants.names") or [] if t != ARGS[1]]
yaml.safe_dump(values, open(ARGS[0], "w"), sort_keys=False)
PY
    merged_values "$1" "$work/$1.tenant-values.yaml" "$3" "$4"
    return
  fi
  if [ "$2" = admission ]; then
    python3 - "$ZONE_VALUES" "$REPO/deployment/admission/gatekeeper-values.yaml" "${ADMISSION_STAGE:-4}" "$4" \
      "$GATEKEEPER_IMAGE" "$GATEKEEPER_CRDS_IMAGE" <<'PY'
import os, sys, yaml
zone_file, gatekeeper_file, stage, out, image, crds = sys.argv[1:]
stage = int(stage)
def merge(base, over):
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            merge(base[k], v)
        else:
            base[k] = v
    return base
crds_repository, crds_tag = crds.split(":", 1)
gatekeeper = merge(yaml.safe_load(open(gatekeeper_file)) or {}, {
    # As scripts/admission/install.sh sets them: every image by digest, no probe job.
    "replicas": 2,
    "image": {"release": image.split(":", 1)[1]},
    "preInstall": {"crdRepository": {"image": {"repository": crds_repository, "tag": crds_tag}}},
    "postInstall": {"labelNamespace": {"image": {"tag": crds_tag}}, "probeWebhook": {"enabled": False}},
    "postUpgrade": {"labelNamespace": {"image": {"tag": crds_tag}}},
})
values = merge({"gatekeeper": gatekeeper}, yaml.safe_load(open(zone_file)) or {})
# Where Argo CD owns the policy (admission.policy.managedBy: argocd), the release renders none of it.
helm_policy = ((values.get("admission") or {}).get("policy") or {}).get("managedBy", "helm") == "helm"
# ADMISSION_POOL (stage 4 only): the pool namespaces to render this time, a subset of the zone's.
pool = os.environ.get("ADMISSION_POOL")
if pool is not None and stage >= 4:
    values.setdefault("admissionPool", {})["namespaces"] = pool.split()
merge(values, {
    "gatekeeper": {"enabled": True},
    "admissionProvider": {"enabled": stage >= 2},
    "admissionPolicy": {"templates": helm_policy and stage >= 2, "constraints": helm_policy and stage >= 3},
    "admissionPool": {"enabled": stage >= 4},
})
yaml.safe_dump(values, open(out, "w"), sort_keys=False)
PY
    return
  fi
  zone_py "$@" <<'PY'
release, values_file, facts, out = ARGS
values = (yaml.safe_load(open(values_file)) if values_file else None) or {}
doc = zone_doc()
def resolved(e):
    # namespaceOf (atlsGateway, trainWriter): that release block's namespace when the zone sets it, as
    # the umbrella's ztd.endpointNamespace resolves it; zone-policy takes it as the endpoint's namespace.
    # None when it resolves to nothing and names no plane: the zone does not run that release.
    e = dict(e or {})
    of = e.pop("namespaceOf", None)
    if of and not e.get("namespace") and fact(doc, f"{of}.namespace"):
        e["namespace"] = fact(doc, f"{of}.namespace")
        e.pop("plane", None)   # zone-policy takes a plane or a namespace, not both
    return e if (e.get("namespace") or e.get("plane")) else None
def as_pairs(rows, source):
    pairs = []
    for row in rows:
        f, t = resolved(row.get("from")), resolved(row.get("to"))
        if f is None or t is None:
            continue
        src = {k: f[k] for k in ("plane", "namespace") if f.get(k)}
        if f.get("podSelector"):
            if not f.get("serviceAccount"):
                sys.exit(f"install-zone: {source} row {row.get('name')}: from.podSelector names a workload "
                         "but from.serviceAccount is not set, so the mesh rule could not name its caller")
            src["serviceAccount"] = f["serviceAccount"]
        else:
            src["wholePlane"] = True
        dst = {k: t[k] for k in ("plane", "namespace", "podSelector") if t.get(k)}
        if t.get("ports"):
            dst["ports"] = [dict({"port": p["port"]}, **({"protocol": p["protocol"]} if p.get("protocol") else {}))
                            for p in t["ports"]]
        pair = {"name": row.get("name"), "from": src, "to": dst}
        if row.get("l7Owner"):
            pair["l7Owner"] = row["l7Owner"]
        pairs.append(pair)
    return pairs
def put(target, v):
    node = values
    keys = target.split(".")
    for k in keys[:-1]:
        node = node.setdefault(k, {})
    node[keys[-1]] = v
missing = []
for pair in filter(None, facts.split(",")):
    target, source = pair.split("=", 1)
    if source.startswith("!"):
        put(target, yaml.safe_load(source[1:]))
        continue
    if "+" in source:
        lists = [(key, fact(doc, key)) for key in source.split("+")]
        absent = [key for key, v in lists if not isinstance(v, list)]
        if absent:
            missing.append(" and ".join(absent) + f" (lists, for {target})")
            continue
        put(target, [p for key, v in lists for p in as_pairs(v, key)])
        continue
    v = fact(doc, source)
    if v is None or str(v).strip() == "":
        missing.append(f"{source} (for {target})")
        continue
    if source == "allowMatrix" and isinstance(v, list):
        # The rows as the umbrella renders them (lanePorts, the ambient path): a namespaceOf endpoint
        # resolved to its release's namespace, and a row of a release the zone does not run left out.
        rows = []
        for row in v:
            f, t = resolved(row.get("from")), resolved(row.get("to"))
            if f is not None and t is not None:
                rows.append(dict(row, **{"from": f, "to": t}))
        v = rows
    put(target, v)
if missing:
    sys.exit(f"install-zone: release {release}: the zone file {ZONE_LABEL} does not state the zone fact "
             + ", ".join(missing))
import os

def image(var):
    ref = os.environ[var]
    name, digest = ref.split("@", 1)
    repo, tag = name.rsplit(":", 1)
    return repo, tag, digest

te = fact(doc, "telemetryExport") or {}
ob = fact(doc, "observabilityBackends") or {}
if release in ("otel-node", "otel-gateway", "otel-entry"):
    repo, tag, digest = image("OTEL_COLLECTOR_IMAGE")
    values.setdefault("image", {}).update(repository=repo, tag=tag, digest=digest)
if release in ("otel-node", "otel-gateway"):
    entry = te.get("entry") or {}
    inc = entry.get("inCluster") or {}
    host = inc.get("host") or str(entry.get("address") or "").split("/")[0]
    exporter = values["config"]["exporters"]["otlp/entry"]
    exporter["endpoint"] = f"{host}:{entry['port']}"
    exporter["tls"]["server_name_override"] = entry["serverName"]
    for vol in values.get("extraVolumes") or []:
        if vol["name"] == "telemetry-client":
            vol["secret"]["secretName"] = te["clientSecret"]
    if release == "otel-node" and inc.get("namespace"):
        # kind only: the demonstrator role shares the cluster; its pods are not the zone's.
        values["config"]["receivers"]["filelog"]["exclude"] = [f"/var/log/pods/{inc['namespace']}_*/*/*.log"]
    if release == "otel-gateway":
        values["config"]["receivers"]["http_check/revocation"]["targets"][0]["endpoint"] = te["revocationStatusListUrl"]
        # The guard's dependency report (ZT-52, the policy engine's alert): scraped from the guard's
        # metrics Service in guard.namespace when the zone installs the guard, no job otherwise.
        jobs = values["config"]["receivers"]["prometheus"]["config"]["scrape_configs"]
        guard = next(j for j in jobs if j["job_name"] == "ztd-guard")
        if fact(doc, "guard.install") is True:
            guard["static_configs"][0]["targets"] = [f"ztd-guard-metrics.{fact(doc, 'guard.namespace')}.svc:9090"]
        else:
            jobs.remove(guard)
if release == "otel-entry":
    e = ob.get("entry") or {}
    cfg = values["config"]
    lb = fact(doc, "zone.loadBalancer.type") or "none"
    values["service"]["type"] = "ClusterIP" if lb == "none" else "LoadBalancer"
    values["service"]["loadBalancerSourceRanges"] = list(e.get("sourceRanges") or [])
    # The log export: one file per zone on the volume otel-entry-logs, rotated by size. The size at
    # which a file rotates is the volume shared out over every zone's current file and backups, with a
    # tenth kept free.
    lx = values.pop("logExport")
    size = str((ob.get("volumes") or {}).get("logs") or "")
    unit = {"Mi": 1, "Gi": 1024, "Ti": 1024 * 1024}.get(size[-2:])
    if not unit or not size[:-2].isdigit():
        sys.exit(f"install-zone: release otel-entry: observabilityBackends.volumes.logs ({size!r}) is not a size in Mi, Gi or Ti")
    files = len(e["zones"]) * (int(lx["maxBackups"]) + 1)
    rotate_mb = int(int(size[:-2]) * unit * 0.9 // files)
    if rotate_mb < 1:
        sys.exit(f"install-zone: release otel-entry: the logs volume ({size}) is too small for {files} files")
    for obj in values.get("extraManifests") or []:
        if obj.get("kind") == "PersistentVolumeClaim":
            obj["spec"]["storageClassName"] = fact(doc, "zone.storageClass")
            obj["spec"]["resources"]["requests"]["storage"] = size
    for z in e["zones"]:
        n, port = z["name"], int(z["port"])
        if len(f"tcp-{n}") > 15:
            sys.exit(f"install-zone: zone name {n} is too long for a port name (tcp-<zone>, 15 characters)")
        cfg["receivers"][f"otlp/{n}"] = {"protocols": {"grpc": {"endpoint": f"0.0.0.0:{port}", "tls": {
            "cert_file": "/etc/ztd-entry/server/tls.crt", "key_file": "/etc/ztd-entry/server/tls.key",
            "client_ca_file": f"/etc/ztd-entry/zones/{n}/ca.crt", "min_version": "1.3"}}}}
        # The zone is the listener's: set on the resource, removed wherever the client may have put one.
        cfg["processors"][f"transform/zone-{n}"] = {"error_mode": "ignore",
            "trace_statements": [f'set(resource.attributes["zone"], "{n}")', 'delete_key(span.attributes, "zone")'],
            "metric_statements": [f'set(resource.attributes["zone"], "{n}")', 'delete_key(datapoint.attributes, "zone")'],
            "log_statements": [f'set(resource.attributes["zone"], "{n}")', 'delete_key(log.attributes, "zone")']}
        cfg["exporters"][f"file/{n}"] = {"path": f"{lx['directory']}/{n}.jsonl", "format": "json",
            "flush_interval": "1s",
            "rotation": {"max_megabytes": rotate_mb, "max_backups": int(lx["maxBackups"]), "localtime": False}}
        for signal, exporter in (("traces", "otlp/jaeger"), ("metrics", "prometheus_remote_write"), ("logs", f"file/{n}")):
            cfg["service"]["pipelines"][f"{signal}/{n}"] = {"receivers": [f"otlp/{n}"],
                "processors": ["memory_limiter", f"transform/zone-{n}", "batch"], "exporters": [exporter]}
        values["ports"][f"tcp-{n}"] = {"enabled": True, "containerPort": port, "servicePort": port, "protocol": "TCP"}
        values["extraVolumes"].append({"name": f"ca-{n}", "secret": {"secretName": f"ztd-telemetry-{n}-ca",
            "defaultMode": 0o444, "items": [{"key": "tls.crt", "path": "ca.crt"}]}})
        values["extraVolumeMounts"].append({"name": f"ca-{n}", "mountPath": f"/etc/ztd-entry/zones/{n}", "readOnly": True})
if release == "prometheus":
    repo, tag, digest = image("PROMETHEUS_IMAGE")
    values["server"]["image"].update(repository=repo, digest=digest)
    repo, tag, digest = image("CONFIG_RELOADER_IMAGE")
    values["configmapReload"]["prometheus"]["image"].update(repository=repo, digest=digest)
    # A silent zone: no uptime sample of its gateway for 15 s (the window is the pending period;
    # for 5 s on top), one rule per zone of the entry, so a zone that never reported is caught too.
    rules = [{"alert": "ZoneSilent",
              "expr": f'absent_over_time({{__name__=~"otelcol_process_uptime.*",collector="otel-gateway",ztd_source="collector",zone="{z["name"]}"}}[15s])',
              "for": "5s",
              "labels": {"severity": "critical", "zone": z["name"], "target": "zone-gateway", "ztd_source": "collector"},
              "annotations": {"summary": f"No telemetry from {z['name']}: its zone gateway, its export path or the zone is down"}}
             for z in (ob.get("entry") or {}).get("zones") or []]
    values["serverFiles"]["alerting_rules.yml"]["groups"].append({"name": "ztd-silent-zones", "interval": "5s", "rules": rules})
if release == "jaeger":
    repo, tag, digest = image("JAEGER_IMAGE")
    values["jaeger"]["image"].update(repository=repo, tag=tag, digest=digest)
    for obj in values.get("extraObjects") or []:
        if obj.get("kind") == "PersistentVolumeClaim":
            obj["spec"]["storageClassName"] = fact(doc, "zone.storageClass")
            obj["spec"]["resources"]["requests"]["storage"] = (ob.get("volumes") or {}).get("jaeger")
yaml.safe_dump(values, open(out, "w"), sort_keys=False)
PY
}

# mesh_coupling: the zone-policy admission policy pins the injected proxy's image and status port
# (proxySocketPolicy.proxyImage, .statusPort); they must equal what the istiod release injects
# (global.proxy.image, and global.proxy.statusPort, from the pinned Istio chart's defaults when
# istiod.yaml leaves it unset), or the policy refuses every injected plane pod. Refused here, before
# anything is rendered or installed, so a mismatch never reaches a cluster; CI runs it with render.
# Sidecar path only: the ambient path injects no proxy and renders no admission policy.
mesh_coupling() {
  python3 - "$REPO/deployment/helm/zone-policy/values.yaml" "$VALUES_DIR/istiod.yaml" \
    "$(chart_path istiod)/values.yaml" <<'PY' || exit 1
import sys, yaml
policy_file, istiod_file, chart_file = sys.argv[1:]
def get(d, *keys):
    for k in keys:
        d = d.get(k) if isinstance(d, dict) else None
    return d
policy = get(yaml.safe_load(open(policy_file)) or {}, "proxySocketPolicy") or {}
istiod = yaml.safe_load(open(istiod_file)) or {}
chart = yaml.safe_load(open(chart_file)) or {}
chart = chart.get("_internal_defaults_do_not_set", chart)
pairs = [
    ("proxyImage", "global.proxy.image", get(istiod, "global", "proxy", "image")),
    ("statusPort", "global.proxy.statusPort",
     get(istiod, "global", "proxy", "statusPort") or get(chart, "global", "proxy", "statusPort")),
]
bad = [f"zone-policy proxySocketPolicy.{k} is {policy.get(k)!r}, istiod {ik} is {iv!r}"
       for k, ik, iv in pairs if iv is None or str(policy.get(k)) != str(iv)]
if bad:
    sys.exit("install-zone: the zone-policy admission policy would refuse every injected plane pod: "
             + "; ".join(bad) + " (they must be equal: deployment/helm/zone-policy/values.yaml and "
             "deployment/helm/values/istiod.yaml)")
PY
}

# admission_only <want...>: "admission-only" when the release gatekeeper alone is named.
admission_only() { [ "$*" != gatekeeper ] || echo admission-only; }

# wanted <release> <want...>: the release is among the wanted ones, or none are named.
wanted() { local r=$1; shift; [ $# -eq 0 ] || [[ " $* " == *" $r "* ]]; }

# known_releases <name...>: every name is a release of this zone.
# pairs_coupling <zone-policy manifest>: the allow rules zone-policy rendered must be exactly one per
# row of the umbrella's allowMatrix and intraPlanePairs (read from the zone document, not from the
# values the installer handed over, so a wrong copy is caught too): AuthorizationPolicy allow-<name>
# in the destination's namespace, selecting the row's to.podSelector, admitting the principal
# <trust domain>/ns/<source namespace>/sa/<from.serviceAccount> (or the source namespace when the
# row's from.podSelector is {}), on the row's ports, and nothing else in its rule. Refused otherwise,
# naming each row that differs; CI runs it with every render of zone-policy.
pairs_coupling() {
  zone_py "$1" <<'PY' || exit 1
manifest = ARGS[0]
doc = zone_doc()
td = fact(doc, "zone.trustDomain")
planes = doc.get("planes") or {}
def ns(e):
    of = e.get("namespaceOf")
    return (e.get("namespace") or (of and fact(doc, f"{of}.namespace"))
            or (planes.get(e.get("plane")) or {}).get("namespace"))
rows = [("allowMatrix", r) for r in (doc.get("allowMatrix") or [])] + \
       [("intraPlanePairs", r) for r in (doc.get("intraPlanePairs") or [])]
want = {}
for where, r in rows:
    f, t = r.get("from") or {}, r.get("to") or {}
    if not (ns(f) and ns(t)):
        continue   # a namespaceOf row of a release the zone does not run: nothing rendered, nothing wanted
    source = ({"namespaces": [ns(f)]} if not f.get("podSelector")
              else {"principals": [f"{td}/ns/{ns(f)}/sa/{f.get('serviceAccount')}"]})
    rule = {"from": [{"source": source}]}
    if t.get("ports"):
        rule["to"] = [{"operation": {"ports": [str(p["port"]) for p in t["ports"]]}}]
    want["allow-" + str(r.get("name"))] = (where, {"namespace": ns(t), "selector": {"matchLabels": t.get("podSelector") or {}},
                                                  "action": "ALLOW", "rules": [rule]})
got = {}
for d in yaml.safe_load_all(open(manifest)):
    if d and d.get("kind") == "AuthorizationPolicy" and d["metadata"]["name"].startswith("allow-"):
        spec = d.get("spec") or {}
        got[d["metadata"]["name"]] = {"namespace": d["metadata"].get("namespace"), "selector": spec.get("selector"),
                                      "action": spec.get("action", "ALLOW"), "rules": spec.get("rules")}
bad = []
for name, (where, w) in want.items():
    if name not in got:
        bad.append(f"{where} row {name[6:]}: no AuthorizationPolicy {name} rendered")
    elif got[name] != w:
        bad.append(f"{where} row {name[6:]}: {name} renders {got[name]}, the row asks for {w}")
bad += [f"{name}: rendered by zone-policy but no allowMatrix row or intraPlanePairs entry declares it"
        for name in sorted(set(got) - set(want))]
if bad:
    sys.exit("install-zone: the mesh allow rules of zone-policy do not match the umbrella's pairs: "
             + "; ".join(bad))
matrix = sum(1 for w, _ in want.values() if w == "allowMatrix")
print(f"pairs coupling: {len(got)} allow rules of zone-policy match the {len(want)} declared pairs "
      f"({matrix} allowMatrix rows, {len(want) - matrix} intraPlanePairs)")
PY
}

known_releases() {
  local step name names=""
  for step in "${STEPS[@]}"; do names="$names ${step%%|*}"; done
  # ${...[@]+...}: an empty array under set -u is an unbound variable on bash before 4.4 (macOS's
  # bash 3.2), as in scripts/lifecycle.sh.
  for name in "$@"; do
    [[ "$names " == *" $name "* ]] || die "unknown release '$name'; the releases are $(sed 's/^ //; s/ /, /g' <<<"$names")"
  done
}

# admission_setup: the admission release's prerequisites, once per run - the Gatekeeper subchart is
# the pinned one, and the webhook-scope post-renderer is installed in this run's Helm directory.
admission_ready_to_render=
admission_setup() {
  [ -z "$admission_ready_to_render" ] || return 0
  local tgz="$REPO/deployment/helm/ztd/charts/gatekeeper-$GATEKEEPER_CHART_VERSION.tgz"
  [ -f "$tgz" ] || die "the umbrella's dependencies are not built: helm dependency build deployment/helm/ztd"
  [ "$(sha256 "$tgz")" = "$GATEKEEPER_CHART_SHA256" ] \
    || die "deployment/helm/ztd/charts: Gatekeeper chart digest $(sha256 "$tgz") is not the pinned $GATEKEEPER_CHART_SHA256"
  admission_helm_home "$work/helm-data"
  admission_ready_to_render=1
}

render() {
  local want=("$@") step release ns chart values facts extra path out flags
  zone_file
  MESH_SCOPE=$(admission_only ${want[@]+"${want[@]}"})
  zone_mesh "$MESH_SCOPE"
  known_releases ${want[@]+"${want[@]}"}
  telemetry_facts ${want[@]+"${want[@]}"}
  say "Mesh path: $(path_label)"
  # The coupling of zone-policy to istiod is checked whenever either of them is rendered (sidecar).
  if [ "$MESH_PATH" = sidecar ] && { [ ${#want[@]} -eq 0 ] || [[ " ${want[*]} " == *" istiod "* ]] || [[ " ${want[*]} " == *" zone-policy "* ]]; }; then
    mesh_coupling
  fi
  [ -n "${RENDER_DIR:-}" ] && mkdir -p "$RENDER_DIR"
  for step in "${STEPS[@]}"; do
    IFS='|' read -r release ns chart values facts extra <<<"$step"
    wanted "$release" ${want[@]+"${want[@]}"} || continue
    ns=$(step_ns "$ns")
    merged_values "$release" "$values" "$facts" "$work/$release.values.yaml" || exit 1
    path=$(chart_path "$chart") || exit 1
    out=${RENDER_DIR:+$RENDER_DIR/$release.yaml}
    flags=()
    if [ "$values" = admission ]; then admission_setup; flags=(--post-renderer ztd-webhook-scope); fi
    if ! helm template "$release" "$path" --namespace "$ns" --values "$work/$release.values.yaml" \
        ${flags[@]+"${flags[@]}"} >"${out:-$work/$release.manifest.yaml}" 2>"$work/$release.err"; then
      cat "$work/$release.err" >&2
      die "release $release does not render"
    fi
    if [ "$values" = admission ] && grep -E '^\s*image:' "${out:-$work/$release.manifest.yaml}" | grep -qv '@sha256:'; then
      die "release $release: an image is not pinned by digest: $(grep -E '^\s*image:' "${out:-$work/$release.manifest.yaml}" | grep -v '@sha256:' | head -3)"
    fi
    # The merged values beside the manifest, for a dry run against a cluster (docs/umbrella-chart.md).
    [ -z "$out" ] || cp "$work/$release.values.yaml" "$RENDER_DIR/$release.values.yaml"
    say "rendered $release ($(chart_label "$chart")) into $ns: $(grep -c '^kind:' "${out:-$work/$release.manifest.yaml}") objects"
    # The mesh layer's rows are checked against the network layer's whenever zone-policy is rendered.
    if [ "$release" = zone-policy ]; then pairs_coupling "${out:-$work/$release.manifest.yaml}"; fi
  done
}

kctx() { kubectl --context "$KUBE_CONTEXT" "$@"; }

# namespaces of the zone, from the zone document: the two fixed planes and planes.extra (not on the
# demonstrator cluster without a mesh), and on the demonstrator cluster the backends' namespace
zone_namespaces() {
  zone_py "$ROLE" "$MESH_PATH" <<'PY'
doc = zone_doc()
names = []
if ARGS[0] != "demonstrator" or ARGS[1] != "none":
    planes = doc.get("planes") or {}
    names = [planes["management"]["namespace"], planes["data"]["namespace"]]
    names += [e["name"] for e in planes.get("extra") or []]
if ARGS[0] == "demonstrator":
    names.append(fact(doc, "observabilityBackends.namespace"))
print(" ".join(names))
PY
}

# client_secret_present: the zone's client-certificate Secret is in ztd-otel-node and in the
# management namespace (created by the demonstrator role's step telemetry-client-certs).
client_secret_present() {
  local secret mgmt ns missing=""
  secret=$(zone_fact telemetryExport.clientSecret); mgmt=$(zone_fact planes.management.namespace)
  for ns in ztd-otel-node "$mgmt"; do
    kctx -n "$ns" get secret "$secret" >/dev/null 2>&1 || missing="$missing $ns/$secret"
  done
  [ -z "$missing" ] && return 0
  say "the zone's telemetry client certificate is missing:$missing"
  say "  run, against the demonstrator cluster: ZONE_VALUES=<its zone file> KUBE_CONTEXT=<its context> \\"
  say "    TELEMETRY_ZONES=$(zone_fact zone.name)=$KUBE_CONTEXT scripts/install-zone/install.sh telemetry-client-certs"
  say "  then rerun this install (the releases already installed are left as they are)"
  return 1
}

# material_secret <namespace|name>: where the zone's attestation material goes, from the zone file.
material_secret() {
  case $1 in
    namespace) step_ns "=cmcd.namespace" ;;
    name) zone_fact cmcd.values.materialSecret ;;
    metadata) zone_fact estserver.values.metadataConfigMap ;;
    tls) zone_fact estserver.values.tlsSecret ;;
  esac
}

# estserver_certificate <namespace> <secret> <out>: the enrolment server's TLS certificate into <out>.
# A zone without the server's TLS Secret gets one: a self-signed ECDSA P-256 certificate for the
# server's Service name, valid for a year, whose key stays in the Secret (a run that installs the gateway keeps
# a copy of the Secret in its private work directory until it ends, attester_state). It chains to nothing,
# the metadata CA least of all, and the attester trusts it for its metadata fetch alone. An existing
# certificate is kept while it names the Service and has 30 days left, and replaced otherwise, so
# every delivery in its last month renews it.
estserver_certificate() {
  local ns=$1 secret=$2 out=$3 err dir name
  name="estserver.$ns.svc.cluster.local"
  command -v openssl >/dev/null || die "attestation-material: the enrolment server's TLS certificate needs openssl"
  if kctx -n "$ns" get secret "$secret" -o jsonpath='{.data.tls\.crt}' 2>"$work/tls.err" | base64 -d >"$out" 2>/dev/null && [ -s "$out" ]; then
    # Kept while it names the server's Service and has 30 days left; otherwise replaced, and the
    # pods of both releases start again with the new one (its digest is part of their annotations).
    if openssl x509 -in "$out" -noout -checkend $((30 * 86400)) >/dev/null 2>&1 \
        && openssl x509 -in "$out" -noout -ext subjectAltName 2>/dev/null | grep -qF "DNS:$name"; then
      return 0
    fi
    say "attestation-material: the enrolment server's TLS certificate in $ns/$secret expires within 30 days or does not name $name; replacing it"
    : >"$work/tls.err"
  fi
  err=$(cat "$work/tls.err")
  case $err in
    ""|*NotFound*|*"not found"*) ;;
    *) die "attestation-material: the enrolment server's TLS Secret $ns/$secret could not be read: $err" ;;
  esac
  dir=$(umask 077; mktemp -d "$work/tls.XXXXXX")
  openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -days 365 \
      -keyout "$dir/tls.key" -out "$dir/tls.crt" -subj "/CN=estserver.$ns.svc.cluster.local" \
      -addext "subjectAltName=DNS:estserver.$ns.svc.cluster.local,DNS:estserver.$ns.svc,DNS:estserver.$ns,DNS:estserver" \
      -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
      -addext "extendedKeyUsage=serverAuth" >"$dir/openssl.log" 2>&1 \
    || { cat "$dir/openssl.log" >&2; die "attestation-material: the enrolment server's TLS certificate could not be created"; }
  kctx -n "$ns" create secret tls "$secret" --cert="$dir/tls.crt" --key="$dir/tls.key" --dry-run=client -o yaml \
    | kctx apply --server-side --force-conflicts --field-manager=install-zone -f - >/dev/null \
    || die "attestation-material: could not write the enrolment server's TLS Secret into $KUBE_CONTEXT $ns"
  cp "$dir/tls.crt" "$out"
  rm -rf "$dir"
  say "attestation-material: created the enrolment server's TLS Secret $ns/$secret (self-signed, valid for a year)"
}

# material_digest <dir>: one digest over the zone's material in <dir> and the metadata CA, the value
# the attester's pods carry as an annotation. Fails, with the file named, when a piece is missing.
material_digest() {
  local f
  for f in "$1/manifest.json" "$1/image-description.json" "$1/measurements.json"; do
    [ -f "$f" ] || { printf 'install-zone: the attestation material %s is missing (ATTESTATION_MATERIAL)\n' "$f" >&2; return 1; }
  done
  [ -f "$ATTESTATION_CA" ] || { printf 'install-zone: the metadata CA certificate %s does not exist (ATTESTATION_CA)\n' "$ATTESTATION_CA" >&2; return 1; }
  for f in "$1/manifest.json" "$1/image-description.json" "$1/measurements.json" "$ATTESTATION_CA"; do sha256 "$f"; done \
    | { if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi; } | cut -d' ' -f1
}

# material_in_zone: what the zone already holds as attestation material, when this run delivers none.
# The Secret is taken as it is and not verified again; what its delivery recorded is said aloud. It
# returns 1, with the command to run, when the Secret is not there; it stops the run when the zone
# cannot be asked or when the recorded validity has ended, which the gateway would refuse anyway.
material_in_zone() {
  local ns secret json err zone signed not_after
  ns=$(material_secret namespace) || exit 1
  secret=$(material_secret name)
  [ -n "$secret" ] || die "the zone file's cmcd.values.materialSecret is empty: the attester has no material to read"
  local metadata
  metadata=$(material_secret metadata)
  [ -n "$metadata" ] || die "the zone file's estserver.values.metadataConfigMap is empty: the enrolment server has no metadata to serve"
  if ! kctx -n "$ns" get configmap "$metadata" -o name >/dev/null 2>"$work/material.err"; then
    err=$(cat "$work/material.err")
    case $err in
      *NotFound*|*"not found"*) say "the zone's signed metadata is missing: $ns/$metadata (the enrolment server's ConfigMap)"; return 1 ;;
      *) die "the zone's signed metadata $ns/$metadata could not be read from $KUBE_CONTEXT: $err" ;;
    esac
  fi
  if ! json=$(kctx -n "$ns" get secret "$secret" -o json 2>"$work/material.err"); then
    err=$(cat "$work/material.err")
    case $err in
      *NotFound*|*"not found"*) ;;
      *) die "the attestation material $ns/$secret could not be read from $KUBE_CONTEXT: $err" ;;
    esac
    say "the zone's attestation material is missing: $ns/$secret"
    say "  run: ZONE_VALUES=<the zone file> KUBE_CONTEXT=$KUBE_CONTEXT ATTESTATION_MATERIAL=<the pipeline's signed material> \\"
    say "    scripts/install-zone/install.sh attestation-material"
    say "  or set ATTESTATION_MATERIAL on this install (the releases already installed are left as they are)"
    return 1
  fi
  zone=$(jq -r '.metadata.labels["ztd.facis.io/attestation-zone"] // empty' <<<"$json")
  signed=$(jq -r '.metadata.annotations["ztd.facis.io/metadata-signed-at"] // empty' <<<"$json")
  not_after=$(jq -r '.metadata.annotations["ztd.facis.io/metadata-not-after"] // empty' <<<"$json")
  MATERIAL_DIGEST=$(jq -r '.metadata.annotations["ztd.facis.io/material-sha256"] // empty' <<<"$json")
  ESTSERVER_CERT_DIGEST=""
  if jq -er '.data["estserver-ca.pem"] // empty' <<<"$json" | base64 -d >"$work/zone-estserver-ca.pem" 2>/dev/null \
      && [ -s "$work/zone-estserver-ca.pem" ]; then
    ESTSERVER_CERT_DIGEST=$(sha256 "$work/zone-estserver-ca.pem")
  fi
  [ -z "$zone" ] || [ "$zone" = "$(zone_fact zone.name)" ] \
    || die "the attestation material $ns/$secret was delivered for zone $zone, not $(zone_fact zone.name)"
  if [ -z "$zone" ] || [ -z "$not_after" ]; then
    say "attestation material in the zone: $ns/$secret, not delivered by attestation-material (no zone or validity recorded); it is not verified here"
    return 0
  fi
  # RFC 3339 times in UTC compare as text.
  if [[ "$not_after" < "$(date -u +%Y-%m-%dT%H:%M:%SZ)" ]]; then
    die "the attestation material $ns/$secret stopped being valid at $not_after: deliver newer material (ATTESTATION_MATERIAL)"
  fi
  say "attestation material in the zone: $ns/$secret, zone $zone, signed $signed, valid until $not_after (not verified again)"
}

# material_of_the_gateway <configuration>: where an attested gateway is in service, the attester is given only
# material of the configuration that gateway was deployed with, signed under a CA it verifies with: other material would change what it presents to
# its peers, with a measurement no deployment of it proved in TRAIN. Material of another configuration goes in
# with the gateway, in one install, which delivers it from inside the gateway's step (ATTESTER_FOR_GATEWAY).
# The zone is asked, not the zone file: atlsGateway.install false there only says that this run installs none.
material_of_the_gateway() {
  local serving
  [ -z "${ATTESTER_FOR_GATEWAY:-}" ] || return 0
  serving=$(gateway_configuration) || die "attestation-material: the configuration of the gateway in service could not be read: $(tail -1 "$work/serving.err"); nothing was written"
  [ -z "$serving" ] || gateway_takes "$serving" "$1" \
    || die "attestation-material: the material is of another configuration than the attested gateway in service ($(zone_fact atlsGateway.namespace)), or ATTESTATION_CA holds a CA that gateway does not verify with: it would change what that gateway presents to its peers, or have it refuse its own evidence. Install them together: install ztd-estserver ztd-cmcd ztd-atls-gateway, with the gateway's measurement record (and the values that turn the gateway on, where the zone file does not); nothing was written"
}

# gateway_takes <gateway configuration> <zone configuration>: the gateway deployed with the first checks, at its
# start, evidence of the second signed under ATTESTATION_CA: the same configuration, and that CA among its own.
# The CA's certificates are bound before the comparison, not inside it: jq 1.8 takes `A and B as $c | C` as
# `(A and B) as $c | C`, where jq 1.7 took it as `A and (B as $c | C)`.
gateway_takes() {
  jq -en --argjson serving "$1" --slurpfile zone "$2" --rawfile ca "$ATTESTATION_CA" '
    def certificates: [scan("-----BEGIN CERTIFICATE-----[^-]*-----END CERTIFICATE-----") | gsub("\\s"; "")];
    ($ca | certificates) as $c | $serving.zone == $zone[0] and ($c | length) > 0 and ($c - ($serving.ca | certificates)) == []' >/dev/null 2>"$work/takes.err"
}

# gateway_configuration: what the zone's attested gateway was deployed with to check its own evidence, as one
# line of JSON: the attestation configuration (zone) and the metadata CA (ca); nothing when the zone names no namespace for a gateway or has none there. Fails, with the
# reason in $work/serving.err, when the cluster does not say.
gateway_configuration() {
  local ns serving
  ns=$(zone_fact atlsGateway.namespace) 2>"$work/serving.err" || return 1
  [ -n "$ns" ] || return 0
  if ! serving=$(kctx -n "$ns" get configmap ztd-atls-gateway-attestation -o json 2>"$work/serving.err"); then
    grep -qiE 'not ?found' "$work/serving.err"
    return
  fi
  jq -ecS '{zone: (.data["zone.json"] | fromjson), ca: (.data["metadata-ca.pem"] // "")}' <<<"$serving" 2>"$work/serving.err"
}

# deliver_attestation_material: verify the zone's signed material (ATTESTATION_MATERIAL/<zone.name>)
# and write it as the Secret the zone's attester reads. The material is verified first, with the
# command the pipeline's signing step itself uses: both documents signed under the metadata CA
# (ATTESTATION_CA), valid now, and exactly what the zone's configuration in Git renders
# (ATTESTATION_CONFIG_DIR/<zone.name>.json); refused material, and material that could not be
# verified at all, write nothing. Then three objects, each applied server-side: the enrolment server's
# TLS Secret when the zone has none (estserver_certificate); the ConfigMap the server serves, the two
# signed documents; and the attester's Secret, the measurement log, the metadata CA certificate and
# the server's certificate, which records the zone, the signing time, the end of validity and the
# material's digest. None of them holds anything secret but the TLS key. A namespace that does not
# exist yet stops the step: only the umbrella creates namespaces.
deliver_attestation_material() {
  [ "$ROLE" = participant ] || die "attestation-material runs with a participant zone file"
  [ -n "${ATTESTATION_MATERIAL:-}" ] || die "attestation-material: ATTESTATION_MATERIAL is empty (the directory of the pipeline's signed material)"
  local zone dir config ns secret verified status=0 signed not_after
  zone=$(zone_fact zone.name)
  dir=$ATTESTATION_MATERIAL/$zone
  config=$ATTESTATION_CONFIG_DIR/$zone.json
  ns=$(material_secret namespace) || exit 1
  secret=$(material_secret name)
  [ -n "$secret" ] || die "attestation-material: the zone file's cmcd.values.materialSecret is empty"
  [ "$(zone_fact estserver.install)" = true ] \
    || die "attestation-material: the zone file installs no enrolment server (estserver.install), which serves the attester its metadata"
  local metadata tls
  metadata=$(material_secret metadata)
  tls=$(material_secret tls)
  [ -n "$metadata" ] || die "attestation-material: the zone file's estserver.values.metadataConfigMap is empty"
  [ -n "$tls" ] || die "attestation-material: the zone file's estserver.values.tlsSecret is empty"
  [ -d "$dir" ] || die "attestation-material: $dir does not exist (the material of zone $zone)"
  [ -f "$config" ] || die "attestation-material: $config does not exist (the configuration of zone $zone)"
  [ -f "$ATTESTATION_CA" ] || die "attestation-material: the metadata CA certificate $ATTESTATION_CA does not exist (ATTESTATION_CA)"
  # The verifier: the command given, or the one built from this repository. Built, not `go run`,
  # whose own exit status hides the verifier's.
  local verifier=()
  if [ -n "${ATTESTATION_PROVISION:-}" ]; then
    read -r -a verifier <<<"$ATTESTATION_PROVISION"
  else
    command -v go >/dev/null || die "attestation-material: verifying needs go, or ATTESTATION_PROVISION naming a built attestation-provision"
    (cd "$REPO" && go build -o "$work/attestation-provision" ./cmd/attestation-provision) \
      || die "attestation-material: the verifier could not be built from $REPO/cmd/attestation-provision; nothing was written"
    verifier=("$work/attestation-provision")
  fi
  # Exit status 2 is the verifier's refusal; anything else is a verifier that did not run to its end.
  verified=$("${verifier[@]}" verify --zone "$config" --dir "$dir" --ca "$ATTESTATION_CA") || status=$?
  case $status in
    0) ;;
    2) die "attestation-material: the material of zone $zone was refused; nothing was written" ;;
    *) die "attestation-material: the material of zone $zone could not be verified (the verifier ended with status $status); nothing was written" ;;
  esac
  # What the verifier says it verified must be this zone's, with its times: an answer of another
  # shape is not a verification.
  [ "$(jq -er .zone <<<"$verified" 2>/dev/null)" = "$zone" ] \
    || die "attestation-material: the verifier did not answer for zone $zone; nothing was written"
  signed=$(jq -er '.signed_at | strings | select(length > 0)' <<<"$verified" 2>/dev/null) \
    && not_after=$(jq -er '.not_after | strings | select(length > 0)' <<<"$verified" 2>/dev/null) \
    || die "attestation-material: the verifier gave no signing time or end of validity; nothing was written"
  MATERIAL_DIGEST=$(material_digest "$dir") || exit 1
  kctx get namespace "$ns" >/dev/null 2>&1 \
    || die "attestation-material: namespace $ns does not exist on $KUBE_CONTEXT; install the zone's umbrella first (install.sh install ztd)"
  material_of_the_gateway "$config"
  estserver_certificate "$ns" "$tls" "$work/estserver-ca.pem"
  ESTSERVER_CERT_DIGEST=$(sha256 "$work/estserver-ca.pem")
  kctx -n "$ns" create configmap "$metadata" \
      --from-file=manifest.json="$dir/manifest.json" --from-file=image-description.json="$dir/image-description.json" \
      --dry-run=client -o yaml \
    | kctx label --local -f - ztd.facis.io/attestation-zone="$zone" -o yaml \
    | kctx annotate --local -f - ztd.facis.io/metadata-signed-at="$signed" ztd.facis.io/material-sha256="$MATERIAL_DIGEST" -o yaml \
    | kctx apply --server-side --force-conflicts --field-manager=install-zone -f - >/dev/null \
    || die "attestation-material: could not write the signed metadata into $KUBE_CONTEXT $ns"
  kctx -n "$ns" create secret generic "$secret" \
      --from-file=measurements.json="$dir/measurements.json" --from-file=metadata-ca.pem="$ATTESTATION_CA" \
      --from-file=estserver-ca.pem="$work/estserver-ca.pem" \
      --dry-run=client -o yaml \
    | kctx label --local -f - ztd.facis.io/attestation-zone="$zone" -o yaml \
    | kctx annotate --local -f - ztd.facis.io/metadata-signed-at="$signed" ztd.facis.io/metadata-not-after="$not_after" \
        ztd.facis.io/material-sha256="$MATERIAL_DIGEST" -o yaml \
    | kctx apply --server-side --force-conflicts --field-manager=install-zone -f - >/dev/null \
    || die "attestation-material: could not write the Secret into $KUBE_CONTEXT $ns"
  say "attestation-material: $zone -> $KUBE_CONTEXT $ns/$secret and $ns/$metadata (signed $signed, valid until $not_after)"
}

# attestation_material: the command. It delivers the material and restarts what already runs over
# it: first the enrolment server, whose metadata is mounted file by file and so does not change under
# a running pod, then the attester, which fetches the metadata once, at start, and reads the
# measurement log on every report, so it would otherwise sign the new log against the old metadata.
# A change of the measurements also changes what the gateway checks at startup, which is in the
# gateway's own release: `install ztd-estserver ztd-cmcd ztd-atls-gateway` with the same
# ATTESTATION_MATERIAL delivers and installs all three.
attestation_material() {
  local tool ns name running
  for tool in kubectl jq python3 openssl; do
    command -v "$tool" >/dev/null || die "missing tool: $tool"
  done
  python3 -c 'import yaml' 2>/dev/null || die "python3 needs PyYAML"
  zone_file
  kctx version --request-timeout=10s >/dev/null 2>&1 || die "the cluster of context $KUBE_CONTEXT cannot be reached"
  deliver_attestation_material
  ns=$(material_secret namespace) || exit 1
  for name in estserver cmcd; do
    running=$(kctx -n "$ns" get deployment -l app.kubernetes.io/name=$name -o name 2>"$work/attester.err") \
      || die "attestation-material: the material is delivered, but the $name Deployment could not be looked up in $ns, so it was not restarted: $(cat "$work/attester.err")"
    if [ -n "$running" ]; then
      kctx -n "$ns" rollout restart deployment -l app.kubernetes.io/name=$name >/dev/null \
        && kctx -n "$ns" rollout status deployment -l app.kubernetes.io/name=$name --timeout="$STEP_TIMEOUT" >/dev/null \
        || die "attestation-material: the material is delivered, but $name in $ns did not restart with it"
      say "attestation-material: $name in $ns restarted with the new material"
    else
      say "attestation-material: no $name runs in $ns yet; it takes the material when ztd-$name is installed"
    fi
  done
}

# cert_manager_present: the demonstrator role's issuers need cert-manager on the cluster.
cert_manager_present() {
  kctx get crd certificates.cert-manager.io issuers.cert-manager.io >/dev/null 2>&1 \
    || die "cert-manager is not installed on $KUBE_CONTEXT (no certificates.cert-manager.io CRD); the telemetry issuers need it (on kind: scripts/dev/kind-cert-manager-up.sh)"
}

# wait_ready <timeout-seconds> <namespace...>: every pod Ready (finished Job pods aside: Succeeded,
# or Failed attempts of a Job; a Job that failed has already failed its release's --wait-for-jobs)
wait_ready() {
  local deadline=$(( $(date +%s) + $1 )); shift
  local pending
  while :; do
    pending=$(for ns in "$@"; do
      kctx -n "$ns" get pods -o json | jq -r --arg ns "$ns" '.items[]
        | select(.status.phase != "Succeeded")
        | select((.status.phase == "Failed" and ([.metadata.ownerReferences[]? | select(.kind == "Job")] | length) > 0) | not)
        | select(([.status.conditions[]? | select(.type == "Ready" and .status == "True")] | length) == 0)
        | "\($ns)/\(.metadata.name)"'
    done)
    [ -z "$pending" ] && return 0
    [ "$(date +%s)" -ge "$deadline" ] && { say "pods not Ready:" "$pending"; return 1; }
    sleep 5
  done
}

preflight() {
  local tool
  for tool in helm kubectl jq curl python3; do
    command -v "$tool" >/dev/null || die "missing tool: $tool"
  done
  python3 -c 'import yaml' 2>/dev/null || die "python3 needs PyYAML"
  zone_file
  if ! kctx version --request-timeout=10s >/dev/null 2>&1; then
    plan
    die "the cluster of context $KUBE_CONTEXT cannot be reached; refusing to continue (nothing was changed)"
  fi
  # The lifecycle step uses the current context of its kubeconfig: give it one with only ours.
  kubectl config view --minify --flatten --context "$KUBE_CONTEXT" >"$work/kubeconfig"
  export KUBECONFIG="$work/kubeconfig"
}

# deploy <i> <release> <namespace> <chart path> <values file> <extra>: one release through the
# lifecycle step (LIFECYCLE_* settings in the environment pass through); stops the run on failure.
deploy() {
  local i=$1 release=$2 ns=$3 line ok
  # The measurement record is the attested gateway's, and its publication serves one deployment: no other
  # release carries it, in a run that installs the gateway or in one that does not.
  if [ "$release" != "$RECORD_RELEASE" ]; then
    local -x LIFECYCLE_PUBLISH_RECORD="" LIFECYCLE_VERIFY_RECORD=""
  fi
  if [ -n "${ATTESTER_INSIDE:-}" ] && [ "$release" = "$RECORD_RELEASE" ]; then
    local -x LIFECYCLE_BEFORE_DEPLOY=$work/ztd-attester
  fi
  # Interrupted in the gateway's step, the run still has to leave the attester and the gateway of one version:
  # helm ends its own part (it rolls back when interrupted), and the failure is handled below.
  local interrupted=""
  if [ -n "${LIFECYCLE_BEFORE_DEPLOY:-}" ]; then trap 'interrupted=yes' INT TERM HUP; fi
  line=$(LIFECYCLE_RELEASE=$release LIFECYCLE_NAMESPACE=$ns LIFECYCLE_CHART=$4 \
    LIFECYCLE_VALUES_FILE=$5 LIFECYCLE_TIMEOUT=$STEP_TIMEOUT \
    LIFECYCLE_WAIT_FOR_JOBS=$([ "$6" = wait-for-jobs ] && echo true || echo false) \
    "$REPO/scripts/lifecycle.sh" deploy 2>"$work/$release.stderr" | grep '^RESULT_JSON=' | cut -d= -f2-) || true
  [ -n "$line" ] || line='{}'
  ok=$(jq -r '.ok // false' <<<"$line" 2>/dev/null || echo false)
  if [ "$ok" != true ]; then
    # Until the attester and the gateway are of one version again nothing stops the run: no signal, and no
    # output nobody reads any more (a closed terminal, a pipe whose reader the same Ctrl-C ended). So it comes
    # first, and what it says goes to a file, printed after it.
    if [ "$release" = "${RECORD_RELEASE:-none}" ]; then
      trap '' INT TERM HUP PIPE
      if [ -e "$work/attester.log" ]; then say "the gateway's step failed after the attester's turn: bringing the two to one version ..." 2>/dev/null || true; fi
      restore_attester >"$work/restored.log" 2>&1 || true
    fi
    say "step $i/${#STEPS[@]} FAILED: release $release in $ns: $(jq -r '.error.message // "no result"' <<<"$line" 2>/dev/null)"
    train_evidence "$line"
    jq -r '.output // empty' <<<"$line" 2>/dev/null | tail -20 >&2 || true
    cat "$work/$release.stderr" >&2
    [ -z "$interrupted" ] || say "interrupted in the gateway's step"
    [ ! -e "$work/restored.log" ] || cat "$work/restored.log"
    if [ -n "$RECORD_RELEASE" ] && [ -n "${RECORD_PUBLISHED:-}" ]; then
      say "the run had already published $RECORD_RELEASE's new measurement: the TRAIN entry keeps the previous and the new one until the next proven publication or a prune by hand"
    fi
    exit 1
  fi
  if [ "$release" = "${RECORD_RELEASE:-none}" ] && [ -e "$work/attester.log" ]; then cat "$work/attester.log"; fi
  say "step $i/${#STEPS[@]}: $release deployed, revision $(jq -r '.revision' <<<"$line")"
  train_evidence "$line"
  trap - INT TERM HUP
  [ -z "$interrupted" ] || { say "interrupted: the run stops after $release"; exit 130; }
}
# prove_record: the record release's publication step alone, before the first release of the run, so that a
# run whose measurement is not in TRAIN changes nothing. The gateway's own step proves it again, and only then
# does new attestation material go in (new_attester).
# The material is held to ATTESTATION_CONFIG_DIR and the gateway's rendering to attestation.zone, which a
# zone file may give itself: where this run delivers material, the record is held to the material too.
prove_record() {
  local step release ns chart line material record=${LIFECYCLE_PUBLISH_RECORD:-${LIFECYCLE_VERIFY_RECORD:-}}
  local given=$record delivered=${ATTESTATION_MATERIAL:-}
  # What is checked here is what the gateway's step uses later: both are kept as they are now.
  if [ -n "${ATTESTATION_MATERIAL:-}" ] && [ -d "$ATTESTATION_MATERIAL/$(zone_fact zone.name)" ]; then
    mkdir -p "$work/material"
    cp -R "$ATTESTATION_MATERIAL/$(zone_fact zone.name)" "$work/material/"
    ATTESTATION_MATERIAL=$work/material
  fi
  if [ -f "$record" ]; then
    cp "$record" "$work/record.json"; record=$work/record.json
    [ -z "${LIFECYCLE_PUBLISH_RECORD:-}" ] || export LIFECYCLE_PUBLISH_RECORD=$work/record.json
    [ -z "${LIFECYCLE_VERIFY_RECORD:-}" ] || export LIFECYCLE_VERIFY_RECORD=$work/record.json
  fi
  if [ -n "${ATTESTATION_MATERIAL:-}" ] && [ -f "$record" ] && wanted ztd-cmcd "$@"; then
    material=$ATTESTATION_MATERIAL/$(zone_fact zone.name)/measurements.json
    [ -f "$material" ] || die "attestation-material: $delivered/$(zone_fact zone.name)/measurements.json does not exist; nothing was changed"
    jq -en --slurpfile r "$record" --slurpfile m "$material" '$r[0] as $r
        | [$m[0].events[] | select(.name == $r.component) | .ctrData | [.configSha256, .rootfsSha256]]
          == [[$r.measurement.configSha256, $r.measurement.rootfsSha256]]' >/dev/null 2>&1 \
      || die "the measurement record ($given) is not of the attestation material this run delivers ($delivered): the attester would present another measurement than the one proven; nothing was changed"
  fi
  for step in "${STEPS[@]}"; do
    IFS='|' read -r release ns chart _ <<<"$step"
    [ "$release" = "$RECORD_RELEASE" ] || continue
    line=$(LIFECYCLE_RELEASE=$release LIFECYCLE_NAMESPACE=$(step_ns "$ns") LIFECYCLE_CHART=$(chart_path "$chart") \
      LIFECYCLE_VALUES_FILE=$work/$release.values.yaml "$REPO/scripts/lifecycle.sh" prove \
      2>"$work/$release.stderr" | sed -n 's/^RESULT_JSON=//p') || true
    [ -n "$line" ] || line='{}'
    train_evidence "$line"
    if [ "$(jq -r '.ok // false' <<<"$line" 2>/dev/null)" = true ]; then
      RECORD_PUBLISHED=${LIFECYCLE_PUBLISH_RECORD:+yes}
      continue
    fi
    cat "$work/$release.stderr" >&2
    die "$(jq -r '.error.message // "the TRAIN publication step gave no result"' <<<"$line" 2>/dev/null); the run stopped before its first release"
  done
}
# new_attester: new attestation material goes in with the attester, and changes at once what the gateway
# in service presents (cmcd reads its log on every report). So in a run that brings material and installs the
# gateway, the enrolment server and the attester go in from inside the gateway's own step, after TRAIN has
# answered it and the API server has accepted it, and before helm replaces a pod (LIFECYCLE_BEFORE_DEPLOY of
# scripts/lifecycle.sh): while TRAIN does not prove the new measurement, nothing the gateway in service
# relies on has changed. new_attester writes that command: this installer again, for the two releases.
new_attester() {
  (umask 077; cat >"$work/ztd-attester" <<SH
#!/usr/bin/env bash
exec env -u LIFECYCLE_BEFORE_DEPLOY -u LIFECYCLE_PUBLISH_RECORD -u LIFECYCLE_VERIFY_RECORD -u RENDER_DIR ATTESTER_FOR_GATEWAY=yes \\
  ZONE_VALUES=$(printf %q "$ZONE_VALUES") KUBE_CONTEXT=$(printf %q "$KUBE_CONTEXT") STEP_TIMEOUT=$(printf %q "$STEP_TIMEOUT") \\
  ATTESTATION_MATERIAL=$(printf %q "$ATTESTATION_MATERIAL") ATTESTATION_CA=$(printf %q "$ATTESTATION_CA") ATTESTATION_CONFIG_DIR=$(printf %q "$ATTESTATION_CONFIG_DIR") \\
  $(printf %q "$REPO/scripts/install-zone/install.sh") install ztd-estserver ztd-cmcd >$(printf %q "$work/attester.log") 2>&1
SH
  )
  chmod 700 "$work/ztd-attester"
}
# attester_state <dir>: what the zone's attester runs on, into <dir>: the three objects of its material
# (material.json), the revision of each of its two releases (releases), and what the gateway in service was
# deployed with (gateway). Returns 1 when the zone has neither release, and so no attester in service. A
# cluster that does not answer stops the run. So does, where a gateway is in service (unkept), what could not
# be put back for it: a release whose last change failed or never ended, which has pods in service and no
# revision to go back to; one release without the other; releases without the objects this zone file names,
# which then run on others. Without a gateway nothing depends on them, and the run goes on, as after a first
# install that failed halfway.
unkept() { [ ! -s "$1/gateway" ] || die "$2; nothing was changed"; }
attester_state() {
  local ns release object list err status
  ns=$(material_secret namespace) || exit 1
  (umask 077; mkdir -p "$1")
  list=$(helm --kube-context "$KUBE_CONTEXT" list -n "$ns" --deployed --failed --pending --uninstalling -o json 2>"$work/attester.err") \
    || die "the releases of $ns could not be read: $(tail -1 "$work/attester.err")"
  gateway_configuration >"$1/gateway" || die "the configuration of the gateway in service could not be read: $(tail -1 "$work/serving.err")"
  : >"$1/releases"
  for release in ztd-estserver ztd-cmcd; do
    status=$(jq -r --arg r "$release" '.[] | select(.name == $r) | .status' <<<"$list") || die "the releases of $ns could not be read"
    case $status in
      deployed) ;;
      "") echo "absent $release" >>"$1/releases"; continue ;;
      *) unkept "$1" "the zone's attester release $release is $status, not deployed: the run could not put it back if the gateway's step failed. Settle it first (helm history $release -n $ns; helm rollback to its last deployed revision)"; return 1 ;;
    esac
    jq -er --arg r "$release" '.[] | select(.name == $r) | "\(.name) \(.revision)"' <<<"$list" >>"$1/releases"
  done
  case $(grep -c '^absent ' "$1/releases" || true) in
    0) ;;
    2) return 1 ;;
    *) unkept "$1" "the zone has one of its attester's two releases and not the other ($(sed -n 's/^absent \(.*\)/\1 is missing/p' "$1/releases")): the run could not put the attester back if the gateway's step failed. Install the two first, with the material of the gateway in service (install ztd-estserver ztd-cmcd)"; return 1 ;;
  esac
  (umask 077; : >"$1/objects")
  for object in "configmap $(material_secret metadata)" "secret $(material_secret tls)" "secret $(material_secret name)"; do
    if ! kctx -n "$ns" get "${object% *}" "${object#* }" -o json >>"$1/objects" 2>"$work/attester.err"; then
      err=$(cat "$work/attester.err")
      case $err in
        *NotFound*|*"not found"*) unkept "$1" "the zone's attester is installed, and the $object this zone file names for it is not there: it runs on another, which the run could not put back if the gateway's step failed. Install ztd-estserver and ztd-cmcd first, with these names and the material of the gateway in service"; return 1 ;;
        *) die "the attester's $object could not be read from $ns: $err" ;;
      esac
    fi
  done
  (umask 077; jq -s '{apiVersion: "v1", kind: "List", items: map(del(.metadata.resourceVersion, .metadata.uid, .metadata.creationTimestamp, .metadata.managedFields))}' \
    "$1/objects" >"$1/material.json")
}
# settled <namespace> <release>...: helm has ended with the releases, none of them pending in two readings in a
# row (an interrupted change is for a moment failed before helm rolls it back). Fails after ten minutes.
settled() {
  local ns=$1 quiet=0 names
  shift
  names=$(printf '%s\n' "$@" | jq -R . | jq -cs .)
  for _ in $(seq 1 200); do
    if helm --kube-context "$KUBE_CONTEXT" list -n "$ns" --pending --uninstalling -o json 2>/dev/null \
        | jq -e --argjson names "$names" '[.[] | select(.name as $n | $names | index($n))] == []' >/dev/null 2>&1; then
      quiet=$((quiet + 1))
      [ "$quiet" -lt 2 ] || return 0
    else
      quiet=0
    fi
    sleep 3
  done
  return 1
}
# restore_attester: after a gateway's step that failed. Helm has put the gateway back on its previous
# version, whose measurement the new attester does not give: a pod of it that starts again would refuse to
# serve. So the attester goes back too: the kept objects, the two releases' kept revisions, and new pods of
# both, the server first. A step that failed before the attester's turn leaves nothing to put back. A step can
# also fail after the gateway was deployed (the prune in TRAIN, the reading of what was deployed): then the new
# attester is the one the gateway in service needs, and it stays.
restore_attester() {
  [ -e "$work/attester.log" ] || return 0
  cat "$work/attester.log"
  if [ -z "$ATTESTER_KEPT" ]; then
    say "the zone had no attester for a gateway in service before this run: the new one stays, with nothing to put back"
    return 0
  fi
  local ns gateway_ns release revision serving="" status="" ok=yes
  ns=$(material_secret namespace) && gateway_ns=$(zone_fact atlsGateway.namespace) || return 1
  # Which version the gateway is on, asked of the cluster: the configuration it carries and its release's state,
  # once helm has ended with it.
  if ! settled "$gateway_ns" "$RECORD_RELEASE" || ! serving=$(gateway_configuration) \
    || ! status=$(helm --kube-context "$KUBE_CONTEXT" list -n "$gateway_ns" --deployed --failed -o json 2>/dev/null \
        | jq -r --arg r "$RECORD_RELEASE" '[.[] | select(.name == $r) | .status][0] // "absent"') || [ -z "$status" ]; then
    say "THE ATTESTER WAS NOT PUT BACK: the cluster does not say which version the gateway is on. Where it is the previous one, the attester gives a measurement that is not that version's: deliver the previous material again (install ztd-estserver ztd-cmcd with it)"
    return 0
  fi
  if [ "$status" = deployed ] && [ -n "$serving" ] \
    && { [ "$serving" != "$(cat "$work/kept/gateway")" ] || gateway_takes "$serving" "$ATTESTATION_CONFIG_DIR/$(zone_fact zone.name).json"; }; then
    say "the gateway in service ($RECORD_RELEASE, deployed) is of the configuration the new material is of: the attester stays on it"
    return 0
  fi
  [ "$status" = deployed ] || [ "$status" = absent ] \
    || say "THE GATEWAY'S RELEASE IS $status: helm did not put it back; the attester goes back to the material of the version that was in service"
  # A run interrupted while the attester's own releases were going in: helm ends with them first.
  settled "$ns" ztd-estserver ztd-cmcd || ok=""
  if (attester_state "$work/now") 2>/dev/null && cmp -s "$work/kept/releases" "$work/now/releases" && cmp -s "$work/kept/material.json" "$work/now/material.json"; then
    say "the attester is the one from before the run: it was not changed"
    return 0
  fi
  say "putting the attester back to what the gateway in service was deployed with ..."
  kctx apply --server-side --force-conflicts --field-manager=install-zone -f "$work/kept/material.json" >/dev/null || ok=""
  while read -r release revision; do
    if ! grep -qx "$release $revision" "$work/now/releases"; then
      helm --kube-context "$KUBE_CONTEXT" rollback "$release" "$revision" -n "$ns" --wait=watcher --timeout "$STEP_TIMEOUT" >/dev/null </dev/null || ok=""
    fi
    kctx -n "$ns" rollout restart deployment -l "app.kubernetes.io/name=${release#ztd-}" >/dev/null </dev/null || ok=""
    kctx -n "$ns" rollout status deployment -l "app.kubernetes.io/name=${release#ztd-}" --timeout="$STEP_TIMEOUT" >/dev/null </dev/null || ok=""
  done <"$work/kept/releases"
  if [ -n "$ok" ]; then
    say "the attester is back: $ns/$(material_secret name), $ns/$(material_secret metadata), ztd-estserver and ztd-cmcd as they were before the run"
  else
    say "THE ATTESTER IS NOT BACK to what it was before the run: the gateway in service keeps running, and a pod of it that starts again refuses to serve until the previous material is delivered again (install ztd-estserver ztd-cmcd with it)"
  fi
}

# train_evidence <result>: the evidence of the TRAIN publication step (scripts/train-publish), one line
# per action, when the release went through it; the record of a deployment of the attested gateway.
train_evidence() {
  jq -r '(.publication // {}) | to_entries[] | "TRAIN \(.key): \(.value | tojson)"' <<<"$1" 2>/dev/null || true
}

# run_namespaces <release...>: every namespace the run's releases write into exists, or is created by
# the umbrella rendered in this run; otherwise stop, before anything on the cluster changes. The
# namespaces: each wanted step's, and, when the umbrella is wanted, every metadata.namespace of its
# rendered manifest (render, this run's: $RENDER_DIR/<umbrella>.yaml or $work/<umbrella>.manifest.yaml).
# Exempt: the two namespaces the installer creates itself, the umbrella's release namespace (only when
# the umbrella is wanted now: install() creates it then) and $admission_ns. A rendering left by an
# earlier run never counts: the umbrella's manifest is read only when the umbrella is wanted now. Each
# namespace is looked up once, named with the first release that writes into it; a lookup that fails
# for any reason but NotFound stops the run with kubectl's own error. Every name is taken literally (no
# word splitting or globbing) and must be a DNS label before it reaches kubectl, so none can be read as
# a flag.
run_namespaces() {
  local umbrella umbrella_ns manifest step release ns listed created="" pairs=() pair seen=" " err used=()
  IFS='|' read -r umbrella umbrella_ns _ <<<"${STEPS[0]}"
  for step in "${STEPS[@]}"; do
    IFS='|' read -r release ns _ <<<"$step"
    wanted "$release" "$@" || continue
    pairs+=("$(step_ns "$ns") $release")
    [ "$release" = "$umbrella" ] || continue
    manifest=${RENDER_DIR:+$RENDER_DIR/$umbrella.yaml}
    manifest=${manifest:-$work/$umbrella.manifest.yaml}
    [ -f "$manifest" ] || die "the umbrella's rendering $manifest is missing; nothing was changed"
    listed=$(python3 -c '
import sys, yaml
created, used = set(), set()
for d in yaml.safe_load_all(open(sys.argv[1])):
    if not isinstance(d, dict):
        continue
    meta = d.get("metadata") or {}
    if d.get("kind") == "Namespace" and meta.get("name"):
        created.add(str(meta["name"]))
    elif meta.get("namespace"):
        used.add(str(meta["namespace"]))
print(" ".join(sorted(created)))
print(" ".join(sorted(used)))' "$manifest") || die "the umbrella's rendering $manifest cannot be read; nothing was changed"
    created=" $(head -1 <<<"$listed") "
    read -r -a used <<<"$(tail -1 <<<"$listed")"
    for ns in ${used[@]+"${used[@]}"}; do pairs+=("$ns $umbrella"); done
  done
  for pair in ${pairs[@]+"${pairs[@]}"}; do
    read -r ns release <<<"$pair"
    [[ "$ns" =~ ^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$ ]] \
      || die "namespace '$ns' (release $release) is not a DNS label; nothing was changed"
    [[ "$seen" == *" $ns "* ]] && continue
    seen="$seen$ns "
    if { [ "$ns" = "$umbrella_ns" ] && wanted "$umbrella" "$@"; } || [ "$ns" = "$admission_ns" ] \
      || [[ "$created" == *" $ns "* ]]; then continue; fi
    err=$(kctx get namespace "$ns" 2>&1 >/dev/null) && continue
    case $err in
      *NotFound*) die "namespace $ns (release $release) does not exist and the umbrella does not create it; the zone's operator creates it (docs/environments/osc.md); nothing was changed" ;;
      *) die "cannot look up namespace $ns (release $release): ${err:-kubectl failed without a message}; nothing was changed" ;;
    esac
  done
}

# admission_stage_ready <stage>: what stage <stage> needs is in place - 2: Gatekeeper's CRDs; 3: the
# CRDs Gatekeeper generates from the constraint templates; 4: every constraint enforced by every
# Ready webhook replica.
admission_stage_ready() {
  local c
  case $1 in
    2) kubectl wait --for=condition=established --timeout=5s crd/providers.externaldata.gatekeeper.sh \
         crd/constrainttemplates.templates.gatekeeper.sh crd/configs.config.gatekeeper.sh >/dev/null 2>&1 ;;
    3) for c in $admission_constraints; do
         kubectl wait --for=condition=established --timeout=5s "crd/${c%%/*}.constraints.gatekeeper.sh" >/dev/null 2>&1 || return 1
       done ;;
    4) for c in $admission_constraints; do admission_enforced "$c" || return 1; done ;;
  esac
}

# data_plane_parity: with admission.enforceDataPlane and admission.policy.managedBy argocd, refuse to
# label the data plane until Argo CD's ztd-allowed-repositories constraint holds every digest of the
# zone's admissionProvider.trust.allowedDigests (the injected Istio proxy among them): otherwise the
# provider would admit what the constraint denies, and every meshed pod there would be refused.
data_plane_parity() {
  local want have missing d
  python3 -c 'import sys, yaml; z = yaml.safe_load(open(sys.argv[1])) or {}; sys.exit(0 if (z.get("admission") or {}).get("enforceDataPlane") is True else 1)' "$ZONE_VALUES" || return 0
  [ "$(policy_managed_by)" = argocd ] || return 0
  want=$(python3 -c 'import sys, yaml; z = yaml.safe_load(open(sys.argv[1])) or {}; print(" ".join(((z.get("admissionProvider") or {}).get("trust") or {}).get("allowedDigests") or []))' "$ZONE_VALUES")
  have=" $(kubectl get k8sztdallowedrepositories ztd-allowed-repositories -o json 2>/dev/null | jq -r '.spec.parameters.allowedDigests // [] | join(" ")') "
  missing=
  for d in $want; do [[ "$have" == *" $d "* ]] || missing="$missing $d"; done
  [ -z "$missing" ] || die "admission.enforceDataPlane with the policy kept by Argo CD: the live constraint ztd-allowed-repositories lacks the allow-listed digest(s)${missing}; sync them into Argo CD's policy source and run scripts/admission/preflight-data-plane.sh <namespace> first; nothing was changed"
}

# policy_managed_by: admission.policy.managedBy of the zone file, helm by default.
policy_managed_by() {
  python3 -c 'import sys, yaml; z = yaml.safe_load(open(sys.argv[1])) or {}; print(((z.get("admission") or {}).get("policy") or {}).get("managedBy", "helm"))' "$ZONE_VALUES"
}

# admission_installed_stage: the stage release gatekeeper of this chart already holds (its deployed
# switches), 0 when there is none. No deploy renders less than this: a manifest without a component
# the release holds would make Helm delete it.
admission_installed_stage() {
  [ "$(admission_layout)" = umbrella ] || { echo 0; return; }
  helm get values gatekeeper -n "$admission_ns" -o json | jq -r '
    if .admissionPool.enabled then 4 elif .admissionPolicy.constraints then 3
    elif .admissionProvider.enabled then 2 elif .gatekeeper.enabled then 1 else 0 end'
}

# admission_pool_desired: the zone's pool namespaces (admissionPool.namespaces, or the chart's).
admission_pool_desired() {
  python3 - "$ZONE_VALUES" "$REPO/deployment/helm/admission-pool/values.yaml" <<'PY'
import sys, yaml
zone, chart = (yaml.safe_load(open(p)) or {} for p in sys.argv[1:])
print(" ".join((zone.get("admissionPool") or {}).get("namespaces") or chart.get("namespaces") or []))
PY
}

# admission_policy_handoff: with admission.policy.managedBy argocd, release gatekeeper may hold no
# policy object that Helm would delete: each one it holds must carry helm.sh/resource-policy: keep
# (admission.policy.keep, the first step of the handoff in docs/umbrella-chart.md).
admission_policy_handoff() {
  [ "$(admission_layout)" = umbrella ] || return 0
  helm get manifest gatekeeper -n "$admission_ns" | python3 -c '
import sys, yaml
bad = [d["kind"] + "/" + d["metadata"]["name"] for d in yaml.safe_load_all(sys.stdin) if d
       and (d["kind"] == "ConstraintTemplate" or d["apiVersion"].startswith(("constraints.gatekeeper.sh/", "config.gatekeeper.sh/")))
       and (d["metadata"].get("annotations") or {}).get("helm.sh/resource-policy") != "keep"]
if bad:
    sys.exit("release gatekeeper holds policy objects that Helm would delete on the switch to Argo CD: "
             + ", ".join(bad) + "; first install with admission.policy.keep: true and managedBy helm "
             "(docs/umbrella-chart.md, handing the policy to Argo CD)")
' || die "admission.policy.managedBy argocd refused; nothing was changed"
}

# install_admission <i> <namespace>: the admission release, in stages (header), then the checks of
# scripts/admission/install.sh: webhooks scoped, response cache off, constraints enforced.
# - No deploy renders fewer components than the release holds (admission_installed_stage): on an
#   upgrade the stages below it are not deployed again, whatever a readiness check says.
# - Changed policy goes out with the pool namespaces that exist already; the installer waits until
#   every constraint's current generation is enforced by every Ready webhook replica, and only then
#   adds new pool namespaces.
# - Where Argo CD owns the policy (admission.policy.managedBy: argocd) the release never renders it,
#   so an adoption never takes ownership of it: stage 3 deploys nothing, and the installer waits for
#   Argo CD's constraint CRDs and constraints instead (ADMISSION_POLICY_TIMEOUT seconds per wait,
#   default 300). Switching a release that renders the policy to argocd needs the handoff first.
install_admission() {
  local i=$1 ns=$2 stage adopt=false old managed wait_s installed desired existing n
  old=$(admission_standalone_releases)
  [ -z "$old" ] || adopt=true
  managed=$(policy_managed_by)
  wait_s=${ADMISSION_POLICY_TIMEOUT:-300}
  [ "$managed" != argocd ] || admission_policy_handoff
  installed=$(admission_installed_stage)
  admission_setup
  for stage in 1 2 3; do
    { [ "$stage" -lt "$installed" ] || admission_stage_ready $((stage + 1)); } && continue
    if [ "$stage" -eq 3 ] && [ "$managed" = argocd ]; then
      say "step $i/${#STEPS[@]}: gatekeeper, stage 3/4: the constraints are Argo CD's; waiting for them to be enforced ..."
    else
      admission_deploy "$i" "$ns" "$stage" "$adopt" "$old"
    fi
    admission_wait "$((stage + 1))" "$wait_s" "$stage" "$managed"
  done
  # Stage 4: the policy with the pool namespaces that exist, enforced, then the new ones.
  desired=$(admission_pool_desired)
  existing=
  for n in $desired; do kubectl get namespace "$n" >/dev/null 2>&1 && existing="$existing $n"; done
  existing=${existing# }
  if [ -n "$existing" ] || [ "$installed" -ge 4 ]; then
    ADMISSION_POOL=${existing:-$desired} admission_deploy "$i" "$ns" 4 "$adopt" "$old"
  fi
  admission_wait 4 "$wait_s" 4 "$managed"
  if [ "$existing" != "$desired" ]; then
    say "step $i/${#STEPS[@]}: gatekeeper: every constraint enforced; adding the pool namespaces ${desired} ..."
    ADMISSION_POOL=$desired admission_deploy "$i" "$ns" 4 "$adopt" "$old"
  fi
  local unscoped ttl
  unscoped=$(admission_unscoped)
  [ -z "$unscoped" ] || die "webhooks not scoped to facis.ztd/admission-proof=true: $unscoped"
  ttl=$(admission_cache_ttl)
  [ "$ttl" = "response-cache-ttl=0s" ] || die "Gatekeeper response cache is not off: '$ttl'"
  admission_wait_enforced || die "the admission release is deployed, but not every constraint is enforced"
  # Adopted: the old releases' records go, their objects stay (helm uninstall would delete them).
  # Release gatekeeper is now this chart's, so only the other two are dropped.
  if [ "$adopt" = true ]; then
    admission_forget admission admission-pool
    say "adopted: the records of releases admission and admission-pool dropped, their objects kept"
  fi
  say "admission: webhooks scoped to facis.ztd/admission-proof=true; $ttl; every constraint enforced"
}

# admission_deploy <i> <namespace> <stage> <adopt> <old releases>: one deploy of the admission
# release with the switches of <stage> (ADMISSION_POOL in the environment narrows the pool).
admission_deploy() {
  ADMISSION_STAGE=$3 merged_values gatekeeper admission "" "$work/gatekeeper.values.yaml"
  say "step $1/${#STEPS[@]}: gatekeeper, stage $3/4${ADMISSION_POOL:+ (pool: $ADMISSION_POOL)}${5:+ (adopting the objects of ${5//$'\n'/ })} ..."
  LIFECYCLE_POST_RENDERER=ztd-webhook-scope LIFECYCLE_TAKE_OWNERSHIP=$4 \
    deploy "$1" gatekeeper "$2" "$(chart_path umbrella)" "$work/gatekeeper.values.yaml" ""
}

# admission_wait <stage> <seconds> <after stage> <managed by>: until admission_stage_ready <stage>,
# or stop with what is missing.
admission_wait() {
  local deadline=$(( $(date +%s) + $2 )) msg
  until admission_stage_ready "$1"; do
    if [ "$(date +%s)" -ge "$deadline" ]; then
      msg="what stage $1 needs is not in place after ${2}s"
      if [ "$4" = argocd ] && [ "$3" -ge 2 ]; then
        msg="Argo CD has not provided the admission policy after ${2}s: $([ "$1" -eq 3 ] && echo "the constraint CRDs (from its constraint templates) are not Established" || echo "the constraints are not enforced by every Ready webhook replica"); check its Applications admission-templates, admission-constraints and admission-exemptions"
      fi
      die "admission stage $3: $msg"
    fi
    sleep 5
  done
}

install() {
  local want=("$@")
  zone_file
  MESH_SCOPE=$(admission_only ${want[@]+"${want[@]}"})
  zone_mesh "$MESH_SCOPE"
  known_releases ${want[@]+"${want[@]}"}
  telemetry_facts ${want[@]+"${want[@]}"}
  preflight
  # New material reaches the enrolment server and the attester only together: the server takes new
  # metadata only in new pods, and the attester fetches once and reads the log on every report, so
  # installing one of the two with new material leaves the other on the old.
  if [ -n "${ATTESTATION_MATERIAL:-}" ] && [ ${#want[@]} -gt 0 ] \
      && [[ " ${STEPS[*]} " == *" ztd-estserver|"* ]] && [[ " ${STEPS[*]} " == *" ztd-cmcd|"* ]]; then
    local with_server=false with_attester=false
    wanted ztd-estserver "${want[@]}" && with_server=true
    wanted ztd-cmcd "${want[@]}" && with_attester=true
    [ "$with_server" = "$with_attester" ] \
      || die "with ATTESTATION_MATERIAL, install ztd-estserver and ztd-cmcd together: one without the other would serve or sign against old metadata; nothing was changed"
  fi
  # The attested gateway is deployed only with its measurement in TRAIN, published by this run or proven
  # published (scripts/lifecycle.sh, ZT-35): a run without a record is refused here, and the record is
  # proven (prove_record) before the first release, the attester's included.
  RECORD_RELEASE="" ATTESTER_INSIDE="" ATTESTER_KEPT=""
  if wanted ztd-atls-gateway ${want[@]+"${want[@]}"} && [[ " ${STEPS[*]} " == *" ztd-atls-gateway|"* ]]; then
    RECORD_RELEASE=ztd-atls-gateway
    [ -n "${LIFECYCLE_PUBLISH_RECORD:-}${LIFECYCLE_VERIFY_RECORD:-}" ] \
      || die "ztd-atls-gateway is an attested endpoint, deployed only with its measurement in TRAIN: name its measurement record in LIFECYCLE_PUBLISH_RECORD (this run publishes it) or in LIFECYCLE_VERIFY_RECORD (the framework's writer has published it) (docs/train-publish.md); nothing was changed"
    if [ -n "${ATTESTATION_MATERIAL:-}" ] && [[ " ${STEPS[*]} " == *" ztd-cmcd|"* ]] && wanted ztd-cmcd ${want[@]+"${want[@]}"}; then
      ATTESTER_INSIDE=yes
    fi
  elif [ -n "${LIFECYCLE_PUBLISH_RECORD:-}${LIFECYCLE_VERIFY_RECORD:-}" ]; then
    say "the measurement record is not used: it is the attested gateway's, which this run does not install"
  fi
  # Adopting the standalone admission objects is the operator's decision, refused before anything.
  if wanted gatekeeper ${want[@]+"${want[@]}"} && [[ " ${STEPS[*]} " == *" gatekeeper|"* ]]; then
    local old
    old=$(admission_standalone_releases)
    if [ -n "$old" ] && [ "${ADMISSION_ADOPT:-}" != 1 ]; then
      die "the admission stack is installed by scripts/admission/install.sh (releases ${old//$'\n'/ }); ADMISSION_ADOPT=1 lets release gatekeeper adopt it (docs/umbrella-chart.md, migration); nothing was changed"
    fi
  fi
  # An enforced data plane needs the allow-list in the constraint too: where Argo CD keeps the policy,
  # the zone file reaches only the provider, so the live constraint is checked before release ztd
  # (every path but the demonstrator without a mesh, whose umbrella renders no data plane).
  if [ "$MESH_PATH" != none ] && wanted ztd ${want[@]+"${want[@]}"}; then data_plane_parity; fi
  # Every release is checked to render, with its zone facts, before the first one is installed; the
  # verdict of the pairs coupling is kept in the log.
  render ${want[@]+"${want[@]}"} >"$work/render.log"
  grep '^pairs coupling:' "$work/render.log" || true
  plan
  [ "$ROLE" = demonstrator ] && cert_manager_present
  # Every namespace the run writes into exists, or the umbrella rendered now creates it (zone-owned
  # namespaces, such as the attested gateway's, are the zone operator's).
  run_namespaces ${want[@]+"${want[@]}"}
  if [ -n "$ATTESTER_INSIDE" ] && attester_state "$work/kept"; then ATTESTER_KEPT=yes; fi
  [ -z "$RECORD_RELEASE" ] || prove_record ${want[@]+"${want[@]}"}
  # The two namespaces the installer creates itself, both before the first release: the umbrella's
  # release namespace when the umbrella is wanted, and the admission release's when it is.
  local umbrella umbrella_ns
  IFS='|' read -r umbrella umbrella_ns _ <<<"${STEPS[0]}"
  if wanted "$umbrella" ${want[@]+"${want[@]}"}; then
    kctx get namespace "$umbrella_ns" >/dev/null 2>&1 || kctx create namespace "$umbrella_ns" >/dev/null
  fi
  if [[ " ${STEPS[*]} " == *" gatekeeper|"* ]] && wanted gatekeeper ${want[@]+"${want[@]}"}; then
    kctx get namespace "$admission_ns" >/dev/null 2>&1 || kctx create namespace "$admission_ns" >/dev/null
  fi
  local i=0 step release ns chart values facts extra material_ready=""
  for step in "${STEPS[@]}"; do
    IFS='|' read -r release ns chart values facts extra <<<"$step"
    i=$((i + 1))
    wanted "$release" ${want[@]+"${want[@]}"} || continue
    ns=$(step_ns "$ns")
    if [ "$ROLE" = participant ] && [ "$release" = otel-node ] && ! client_secret_present; then
      die "stopped before $release: the zone's telemetry client certificate is not in the zone yet"
    fi
    if [ -n "$ATTESTER_INSIDE" ]; then
      case $release in
        ztd-estserver|ztd-cmcd)
          say "step $i/${#STEPS[@]}: $release goes in inside ztd-atls-gateway's step, once TRAIN has proven the measurement its material gives"
          continue ;;
        ztd-atls-gateway) new_attester ;;
      esac
    fi
    # The material, delivered or found, before the first release that runs over it.
    if { [ "$release" = ztd-estserver ] || [ "$release" = ztd-cmcd ]; } && [ -z "$material_ready" ]; then
      if [ -n "${ATTESTATION_MATERIAL:-}" ]; then deliver_attestation_material
      elif ! material_in_zone; then
        die "stopped before $release: the zone's attestation material is not in the zone yet"
      fi
      material_ready=yes
    fi
    if [ "$values" = admission ]; then
      kctx get namespace "$ns" >/dev/null 2>&1 || kctx create namespace "$ns" >/dev/null
      install_admission "$i" "$ns"
      continue
    fi
    merged_values "$release" "$values" "$facts" "$work/$release.values.yaml" || exit 1
    say "step $i/${#STEPS[@]}: $release into $ns ..."
    deploy "$i" "$release" "$ns" "$(chart_path "$chart")" "$work/$release.values.yaml" "$extra"
  done
  if [ ${#want[@]} -gt 0 ] && [ "${want[*]}" = gatekeeper ]; then
    return 0
  elif [ ${#want[@]} -gt 0 ]; then
    # A subset: each release waited for its own resources; the rest of the zone is not judged here.
    say "installed: ${want[*]}"
  else
    local namespaces
    namespaces=$(zone_namespaces)
    # shellcheck disable=SC2086 # one word per namespace
    wait_ready 600 $namespaces || die "the releases are deployed, but not every pod in $namespaces is Ready"
    say "$ROLE installed: every pod in $namespaces is Ready"
  fi
  if [ "$ROLE" = demonstrator ] && [ ${#want[@]} -eq 0 ]; then
    if [ -n "${TELEMETRY_ZONES:-}" ]; then telemetry_client_certs
    else say "telemetry-client-certs not run: TELEMETRY_ZONES is empty"; fi
  fi
}

# telemetry_client_certs: demonstrator role. For each <zone>=<context> of TELEMETRY_ZONES, wait for
# the zone's client certificate (release telemetry-issuers), and create or update the Secret
# telemetryExport.clientSecret (ztd-telemetry-client) in ztd-otel-node and the management namespace
# of that context: tls.crt and tls.key of the zone's certificate, ca.crt the telemetry root's
# certificate (never its key). The material passes through a temporary directory readable by the
# user alone, removed on exit; the Secret is applied server-side, so no copy of it lands in a
# last-applied annotation. A namespace that does not exist yet (the zone's umbrella not installed)
# stops the step: only the umbrella creates namespaces.
telemetry_client_certs() {
  zone_file
  zone_mesh
  [ "$ROLE" = demonstrator ] || die "telemetry-client-certs runs with the demonstrator cluster's zone file (zone.role demonstrator)"
  [ -n "${TELEMETRY_ZONES:-}" ] || die "telemetry-client-certs: TELEMETRY_ZONES is empty (<zone>=<context>[,...])"
  local backends known pair zone ctx dir ns mgmt=${TELEMETRY_ZONE_MGMT_NAMESPACE:-ztd-mgmt}
  backends=$(zone_fact observabilityBackends.namespace)
  known=$(zone_py <<'PY'
print(" ".join(z["name"] for z in (fact(zone_doc(), "observabilityBackends.entry.zones") or [])))
PY
)
  kctx version --request-timeout=10s >/dev/null 2>&1 || die "the demonstrator cluster of context $KUBE_CONTEXT cannot be reached"
  dir=$(umask 077; mktemp -d)
  # shellcheck disable=SC2064 # the directory is fixed now
  trap "rm -rf '$dir' '$work'" EXIT
  IFS=',' read -r -a pairs <<<"$TELEMETRY_ZONES"
  for pair in "${pairs[@]}"; do
    zone=${pair%%=*}; ctx=${pair#*=}
    [[ " $known " == *" $zone "* ]] || die "telemetry-client-certs: zone $zone has no listener on the entry (observabilityBackends.entry.zones: $known)"
    kctx -n "$backends" wait --for=condition=Ready "certificate/ztd-telemetry-client-$zone" --timeout=120s >/dev/null \
      || die "telemetry-client-certs: the certificate ztd-telemetry-client-$zone is not Ready in $backends"
    (umask 077
     kctx -n "$backends" get secret "ztd-telemetry-client-$zone" -o jsonpath='{.data.tls\.crt}' | base64 -d >"$dir/tls.crt"
     kctx -n "$backends" get secret "ztd-telemetry-client-$zone" -o jsonpath='{.data.tls\.key}' | base64 -d >"$dir/tls.key"
     kctx -n "$backends" get secret ztd-telemetry-root -o jsonpath='{.data.tls\.crt}' | base64 -d >"$dir/ca.crt")
    if [ ! -s "$dir/tls.crt" ] || [ ! -s "$dir/tls.key" ] || [ ! -s "$dir/ca.crt" ]; then
      die "telemetry-client-certs: the certificate of $zone could not be read"
    fi
    for ns in ztd-otel-node "$mgmt"; do
      kubectl --context "$ctx" get namespace "$ns" >/dev/null 2>&1 \
        || die "telemetry-client-certs: namespace $ns does not exist on $ctx; install the zone's umbrella first (install.sh install ztd)"
      kubectl --context "$ctx" -n "$ns" create secret generic ztd-telemetry-client \
          --from-file=tls.crt="$dir/tls.crt" --from-file=tls.key="$dir/tls.key" --from-file=ca.crt="$dir/ca.crt" \
          --dry-run=client -o yaml \
        | kubectl --context "$ctx" label --local -f - ztd.facis.io/telemetry-zone="$zone" -o yaml \
        | kubectl --context "$ctx" apply --server-side --force-conflicts --field-manager=install-zone -f - >/dev/null \
        || die "telemetry-client-certs: could not write the Secret into $ctx $ns"
      say "telemetry-client-certs: $zone -> $ctx $ns/ztd-telemetry-client"
    done
    rm -f "$dir"/*
  done
}

# step_timeout_seconds: STEP_TIMEOUT in seconds, for the wait this script counts itself (helm and
# kubectl take the duration as written): whole hours, minutes and seconds, as in 10m, 90s or 1h30m.
step_timeout_seconds() {
  if [ -z "$STEP_TIMEOUT" ] || ! [[ $STEP_TIMEOUT =~ ^(([0-9]+)h)?(([0-9]+)m)?(([0-9]+)s)?$ ]]; then return 1; fi
  echo $(( 10#${BASH_REMATCH[2]:-0} * 3600 + 10#${BASH_REMATCH[4]:-0} * 60 + 10#${BASH_REMATCH[6]:-0} ))
}

# spiffe_volumes_released <seconds>: before release spire goes, no pod is being deleted with a volume
# of the SPIFFE CSI driver mounted. The kubelet unmounts such a volume through the driver: once the
# driver has left the node it cannot, the pod is never removed and its namespace stays in
# Terminating, which the umbrella's removal then waits for in vain. helm uninstall returns when a
# release's own objects are gone, not their pods, and a pod in its grace period outlives its release
# (ztd-openbao-0 ends some seconds after its StatefulSet), so the releases removed between it and
# spire do not always leave it the time. The pods are read again every two seconds, whatever their
# names, until none is ending with such a volume; past <seconds> the run stops with spire in place,
# so that the volume can still be unmounted and the uninstall run again. Each read is given ten
# seconds, so that a cluster that does not answer stops the run too. A pod that mounts such a
# volume and is not being deleted is left alone: it is not the installer's to remove before spire
# (README, uninstall).
spiffe_volumes_released() {
  local deadline=$(( $(date +%s) + $1 )) listed pods said=""
  while :; do
    if ! listed=$(kctx get pods --all-namespaces --request-timeout=10s -o json 2>/dev/null) \
      || ! pods=$(jq -rn --arg driver "$SPIFFE_CSI_DRIVER" 'input.items[]
        | select(.metadata.deletionTimestamp != null)
        | select(any(.spec.volumes[]?; .csi.driver? == $driver))
        | "\(.metadata.namespace)/\(.metadata.name)"' <<<"$listed" 2>/dev/null); then
      die "uninstall of spire: the pods of $KUBE_CONTEXT could not be listed; spire and the releases after it were not removed"
    fi
    [ -n "$pods" ] || return 0
    pods=${pods//$'\n'/ }
    if [ "$(date +%s)" -ge "$deadline" ]; then
      die "uninstall of spire refused: after $STEP_TIMEOUT these pods are still ending with a SPIFFE CSI volume mounted: $pods; spire and the releases after it were not removed, run uninstall again once they are gone"
    fi
    [ "$pods" = "$said" ] || say "uninstall spire: waiting for the pods that are ending with a SPIFFE CSI volume mounted: $pods"
    said=$pods
    sleep 2
  done
}

uninstall() {
  zone_file
  # The same refusals as plan, render and install: a zone file whose mesh settings this installer
  # does not take selects no release list to remove.
  zone_mesh
  preflight
  say "Mesh path: $(path_label)"
  local i step release ns rest line limit=""
  # The wait before spire counts STEP_TIMEOUT itself: a value it cannot count is refused here, before
  # anything is removed.
  case " ${STEPS[*]%%|*} " in
    *" spire "*) limit=$(step_timeout_seconds) \
      || die "STEP_TIMEOUT=$STEP_TIMEOUT is not whole hours, minutes and seconds (10m, 90s, 1h30m), which the wait before spire counts; nothing was removed" ;;
  esac
  for (( i=${#STEPS[@]}-1; i>=0; i-- )); do
    IFS='|' read -r release ns rest <<<"${STEPS[$i]}"
    ns=$(step_ns "$ns")
    if ! helm --kube-context "$KUBE_CONTEXT" status "$release" -n "$ns" >/dev/null 2>&1; then
      say "uninstall $release: not installed"; continue
    fi
    # The SPIFFE CSI driver leaves with this release.
    [ "$release" != spire ] || spiffe_volumes_released "$limit"
    line=$(LIFECYCLE_RELEASE=$release LIFECYCLE_NAMESPACE=$ns LIFECYCLE_TIMEOUT=$STEP_TIMEOUT \
      "$REPO/scripts/lifecycle.sh" uninstall 2>/dev/null | grep '^RESULT_JSON=' | cut -d= -f2-) || true
    [ -n "$line" ] || line='{}'
    [ "$(jq -r '.ok // false' <<<"$line")" = true ] \
      || die "uninstall of $release in $ns failed: $(jq -r '.error.message // "no result"' <<<"$line")"
    # Istio's base chart marks its CRDs helm.sh/resource-policy: keep in the chart's files, not in a
    # value, so Helm leaves them behind. The CRDs this release owned leave with it. Only istio-base:
    # spire-crds drops the annotation in its values, so its plain helm uninstall removes its CRDs.
    if [ "$release" = istio-base ]; then
      kctx get crd -o json | jq -r --arg r "$release" --arg n "$ns" '.items[]
        | select(.metadata.annotations["meta.helm.sh/release-name"] == $r
                 and .metadata.annotations["meta.helm.sh/release-namespace"] == $n) | .metadata.name' \
        | xargs -r kubectl --context "$KUBE_CONTEXT" delete crd >/dev/null
    fi
    say "uninstall $release: done"
  done
}

case "${1:-}" in
  install) shift; install "$@" ;;
  telemetry-client-certs) telemetry_client_certs ;;
  attestation-material) attestation_material ;;
  plan) plan ;;
  render) shift; render "$@" ;;
  uninstall) uninstall ;;
  help|-h|--help) usage ;;
  '') usage >&2; exit 2 ;;
  *) usage >&2; printf "install-zone: unknown command '%s'\n" "$1" >&2; exit 2 ;;
esac
