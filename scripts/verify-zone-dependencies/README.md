# The dependency checks of a complete zone

`check.sh` runs, on one installed zone, the read-only dependency checks of
[the zone window](../../docs/environments/zone-window.md): each component ready with every
dependency `ok`, and the images and Helm releases the zone runs compared with the
`release-manifest.json` of a signed release, the charts of this tree and the digests it pins. It
writes nothing to the zone. It reads the cluster's identity, its namespaces, pods, ReplicaSets,
Jobs, CronJobs, workloads and Helm releases (their manifests, hooks and values) and, through
`kubectl port-forward` to each pod, the bodies of the readiness endpoints.

```
gh release download <tag> -R <repository> -p 'release-manifest.json*' -D <manifest dir>
KUBE_CONTEXT=<context> EXPECTED_CLUSTER_UID=<kube-system UID> \
  scripts/verify-zone-dependencies/check.sh --manifest <manifest dir> --tag <tag> \
    [--zone <zone>] [--namespaces <namespace>,...] [--out DIR]
```

`--zone` names the zone (`zone-a`, `zone-b`), whose namespaces must all exist: the plane namespaces
of `deployment/helm/ztd/zones/<zone>.yaml` over the umbrella's defaults, and those
[`zones/<zone>.namespaces`](zones) lists, which the umbrella does not label: `ztd-system` (the
umbrella release `ztd`), `gatekeeper-system` (Gatekeeper and the admission provider), `argocd`
(`scripts/argocd/install.sh`), the admission proofs' `ztd-adm-001` and `ztd-adm-002` and
`ztd-network-check` (the `source-ip-check` DaemonSet); on zone B also `ztd-train` (TSPA and the zone
manager), `ztd-m3-b` (the aTLS gateway) and `ztd-wallet` (the OCM wallet's edge). `--namespaces`
adds others (a cluster with no zone list, such as kind). Zone A also adds the token path's images as
known differences, with the release they come from, the namespace they run in and the releases whose
pins count:

```
KUBE_CONTEXT=<context> EXPECTED_CLUSTER_UID=<kube-system UID> \
  scripts/verify-zone-dependencies/check.sh --manifest <manifest dir> --tag v0.1.0-rc.5 --zone zone-a \
    --known deployment/helm/values/token-path/zone-a \
    --known-release <known release dir> --known-tag v0.1.0-rc.2 --known-namespace ztd-data \
    --known-releases ztd-postgres,ztd-connector,ztd-token-store,ztd-resource,ztd-participant
```

```
KUBE_CONTEXT=<context> EXPECTED_CLUSTER_UID=<kube-system UID> \
  scripts/verify-zone-dependencies/check.sh --manifest <manifest dir> --tag v0.1.0-rc.5 --zone zone-b
```

A namespace the zone should have and does not fails 1c, whatever runs there. A project namespace
the lists miss is added to them by a commit; until then a run catches it only when a pod there runs
an image of the demonstrator's repository, or a release there is of a chart of the reference release
(below).

## What is the project's

The project's namespaces are those labelled `ztd.facis.io/plane` (the umbrella's plane namespaces),
those the zone should have (`--zone`) and those `--namespaces` names, each of which must exist. Every
pod, Helm release and workload in them is judged, whatever its image or chart. Outside them nothing
is judged or named: the pods and releases there are counted. A pod not finished outside them whose
image's repository holds `IMAGE_REPOSITORY_MATCH`, or a release outside them of a chart of the
reference release, fails the run: a project namespace missing from the lists, most likely. Their
namespaces are printed on the terminal, not recorded.

## What the zone should run

Read from the commit checked out (HEAD), whatever the working tree holds: `deployment/` (the
charts, the zone files, istiod's values and the digests pinned there for a deployment),
`scripts/tools/pins.env` with the zones' installers (`scripts/install-zone`,
`scripts/install-token-path`, `scripts/argocd/install.sh`, `scripts/admission/install.sh`), the zone
lists,
[`image-aliases`](image-aliases) and [`chart-images`](chart-images). `environment.json`
records the commit: run it from the tree the zone was installed from.

## What is judged

- **Images:** every container of every pod not finished, init and ephemeral containers included.
  - A container of a workload that a Helm release of the project's namespaces declares must run
    exactly the image that release declares for it (`helm get manifest` and `helm get hooks`, at
    the revision `helm list` shows, read only). The workload is the pod's controller, or the
    Deployment that controls its ReplicaSet, or the CronJob that controls its Job, as the API says
    (`kubectl get deployments,statefulsets,daemonsets,replicasets,jobs,cronjobs`). Each controller
    must be the object of the UID its owner reference gives, of that kind (in `apps/v1` or
    `batch/v1`, or an earlier version Kubernetes served it in), name and namespace: a reference to
    one of those kinds, or to the UID of an object read here, that does not match fails, but in a pod being deleted
    (an `INFO` line) and in a finished pod (not judged); a controller of another kind or API group
    (an operator's, not read here) gets an `INFO` line, not confirmed. A pod whose controller is not
    confirmed is bound to no release, whatever a release declares under that kind and name, and is
    judged by its images alone; only the `apps/v1`, `batch/v1` and `v1` workloads of a release count
    as declared, and the earlier versions Kubernetes served of the same kinds (`apps/v1beta1`,
    `apps/v1beta2`, `extensions/v1beta1`, `batch/v1beta1`, `batch/v2alpha1`), which are the same
    objects. Where two releases declare the same workload, the one its object names
    (`meta.helm.sh/release-name` and `-namespace`, which Helm writes on a release's objects) is the
    one it is judged against; where it names neither, each of its containers fails: the release
    responsible is not known. The workload may be in another namespace than the
    release that declares it (the wallet's edge in `ztd-wallet`, its release in the management
    plane). An image swapped after the install, for a third-party one or another of the release's,
    fails. So does a container that runs as another kind than the release declares it (a native
    sidecar, `restartPolicy: Always`, that runs once as an init container, or the reverse).
  - When the release's chart is one of this tree's (`deployment/helm`, by its `Chart.yaml` name,
    without dependencies), the chart is rendered (`helm template`) with the release's own values
    (`helm get values`), then with the chart's own image repositories, and the digests its
    `values.yaml` pins beside them, over them (`yaml-images.py image-defaults`): the render takes
    the chart's names and pinned digests. Those repositories are given behind a host under
    `.invalid`, random for each run (`chart-default-<16 hex>.ztd.invalid/`, which no release's values
    can hold), so that the render tells which containers take their image from
    the chart and which from the release's values: the chart names a container's image only where
    its rendered image is behind that host. Where the chart itself names the container's image, or
    [`chart-images`](chart-images) names the one expected there (the Keycloak chart's PostgreSQL in
    mode `new`), the container must run an image of that name, or one that
    [`image-aliases`](image-aliases) accepts in its place (`envoy-runtime` where the guard,
    connector-gateway, feed-bridge and tenant charts name Envoy's image, `envoy`): values that put
    another image there (another of the release's, or a third-party one, or an image the chart names
    for another of its containers, such as the Keycloak image for the PostgreSQL) fail. Where neither names
    an image for the container, the values give the name: an `INFO` line says it is not confirmed by
    the chart. The container must also run as the kind the render gives it (container, init
    container or native sidecar). A release that does not render fails, but the Keycloak chart in
    mode `adopt`, which takes the zone's own Deployment and StatefulSet into the release (`lookup`)
    and is not rendered: its containers are judged by the release's manifest and their digests, and
    an `INFO` line says their names are not confirmed by the chart.
    `releases.tsv` says, for each release, how its images were named.
  - A container the release does not declare in that workload fails, but ephemeral ones and those
    the Istio injector adds where it adds them (`istio-proxy` as a container or a native sidecar,
    `istio-init` and `istio-validation` as init containers that run once) on the proxy image it is
    expected to put in that namespace: the zone file's `mesh.namespaceProxyImages` for that
    namespace (zone B's `ztd-m3-b`), else `global.proxy.image` and `global.proxy_init.image` of
    `deployment/helm/values/istiod.yaml`. A running pod of a declared workload without a container
    its release declares there fails.
  - A demonstrator image is one whose repository holds `IMAGE_REPOSITORY_MATCH`, or whose name is
    that of an image of the reference release. It must run the digest of the image of the same name
    in the reference manifest.
  - A mirror of an upstream image (the TSA's `nats` and `tsa-policy`): a demonstrator image whose
    name is no image of the reference release passes only in a container that a release of a chart
    of this tree declares on it, at a digest that chart's `values.yaml` pins for it.
  - Any other image must be referenced by digest and run that digest, as admission requires
    (`ADM-NOT-DIGEST`, [deployment/admission](../../deployment/admission)). Where the container's
    chart, rendered, pins a digest for the image of that name (the TSA chart's `nats`, the Keycloak
    chart's images in mode `new`, Envoy's in the guard charts), it must run that digest, whatever other digest the tree
    pins for that name (the OCM backbone's NATS). Elsewhere the tree must pin that digest for a
    deployment, outside comments: in `deployment/helm` (but the charts' `ci/` test values,
    `examples/` and `Chart.lock`), `deployment/admission` (but its `tests/`), `deployment/argocd` or
    `scripts/tools/pins.env`, in whatever form the pin takes (a reference, a repository and digest,
    SPIRE's and OpenBao's `tag: "<version>@sha256:..."`). Of `pins.env`, only the images a zone's
    installer installs count: the variables named in the code of `scripts/install-zone`,
    `scripts/install-token-path`, `scripts/argocd/install.sh` and `scripts/admission/install.sh`
    (their tests left out), as `yaml-images.py installer-words` reads it: a shell script as bash
    parses it (`bash --pretty-print`, which runs no command, with `BASH_ENV` and `ENV` unset), without
    comments, at the start of a line or after a command, without the comment lines of a
    here-document or of a string over several lines (a script given to `python3 -c`), and without
    the commands that do nothing (`:`, `true`, `false`) and their here-documents, but for the
    variables their `${NAME:=word}` assignments read where the shell expands them (`$VAR`,
    `${VAR…}` or a name in `$((…))` or `$[…]` in the word; the word read to the `}` that closes it,
    past the expansions it holds, nested or not; not its literal text, nor `NAME`, which counts
    where a command reads it, nor `$$`, the shell's process ID; not in single quotes outside double
    quotes, not behind a backslash; in a here-document only when its delimiter is not quoted, the
    body read as double quotes are). A `$(…)` or backquoted command, among a no-op's arguments, in
    its assignments or in its here-document, runs, and counts as a command of its own; the
    `( ) ; & |` inside a `${…}` or `$[…]` end no command (bash 5.3's `${ command; }` is not read as
    one: what it reads does not count, and the image's check fails rather than passes). A
    command's first word comes after its own assignments (`FOO=1 true`), its redirections, and
    `command`, `builtin` or `env` with their options; any other command that runs another (`nice`,
    `xargs`, …) counts as a command of its own. A Python file through its syntax tree, without
    comments and without a statement that is only a name, an attribute or a constant. Such as
    Gatekeeper's, Argo CD's and the observability images; those pinned for CI, kind or the tests
    (`OPA_IMAGE`, `KIND_NODE_IMAGE`, `TEST_BASE_IMAGE`) are not. The Dockerfiles' build stages
    (`deployment/docker`), the TRAIN measurements, the test fixtures and Markdown pin no deployment.
  - A container that runs no image yet (a pending pod, an image not pulled) fails. Finished pods are
    listed, not judged.
- **Known differences:** a demonstrator image is `KNOWN` when all of these hold:
  - a values file of one of `--known-releases` (`<release>.yaml` under `--known`) pins its digest for
    that image name;
  - that release, in `--known-namespace`, owns the pod's workload: it declares the workload, and the
    workload's Helm annotations, where it has either, are both present and name that release
    (`meta.helm.sh/release-name`, `meta.helm.sh/release-namespace`; they pick one where more than
    one release declares the workload). The pod's
    `app.kubernetes.io/instance` label is not read: whoever writes the pod sets it. The pod runs in
    `--known-namespace` too;
  - the digest is an image of the same name in the verified known release.

  Pins in comments do not count. A release of the same name in another namespace, and a release
  with a values file that `--known-releases` does not name, get no known difference.
- **Releases:** every Helm release of the project's namespaces that `helm list` shows (any status
  but `uninstalled`) must be `deployed`, and at least one
  must be of a chart of the reference release. For those, the chart version is listed, not judged.
- **Readiness:** every container of a pod not finished, native sidecars (init containers with
  `restartPolicy: Always`) included; init containers that ran to completion are not.
  - A pod that is not running fails.
  - A demonstrator container, or one its release declares a demonstrator image for, or its chart
    renders one for (whatever image the release's manifest gives), with an HTTP readiness probe is
    read with a GET of the probe's own path, port and scheme; a path that does not start with `/`,
    or holds a space or a control character (a trailing newline included), fails unread. The read
    must complete (curl exit 0) with `200`. The body is not recorded: the records keep its size and
    SHA-256, and, for one JSON object, the fields judged: a value shown only when it is a status
    word (`ok`, `up`, `down`, `failed`, `unreachable`, …) or a boolean or number, anything else as
    "(a text, not recorded)"; no name the body gives: each check and each dependency down by its
    place (`check 1`, `dependency 2`, …), since a name may be a host's (`openbao`,
    `postgres.ztd-mgmt.svc`); the case line shows the same. `down` is a list or a text of the
    dependencies down (`false`, `""`, `null` or no `down` for none); any other value is not
    understood and fails. A body that is one JSON object must not say `ready: false` or `draining`,
    name a dependency `down`, or give a check other than `ok` (or `true`); a body that starts with
    `{` or `[` (after any space or byte order mark) and is not one JSON object fails. Behind the
    Istio sidecar, the application's probe comes from the sidecar's `ISTIO_KUBE_APP_PROBERS`, looked
    up by the rewritten probe's path once that path is judged as above; the application's path is
    then judged the same way.
  - Any other container (no HTTP probe, a TCP, gRPC or exec probe, another image) must be ready by
    the kubelet; a native sidecar's readiness comes from the init container statuses.
- **Workloads:** every Deployment, StatefulSet and DaemonSet of the project's namespaces has all its
  desired replicas ready.

## Manifests, exit status and records

Each manifest and its signature are copied first; the copies are what is verified, read and
hashed. Each must verify with cosign and carry the tag given for it. The key is the one the manifest
names, among the committed release keys as the release workflow allows them, or the interim key
when it names none; `PUBLIC_KEY` replaces it.

`check.sh` needs bash 5.2 or later (macOS's `/bin/bash` is 3.2: run it with Homebrew's bash), `kubectl`,
`helm` (3 or 4), `jq`, `curl`, `cosign`, `git`, `tar` and `python3` with PyYAML (`yaml-images.py`
reads the YAML).

Exit 0: every case passed. Exit 1: at least one `FAIL`. Exit 2: the checks did not run or did not
complete (a wrong cluster, a manifest refused, a missing tool or argument, a read that failed, any
stop before the records were written), and nothing is written to `--out`.

The records go to `--out` (default `.dev/zone-dependencies-<context>`), written only when the run
completes:

- `cases.md` and `verdict.txt`;
- `environment.json`: the cluster, the zone, the project's namespaces, both releases' tags and manifest
  SHA-256s, the known namespace and releases, this tree's commit and whether it was clean, the
  tools' versions;
- `images.tsv` (its `release` column the release that owns the pod's workload, as above, or `-`),
  `releases.tsv`, `workloads.tsv`, `known.jsonl`, `chart-pins.jsonl` (the digests
  the charts pin, as `yaml-images.py` read them) and `pins-env.txt` (the `pins.env` variables an
  installer names, whose digests counted);
- `readyz/<namespace>.<pod>.<container>.http` (the read, and the body's size and SHA-256) and, when
  the body is one JSON object, `readyz/<namespace>.<pod>.<container>.json` (the fields judged);
- the marker `.zone-dependencies`.

An `--out` that is not empty is replaced only when it holds that marker; anything else is refused.
The namespace, pod and Helm lists, the releases' manifests, hooks and values (which may hold
secrets) and the renders the cases are read from never reach `--out`. They hold every pod's
environment and other projects' names, and stay in a temporary directory removed at exit. Paths in
the records are relative to the repository, or only their last part when outside it. Images are
recorded without their registry host. kubectl's and helm's own error text goes to the terminal, not
to the records.

`check_test.sh` runs the cases against a stand-in `kubectl` and `helm` and two manifests signed with
a throwaway key, from a committed copy of the tree with the fixtures' own pins and zone; one case
renders the tcr chart with the real `helm`. It needs bash 5.2, `jq`, `curl`, `cosign`, `openssl`,
`git`, `tar`, `helm` and `python3` with PyYAML, and no cluster.
The `Zone dependency checks` job of `ci.yml` runs it, and `Release charts` waits for that job.

## Departures and limits

- The decision of 11 December names each component's `/readyz`. The check asks the path of the
  component's own readiness probe (`/readyz`, `/health`, `/healthz`, …): a component with no
  `/readyz` would otherwise fail on a `404`. A demonstrator container without an HTTP readiness
  probe is judged by the kubelet's readiness alone, and a body that is not a JSON object passes on
  the status code alone. The probe's `httpHeaders` and `host` are not sent.
- An HTTPS probe is read without checking the certificate, as the kubelet reads it. The read uses no
  curl configuration file and no proxy, every connection is pinned to the port-forward, and the
  path is sent as the probe names it.
- Helm never lists a release in status `unknown` (no `helm list` flag selects it), so such a release
  is not judged.
- The running digest is the one the kubelet reports (`imageID`). Where a node holds the same image
  under more than one digest (an index and a platform manifest), it can report another digest than
  the one referenced: a FAIL to read by hand, never a PASS the zone has not earned.
- A chart version other than the manifest's is listed, not judged: the zones are installed from the
  repository, whose charts carry their own `Chart.yaml` versions.
- The manifests are verified with `--insecure-ignore-tlog=true`: the release workflow signs them with
  `--tlog-upload=false`, so no transparency log holds the signature.
- `--known` reads pins written as `image: {repository: ..., digest: "sha256:..."}` on one line, as the
  zone A values write them. Every `<release>.yaml` under `--known` counts, in subdirectories too.
- Membership is by namespace. A project namespace that neither carries the `ztd.facis.io/plane`
  label nor is in the zone's lists is caught only when a pod there runs an image of the
  demonstrator's repository or a release there is of a chart of the reference release; a namespace
  running only third-party images is not caught.
- A chart that is not this tree's (Istio, SPIRE, the OpenTelemetry collectors, Gatekeeper, Argo CD)
  and one with dependencies (the umbrella `ztd`, `ztd-openbao`: rendering them needs their
  dependencies fetched) are not rendered: their containers' images are judged by the release's
  manifest, the signed release and the tree's pinned digests, not by name against a chart.
- The chart's image repositories are put back through mappings only (Helm replaces a list whole); an
  image set inside a list of the values is not named by the chart. The render runs offline: a
  template that reads the cluster (`lookup`) renders as on an empty one; the Keycloak chart in mode
  `adopt`, which fails there, is not rendered.
- Where the container's chart pins no digest for its image, a third-party digest is taken wherever
  the tree pins it for a deployment, whatever name it is pinned with: the digest fixes the content,
  not which component may run it. A `pins.env` variable counts when an installer's code names it in
  a command other than `:`, `true` and `false`, whatever that command does with it (an `echo` counts).
  The check needs bash 5.2 or later for `--pretty-print`, which parses without the installer's
  `shopt` settings: an installer that turns on `extglob` and uses its patterns stops the check
  (exit 2).
- Where the container's chart pins a digest for its image, that digest is the one pinned beside the
  repository of that name (or in the reference of that name), not any other the chart pins.
- The name check leaves out the containers whose chart names no image and that
  [`chart-images`](chart-images) does not list, the values giving it (the application-service,
  ztd-postgres and train-writer charts). The `INFO` line marks each; the digest
  rules still apply to them.
- Only `#` comments are left out of the pins: a digest in a Helm template comment (`{{/* */}}`)
  counts.
- The containers of a workload no release declares are judged by their image alone: a workload made
  by hand, or a Job made by hand from a CronJob that does not control it.
