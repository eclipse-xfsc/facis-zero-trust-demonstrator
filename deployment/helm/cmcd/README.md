# Attester (cmcd)

The zone's attester: CMC's `cmcd` ([Fraunhofer-AISEC/cmc](https://github.com/Fraunhofer-AISEC/cmc)) at
the version `go.mod` pins, built by [deployment/docker/cmcd](../../docker/cmcd/Dockerfile) with the
software driver only (no TEE; [ADR-0011](../../../docs/adr/0011-mock-tee-evidence-format-and-provisioning.md)).
It runs in the management plane as release `ztd-cmcd`: the attested-channel gateway asks it for the
zone's own evidence and has the peer zone's evidence verified by it, over the umbrella's lane
`atls-gateway-to-cmcd` ([docs/umbrella-chart.md](../../../docs/umbrella-chart.md)), whose destination
this chart's pods are (label `app.kubernetes.io/name=cmcd`, service account `cmcd`, Service `cmcd` on
`port`). Nothing else reaches it: the mesh default deny admits the lane's identity only, and the
gRPC API, plain on the pod, is under mesh mutual TLS between the two sidecars (`<name>`
PeerAuthentication STRICT).

**Material** (`materialSecret`, required): a Secret the zone installer's step `attestation-material`
writes from the pipeline's signed material, after verifying it, and the chart never renders, with
three keys. `measurements.json` is the container measurement log rendered from
`deployment/attestation/<zone>.json`, which the software driver measures; `metadata-ca.pem` is the CA
the pipeline's metadata signer chains to, the only root the daemon trusts; `estserver-ca.pem` is the
zone's enrolment server's TLS certificate.

**Metadata** (`metadataUrl`, required): the daemon fetches the signed reference metadata from the
zone's enrolment server ([deployment/helm/estserver](../estserver/README.md)) when it starts, over TLS.
CMC has one list of roots for that fetch and for verifying evidence, and takes any certificate under
one of them as a metadata signer, so the server's certificate is never one of them: the daemon adds
the system pool (`allowSystemCerts`), which CMC uses for its HTTPS clients only, and the system pool
is that one certificate (`SSL_CERT_FILE`, with `SSL_CERT_DIR` a directory that does not exist). An init container
(`wait.image`, the pinned curl image) holds the daemon back until the server serves the metadata, since
the daemon fetches once and would otherwise run without it. New metadata reaches the daemon through a
restart, which the installer starts.
The daemon's writable state (its software attestation key, caches) lives in an `emptyDir`: a new pod
creates a new key, which the signed metadata does not pin, so evidence stays verifiable across restarts.
cmcd keeps its peer cache in memory only; it is not persisted across restarts.

| Value | Meaning |
|---|---|
| `name` | the Deployment and ConfigMap name, `ztd-…` (the zone's naming rule) |
| `image.repository`, `image.digest` | the cmcd image, by digest only |
| `port` | the gRPC API's port, the Service port and the only port of the pod |
| `materialSecret` | the Secret described above |
| `metadataUrl` | the enrolment server's metadata folder, `https://estserver.<namespace>.svc.cluster.local:<port>/metadata-signed`; the installer sets it |
| `wait.image.repository`, `wait.image.digest` | the init container's image, by digest; the installer passes the pinned curl image |
| `logLevel` | cmcd's log level |
| `podAnnotations`, `nodeSelector`, `resources` | as in the other workload charts |

## From the zone file

`scripts/install-zone/install.sh` installs this chart as release `ztd-cmcd` when the zone file sets
`cmcd.install: true`, into `cmcd.namespace` (the management plane), with `cmcd.values` as this chart's
values, before the gateway release; `install.sh render ztd-cmcd` renders it the same way. `ci/values.yaml`
is a render-only placeholder; `ci/refused/` holds the values the chart refuses.
`scripts/verify-atls-gateway/verify.sh --kind` signs each zone's material with the pipeline's signing
step, has the installer verify and deliver it, and installs this release in each of its two zones.
