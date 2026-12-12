# Enrolment server (estserver)

The zone's enrolment server: CMC's `estserver` ([Fraunhofer-AISEC/cmc](https://github.com/Fraunhofer-AISEC/cmc))
at the version `go.mod` pins, built by [deployment/docker/estserver](../../docker/estserver/Dockerfile). It
runs in the management plane as release `ztd-estserver` and serves the zone's pipeline-signed reference
metadata to the zone's attester ([deployment/helm/cmcd](../cmcd/README.md)), which fetches it over TLS when it
starts ([Attestation evidence provisioning](../../../docs/attestation-provisioning.md)). The pods carry
the label `app.kubernetes.io/name=estserver` and run as service account `estserver`, the destination of
the umbrella's pair `cmcd-to-estserver`: the mesh default deny admits the attester's identity alone, and
the server's own TLS runs inside the mesh's mutual TLS (`<name>` PeerAuthentication STRICT, the Service
port named `tcp-est` so the mesh carries it as opaque bytes).

It enrols nothing. CMC's software driver creates its own key, enrolment needs a bearer token, and the
token store is an empty in-memory volume, so every enrolment request is refused. The server still
wants an EST CA to start; it is given its own TLS key pair, never anything of the metadata CA.

**Metadata** (`metadataConfigMap`, required): a ConfigMap with `manifest.json` and
`image-description.json`, which the zone installer's step `attestation-material` writes after
verifying the pipeline's signed material. The two documents are mounted file by file, so the served
folder holds them and nothing else, and a ConfigMap update does not reach a running pod: the installer
gives the pods the material's digest as an annotation, so new metadata starts new pods.

**TLS** (`tlsSecret`, required): a `kubernetes.io/tls` Secret whose certificate names the Service
(`estserver.<namespace>.svc.cluster.local`). The installer creates a self-signed one when the zone has
none, replaces it on a delivery when it has 30 days left or does not name the Service, and gives the
attester that certificate, for its fetch only; a new certificate starts new pods of both releases. It must not chain to the metadata CA:
the key that serves the metadata never signs it, and the attester never takes it for a signer.

| Value | Meaning |
|---|---|
| `name` | the Deployment and ConfigMap name, `ztd-…` (the zone's naming rule), at most 63 characters |
| `image.repository`, `image.digest` | the estserver image, by digest only |
| `port` | the server's port, the Service port and the only port of the pod |
| `metadataConfigMap`, `tlsSecret` | as above |
| `logLevel` | `debug` (default) records each fetch, which the proofs read |
| `podAnnotations`, `nodeSelector`, `resources` | as in the other workload charts |

**What the upstream server does that this deployment does not choose.** At this version `estserver`
accepts TLS 1.2 as its lowest version and always registers two endpoints that forward AMD SEV
certificate requests (`/vcek/…`, `/vlek/…`) to AMD's key distribution service, whatever `authMethods`
says. Neither is configurable. Both reach only the attester: the mesh admits no other caller, and the
mesh's own mutual TLS, which the server's TLS runs inside, is TLS 1.3.

## From the zone file

`scripts/install-zone/install.sh` installs this chart as release `ztd-estserver` when the zone file sets
`estserver.install: true`, into `estserver.namespace` (the attester's namespace), with `estserver.values`
as this chart's values, before the attester's release. `ci/values.yaml` is a render-only placeholder;
`ci/refused/` holds the values the chart refuses.
