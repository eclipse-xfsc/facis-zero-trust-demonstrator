# Feed bridge

The IF-01 feed bridge (`cmd/feed-bridge`, docs/api-docs.md: IF-01, feed bridge). It authenticates
nobody itself, so this chart is its access control. It has two exposures, chosen by `exposure`.

## `exposure: mesh` (default): in a zone's mesh

STRICT mTLS on its pod, an AuthorizationPolicy admitting only the UI's identity (`ui.namespace`,
`ui.serviceAccount`) to the feed (`GET /snapshot`, `/events`, `/v2/snapshot`, `/v2/events`) and only
the `producers` to `POST /ingest`, and a network policy limiting ingress to those namespaces on 8090.
`trustDomain` is the zone's. The image carries the IF-01 event schemas it validates every line against.

| Value | Meaning |
|---|---|
| `image.repository`, `image.digest` | the bridge image (`deployment/docker/feed-bridge`), by digest |
| `trustDomain` | the zone's SPIFFE trust domain |
| `ui.namespace`, `ui.serviceAccount` | the one identity admitted to the feed |
| `producers` | `[{namespace, serviceAccount}]` admitted to `/ingest` |
| `budgetBytes` | the bytes of event lines all runs together keep (runs beyond are answered 410) |
| `podAnnotations` | native sidecar by default; `proxy.istio.io/config` is refused |
| `networkPolicy.istiod` | the egress to istiod's xDS and CA port |

`scripts/verify-guard-catalogue/verify.sh` installs it on kind and proves that the UI's identity reads
the feed while the Participant's identity is refused by the bridge's sidecar.

## `exposure: tls-proxy`: outside a mesh

For the IONOS demonstrator cluster, whose backends' namespace is outside its ambient mesh
([ADR-0018](../../../docs/adr/0018-service-mesh-on-the-demonstrator-cluster.md)) and has no SPIFFE identity
([docs/environments/ionos.md](../../../docs/environments/ionos.md), "The IF-01 feed"). The events come
from the central observability entry's log files ([ADR-0017](../../../docs/adr/0017-central-observability-backends.md)).
One pod, three containers:

- **feed-bridge** listens on `127.0.0.1:8090` only. Its probes run `/feed-forwarder --probe` inside the
  container, so nothing of the bridge listens on the pod's address.
- **envoy** terminates TLS 1.3 on `tlsProxy.port` (8443) with the certificate `ztd-feed-bridge-tls`
  and routes only `GET /v2/snapshot`, `/v2/events`, `/snapshot` and `/events` (paths normalised,
  escaped slashes refused) to the bridge on the loopback. Every other method or path, `/ingest` and
  `/healthz` included, is answered 404 by Envoy. The server-sent events have no overall timeout and
  are closed after an hour without an event; the reader reconnects. The certificate is read through
  file-based SDS with a watched directory, so a renewal by cert-manager is picked up without a restart.
- **forwarder** (`cmd/feed-forwarder`, same image) reads the entry's log volume (`forwarder.claimName`,
  read-only, as the entry's user `forwarder.runAsUser`) and posts the approved events to the bridge on
  the loopback. Its read positions are in an `emptyDir`: they survive a restart of the container; a new
  pod starts with an empty bridge and is filled again from the oldest retained file.

The chart creates its own private CA with cert-manager: a self-signed issuer, the CA certificate
`ztd-feed-bridge-ca` (ECDSA P-256), a CA issuer, and the server certificate for the Service's two fully
qualified names (`ztd-feed-bridge.<namespace>.svc` and `.svc.cluster.local`), the names a reader uses.
The short names are left out: a reader's DNS search path resolves them in its own namespace first. The
CA carries critical name constraints that permit those two names and the names under them, and exclude
every IP address. A reader whose TLS stack applies a trust anchor's name constraints, as OpenSSL does
for Node.js (proven for Node.js by the kind proof below), and trusts the CA beside other CAs, as the ORCE
does for its whole Node.js process, trusts it for no other host, whoever obtains a certificate from it.
RFC 5280 leaves a trust anchor's own constraints to the implementation, so check another TLS stack
before giving it the CA beside other CAs. A reader is given `ca.crt` of `ztd-feed-bridge-ca` only, never its key.
A bridge installed by a chart without these constraints keeps its CA certificate on upgrade:
cert-manager does not issue a certificate again when only its name constraints change. Renew it
(`cmctl renew -n <namespace> ztd-feed-bridge-ca`, which keeps its key: `rotationPolicy: Never`), wait
for the Certificate's `status.revision` to go up (`cmctl renew` only asks for the new certificate),
then copy `ca.crt` to the readers again and restart them (`openssl x509 -noout -ext nameConstraints`,
OpenSSL 3, shows the constraints of a copy; the IONOS runbook has the commands).

**Reader and writer are separated by the network, not by a port or a policy rule.** The reader has no
client credential, so the feed port admits whoever the NetworkPolicy lets in: the pods named in
`tlsProxy.readers` (namespace and pod labels, both required), and no egress at all. The writer never
crosses the network: `/ingest` exists only on the pod's loopback, where the forwarder posts it, and
Envoy has no route to it. A reader that reaches the port can read the feed and nothing else.

Why the forwarder is a container of the bridge's pod and not its own release: it must mount the
entry's volume, so it runs in the entry's namespace; next to the bridge it posts over the loopback,
so the chart needs no second TLS listener, no write credential and no rule admitting a writer, and it
reuses the bridge's image (both binaries are in it). The cost: the bridge runs in the entry's
namespace (`ztd-observability`), and on a ReadWriteOnce volume the pod must run on the entry's node
(the IONOS cluster has one). The lane between that namespace's backends (the ztd chart's
`allow-between-backends`) leaves the bridge's pod out, so its other pods do not reach the feed port.

The forwarder posts an event only from a record the zone's node collector read from a pod's log file,
and only when its `source` is approved for the zone of the file it was found in and, for
`source@namespace`, for the namespace of that pod; the zone is the entry's (the listener the zone's
client certificate opened), never the event's. The node collector stamps its log records
`ztd.source=collector` and takes their namespace from the log file's path; the zone gateway's OTLP
logs pipeline, open to every data-plane workload, removes any `ztd.source` a client sent and sets
`workload` (`deployment/helm/values/otel-node.yaml`, `otel-gateway.yaml`). Refused events are counted
by reason in its JSON log line `feed forwarder counters`: `unstamped` (the record does not carry
`ztd.source=collector` exactly once, or carries `zone` or `k8s.namespace.name` more than once: a
record a workload pushed over OTLP), `zone_mismatch` (a source approved for another zone only),
`unapproved_source`, `namespace_mismatch` (approved here from another namespace),
`zone_attribute_mismatch` (the record's resource zone is not the file's), and of the approved ones
`oversized` (longer than the 64 KiB line the bridge takes) and `not_one_line` (written over several
lines, which the bridge would read as several). The namespace is the binding: any pod of an
approved namespace can write a line claiming a source approved for it, and
`source` without `@namespace` is taken from any namespace of the zone. `retried` counts failed posts (retried with backoff up to 30 s), `replays` restarts of the
bridge (every zone read again; the bridge drops what it holds by run_id and seq).

| Value | Meaning |
|---|---|
| `exposure` | `tls-proxy` |
| `tlsProxy.image` | Envoy, by digest (the mirror of `ENVOY_IMAGE`) |
| `tlsProxy.port` | the feed port of the pod and the Service (8443) |
| `tlsProxy.readers` | `[{namespace, podLabels}]` admitted to the feed port: the demonstrator's ORCE, release `orce` in `ztd-orce` |
| `tlsProxy.durations` | lifetimes of the CA and of the server certificate |
| `forwarder.claimName` | the entry's log volume, in this release's namespace (`otel-entry-logs`) |
| `forwarder.runAsUser` | the entry's user (10001): its files are owner-only |
| `forwarder.zones` | per zone of the entry, the approved sources, `source` or `source@namespace` |
| `forwarder.maxLineBytes` | the longest record line read; a longer one is skipped and counted |
| `forwarder.logEvents` | off by default; on, the forwarder logs the run, seq, source and correlation id of each event the bridge took (no payload), a per-event receipt for evidence runs |

`trustDomain`, `ui`, `producers`, `podAnnotations` and `networkPolicy` are not used in this exposure.

```bash
helm upgrade --install ztd-feed-bridge deployment/helm/feed-bridge -n ztd-observability \
  --set exposure=tls-proxy --set image.digest=<feed-bridge digest> \
  --set-json 'tlsProxy.readers=[{"namespace":"ztd-orce","podLabels":{"app.kubernetes.io/name":"orce","app.kubernetes.io/instance":"orce"}}]' \
  --set-json 'forwarder.zones={"zone-a":["guard-a@ztd-data"],"zone-b":["guard-b@ztd-data"]}'
kubectl -n ztd-observability get secret ztd-feed-bridge-ca -o jsonpath='{.data.ca\.crt}' | base64 -d > feed-ca.crt
```

The ORCE then reads `https://ztd-feed-bridge.ztd-observability.svc:8443` (`FACIS_IF01_BASE_URL`) with
`feed-ca.crt` among its trusted CAs (for Node.js, `NODE_EXTRA_CA_CERTS`): its chart
(`deployment/helm/orce`) sets both from `feed.baseUrl` and `feed.caSecret`, a Secret in `ztd-orce`
holding that `ca.crt` ([docs/environments/ionos.md](../../../docs/environments/ionos.md), "The IF-01
feed", step 5).

`scripts/verify-if01-central-feed/kind.sh` installs this exposure on kind with cert-manager and
proves the reads, the refusals and the restart
([evidence](../../../docs/evidences/if01-central-feed-kind-2026-12-03-stamp/README.md); with the
reader above: [evidence](../../../docs/evidences/if01-central-feed-kind-2026-12-04/README.md); with the
ORCE from its chart reading it: [evidence](../../../docs/evidences/if01-central-feed-kind-2026-12-09/README.md));
`scripts/verify-if01-central-feed/stamp.sh` proves the stamp with the pinned collector.
