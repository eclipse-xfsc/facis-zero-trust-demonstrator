# application-service

One application service as its own Helm release, outside the umbrella chart
([Application workloads](../../../docs/environments/application-workloads.md)). It creates a
Deployment by image digest, a Service, the service's own `NetworkPolicy` and, optionally, an ingress
route. It creates no cluster-scoped objects.

| Value | Meaning |
| --- | --- |
| `name` | Deployment and Service name; reached in the namespace as `<name>.<namespace>.svc` |
| `image.repository`, `image.digest` | The image, deployed by `sha256` digest only |
| `port`, `healthPath` | Container and Service port; HTTP path of both probes |
| `eventSource` | Optional IF-01 source: `participant-a/b` or `protected-resource-a/b`; sets `IF01_SOURCE`. Must not also be set through `env` or `secretEnv`. Events use stdout and the existing node collector, requiring no new egress rule. |
| `env` | The process environment as `NAME: value`; never secret values |
| `resources` | Defaults fit the OSC shared namespace's LimitRange |
| `networkPolicy.ingressFrom` | Peers allowed to reach `port`; empty denies all inbound traffic |
| `networkPolicy.egress` | Egress rules besides DNS; empty denies all other egress |
| `egressHttps.hosts` | HTTPS (443) to these external DNS names only, for a docked real-world API; empty renders nothing. A CiliumNetworkPolicy opens the names (`toFQDNs`, with DNS through Cilium's proxy on `egressHttps.dns.ports`, the cluster DNS pod port where it differs from 53), and an Istio ServiceEntry with a `REGISTRY_ONLY` Sidecar holds the TLS server name to the same list. Wildcards and an endpoint without a podSelector are refused |
| `trustDomain`, `callers` | Mesh callers admitted on `port` by the AuthorizationPolicy `<name>-callers`, each `{namespace, name}` of a service account, on every path except `/reset`; empty renders none |
| `resetCallers` | The only callers of `POST /reset`, by the AuthorizationPolicy `<name>-reset` (method and path; its second rule admits them to `GET /state` too, to observe the bootstrap after a reset), each `{namespace, name}` of a service account, which is also its pods' `app.kubernetes.io/name` for the NetworkPolicy peer: the scenario-hook runner ([Scenario hooks](../../../docs/scenario-hooks.md)). `<name>-callers` and `<name>-entry` exclude `/reset`, so with `resetCallers` empty no mesh caller reaches it. Wildcards are refused, in the names and in `trustDomain` |
| `connectorRoute` | The Connector route hop the service is the upstream of; off while `hop` is empty ([Connector route hop](#connector-route-hop)) |
| `ingress.enabled`, `ingress.host`, `ingress.className` | Route through the ingress controller |
| `ingress.tlsSecret` | `kubernetes.io/tls` Secret for the host; empty serves the controller's default certificate |
| `ingress.basicAuthSecret` | Secret with an htpasswd `auth` key; the route then requires HTTP basic authentication |

Secrets the values name are created in the namespace by the deploying identity before the install.
The Participant and Protected Resource releases are recorded in
[Application service verification](../../../docs/application-services-verification.md).

## Token-path runtime wiring

`serviceAccount`, `identity.spireManagedIdentity`, `podAnnotations` and
`nodeSelector` provide explicit mesh identity and placement. Existing sample
values keep their previous default account. `secretEnv` maps an environment name
to an existing Secret `name` and `key`; it must not duplicate `env`. `secretMounts`
and `configMapMounts` reference existing resources at unique absolute paths.
Secret files use mode 0440 and the non-root pod group. Credentials and private
keys never belong in Helm values. These additions do not create Secrets or
configure Resource authorization: the slice must supply its guard-only
AuthorizationPolicy and ingress peers before allowing traffic.

## Connector route hop

The service behind a Participant's entry (the connector gateway's ingress role, ztd-edge) is the
destination of the hop `entry-to-upstream` (hop table row 6 of
[Architecture](../../../docs/architecture.md)). With `connectorRoute.hop` set, the release renders two
more policies, both named `<name>-entry`:

- a NetworkPolicy, Ingress only, admitting `connectorRoute.from` (a bare `podSelector`, so pods of the
  release namespace) on `port`: the hop's L3 lane. The selector must be a non-empty `matchLabels` and
  nothing else: an empty one, `{}`, `{matchLabels: {}}` or `{matchExpressions: []}`, would admit every
  pod of the namespace, and so can `matchExpressions` that are not empty (`DoesNotExist` on a label no
  pod carries, `NotIn`, `Exists`), so any `matchExpressions` is refused. A `matchLabels`-only selector is
  also the one `scripts/ci/check-policy-l7-owner.sh` compares with the entry's own policy by containment.
  The chart cannot see which labels the namespace's pods carry: a label that every pod of the namespace
  shares still admits them all at L3, so name the entry's pods by a label only they carry;
- an AuthorizationPolicy admitting `connectorRoute.principal` (`<trustDomain>/ns/<namespace>/sa/<serviceAccount>`)
  on `port`: the hop's mesh rule. The namespace must be a DNS label, the service account a DNS
  subdomain name and `trustDomain` a SPIFFE trust domain name, so none can carry an Istio wildcard (`*`)
  or a `/`.

Both carry `ztd.facis.io/connector-route` (`connectorRoute.route`, default `ingress`, the route of the
entry's side), `ztd.facis.io/connector-hop` and `ztd.facis.io/l7-owner`. The owner follows from the hop
(`entry-to-upstream`: `sidecar`, the destination's sidecar decides) and is never a value; any other hop
is refused, naming the accepted ones. `scripts/ci/check-policy-l7-owner.sh` checks the hop's owner and
compares these policies with the entry's own `-upstream` policy as one path.

The `-entry` policies open access; they do not only annotate it. The NetworkPolicy adds to
`networkPolicy.ingressFrom` (with `ingressFrom: []` it is the hop's only L3 lane), and the
AuthorizationPolicy adds to `<name>-callers` (Istio ALLOW policies add up). So the chart refuses a
`principal` that is not one of `callers`, and one outside the release namespace, which `from` could not
admit at L3. The NetworkPolicy `<name>` and `<name>-callers` carry no hop: they also cover the
service's egress and its other callers.

The suffix `-entry` here is the upstream's inbound from the entry. In the connector-gateway chart the
same suffix is the entry's own inbound (`ztd-edge-entry`); the names do not collide.

An application service cannot be the upstream of an attested ingress (deployment/helm/atls-gateway):
its Service's `targetPort` is the named port `http`, which that check refuses.
