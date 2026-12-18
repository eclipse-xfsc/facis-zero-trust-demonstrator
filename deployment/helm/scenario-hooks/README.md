# scenario-hooks

The scenario-hook runner of zone A ([Scenario-hook runner](../../../docs/scenario-hooks.md)): the backend
ORCE calls, step by step, to reset the demonstrator and to revoke the seeded credential. Installed in the
data plane (`ztd-data`), one replica, service account `scenario-hooks`.

| Value | Meaning |
|---|---|
| `image.digest` | The runner's image, by digest only; a tag is refused |
| `participantURL`, `resourceURL` | The zone's Participant and Protected Resource, `http(s)://host[:port]` |
| `statusListSeconds` | The shortest status-list cache wait the `cache-expiry` step accepts (60) |
| `bootstrapTimeout` | How long `observe-bootstrap` waits for `ready`; a positive duration (`120s`); `0s` is refused |
| `database.existingSecret`, `.secretKey` | The Secret holding the PostgreSQL URL of the request ledger |
| `bearer.existingSecret`, `.secretKey` | The Secret holding the token ORCE presents (at least 32 characters), mounted as a file |
| `tls.existingSecret` | The `kubernetes.io/tls` Secret of the entry's public name |
| `service.sourceRanges` | ORCE's egress range(s): required; each an IPv4 CIDR no wider than /16 |
| `service.loadBalancerIP`, `.annotations` | The LoadBalancer's address and provider annotations |
| `replicas` | Exactly 1 |
| `networkPolicy.egress` | Egress beyond DNS: the Participant, the Protected Resource and PostgreSQL |

The chart never carries a credential: the three Secrets exist before the install.

**The public port and the mesh.** Port 8443 takes ORCE's TLS 1.3 from outside the mesh; the runner
terminates it and checks the bearer token. The pod stays in the mesh (its calls to the zone's services go
through its sidecar under its SPIFFE identity), so the PeerAuthentication is STRICT with mutual TLS off on
8443 only, as on the attested gateway's entry. zone-policy's admission refuses `excludeInboundPorts`, so
the port stays behind the proxy.

**The source rule, twice.** The `LoadBalancer` admits only `service.sourceRanges`, and so does the
NetworkPolicy's ingress. Inside `ztd-data` the namespace's intra-plane NetworkPolicy admits every pod of
the plane on every port, and NetworkPolicies add up; the source condition is therefore held a second time
at the sidecar: the AuthorizationPolicy `scenario-hooks-public` admits port 8443 only from those ranges
(`source.ipBlocks`, the TCP source address; `externalTrafficPolicy: Local` keeps the client's address).
On a zone, a call from ORCE's range must answer and one from a pod of the plane must be refused: that the
load balancer and Cilium do not translate the source address is checked there.

Both policies carry `ztd.facis.io/admin-entry: scenario-hooks`, the declared administrative entry that
`scripts/ci/check-policy-addresses.sh` excuses in this exact shape (one ingress rule or one ALLOW rule,
port 8443, IPv4 blocks no wider than /16) and nowhere else.

**Refused at render.** A tag instead of a digest; a service URL that is not `http(s)://host[:port]`; a
missing database, bearer or TLS Secret; an empty `sourceRanges`, `0.0.0.0/0`, `::/0` or any range wider
than /16; `statusListSeconds` below 1; a `bootstrapTimeout` that is not a positive duration; `replicas`
other than 1 (`1.5` included).
