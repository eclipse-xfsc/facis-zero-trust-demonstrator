# ztd-postgres

The zone's PostgreSQL for the token path: one instance with one claim in the data plane, holding
the connector's `issuer` database and the token store's `requester` database. It is the
demonstrator's database, not a managed service: one replica, replaced in place, no backup.

Zone B's instance (`ztd-m3-b/ztd-postgres`) was applied by hand before this chart existed and is
not managed by it. The chart's Deployment, Service, claim and NetworkPolicy carry the names of that
instance; its mesh rule does not (`ztd-postgres-callers` here, `ztd-postgres-identities` there), and
an install over the hand-applied objects is refused by Helm, which adopts nothing it did not create.

```bash
kubectl -n ztd-data create secret generic ztd-postgres-init \
  --from-file=password=<file> --from-file=init.sql=<file>      # never in the repository
helm upgrade --install ztd-postgres deployment/helm/ztd-postgres -n ztd-data -f <values of this release> --wait
```

`init.sql` creates the roles and the databases and runs once, on an empty data directory:

```sql
CREATE ROLE issuer LOGIN PASSWORD '<generated>';
CREATE DATABASE issuer OWNER issuer;
CREATE ROLE requester LOGIN PASSWORD '<generated>';
CREATE DATABASE requester OWNER requester;
```

The connector's and the token store's charts then take their database URL from a Secret each
(`database.existingSecret`, key `url`), created with the same passwords.

The values are this release's own file, not the zone file: the image by digest, the init Secret's
name, the clients and the callers, with the zone's trust domain and storage class copied from the
zone file. The zone installer has no step for this release.

## Starting over, and what a reinstall keeps

The image initialises an empty data directory only: it sets the superuser's password and runs
`init.sql` once. The claim is kept on uninstall, so:

- a reinstall under the same release name finds the old data, and a new `password` or `init.sql` in
  the Secret changes nothing; the services' URL Secrets must still carry the old passwords;
- an `init.sql` that fails leaves a data directory that is initialised and empty: the container
  restarts, skips the script and turns ready without the roles and databases. Check
  `psql -U postgres -c '\l'` in the pod after a first install;
- to start over, uninstall and delete the claim `ztd-postgres`, then install again.

## What it installs

| Object | What for |
|---|---|
| ServiceAccount `ztd-postgres` | the pod's identity in the mesh; no API token is mounted |
| PersistentVolumeClaim `ztd-postgres` | the data; kept on uninstall (`helm.sh/resource-policy: keep`) |
| Deployment and Service `ztd-postgres` | the instance on 5432, non-root, read-only root filesystem |
| NetworkPolicy `ztd-postgres` | adds ingress on 5432 from the named clients. In a plane namespace the umbrella's intra-plane lane already admits every pod of the namespace, and network policies add up: there the boundary is the mesh rule below |
| AuthorizationPolicy `ztd-postgres-callers` (with `callers`) | the mesh identities admitted on 5432 |

## Values

| Value | Meaning | Default |
|---|---|---|
| `image.repository`, `image.digest` | the repository's `postgres-runtime` image, by digest only | required |
| `init.existingSecret` | the Secret with `password` and `init.sql`; the chart carries no password | required |
| `storage.size`, `storage.storageClass` | the claim; the class is the zone's, empty takes the cluster's default | `2Gi`, empty |
| `resources` | the container's requests and limits | 100m / 256Mi, limit 512Mi |
| `identity.spireManagedIdentity` | the SPIRE registration label on the pod | `true` |
| `podAnnotations`, `nodeSelector` | as every workload of the zone (the native sidecar annotation under the mesh) | empty |
| `networkPolicy.enabled`, `.ingressFrom` | the clients on 5432, as NetworkPolicyPeer objects by selector; an address and a selector without labels or expressions are refused (an expression that matches everything is not: the list is read at review) | `true`, required |
| `trustDomain`, `callers` | the mesh callers by namespace and service account, each one name (a wildcard is refused); the services and the connector's and the store's schema Jobs are separate accounts. The token store's chart can render a rule for the same pair (`database.mesh`, the rule `ztd-token-store-database` for the store's two accounts). Allow rules add up: where both are set, as in zone A's values and the kind proof's, a caller is cut off only when it is taken out of both, so a zone that wants one list leaves `database.mesh` empty | empty: no rule |

Proven on kind, meshed, as the database of the token path ([record of 7 December 2026](../../../docs/evidences/token-path-zone-kind-2026-12-07/README.md), `scripts/verify-token-path-zone/verify.sh`), and on zone A since 7 December 2026 as that zone's token path database ([record](../../../docs/evidences/token-path-zone-a-2026-12-07/README.md)).
