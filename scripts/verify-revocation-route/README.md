# The zone A switch to live revocation, on kind

`verify.sh` rehearses, on one meshed kind zone, what zone A's owner runs in the window after the token
path's rerun: `scripts/install-zone/provision-revocation.sh` (every phase, with the four releases
between them), then `scripts/install-token-path/install.sh revocation-route`, the runner's revoke and
reset through its HTTPS API, `install.sh prove` on the switched slice, and `revocation-route --rollback`.
Between the reset and the prove it issues other roles by the seed release's values only
(`credential.role`, `credential.entitlement`), restarting the store on each: `viewer` without an
entitlement, which kind's scope map gives `report:summary`, is activated; `auditor`/`audit`, in no
entry of the map, is refused at the connector
(`ACQ-PEER-REFUSED`) and no request reaches the resource; with the first role back the acquisition is
activated again.

```
scripts/verify-revocation-route/verify.sh [--out DIR]       # default .dev/revocation-route
ZONE_OUT=<dir> scripts/verify-revocation-route/verify.sh    # reuse a zone laid out with zone-extra.yaml
KEEP=1 scripts/verify-revocation-route/verify.sh            # leave the cluster running
```

The zone is `scripts/verify-token-path-zone/verify.sh` with `TOKEN_PATH_STOP_AFTER_ZONE=1` and this
directory's `zone-extra.yaml` (the verifier's Kubernetes auth role and outcome key, as zone A's file
has them). The scripts run unchanged on kind copies of zone A's values: this cluster's trust domain,
storage class and images built from the tree (the token store's is the slice's, which has the retire
and acquire endpoints, in place of release v0.1.0-rc.5's digest).

## Limits

- kind, not zone A: the two OpenBao service tokens of the provisioning are issued under a root token
  generated with the kind store's unseal key and revoked in the same group; on the zone the store's
  owner issues them.
- The runner is reached by `kubectl port-forward` with a self-signed certificate; its source ranges and
  public name are not exercised (`scripts/verify-scenario-hooks` shows the refusals).
- FIXTURE trust: the verification service trusts the demonstrator issuer through a pinned trust list.
- The roles are judged at the connector, not by the resource: the route's token goes to the runner's
  acquisition only (the guard's tenants select the fixture routes, which `install.sh prove` calls),
  and kind's scope map gives both mapped roles `report:summary`, the one scope kind delegates. The
  resource's two answers (`report:read`, `report:summary`) need a route client registered for both
  scopes and a tenant that selects that route.
