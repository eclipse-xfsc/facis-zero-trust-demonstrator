# The zone A switch to live revocation, rehearsed on kind

Run of 2026-12-12 (finished 00:10:41 UTC on 13 December) of `scripts/verify-revocation-route/verify.sh`
from commit `d244f2cc` of the integration candidate's branch, with no uncommitted change
([`environment.json`](environment.json): `"tree": "clean"`). 41 cases, all passed
([`verdict.txt`](verdict.txt), [`cases.md`](cases.md)).

What ran, in the window's order, with the scripts zone A's owner runs: the token path's slice
installed on zone A's release images (rc.2 connector, token store, resource, Participant) and proved;
`scripts/install-zone/provision-revocation.sh --apply` in its four phases, with the four releases
between them; `scripts/install-token-path/install.sh revocation-route --dry-run`, then
`revocation-route` (the store on release v0.1.0-rc.5's image), then once more (the client kept);
the runner's revoke and reset through its HTTPS API ([`calls.txt`](calls.txt), no bearer in it);
`prove` on the switched slice; `revocation-route --rollback` (the two ConfigMaps byte for byte as
before, the store back on its rc.2 image, the runner's grants gone); `prove` again.

The images: zone A's rc.2 and the rc.5 store pulled by digest from the release registry and pushed
into the kind registry; the four revocation services built from this tree (their digests in
`environment.json`). Values: [`values/`](values/), kind copies of zone A's (this cluster's trust
domain and images; the route's scope `report:summary`, which the kind connector delegates, where zone
A's is `report:read`).

## Limits

- kind, not zone A: the provisioning's two OpenBao service tokens and its key reader are logged in
  with kind-only Kubernetes auth roles (`scripts/verify-revocation-route/zone-extra.yaml`); on the zone
  the store's owner issues them.
- The runner is reached by `kubectl port-forward` with a self-signed certificate: its source ranges,
  public name and DNS are not exercised here.
- FIXTURE trust: the verification service trusts the demonstrator issuer through a pinned trust list.
- Not shown: a failure in the middle of the switch followed by `--rollback` (the rollback here undoes a
  completed switch).
