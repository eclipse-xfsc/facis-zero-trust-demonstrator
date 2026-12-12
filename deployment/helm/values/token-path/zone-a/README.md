# The token path's slice on zone A: values

The values `scripts/install-token-path/install.sh` installs the token path's slice with on zone A,
in the data plane `ztd-data`, behind the guard the zone already runs (release `ztd-guard`, from
`deployment/helm/ztd/zones/zone-a.yaml`). They are the values the kind proof installs with
(`scripts/verify-token-path-zone/verify.sh`, record
[docs/evidences/token-path-zone-kind-2026-12-07](../../../../../docs/evidences/token-path-zone-kind-2026-12-07/README.md)),
changed only where the zone differs.

| File | Release | Chart |
|---|---|---|
| `ztd-postgres.yaml` | `ztd-postgres` | `deployment/helm/ztd-postgres` |
| `ztd-connector.yaml` | `ztd-connector` | `deployment/helm/connector` |
| `ztd-token-store.yaml` | `ztd-token-store` | `deployment/helm/token-store` |
| `ztd-resource.yaml` | `ztd-resource` | `deployment/helm/application-service` |
| `ztd-participant.yaml` | `ztd-participant` | `deployment/helm/application-service` |
| `slice.json` | none | read by the install script: what no values file holds |

`slice.json` names the peer zone of the routes, the verification scope map (role to scopes), the
store's routes (name, tenant, the fixture role each acquires with, its scope, the name of the
client registered for it and the key of its secret in the store's credentials Secret), the store's
signing key and key-value prefix, and the Participant's client. The install script writes the
connector's `scope-map.json` and the store's `acquisition.json` from it and from the values files,
and refuses values that disagree with it (the store's `runtime.credentialKeys`, the connector's
`oauth.registrarDelegableScopes`, the Participant's role).

```bash
EXPECTED_CLUSTER_UID=<kube-system UID of zone A> KUBE_CONTEXT=<zone A's context> \
  scripts/install-token-path/install.sh preflight --values deployment/helm/values/token-path/zone-a
```

## What must exist before the install, and who creates it

| Object | Who |
|---|---|
| Namespace `ztd-data` with its plane label, the mesh (trust domain `zone-a.trust.facis.cloud`), the default deny; releases `ztd`, `zone-policy`, `ztd-openbao`, `ztd-guard` | `scripts/install-zone/install.sh` from `zones/zone-a.yaml` |
| The two services' lanes to OpenBao (allowMatrix rows `connector-to-openbao` and `token-store-to-openbao`): in `ztd-mgmt` the AuthorizationPolicies `allow-connector-to-openbao` and `allow-token-store-to-openbao` (release `zone-policy`) and the NetworkPolicies `allow-connector-to-openbao-ingress` and `allow-token-store-to-openbao-ingress` (release `ztd`); in `ztd-data` the NetworkPolicies `allow-connector-to-openbao-egress` and `allow-token-store-to-openbao-egress` (release `ztd`) | `scripts/install-zone/install.sh` from `zones/zone-a.yaml`, as it renders them; preflight reads that each exists |
| In OpenBao: the roles `ztd-connector` and `ztd-token-store` (audience `openbao`) and the signing keys `connector-at` and `ztd-token-store` | the OpenBao bootstrap, from `openbaoKubernetesAuth` of `zones/zone-a.yaml`, while it holds the root token. A store bootstrapped without them is started over by hand, in an agreed window (`docs/secrets.md`, Teardown, "The store alone"); the install script only reads whether they are applied |
| Secret `protected-resource-cloud-api` (key `token`): the docked API's read-only token, **current when the install starts** | the zone owner. The install script checks that it exists with that key and never creates or changes it. Its value is never printed or stored; reading its key names fetches the object. Whether the token is valid cannot be read without its value, so nothing checks it: preflight prints a note, not a line. A GitHub App installation token lives one hour |
| Secrets `ztd-postgres-init`, `ztd-issuer-db`, `ztd-requester-db`, `ztd-connector-credentials`, `ztd-token-path-fixture`, `ztd-token-store-credentials`, `ztd-participant-client`; ConfigMaps `ztd-connector-verification`, `ztd-token-store-acquisition`, `ztd-token-path-clients` (the Participant's client id, no secret: `prove` compares it with the client the resource saw) | the install script, each generated in the run and created once, labelled `ztd.facis.io/created-by=install-token-path` |
| The three clients at the connector: `store-route-report-read`, `store-route-report-summary` (the resource's audience) and `participant` (the guard's audience) | the install script, through the registrar, from a pod under the ServiceAccount `operator` that it creates and removes |
| For the length of one run only: the ConfigMap `install-token-path-lock` (`install`, `prove`, `uninstall`; the run's id, command and start, no secret), the ServiceAccount and the Pod `operator` (the registrations, `prove`), the Pod `participant-probe` (`prove`) | the run, each labelled `ztd.facis.io/created-by=install-token-path` and `ztd.facis.io/run=<the run's id>`, and removed by it by name and by that run label, never by name alone |

The install must not find the five releases, those Secrets and ConfigMaps, or a claim
`ztd-postgres` of an earlier install: preflight lists each one that exists. A read that fails is
never taken for "absent": it makes the line NOT READY or stops the run with "could not read".

The namespace must not carry `facis.ztd/admission-proof=true` (the umbrella sets it with
`admission.enforceDataPlane`; `zones/zone-a.yaml` does not): under that label the Gatekeeper
constraints of `deployment/admission` refuse the pods `operator` and `participant-probe`
(`ztd-naming`: their names do not start with `ztd-`; `ztd-allowed-repositories` and
`ztd-verified-images`: the curl image is outside the trusted repositories and unsigned). Preflight
reads the label.

No run may find a lock or one of the helper objects already there. One that does not carry the
script's label is not the script's, and the run stops. One with the script's label and another
run's id is of a run that is active or that died: the run stops and prints the command that
removes it by that run's label,
`kubectl -n ztd-data delete pod,serviceaccount,configmap -l ztd.facis.io/created-by=install-token-path,ztd.facis.io/run=<that id>`,
to be run by hand and only when no other run is active. Nothing removes it automatically.

The script also looks at `ztd-mgmt/ztd-openbao-bootstrap`, which it did not create, for its state
and key names: its values are never printed or stored; reading its key names fetches the object.

## What differs from the kind proof's values

- Images: `ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator/<name>` by the digests of release
  v0.1.0-rc.2, as zone B runs them (connector, token-store, also the connector's schema image,
  protected-resource, participant, postgres-runtime), in place of the kind registry's builds.
- Trust domain `zone-a.trust.facis.cloud`; storage class `default` (`zone.storageClass`).
- Roles, scopes and routes follow zone B's naming, and the guard's policy on zone A
  (`scope_tenants`: `report:read` to `report-read`, `report:summary` to `report-summary`):
  - the scope map gives `report-reader` the scope `report:read` and `report-viewer` the scope
    `report:summary` (the proof: one role `viewer`);
  - the registrar may delegate both scopes (`oauth.registrarDelegableScopes`);
  - the store has two routes, `report-read` and `report-summary`, each with its own client and its
    own secret key (`runtime.credentialKeys`: `client-secret-report-read`,
    `client-secret-report-summary`, `issuer-private.pem`; the proof: one route, `client-secret`);
  - the Participant presents as `report-reader` and its client is registered for `report:read`.
- The fixture verifier is `https://fixture.facis.invalid`, kid `fixture-1` (the proof:
  `https://verifier.zone-a.invalid`). Its key pair is generated at the install; the store and the
  Participant sign their outcomes with it. It is the demonstrator's declared fixture, not a
  verification service.
- The protected resource reads the docked cloud API instead of serving the sample data:
  `PROTECTED_RESOURCE_ADAPTER_MODE: cloud-api`, the token file from the Secret
  `protected-resource-cloud-api`, and `egressHttps` to `api.github.com` only, with the zone's DNS
  pods and port (`networkPolicy.dns` of `zones/zone-a.yaml`: CoreDNS in `kube-system`,
  `k8s-app: kube-dns`, port 8053). The resource checks the API's interface when it starts: with a
  token the API refuses, or without the egress, its pod does not become ready and the install stops
  there. The cloud mode answers the scope `report:read` only.
- No `nodeSelector` in any file: the zone schedules the pods.

Unchanged from the proof, and to be read as the proof's README says: the issuer and the audiences
(`https://connector.zone-a.invalid`, `https://guard.facis.invalid`,
`https://resource.facis.invalid`, the values the zone's guard is configured with), `sslmode=disable`
in the database URLs (the mesh carries the connection), `oauth.exclusiveAudiences` left empty (one
registrar registers both roles' clients), the native-sidecar annotation, the `networkPolicy` lists
(not what keeps a caller out on this layout: the plane's intra-plane lane admits every pod, the mesh
rules decide), and the caller `operator` of the connector and the Participant. That last rule stays
in the two `callers` lists while the account does not exist: whoever may create a ServiceAccount
`operator` in `ztd-data` is admitted by them, as the install script and its `prove` are.

`install` never deletes, overwrites, patches or restarts an object it did not create, with one
exception: when `deployment/ztd-guard`, read after the wait, reports unavailable replicas, it is
restarted once (recorded in the log and in `guard.txt`); a read that fails stops the run without a
restart.
