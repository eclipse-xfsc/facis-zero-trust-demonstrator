# Secrets

How the demonstrator holds credentials and key material, and how it proves none of them leaks into a
log (TDR-BDD-08). Two stores are sanctioned: **Kubernetes Secrets**, and **OpenBao** for X.509 key
material as ZT-11 prescribes ([ADR-0004](adr/0004-openbao-as-x509-key-value-store.md)). Nothing
else holds a credential: not a ConfigMap, not a chart value, not an image, not the repository.

OpenBao is MPL-2.0. It is deployed as a separate, unmodified service and used through its API; the
written licence exception for it (Licence Exception Notice v1.0, follow-up requirement F-07) is
**confirmed** by FACIS on 23 October 2026. See [OSS dependencies](dependencies.md#licence-exceptions).

## OpenBao as a release of its own

OpenBao is the release `ztd-openbao`, from the project chart `deployment/helm/ztd-openbao` (its values
in the chart's `README.md`). It is the eighth and last release of a zone ([Deployment](deployment.md)): the zone installer
(`scripts/install-zone/install.sh`) installs it into the management-plane namespace after
`zone-policy`, with `--wait --wait-for-jobs`. The umbrella chart installs no OpenBao, and its schema
refuses the values it once took for it (`openbao.enabled`, `openbaoBootstrap`, `openbaoExternal`).
Every zone the installer installs gets the release: the kind zone and the participant zones A and B.
The IONOS cluster, which runs the visualization only, does not.

| | |
|---|---|
| Chart | `deployment/helm/ztd-openbao`, wrapping `openbao` 0.28.3 from `https://openbao.github.io/openbao-helm`, locked in the chart's `Chart.lock` |
| Server | OpenBao v2.5.4, the upstream chart's app version, image pinned by digest in `values.yaml` |
| Mode | standalone, one replica, file storage on a volume of the zone's storage class |
| Namespace | the management plane (`ztd-mgmt`, the umbrella's `planes.management.namespace`) |
| Names | StatefulSet `ztd-openbao`, pod `ztd-openbao-0`, Services `ztd-openbao` and `ztd-openbao-internal`, ServiceAccount `ztd-openbao` |
| Engines | KV version 2 at `secret/`, transit at `transit/` |
| Not used | the agent injector, high availability; the Kubernetes auth method and its cluster-wide auth-delegator binding only with `kubernetesAuth.enabled` ([Kubernetes auth](#kubernetes-auth)) |

The chart version and the server version are different numbers: 0.28.3 is the upstream Helm chart, v2.5.4
the OpenBao it ships. The OpenBao 2.7.0 image in `scripts/tools/pins.env` is a separate pin, used only by
the token store's lifecycle proof on kind, where it runs in dev mode as the key-value store the
service's readiness asks for.

The installer builds the upstream chart from the lock file into its cache before it renders or
installs the release (`helm dependency build`, which refuses a lock that does not match the chart's
dependencies). The lock's digest covers the list of dependencies, not the archive's contents, so the
archive is pinned separately: its sha256 is committed in the chart's `dependencies.sha256`, and
`scripts/ci/verify-chart-dependencies.sh` refuses an archive that differs from it, after every build
and on every later use of the cache, as the installer refuses a SPIRE or Istio download that does
not match its pinned digest. The chart gate (`scripts/ci/check-charts.sh`) and the secrets baseline
run the same check after their own build. Upgrading the upstream chart changes `Chart.yaml`,
`Chart.lock` and `dependencies.sha256` together. It fills the release's zone
facts from the umbrella's defaults with the zone file on top: the management namespace, the zone's
`zone.storageClass` (refused when the zone file does not state it) and the Cilium switch.

**Identity and transport.** The server pods, the bootstrap Job and the verification hook carry the
identity label `spiffe.io/spire-managed-identity: "true"`. Because the release is installed after
istiod and after the registration rule of `zone-policy`, each pod is created with the injector's
sidecar, a SPIRE entry and an SVID: the server holds
`spiffe://<trust domain>/ns/ztd-mgmt/sa/ztd-openbao`, the bootstrap `…/sa/ztd-openbao-bootstrap`, the
verification hook `…/sa/ztd-verify-openbao`, a ServiceAccount of its own that holds no role and
mounts no API token, so that a mesh policy for OpenBao can tell the hook from any other labelled pod
of the namespace. The server listens without TLS inside its pod; between pods the
sidecars carry its traffic as mesh mTLS under the mesh-wide STRICT peer authentication
([ADR-0009](adr/0009-service-mesh-mode-istio-sidecar-with-cilium.md),
[Workload identity](workload-identity.md)), and the plane's default deny admits only pods of the same
plane.

The mesh then decides which of those pods may call the server. The `zone-policy` release denies every
mesh request by default, and the release declares its own pairs: two `AuthorizationPolicy` resources
of the chart, `allow-ztd-openbao-bootstrap-to-server` and `allow-ztd-verify-openbao-to-server`, admit
the bootstrap Job (`…/sa/ztd-openbao-bootstrap`) and the verification hook (`…/sa/ztd-verify-openbao`)
to the server pods on the API port 8200, by their SPIFFE identities. The server is reached by no other
identity: any other pod of the management plane, labelled or not, is refused by the server's proxy with
`403 RBAC: access denied`, and the refusal is logged with both identities
([Workload identity](workload-identity.md#mesh-authorization)). The rules are the release's own, so
it installs under the default deny without a row in the umbrella's allow matrix, and its
`--wait-for-jobs` proves both pairs on every install and upgrade. An application error is not a mesh
refusal: the server's own `403 permission denied` to an admitted caller with a wrong token passes
the mesh and leaves no denial line. The jobs complete under injection: the native sidecar exits with the job's container. The
mesh-identity proof (`scripts/verify-mesh-identity/verify.sh`) shows `ztd-mgmt/ztd-openbao-0` as a
matched declared workload in its registration inventory.

Without a mesh (the secrets baseline on kind's own CNI) the label is inert: the pods start without a
proxy, the chart renders no `AuthorizationPolicy` (`mesh.mode` is `none`, its default) and the
release installs the same way.

The token store's outbound signing key is a transit key of this store, referenced from PostgreSQL by
version and thumbprint, never copied; its two policies, the operator commands that create and rotate
it and the startup assertion are in [Token store: key custody](token-store.md#key-custody).

### Bootstrap

A sealed OpenBao is not ready, and with `--wait` Helm runs post-install hooks only once every regular
resource is ready, so no hook could ever unseal it. The bootstrap is therefore a regular Job of the same
release, `ztd-openbao-bootstrap-<hash>`, which `--wait-for-jobs` waits for. It reaches the sealed
server through the main Service `ztd-openbao`, which publishes not-ready addresses: Kubernetes marks
the endpoint ready and the mesh routes to it. Its state lives in the Kubernetes Secret
`ztd-openbao-bootstrap` in the management namespace, and every run is safe to repeat:

| State found | What the Job does |
|---|---|
| not initialised, no Secret | initialises with one key share, stores the unseal key and the root token in the Secret (`state=initialized`) |
| not initialised, Secret present | fails: the store was lost; the Secret is never overwritten |
| initialised, no Secret | fails: it never re-initialises |
| sealed | unseals with the stored key |
| `state=initialized` | enables kv-v2 and transit, creates the fixture transit key `ztd-fixture` and the fixture KV value `secret/ztd-fixture/canary`, the policy `ztd-verify` and a periodic verification token (768 h); checks the token; sets `state=configured` |
| `state=initialized`, with `kubernetesAuth` | enables `auth/kubernetes/`, configures it, creates the signing keys of `kubernetesAuth.signingKeys` that are missing (and refuses one that exists as another type, exportable, or not stated as not imported), writes each role's policy and role, and records the hash of that configuration in the Secret key `kubernetes-auth` (see [Kubernetes auth](#kubernetes-auth)) |
| `state=initialized`, continued | for every entry of `bootstrap.serviceTokens`: enables that entry's two transit engines (`<transitMount>` and `<transitMount>-storage`), writes its policy and issues its periodic token into its own Secret (see [Service tokens](#service-tokens)) |
| `state=configured`, root token still present | issues the service tokens still missing, then revokes the root token if it is still valid and removes it from the Secret |
| `state=configured`, a rendered Kubernetes auth configuration whose hash is not the recorded one | fails: the configuration is applied only before the root token is revoked |
| `state=configured` | renews the verification token, checks and renews every service token (fails if one is missing or expired), and exits |

After a successful run the Secret holds the unseal key, the verification token and the state; the root
token is revoked. Credentials reach `curl` through header and body files in a memory volume, never on
a command line, and the Job's log names states and HTTP codes only.

**The upgrade rerun.** The Job's name carries a hash of its script and of the whole of the chart's
values, the upstream chart's included. The server's StatefulSet uses the `RollingUpdate` strategy
(the upstream default, `OnDelete`, would leave a changed value unapplied until someone deleted the
pod by hand), so an upgrade that changes the server's pod template, such as its image or resources,
restarts the server, which comes back sealed. The same change renders a Job with a new name: Helm
creates it, it waits for the pod of the new revision, unseals it before `--wait` gives up, and Helm
removes the previous Job. It reads the update revision only once the StatefulSet's controller has
seen the new spec (`status.observedGeneration` at least `metadata.generation`), so it never mistakes
the previous revision for the current one. If the server was already sealed before the upgrade (it
restarted outside the lifecycle), the pod is not ready and the StatefulSet, which replaces only a
ready pod, would not roll: the Job then unseals that pod of the previous revision first, the rolling
update replaces it, and the Job unseals the new one. When it cannot (the pod does not answer, or the
Secret is missing) it fails naming the revision it waited for and `scripts/secrets/unseal.sh`
([Troubleshooting](troubleshooting.md)). An upgrade with the same values renders the same name, so the manifest is
identical and no Job runs.

The `ztd-verify` policy can read `sys/mounts/*`, read `secret/data/ztd-fixture/*`, use the
`ztd-fixture` transit key, and look up and renew itself. Nothing else.

The Job's Role may create Secrets in the management namespace — Kubernetes RBAC cannot limit `create`
to one name — and may read and patch only `ztd-openbao-bootstrap` and the service-token Secrets it
issues (below). It may also read, by name, the
StatefulSet `ztd-openbao` and the pod `ztd-openbao-0`: before it asks the server anything, the Job
waits until that pod runs the StatefulSet's update revision, so that on an upgrade it never unseals
the pod being replaced (still listed by the Service) and leaves the new one sealed.

**Network.** The Job reaches the Kubernetes API from the management plane; on a meshed zone the call
leaves through its sidecar as plain TCP, since the API server has no sidecar. Under Cilium the chart
opens that lane itself, as a `CiliumNetworkPolicy` to the `kube-apiserver` entity for the Job's pods
only (the zone fact `cni.cilium.enabled`), on the `kubernetes` Service port 443 and the zone's API
port (`cilium.kubeApi.ports`, the zone fact `networkPolicy.kubeApi.ports`: 6443 on kind, 443 on
zone A and zone B), as the umbrella's lane. With another CNI the umbrella's `networkPolicy.kubeApi`
lane must be open (on kind, `scripts/secrets/kind-api-lane.sh` prints it from the live cluster).

### Service tokens

A component that signs with OpenBao transit (the OCM wallet's signer is the first) gets its own
engine, policy and token from the bootstrap, declared in the zone file, which the installer passes to
the release as `bootstrap.serviceTokens`:

```yaml
openbaoServiceTokens:
  - name: ocm-wallet          # Secret ztd-openbao-ocm-wallet, policy ztd-svc-ocm-wallet
    transitMount: ocm/zone-a  # the component's own transit engine
    period: 768h              # default
```

For each entry the bootstrap enables two transit engines, `transitMount` and `transitMount-storage`
(left alone when they exist; engines cannot nest, so the second is a sibling), writes the policy
`ztd-svc-<name>` and issues a periodic orphan token with it into the Secret `ztd-openbao-<name>`
(key `openbao-token`) of the management namespace; the component's chart mounts that Secret and
never sees any other token. The policy allows, on the identity engine: listing, reading, creating
and updating keys, signing and verifying; reading the engine's mount configuration and the mount
table (the signer lists both); on the storage engine the same plus encryption and decryption (the
W-Stack's storage service keeps one symmetric key per account there, which must never appear in the
DID document); and looking up and renewing the token itself. Key export is denied explicitly in
both engines, and the per-key configuration in the identity engine, so the identity key can never
be made exportable or deletable (the storage service sets the configuration of the data keys it
creates); on the identity engine the token may create, read and use keys but never rotate, trim or
import them. Nothing outside the two engines (`secret/`, `transit/`, another component's engine,
`sys/`) is reachable. Two components never share an engine: a DID document lists every key of its
engine, so an engine is one identity.

The entries must be distinct (names, engines, and no engine that is another entry's `-storage`
engine), must not name a reserved or shared engine (`transit`, `secret`, `sys`, `auth`, `identity`,
`cubbyhole`), and need the bundled server: with `external.address` nothing would issue them, so the
chart refuses the combination.

Tokens are periodic orphan tokens without the `default` policy (the policy names `lookup-self`,
`renew-self`, `revoke-self` and `capabilities-self` itself), issued while the root token exists
(`state=initialized`); every later bootstrap run checks that the stored token answers and carries
the policy `ztd-svc-<name>` (a foreign token in the Secret is not accepted), renews it, and fails
rather than replaces it when OpenBao does not answer. A token minted but not stored is revoked
before the Job dies. The Secret also records `policy-sha256`, the hash of the policy text the token
was issued under: when a chart version changes the policy and the root token is gone, the bootstrap
fails with a message naming the recovery instead of renewing a token under the stale policy. An
entry **added to a zone that is already bootstrapped** therefore needs the recovery below once: the
bootstrap fails with "service token … is missing, expired or not ours … and the root token is gone"
until a root token is put back. A rebuilt environment needs nothing: the entries are values, and the
first bootstrap issues them all.

On a meshed zone the server admits only the release's own pairs (the bootstrap and the verification
hook, above): a component that calls it with its service token needs its own pair to the server
declared as well. The OCM wallet lane brings its own with `mesh.enabled`
([OCM wallet](ocm-wallet.md#on-a-meshed-zone)).

**Recovery (new or expired service token, expired verification token).** The bootstrap needs a
root token again: generate one with the unseal key, write it to the `root-token` key of the Secret
`ztd-openbao-bootstrap`, and run the bootstrap (an install with a changed `openbaoServiceTokens`
runs it; with unchanged values, delete the Job `ztd-openbao-bootstrap-<hash>` first, since an
upgrade with the same values runs no Job). The Job issues what is missing, renews what exists and
revokes and removes the root token. Then restart the component's pods, which read their token at
start. For the verification token alone the manual route still works: issue a new periodic token
with the `ztd-verify` policy and write it to `verify-token`.

OpenBao 2.5 refuses root generation with the unseal key as shipped (`bao operator generate-root
-init` answers 405, unsupported operation): the listener option
`disable_unauthed_generate_root_endpoints` has to be `false` while the token is generated. The
server reads its configuration at start only, so the recovery costs **two restarts** of the server,
each followed by `scripts/secrets/unseal.sh`; while the server is down or sealed, every component
that calls it (the connector, the token store, the wallet's signer) fails its OpenBao calls. Do it
outside a demonstration or a running proof. In the management namespace:

1. **Open root generation.** In the ConfigMap `ztd-openbao-config`, key
   `extraconfig-from-values.hcl`, add the line `disable_unauthed_generate_root_endpoints = false`
   to the `listener "tcp"` block (`kubectl get configmap … -o json`, edit, `kubectl apply -f -`).
   Delete the pod `ztd-openbao-0` and run `scripts/secrets/unseal.sh`. Check: the first command
   of step 2 no longer answers 405.
2. **Generate the root token.** In the pod: `bao operator generate-root -init -format=json` gives a
   nonce and a one-time password; `bao operator generate-root -nonce=<nonce> -format=json -` takes
   the unseal key on standard input (from the Secret's `unseal-key`, as `unseal.sh` reads it) and
   gives the encoded token; the root token is the encoded token XOR the one-time password,
   computed locally from the two answers so that neither reaches a command line (the CLI's
   `-decode` with `-otp` does the same and takes both as arguments). Write it to the Secret's
   `root-token` key from a file or standard input (`kubectl patch secret ztd-openbao-bootstrap
   --type merge --patch-file /dev/stdin`), never as an argument. Check: the Secret lists
   `root-token`.
3. **Take the line out of the ConfigMap again, before any `helm upgrade`.** The release owns that
   field: with the hand edit still in place the upgrade stops on a field-manager conflict
   (`conflict occurred while applying object …/ztd-openbao-config`), its rollback fails on the
   same conflict, and the release is left failed, with a bootstrap Job that has not succeeded. If
   that happened, put the ConfigMap back, delete that Job (`ztd-openbao-bootstrap-<hash>`) and run
   the install again.
4. **Run the install** with the new `openbaoServiceTokens` entry (`scripts/install-zone/install.sh
   install`). Check: the bootstrap Job's log reports `service token <name> issued` and `root token
   revoked and removed`, the Secret `ztd-openbao-<name>` exists, and `ztd-openbao-bootstrap` no
   longer lists `root-token`.
5. **Close root generation.** Delete the pod once more and unseal it: until this restart the
   running server still accepts root generation with the unseal key. Check:
   `bao operator generate-root -init` answers 405 again.

Between steps 2 and 4 a root token sits in the bootstrap Secret beside the unseal key, on a server
that accepts root generation with that key: keep the window short and do not stop there. To back
out before step 4, revoke the token (`bao token revoke -self` with it), remove `root-token` from
the Secret, take the line out of the ConfigMap, and restart and unseal the server.

`scripts/verify-ocm-wallet/mesh.sh` runs the five steps on a kind zone with their checks, by way of
the refused install of step 3 ([record](evidences/ocm-wallet-mesh-kind-2026-12-07/README.md)); the
back-out is not part of that run. The participant zones
have run their recoveries so far with the reviewed procedure named under
[Kubernetes auth](#kubernetes-auth), which makes the same listener change.

On a participant zone the wallet's token is not issued by these five steps, which put a root token
into the bootstrap Secret: that procedure's script has a mode for it,
`openbao_recover.py run --approved-zone-b-recovery --wallet-service-token`
(`scripts/m3-closeout/openbao_recover.py`, reviewed before each use). A temporary
administrator creates the two engines, the policy and the token and writes the Secret
`ztd-openbao-ocm-wallet` with the hash this chart renders for the zone file's entry, checks and
renews the token, and is revoked; the release's next upgrade finds the Secret's hash equal to its
own and issues nothing. The mode refuses names that exist and removes what it created when it
fails. It is bound to one name and mount (`ocm-wallet`, `ocm/zone-b`): the zone file's entry must
be the same. Zone B ran it on 8 December 2026 ([record](evidences/ocm-wallet-zone-b-2026-12-08/README.md)).

**Removing an entry.** Deleting an entry from `openbaoServiceTokens` does not revoke its token or
delete its policy, engines or Secret (the chart cannot without the root token). Decommission by hand
with the recovery's root token: revoke the token, delete the policy and the Secret, and, only when
the identity is retired for good, disable the two engines.

### Verification

The `platform`-band hook `ztd-verify-openbao` runs after every install and upgrade, in the management
namespace, with the verification token from a Secret volume and no Kubernetes API access. It fails the
release unless the server is initialised and unsealed, `secret/` is KV version 2 and `transit/` is
transit; with the bundled server it also reads the fixture value (printing a 12-character hash of it,
never the value), round-trips the fixture transit key and checks that every service token's two
engines exist. It renews the verification token, so that token does not expire while the release is
upgraded or verified at least once every 32 days. The hook never holds a service token: each
component renews its own (the wallet chart's daily `<release>-renew` CronJob), and every bootstrap
run checks and renews them too. The Job stays until the
next run replaces it, so its log can be collected (`kubectl -n ztd-mgmt logs job/ztd-verify-openbao
-c verify`).

**Token expiry.** If the verification token expires, the hook fails; if a service token expires, the
bootstrap does. Recovery: see [Service tokens](#service-tokens).

### Kubernetes auth

The connector and the token store sign with transit and the store keeps its upstream tokens in KV,
so each needs an OpenBao token. Until M3 that token was issued by an administrator as a scoped,
periodic token with a hard ceiling (168 hours) and mounted from a Secret; renewal could not pass the
ceiling, and when the pair expired on zone B (18 November 2026) the guarded path stayed down until
the tokens were reissued. With the Kubernetes auth method no OpenBao token is stored anywhere: each
service logs in with its own service-account identity and gets a short-lived token.

**The server side** (`ztd-openbao`, `kubernetesAuth`, off by default). With
`kubernetesAuth.enabled` and `openbao.server.authDelegator.enabled` (the chart refuses one without the
other) the release binds the server's ServiceAccount `ztd-openbao` to `system:auth-delegator`, so the
server may create TokenReviews; under Cilium it opens the server's lane to the `kube-apiserver`
entity (`CiliumNetworkPolicy ztd-openbao-kube-api`, on the same ports as the bootstrap's lane); with another CNI the umbrella's
`networkPolicy.kubeApi` lane must be open, and the server needs DNS for `kubernetes.default.svc`. The
bootstrap, while it holds the root token (the first install, `state=initialized`), enables
`auth/kubernetes/`, sets `kubernetes_host` to `https://kubernetes.default.svc` (the server then uses
its own pod's CA and its own rotating service-account token to review logins, rereading the token)
and writes, per entry of `kubernetesAuth.roles`, a policy and a role of the entry's name: the role
admits only the named ServiceAccount (`bound_service_account_names`; `serviceAccounts` names several, for
a program whose pods run as more than one, as the status list and its init Job do) of the named namespace
(`bound_service_account_namespaces`) presenting a token for the named `audience`, and issues a token
with that policy (and OpenBao's `default`) whose `token_ttl` and `token_max_ttl` are the entry's
`ttl`. The policies are the services' least-privilege ones, the same paths the scoped tokens had
([Token store: key custody](token-store.md#key-custody)). A role signs with its key and reads it
but may not create it, so the bootstrap also creates each key of `kubernetesAuth.signingKeys` that
is missing in the shared transit engine (ECDSA P-256, not exportable); one that exists is left as
it is when it is such a key, and stops the bootstrap when it is of another type, exportable, or not stated by the store as not
imported. The bootstrap records the hash of what it applied, the keys' names included, in the Secret
key `kubernetes-auth`.

On a zone the configuration is stated in the zone file as `openbaoKubernetesAuth` (`enabled`,
`signingKeys`, `roles`): the installer passes it to `ztd-openbao` as `kubernetesAuth` and turns the
auth-delegator binding on with it.

**A store configured earlier.** Once the root token is revoked the bootstrap cannot change auth
methods, policies, roles or keys. An upgrade that turns `kubernetesAuth` on, changes a role or adds
a signing key therefore fails the bootstrap Job with `the Kubernetes auth configuration is not applied to this store` rather
than leaving the roles silently unapplied. An administrator applies the same configuration with a
token that may (`sys/auth/kubernetes`, `auth/kubernetes/config`, `auth/kubernetes/role/<name>`,
`sys/policies/acl/<name>`, and `transit/keys/<name>` for each signing key that is missing): the
bodies are the ConfigMap `ztd-openbao-bootstrap-kubernetes-auth` the release renders (`config.json`,
`policy-<name>.json`, `role-<name>.json`, `key-<name>.json`), and the hash the failed Job names goes
into the Secret's `kubernetes-auth` key, only once all of it is applied: the hash stands for the
keys too, and a role whose key is missing cannot sign. On the participant zones the root
token is revoked by design; the reviewed path is the M3 recovery procedure's
`openbao_recover.py run --approved-zone-b-recovery --configure-kubernetes-auth` (run on zone B from
commit `c9a0d336` of the recovery's own branch; the script is now in this tree): a temporary
administrator as for the token reissue, `auth/kubernetes/` with the in-cluster host, two roles bound
to the workload namespace (beside them only the W-Stack mode's three roles below), its
two ServiceAccounts, audience `openbao` and the existing reviewed policies, real logins with
short-lived ServiceAccount tokens (wrong audience and the other account refused), and the
administrator revoked and refused. Zone B ran it on 21 November 2026
([evidence](evidences/m3-t6-openbao-kubernetes-auth/zone-b-live-step.md)).

**The script's actions and modes** (`scripts/m3-closeout/openbao_recover.py`, bound to zone B by the
cluster's identity). `self-test` runs every mode against a throwaway server of the exact OpenBao
image. `plan` only reads the cluster: it writes a new plan directory (the two patches that open and
close the listener option, pinned to the ConfigMap as it is, and the manifest naming them), which is
reviewed before a run and serves one run. `run --approved-zone-b-recovery` changes the cluster, in
one mode: the scoped keys, policies and tokens (no flag), `--tokens-only`,
`--configure-kubernetes-auth`, `--wallet-service-token`, `--wstack-presentation`, or
`--wstack-back-out`.

**A failure in the default mode or `--configure-kubernetes-auth`.** The default mode removes the
policies it wrote and each key it created whose role no token was asked for yet, or whose token the
server refused: such a key has signed nothing, and a new attempt finds its name free (the key is
made deletable, then deleted). A key whose role's token was asked for and not refused stays,
reported as `key-kept-after-token`, since the token may have signed with it; the residual-state file
lists those roles (`tokenRolesAttempted`). While it stays, neither the default mode (the key exists)
nor `--tokens-only` (the policies went) runs: once the key is no longer needed, take an
administrator as for a root token the run did not receive (below), delete the key with it
(`bao write transit/keys/<name>/config deletion_allowed=true`, then `bao delete
transit/keys/<name>`), revoke the administrator and close root generation, and run the default mode
again. `--configure-kubernetes-auth` reads its two roles before it writes them, and checks the
real logins before the run counts as a success: on a failure, a role it created is deleted, and one
that existed, which may be in use, is written back as it was read and read back so
(`kubernetes-role-restored`). A role changed by someone else since the run wrote it is left as it is
and reported (`role-restore:`). The mode does not put back an `auth/kubernetes/config` that it wrote
over.

**A root token the run did not receive.** The run takes its temporary administrator from root
generation with the unseal key. If the answer to the key's submission is lost, does not say whether
it completed, cannot be decoded or decodes to a token that is not the generated one, and the attempt
is no longer this run's, OpenBao may have generated a root token that the run never held and so
cannot revoke. The run then ends as failed with `root-token-may-be-unrevoked` in its record
(`cleanup incomplete`); the listener is still closed again. To find and revoke the token, take a new
administrator by hand (steps 1 and 2 of the recovery under [Service tokens](#service-tokens), with
the token kept in a private file instead of the Secret), and with it:

1. read your own token's accessor (`bao token lookup`) and leave it out of what follows;
2. list the accessors (`bao list auth/token/accessors`) and look each other one up
   (`bao token lookup -accessor <accessor>`): the candidates are the tokens with the `root` policy
   created at or after the record's `started` time;
3. the time and the policy do not say whose a token is, even when only one matches: confirm where
   each candidate came from, with whoever else administers that zone's OpenBao, before revoking it
   (`bao token revoke -accessor <accessor>`);
4. revoke your own token (`bao token revoke -self`), take the line out of the ConfigMap and close
   root generation (steps 3 and 5).

While the tool runs, nobody else changes roles, keys, policies or tokens in that zone's OpenBao:
the cleanup assumes it.

`--wallet-service-token` issues the OCM wallet's service token with the temporary administrator, so
that no root token has to be put back into the bootstrap Secret: the transit engines `ocm/zone-b`
and `ocm/zone-b-storage`, the policy `ztd-svc-ocm-wallet` (the reviewed text in
`deployment/m3/openbao-ocm-wallet.hcl`), a periodic orphan token (768 h, without the default
policy) and the Secret `ztd-openbao-ocm-wallet` with the token and the first 16 hex digits of the
policy's SHA-256. The token goes to the Secret only. The run refuses an engine, a policy or a Secret
that exists; it reads the Secret back, checks the token's policies, period and capabilities and
renews it once before it counts as a success, and repeats the checks after the listener is closed
again. A failure before that point removes what the run created (the Secret by the identity it was
created with; an engine that already holds a key stays and is reported). A failure of the checks
after the administrator is revoked leaves the objects in place and ends the run as failed: the
Secret is then deleted by hand, and the engines, policy and token need an administrator again.

`--wstack-presentation` creates what the W-Stack presentation on zone B needs in OpenBao, with the
policy texts in `deployment/zone-b/`: the transit keys `demonstrator-issuer` and
`verification-service-outcome` (`ecdsa-p256`, not exportable, no plaintext backup; a key that exists
is kept only with exactly these properties, made in OpenBao, not deletable and its version 1 still
usable); the policies `ztd-status-list` (the issuer's key and the state of the zone's one list,
`participant`), `ztd-seed-credential` and `ztd-verification-service`; one Kubernetes auth role of each
policy's name, for ServiceAccounts of `ztd-mgmt` (`status-list` and its init Job's `status-list-init`;
`seed-credential`; `verification-service`), audience `openbao`, ttl 1 h, no namespace selector, as on
zone A: no token is issued or stored; and the store's policy
`ztd-m3-token-store` replaced by `deployment/zone-b/openbao-token-store.hcl`, the M3 text plus read on
the wallet's key `ocm/zone-b/keys/wallet-zone-b` and sign with it.

Every check comes before the first write: the run refuses when the store's policy is not the reviewed
M3 text, the store's role is missing or not the reviewed one (a namespace selector included), a
policy or a role of the three exists, a live token names one of the three policies, another Kubernetes
auth role names one of them or the store's policy, a token of the store's policy other than a login
through its role by `ztd-token-store` of `ztd-m3-b` is live (the new text would give it the wallet's
signature; a file token of the default or `--tokens-only` mode is revoked with `revoke-self` or left
to lapse), Kubernetes auth is missing, the wallet's key is missing or not one the store's transit
client accepts, or a key differs. Its residual-state file records, before the first write, the
store's text it replaces, the hashes of the texts it writes and a random ID of the install. Each record is written whole to a private
file (mode 0600) beside the old one, which it then replaces at once: a run cut short leaves the
previous record or the new one, never a part. Before its first write to the shared objects the run
claims them: it creates `secret/data/ztd/m3/zone-b/recovery/wstack-install` holding the install's ID,
only if it does not exist (`cas` 0), and refuses when it does: another install holds the objects, not
backed out, or a failed one not undone. No policy of the install can read, write or delete the claim. With the administrator it reads back the
keys, texts and roles, and what each policy gives and refuses, with a probe token of that policy that
lives at most 120 s and signs with the policy's key; a real login of the store's ServiceAccount shows
the wallet's key in its rights, and each of the three roles refuses that account (their own
ServiceAccounts come with the installs, later).

A failure puts the store's text back first and removes what the run made: the policies, then the three
roles and the logins they let in; last, once all of that went, the claim (a cleanup that left something
keeps it, and the next install is refused until a back-out takes the rest). The
two keys stay, whether the run made them or not, and a later install keeps them. A failure of the
checks after the administrator is revoked leaves the objects in place: `--wstack-back-out` takes
them away. While the new text is applied, `--tokens-only` and `--configure-kubernetes-auth` refuse
to run (the store's policy is not the M3 text); the latter accepts the three roles beside its
two, as written and with their reviewed policies, once the text is back, and checks that before it
writes a role.

`--wstack-back-out --install-state <the install run's residual-state file>` takes one install away
again, and refuses before the cluster is touched unless that file records the reviewed M3 text as
the store's text it replaced, the hashes of the texts the install wrote and the install's
ID. An install that failed and whose own cleanup failed too is backed out the same way (a probe token
its checks could not revoke lapses within 120 s: while one of the three policies lives, the back-out refuses,
and one of the store's policy refuses only a new install). It refuses unless the claim names this install: a
back-out of an install that a later one replaced would otherwise remove the later one's roles and
policies. It closes the three roles first and then revokes, by accessor, the logins they let in (they
would block a new install for up to an hour); puts the store's policy back to the recorded text; and
deletes the three policies. The two keys stay, as
nothing else signs with them, and so does the list's state at `secret/data/status-list/participant`:
the status list's init Job keeps a list of the same size that exists, so after a later install a
credential it marked revoked stays revoked. It refuses a store's policy that is neither the installed
text nor the recorded one, a policy or role that differs from what the install wrote, and a
live token naming one of the three policies that none of its roles let in, all before its first write
to OpenBao (the listener is open by then); what already went (a back-out run again after it stopped half-way) is passed over.
It releases the claim last, and reads it back gone. Run again
once the claim went, it finds none and writes nothing: it passes when the store's text is the recorded
one, the three roles and policies are gone and no live token names a policy, and refuses otherwise.

`self-test` runs both modes on the exact image, without Kubernetes logins: an install refused while the store's file tokens of the default and
`--tokens-only` modes are live, an install that fails at its login checks (both keys kept), an install on those keys, the
refused reruns, a back-out, a second install on the kept keys, a back-out of it from the first
install's file (refused) and from its own, and a `--tokens-only` reissue on the M3 text put back.
The unit tests (`tests/m3_closeout/`) run in CI on a change to the script, its tests or a policy
file it reads (`.github/workflows/openbao-recovery.yml`).

**The workload side** (`openbao.auth` in the `connector` and `token-store` charts). `method: token`
(the default) keeps the token file. `method: kubernetes` with `role` mounts a projected
service-account token for `audience` (`expirationSeconds`, 600 by default, 600 to 86400, rotated by
the kubelet before it expires) at `/var/run/secrets/openbao/token`; with `kubernetes` each chart
refuses, in its templates, a mount that is not a path of plain segments and an audience that is not
1 to 256 printable characters without a space (the connector's schema also keeps the audience to
letters, digits and `._:/-`). The pods still mount no API token
(`automountServiceAccountToken: false`), and a token for the `openbao` audience is refused by the
API server. The services take `--openbao-auth-role` (`CONNECTOR_OPENBAO_AUTH_ROLE`,
`TOKEN_STORE_OPENBAO_AUTH_ROLE`), exclusive with the token file, with `--openbao-auth-mount`
(default `kubernetes`) and `--openbao-jwt-file`. The login sits behind the per-call token source of
the OpenBao client (`internal/transit.KubernetesAuth`): the first call logs in; from half the
token's lease on, calls still get the current token while one background login, with the token file
read anew (the kubelet's rotation is picked up), replaces it, so a slow login never eats a caller's
deadline (a readiness evaluation's above all); a failed background login is tried again by the next
call, and the current token is used until five seconds before its lease ends. After that a call
waits for the one login in progress (all callers share it) until the login or the caller's own
deadline ends, and fails when the login fails; a login never stores its token over one from a login
that started later. A failed call is the services' readiness: the connector's and
the store's `signing_key` check answers `unreachable` and the pod leaves Ready, without a restart,
and comes back on the next successful login. The token-store's operator commands (`acquire`,
`keys`) keep the token file. Errors name the HTTP status only, never the JWT or the answer.
The verification service (`openbao.auth` in the `verification-service` chart,
`VERIFICATION_SERVICE_OPENBAO_AUTH_ROLE`) logs in the same way, with a role that only reads and signs
with its outcome key; a refused login fails its start or the one outcome, not its readiness
([Verification service: Configuration](verification-service.md#configuration)). The status list and the
seed Job too (`STATUS_LIST_OPENBAO_AUTH_ROLE`, `SEED_CREDENTIAL_OPENBAO_AUTH_ROLE`;
[Status-list service](status-list.md#configuration), [Seeded credential](seed-credential.md#openbao-authentication));
a refused login makes the list not ready and fails the Job.

**Mesh and network.** The login is a call to the server's API port 8200, the same lane the services
already use for transit and KV: the allow matrix rows `connector-to-openbao` and
`token-store-to-openbao` ([Architecture §6](architecture.md#allow-matrix-data-plane-management-plane)).
The verification service's lane is its own chart's rule, `allow-verification-service-to-openbao`,
not a row of the matrix: a zone adds no pair for it.

**Migration.** A zone switches per service, by value: provision the roles (above), set
`openbao.auth.method: kubernetes` and `openbao.auth.role`, and roll the Deployment. Rollback is the
same value set back to `token` with a valid token file in the credentials Secret. Short role ttls in
the proofs show re-login and expiry; they are not a soak. A restarted OpenBao server still comes up
sealed and needs `scripts/secrets/unseal.sh` ([After a restart](#after-a-restart-manual-unseal)):
Kubernetes auth removes the token expiry, not the manual unseal. Proofs:
`scripts/verify-openbao-kubernetes-auth/verify.sh` (the release on kind, a projected-token login, a
signing key the bootstrap created, read and signed with by its role and closed to it otherwise, the
client against the real server and API server, wrong ServiceAccount, namespace and audience refused,
and the refused upgrade) and the Kubernetes-auth stage of `scripts/verify-token-store/verify.sh`.

### Placement

No pod of the release is held to a node, on any zone: the server and both jobs carry no node
affinity or node selector, and the scheduler places them. The server's volume (`WaitForFirstConsumer`)
is provisioned when the server first runs. On the participant zones the volume (`csi.onmetal.de`)
has no node affinity and the zone's nodes share one availability zone, so a server that moves to
another node finds its volume there. Zone A and zone B as installed on 26 October 2026 ran the
server and its jobs on istiod's node, where the installer of that date held them (a pin set while
the provider's pod network masqueraded pod traffic between nodes). The next install of a zone with
`scripts/install-zone/install.sh install`, an upgrade of the release, drops that placement: the
server restarts wherever the scheduler places it, its volume attaches there, and the bootstrap
unseals it with the stored key, so the store keeps its data. Only an uninstall of the release with
its volume and bootstrap Secret deleted resets the store: a proof run, whose clean slate uninstalls
the zone, or the store's own [teardown](#teardown). On zone A the release was uninstalled, its claim
and bootstrap Secret deleted, and installed again by the zone installer from `zone-a.yaml` on
7 December 2026 ([record](evidences/token-path-zone-a-2026-12-07/README.md)): zone A no longer
carries that placement, and its store started over then. For zone B the zone files record the
re-install on its final name on 2 December 2026, but no record in the repository states that
`ztd-openbao` was installed or upgraded then or since, so whether its server still runs on istiod's
node is read on the zone ([OSC environment](environments/osc.md#the-secret-store)).

### After a restart: manual unseal

OpenBao seals itself whenever its pod restarts and stays not ready until it is unsealed. The bootstrap
covers the restarts the lifecycle causes: the first install, and an upgrade that changes a value
(above). A restart the lifecycle does not cause, such as an eviction, a node reboot or an
out-of-memory kill, leaves the server sealed until it is unsealed by hand:

```bash
scripts/secrets/unseal.sh            # namespace ztd-mgmt, pod ztd-openbao-0
```

The script reads the key from the Secret and hands it to `bao write sys/unseal key=-` on standard
input, so it never appears on a command line (which the API server's audit log records) or in the
output. The data survives: the secrets baseline restarts the pod, observes it sealed and not ready,
unseals it and finds the same fixture value. This manual step is a declared reading of the TDR's
"zero manual intervention" rule ([Specification changes](specifications.md)): deploy, redeploy and
uninstall need none; an automatic unseal needs a key-management backend the demonstrator does not
operate.

### Who can unseal the store

The unseal key is a single share (threshold 1), and it sits, with the root token until the bootstrap
has revoked it, in the Kubernetes Secret `ztd-openbao-bootstrap` of the management namespace. That
is the demonstrator's decision, so that deploy, redeploy and uninstall need no operator: the key is
protected by Kubernetes RBAC, and at rest only where the cluster encrypts Secrets in etcd, nothing more.
Anyone who can read Secrets in the management namespace can unseal the store and, with
`bao operator generate-root`, take it over. These are the bindings of the zone's eight releases
(read from `scripts/install-zone/install.sh render`) that reach the Secret:

| Release | Binding | Grant | Reach |
| --- | --- | --- | --- |
| `ztd-openbao` | Role and RoleBinding `ztd-openbao-bootstrap` (ServiceAccount `ztd-openbao-bootstrap`) | `get` and `patch` on `ztd-openbao-bootstrap` and the service-token Secrets `ztd-openbao-<name>` by name, `create` on Secrets of `ztd-mgmt` | the bootstrap Secret and the service-token Secrets, by name; Kubernetes cannot limit `create` to a name |
| `istiod` | ClusterRole `istiod-clusterrole-istio-system` (ServiceAccount `istiod` of `istio-system`) | `get`, `list`, `watch` on Secrets in every namespace | every Secret of the cluster, the bootstrap Secret included: istiod reads the TLS credentials of gateways and the kubeconfigs of remote clusters |
| `istiod` | ClusterRole `istio-reader-clusterrole-istio-system` (ServiceAccount `istio-reader-service-account` of `istio-system`) | `get`, `list`, `watch` on Secrets in every namespace | every Secret of the cluster; the account exists for multi-cluster discovery, which a zone does not use |
| `istiod` | ClusterRole `istiod-gateway-controller-istio-system` (ServiceAccount `istiod`) | `create`, `patch`, `update` on Deployments in every namespace | indirect: a Deployment created in `ztd-mgmt` could mount the Secret |
| `spire` | ClusterRole and ClusterRoleBinding `spire-agent` (ServiceAccount `spire-agent` of `spire-system`, a DaemonSet on every node) | `get` on `nodes`, `pods` and `nodes/proxy` | indirect: the kubelet authorizes a websocket exec as `get` on `nodes/proxy`, so the account can exec into any pod on a node whose kubelet it reaches, its own node at least: istiod, which reads every Secret, and the bootstrap Job's pod, which holds the key |
| `spire` | ClusterRole and ClusterRoleBinding `spire-system-spire-controller-manager` (ServiceAccount `spire-server` of `spire-system`, the SPIRE server's StatefulSet) | `get`, `list`, `watch`, `patch` on ValidatingWebhookConfigurations, not limited by name | indirect, at write time: a patch can add a webhook on Secrets to any existing configuration and point it at an endpoint of the account's choosing; the API server then sends that endpoint the whole bootstrap Secret each time it is created or updated, because an admission review carries the object |

The `spire` chart's hook accounts `spire-server-pre-upgrade`, `spire-server-post-install` and
`spire-server-post-upgrade` hold `get` and `patch` on ValidatingWebhookConfigurations too, but only
on `spire-system-spire-controller-manager-webhook` by name. A patch of that one configuration
could add a Secret rule as well, so they are the same write-time path, held briefly: the accounts,
their roles and bindings are Helm hooks that exist only while their Job runs during an install or an
upgrade, and are deleted when it ends.

The sweep behind the table covers every Role and ClusterRole of the eight releases, and every
binding refers to one of them. Grants in these classes add no holder beyond the table and the hook
accounts above:

- Secrets: istiod's Role `istiod` also creates, updates and deletes Secrets, but only in
  `istio-system`, and istiod already reads every Secret of the cluster.
- Mutating and validating webhook configurations: istiod may update both kinds, not limited by name,
  which is the same write-time path as the SPIRE server's; it adds no reach beyond istiod's
  cluster-wide read of Secrets.
- Workloads: no role creates or patches Pods, DaemonSets, StatefulSets, Jobs, CronJobs or
  ReplicaSets; the only workload write is istiod's Deployments, in the table. The bootstrap and the
  zone-policy check only `get` a workload they name.
- `pods/exec`, `pods/attach`, `pods/portforward`, `serviceaccounts/token`: no role grants them;
  `nodes/proxy` is the SPIRE agent's alone.
- RBAC: no role writes Roles, ClusterRoles or their bindings, or holds `escalate`, `bind` or
  `impersonate`.
- Wildcards: istiod and istio-reader read every resource of the Istio groups, and istiod every
  resource of the Gateway API groups, where istio-reader reads only `gateways`. These groups hold
  no Secrets, and istiod has every verb on `ingresses/status` only.
- API extensions: no role writes CustomResourceDefinitions or APIServices. The `istio-base` and
  `spire-crds` releases render their CRDs, which the installer applies; istiod and istio-reader
  only read them, and the SPIRE server writes only the SPIRE custom resources.

The releases `ztd`, `spire-crds`, `istio-base`, `istio-cni` and `zone-policy` render nothing in
these classes. The verification hook reads its token from a Secret volume, holds no role and mounts
no API token, and the upstream chart's auth-delegator binding is off. So whoever holds the token of
istiod, of the istio-reader account, of the SPIRE agent or of the SPIRE server can unseal the
store, and so can a SPIRE hook account while its Job runs: istiod is the mesh's control plane,
which already configures every sidecar of the zone, and the two Istio accounts sit in
`istio-system`, where only the control plane runs; the agent's token sits in the agent's pod on
every node, so a compromised node yields it; the server's token sits in the SPIRE server's pod,
which already issues every workload identity of the zone. Outside the eight releases, the cluster's
CNI may add more: Cilium's own chart, as installed on kind, binds its operator (`cilium-operator`
of `kube-system`) to `get`, `list`, `watch` on Secrets in every namespace. Cluster administrators,
the built-in `admin` and `edit` roles where a binding grants them in `ztd-mgmt`, and any binding
added outside the charts, still read the Secret.

The production path removes the key from the cluster: an auto-unseal backend (a cloud KMS, an HSM
through PKCS#11, or transit unseal against another OpenBao), as the XFSC deployment offers, or
Shamir shares above one held by separate operators, with the root token never stored. Either
replaces the bootstrap's key handling; the external mode above is how a zone uses such an instance
today.

### Teardown

`scripts/install-zone/install.sh uninstall` removes `ztd-openbao` first, then the other releases in
reverse order; the umbrella's uninstall deletes the plane namespaces, and with them the OpenBao volume
and the bootstrap Secret. It is a destructive reset: the next install initialises a new, empty store.

**The store alone.** To start one zone's store over without touching the rest of the zone (a store
bootstrapped before its zone file stated `openbaoKubernetesAuth`, and used by nothing yet). Every
command names the zone's context and the management namespace; none relies on the current context:

```bash
CTX=<the zone's context>      # zone A: zerotrust-a
# 1. The store's state, kept outside the cluster (the unseal key is in it: a private place).
kubectl --context "$CTX" -n ztd-mgmt get secret ztd-openbao-bootstrap -o yaml > <private file>
# 2. The release, and only it.
helm --kube-context "$CTX" -n ztd-mgmt uninstall ztd-openbao --wait
# 3. The two things that hold the store's state, which the uninstall leaves.
kubectl --context "$CTX" -n ztd-mgmt delete persistentvolumeclaim data-ztd-openbao-0
kubectl --context "$CTX" -n ztd-mgmt delete secret ztd-openbao-bootstrap
# 4. The release again, from the zone file: the bootstrap initialises a new store.
KUBE_CONTEXT="$CTX" ZONE_VALUES=deployment/helm/ztd/zones/<zone>.yaml \
  scripts/install-zone/install.sh install ztd-openbao
```

Never `scripts/install-zone/install.sh uninstall` for this: that command takes no release name,
ignores one given to it and removes the whole zone, the plane namespaces with it.

One of the two left without the other stops the bootstrap: the Secret alone left, it refuses to
initialise ("the Secret is never overwritten"); the claim alone left, it refuses to re-initialise a
store whose Secret is missing; both left, it finds a configured store and stops at the hash. The
uninstall also leaves the verification hook's objects, which the next install replaces, and the
Secrets `ztd-openbao-<name>` of `openbaoServiceTokens`, whose tokens died with the store and which
the new bootstrap overwrites. Everything the old store held is gone: never on a store a workload
uses.

### An existing OpenBao

The XFSC ArgoCD deployment, which FACIS names as the reference deployment, already installs OpenBao —
the same chart, 0.28.3, wrapped with selectable auto-unseal backends
([`eclipse-xfsc/deployment`, `INFRA/security/openbao/Chart.yaml`](https://github.com/eclipse-xfsc/deployment/blob/739606691ecff72b3a40404a19fce44d9c22b0ee/INFRA/security/openbao/Chart.yaml)).
There the release uses that instance instead of its own: `openbao.server.enabled: false`,
`external.address` names it (`https://` only: the hook sends its token to a server outside the
zone, which the zone's mesh does not protect, and checks the server's certificate against the
hook image's CA bundle; the schema and the chart refuse `http://`) and `external.verifyTokenSecret` names a Secret in the management
namespace with a `verify-token` key. Nothing is installed or initialised; only the verification hook
(the Job and its ServiceAccount, both Helm hooks) runs (health, unseal state and the two engines). `openbao.server.enabled` and `external.address` are
exclusive.

## The baseline proof (TDR-BDD-08)

`release.yml` proves the baseline on every candidate, in two jobs of the same run:

**Secrets baseline** (`scripts/secrets/baseline.sh`) installs two releases on a disposable kind cluster
with kind's own CNI and no mesh: the umbrella, then `ztd-openbao` with its kind values. It restarts
OpenBao and unseals it by hand (`restart.json`), upgrades both releases again, and runs the canary scan
(`scripts/secrets/canary_scan.py`) twice: right after the install, before the restart deletes the first
OpenBao pod and the upgrade replaces the verification hook, and again at the end. `scan.json` holds both
stages and is clean only if both were. Each scan:

- a synthetic credential, the canary, is put in a Kubernetes Secret that a probe pod in the data plane
  consumes as an environment variable and as a file;
- the raw output of every container in every namespace is collected — init containers too, and the
  previous instance of any container that restarted — with every pod spec and every ConfigMap (data
  and decoded binaryData);
- they are searched for the canary (plain and base64), for OpenBao's live credentials read from the
  cluster (the unseal key, the verification token and the fixture value), and for the shapes of
  credentials: PEM private keys, OpenBao tokens and, in ConfigMaps, non-empty password fields and any
  key named like a credential (password, secret, token, API key, private key, credential) that holds
  a value. The root token is revoked and gone by then, so it can only be found by its shape;
- a **negative control** proves the scan finds what it looks for: a pod in its own namespace prints the
  canary, and the scan must detect it there. It is reported apart from the baseline.

A container that never started has no output and is counted as such; any other collection failure
fails the scan, and is reported by operation and exit status only — kubectl's own message can quote
what it was given, and evidence never carries it. The demonstrator has no deployed service that consumes a credential yet, so the probe
stands in for one; the scan covers every container and applies to the services as they land.

**Secrets log audit** runs once the first job has completed. It downloads that job's published log
through the job-level REST endpoint (`scripts/secrets/log_audit.py`, `log-audit.json`) and requires
the canary to be absent and a masking control to be present only masked: the first job registers both
values with `::add-mask::` and prints `ZTD_MASK_CONTROL=<value>` once, which must appear as
`ZTD_MASK_CONTROL=***`. Without the control, a log in which nothing was masked, or the wrong log, could
pass. Both values are derived from the repository, run id and attempt — synthetic, never real
credentials — and the audit refuses evidence from another run or attempt.

The row is decided in the audit job, from both halves for the same run. Evidence publishes counts,
scope, locations and the canary's SHA-256, never a value.

**What masking proves.** A clean published log shows that GitHub's masking removed the registered
values from the published log. It does not show that a component never emitted one; that is what the
scan of the raw container output is for.

## Pipeline credentials

Workflow secrets reach a step through `env`, are masked by GitHub, and are never echoed. A job's
kubeconfig is written with `umask 077` to the runner's temporary directory. See
[CI/CD](ci-cd.md#repository-protection-and-least-privilege) for token scopes.

The key that signs the attestation reference metadata is one of them: an unencrypted PEM private
key in a secret of the protected `release` environment (`METADATA_INTERIM_KEY`, or
`METADATA_CLIENT_KEY` for the client source), which is given only to the steps that check it and sign
with it. It is never written to a file: the signing step hands it to CMC's `metatool` on standard
input, refuses beforehand any key `metatool` would reject, because that tool's error prints the key
it was given, and never shows the tool's output. The tools are built in an earlier step, so nothing
is downloaded or compiled while the key is in a step's environment. The signing jobs' logs are
audited for private-key material like the image signing key's
([Signing log audit](ci-cd.md#signing-log-audit)). What a zone receives is public: the signed
documents, the measurement log and the metadata CA certificate
([Attestation evidence provisioning](attestation-provisioning.md#the-signing-step)).
