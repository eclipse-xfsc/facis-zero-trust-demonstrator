# Privileged access

Administrative operations on the demonstrator are done by one service, the privileged-operations
runner (`services/accessrunner`, chart `deployment/helm/access`), and only with an approval that
someone other than the caller signed, that names the caller, and that is valid for a bounded time.
The runner checks all of it on every call. No person is given the credentials the operations need:
the runner holds them.

## What the runner does

| Role | Operation | Parameters | What it changes |
|---|---|---|---|
| `cluster-operator` | `cluster-restart` | a plane namespace, a deployment | the pod template annotation `ztd.facis.io/restartedAt`, nothing else |
| `cluster-operator` | `cluster-logs` | a plane namespace, a pod, a container, 1 to 1000 lines | nothing; returns the lines |
| `user-admin` | `keycloak-list-users` | none | nothing; returns the first 100 users of `facis-ztd` and whether they are enabled |
| `user-admin` | `keycloak-disable-user`, `keycloak-enable-user` | a username | the user's enabled flag, refused for a user holding `ztd-operator` or `admin` or any `realm-management` role, directly, by a group or by a composite |
| `cluster-admin` | `cluster-admin-credential` | none | creates, for this grant, a ServiceAccount `ztd-admin-<hash of the grant id>` in the runner's namespace and a ClusterRoleBinding of it to `cluster-admin`, and returns a token of that ServiceAccount; both are deleted when the grant ends or is revoked |

The table is `Roles` in `services/accessrunner/policy.go`; a grant names the digest of it
(`policy_version`), so a grant approved under one set of roles is refused under another.

## A call

`POST /v1/operations/<operation>` over TLS 1.3 (the runner serves no plain HTTP; its certificate is
the Secret `tls.secretName`), with the caller's access token and `{"grant": "<JWS>", "params": {...}}`.

1. **The caller.** An access token of realm `facis-ztd` from the login client `ztd-access`
   (authorization code with PKCE S256, no password or implicit flow), for the audience
   `ztd-access-runner`, of type `Bearer`, signed ES256 by the realm's P-256 key, and not expired, with
   no grace. The caller is the token's `sub`. The runner fetches the realm's key set again after a
   minute and does not use one older than five minutes, so a key the realm removes stops verifying
   within about a minute, and a key set it cannot fetch within five.
2. **The grant.** A compact JWS (`typ ztd-access-grant+jwt`, ES256) by an approver listed in the
   runner's configuration with their Keycloak `sub` and public key; the key that signed must be the
   approver the grant names. The approver is not the subject; the subject is the caller; the target
   and the policy version are the runner's; `0 < not_after - not_before <= 8 h`; now is within them;
   the operation is in both the grant's list and the role; the grant id (one line of letters, digits,
   `.`, `_` and `-`) is not in the ConfigMap `ztd-access-revocations`, which is read through the
   Kubernetes API on every call. A list that cannot be read, has no `revoked` key or holds a line that
   is not a grant id refuses the call. The chart creates the list at install only when it does not exist;
   an upgrade, a rollback or a reinstall leaves it as it is, and it stays when the release is
   uninstalled.
3. **The parameters** are held to the operation's form: plane namespaces only, Kubernetes names,
   no other field.
4. **The time** is checked again just before the operation starts.
5. **The record.** One JSON log line per call: the operation and the outcome, and each of the
   authenticated caller, the grant id and approver, and the parameters once its check has passed, so a
   refused call names only what was verified. No token, grant or log content is written.

A grant is signed offline with `cmd/access-grant sign` and the approver's own key; `access-grant
verify` checks one against a trust file, without the revocation list. Neither holds a privileged
credential.

## What it holds

- **Kubernetes:** the ServiceAccount `ztd-access-runner`, with `patch` on deployments and `get` on
  pods' logs in each plane namespace, and `get` on its revocation list. Kubernetes cannot confine a
  patch to one annotation; the runner does. For `cluster-admin-credential` it also holds `create`,
  `list` and `delete` on ServiceAccounts and `create` on their tokens in its own namespace, `create`
  and `delete` on ClusterRoleBindings, and `bind` on the ClusterRole `cluster-admin` only. That makes
  the runner, and whoever controls it, a root of trust of the cluster.
- **Keycloak:** the confidential client `ztd-access-runner` (service account only, no login flows,
  full scope off) with `view-users`, `manage-users` and `view-clients` of `realm-management` in
  `facis-ztd`. `view-clients` is what reading a user's client roles needs. Keycloak does not stop
  this client from acting on a privileged user; the runner's own check does.
- The import creates both clients only while the Keycloak chart's `accessRunner.enabled` is on.
  Turning it off afterwards does not remove them (the import does not delete clients): to withdraw
  the runner, disable or delete `ztd-access` and `ztd-access-runner` in the realm. The realm's P-256 key
  provider is added whatever the setting.
- The runner client's secret is one value, letters, digits, `-` and `_` only, in two Secrets: the
  Keycloak chart's `accessRunner.secretRef` in Keycloak's namespace and the access chart's
  `keycloak.secretRef` in the runner's. The import places it in the realm's JSON as it is.

## Cluster administration and the bootstrap credentials

After bootstrap, nobody holds standing cluster or Keycloak administration. Each administrative
session is a grant of the role `cluster-admin`, approved by someone else, valid for at most 8 h.

- **Issue.** `cluster-admin-credential` creates the grant's ServiceAccount and its binding to
  `cluster-admin`, and returns a token for it. Calling it again under the same grant returns a new
  token for the same ServiceAccount. The response carries the token; the audit line does not.
- **End.** Every 5 s the runner deletes the binding and the ServiceAccount of each grant that has
  ended or is on the revocation list. Each labelled object is checked on its own, so a binding whose
  ServiceAccount is already gone is still found. An existing object of the grant's name that the
  runner did not make for this grant refuses the issue. It also deletes them when it cannot read the grant's state. Deleting
  the ServiceAccount makes the API server reject every token issued for it. Kubernetes issues no token
  shorter than 10 minutes, so each token's own expiry is the grant's end or 10 minutes from issue,
  whichever is later. While the runner is stopped, a grant shorter than that keeps working until the
  token expires.
- **Closing the bootstrap.** `scripts/access/close-bootstrap.sh` runs once the installation is provisioned
  and the access chart installed. It refuses to run if the runner cannot bind `cluster-admin`. It then:
  1. removes the Keycloak bootstrap administrator's credentials and disables the account. That
     administrator (`KC_BOOTSTRAP_ADMIN_*`, a temporary admin in Keycloak 26) is also the credential
     of the realm import job, so a later import is refused. The account is kept, disabled: Keycloak
     creates a bootstrap administrator from its environment only into an empty master realm, and a
     restart with the same environment does not bring it back;
  2. deletes the ClusterRoleBinding `kubeadm:cluster-admins`, which gives the kubeadm/kind
     administrator kubeconfig its rights. That kubeconfig is then refused. If this step fails after
     the first succeeded, rerun with `KEYCLOAK_CLOSED=1`.
- **What remains.** The only remaining `cluster-admin` binding is Kubernetes' built-in one for the group
  `system:masters`. Its credential is the control plane's `super-admin.conf`, on the node's disk.
  It is the infrastructure root of trust, not a standing entitlement of a person, and anyone who can
  reach it already controls the node. User administration in Keycloak continues through `user-admin`
  grants. No other Keycloak administration is possible.
- **Re-import or other Keycloak administration.** Under a `cluster-admin` grant, scale Keycloak to
  zero, run `kc.sh bootstrap-admin user` against its database (Keycloak's documented recovery; it
  needs every node stopped), start Keycloak again, run the import, and run the closing again. The
  grant bounds the cluster session. The temporary administrator lasts until that closing runs. The
  closing disables the username it is given, so when the chart's `admin.usernameKey` takes the import's
  username from a Secret, that username must be the bootstrap administrator's.
- **Break-glass.** It may be used only when no grant can be: the runner is down or cannot be reached,
  no approver can sign, or Keycloak cannot log anyone in, and the platform cannot wait for that to be
  repaired. Whoever uses it records who, when, why and what was changed, and closes again the same day.
  Nothing enforces this. Recovery without the runner uses `super-admin.conf` from the node: recreate the binding
  (`kubectl create clusterrolebinding kubeadm:cluster-admins --clusterrole cluster-admin --group
  kubeadm:cluster-admins`) and close again when done.
- **Managed clusters.** On OSC/IONOS the provider issues the administrator kubeconfig, and the provider
  keeps it as its own break-glass. The closing does not apply there, and the demonstrator's zones are not
  closed by this change.

## The limits in short

- **A token can outlive its grant.** With the runner stopped, a `cluster-admin` token keeps working after a
  revocation or the end of a short grant: until the grant's end or 10 minutes from the token's issue,
  whichever is later. A grant lasts at most 8 h, so that is the longest. With the runner up it stops
  within seconds.
- **Changes remain.** The end of a grant removes the access, not what was done with it.
- **Emergency access exists outside the runner**, for the cases listed under break-glass above.

## What it does not cover

- what a cluster administrator does with the credential during the grant. `cluster-admin` is
  equivalent to the nodes: within the grant its holder can bind another identity, mint tokens or
  certificates, or mount a node's files, and Kubernetes RBAC (allow-only) and admission (writes only)
  cannot fence all of that. The grant bounds the credential, not its effects. Those actions are not
  reverted, and are recorded only where the API server's audit log is enabled (it is not in the kind
  proof);
- the runner itself: its ServiceAccount holds `bind` on `cluster-admin` without a grant, and a reader of
  either copy of its Keycloak client secret holds its user-management rights. After the closing,
  reading either takes a `cluster-admin` grant;
- the precision of the end: with the runner up, the sweep runs every 5 s, and how long it takes depends
  on the API server and the number of grants. The credential is rejected once the API server's token
  cache drops it (seconds). In the kind proof the rights went within 5 s and the token about 10 s later. With
  the runner stopped, no sweep runs: a grant shorter than 10 minutes keeps its token until the token
  expires, and a revoked grant keeps it until its end or the token's expiry;
- the Keycloak recovery administrator (re-import): it lasts until the closing runs again, which the
  procedure does but nothing enforces;

These keep privileges outside the runner, and are not time-bound by it:

- the runner's own credentials, and whoever can change the runner, its chart or its configuration
  (the approvers, the target, the plane namespaces);
- the Keycloak bootstrap administrator and the import credential until `close-bootstrap.sh` has run,
  and the target zones, where it has not been run;
- the provider-issued administrative kubeconfigs of the managed clusters held today
  (`docs/environments/`), and a node's `super-admin.conf` (break-glass, above);
- a stolen caller token together with a grant for that caller, until the token or the grant ends or
  the grant is revoked: the access token is a bearer token;
- an operation already started when its grant ends, which completes.

A user disabled through the runner can be enabled again by the realm import when that user is one of
the imported personas, since the import sets `enabled`. Nothing stops the runner acting on a persona;
that the runner's targets are the users created at run time is a convention of operation. The bound holds on synchronised clocks. The Annex row for least privilege (ZT-48)
takes the proof below for the privileged operations only: it also asks that identities in general
receive only the minimum access, which the row decides for the participants from the Resource's and
the guard's own proofs. The viewer's roles at the UI are decided by TDR-BDD-05, not by that row.

## Proof

`scripts/verify-access-runner/verify.sh` brings up kind and a Keycloak container over TLS with the
realm applied by the same import tool and settings as the Keycloak chart's job, installs the access
chart, and runs `TestRunnerAgainstKindAndKeycloak` with the runner binary out of the cluster, as the
chart's ServiceAccount, with the chart's rendered configuration and its own TLS certificate. Callers
log in through the PKCE flow. Each operation is performed and its result and effect checked (only
the annotation changed in the pod template; the log lines; the user list; a user disabled and
enabled). Each refusal is shown with the pod templates and the users unchanged: no token, a token of
another client, another caller's grant, a self-approved grant, a tampered grant, an operation outside
the grant, a namespace outside the plane, an extra parameter, a user privileged by role and one by
group. A revoked grant stays refused across a chart upgrade and a rollback; an unreadable revocation
list refuses; a grant stops working at its end with the same caller token; plain HTTP is not served;
and `kubectl auth can-i` shows the ServiceAccount allowed its operations and refused the other
namespaces, verbs and resources the test names. The test then closes the bootstrap. The kind
administrator kubeconfig is then refused, and so is the Keycloak bootstrap administrator. Only the
`system:masters` binding of `cluster-admin` is left, and user administration still works with a
grant and is refused without one. `cluster-admin-credential` is refused without a grant, for a
self-approved grant, another caller's grant, and a `cluster-operator` or `user-admin` grant. Its
credential runs an administrative change during the grant. After the grant ends, and after it is
revoked, the same credential is rejected by the API server, and the grant itself is refused.
`verify.sh` then shows that the realm import is refused with its credential, also after a Keycloak
restart. Last, it runs both recoveries from that closed state: the break-glass kubeconfig recreates the
binding, `kc.sh bootstrap-admin user` creates a temporary administrator with Keycloak stopped, the import
succeeds with it, and the closing is run again, after which that administrator and the administrator
kubeconfig are refused. `services/accessrunner` has unit tests of the grant
and caller-token rules, the revocation list's format, the key set's expiry, the bounds on grant times
and the time check just before an operation starts.

The proof does not run the runner's pod (the chart is installed with no replicas), so the
NetworkPolicy, the mounts of the Secrets and the in-cluster service path are rendered and linted but
not exercised.
