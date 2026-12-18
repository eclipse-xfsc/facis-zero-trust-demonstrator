# The W-Stack check on zone B: values and install plan

What zone B needs so that a presented credential is verified by the verification service and by the
W-Stack (docs/verification-service.md, "W-Stack second check"): the token circuit (the seeded
credential, the token store, the verification service) next to the wallet the zone already runs
(release `ocm-wallet` in `ztd-mgmt`, [`../../ocm-wallet/zone-b`](../../ocm-wallet/zone-b/README.md)).
It is the change the kind proof makes
([`scripts/verify-wallet-presentation`](../../../../../scripts/verify-wallet-presentation/README.md),
W-Stack mode), on the zone's own slice.

Zone B's token circuit is the M3 slice in `ztd-m3-b` (connector, guard, token store, Participant,
resource); `ztd-data` holds no workload. The check reuses that slice: only the store's route
`report-summary` presents the credential. The route `report-read`, the Participant's path and the
fixture verifier the Participant uses stay as they are.

| File | Release | Chart | Namespace |
|---|---|---|---|
| `verification-postgres.yaml` | `verification-postgres` | `deployment/helm/ztd-postgres` | `ztd-mgmt` |
| zone file blocks `statusList`, `verificationService`, `seedCredential` ([`zones/zone-b.yaml`](../../../ztd/zones/zone-b.yaml)) | `ztd-status-list`, `ztd-verification-service`, `ztd-seed-credential` | `status-list`, `verification-service`, `seed-credential` | `ztd-mgmt` |
| [`../../ocm-wallet/zone-b/ocm-wallet-presentation.yaml`](../../ocm-wallet/zone-b/ocm-wallet-presentation.yaml), over `ocm-wallet.yaml` | `ocm-wallet` (upgrade) | `deployment/helm/ocm-wallet` | `ztd-mgmt` |
| `ztd-token-store-presentation.yaml`, over the release's values | `ztd-token-store` (upgrade) | `deployment/helm/token-store` | `ztd-m3-b` |
| [`deployment/zone-b/openbao-*.hcl`](../../../../zone-b) | none: OpenBao policies | | |

The image digests in the zone file's three blocks, in `ocm-wallet-presentation.yaml` (the log
redactor) and in `ztd-token-store-presentation.yaml` are placeholders (all zeros): they are the Release
build of the candidate that carries the W-Stack check, set when it exists. The token store moves from
v0.1.0-rc.2, which has no transit holder, to that build; it adds the migration
`0006_route_generation`, and an older build runs on the newer schema (migrations only add), so a
rollback of the release needs no schema step. The connector keeps its image: no change to its
outcome check since v0.1.0-rc.2.

## What each piece is allowed in OpenBao

Zone B holds no root token: nothing here is written by the OpenBao bootstrap. The recovery tool
(`scripts/m3-closeout/openbao_recover.py`, [`docs/secrets.md`](../../../../../docs/secrets.md))
creates these objects in the window, before the first install, with a temporary administrator:
`run --wstack-presentation`, and takes them away with `run --wstack-back-out --install-state
<that run's residual-state file>`.

| Object | Policy file | For |
|---|---|---|
| transit keys `demonstrator-issuer` and `verification-service-outcome`: `ecdsa-p256`, not exportable, no plaintext backup (the services only read a key that exists: they create it only when it is missing, which these policies do not allow) | | |
| orphan token, no default policy, not renewable, 768 h, in Secret `ztd-mgmt/status-list-openbao` (key `openbao-token`) | `openbao-status-list.hcl` (policy `ztd-status-list`) | `ztd-status-list` |
| orphan token, no default policy, not renewable, 768 h, in Secret `ztd-mgmt/seed-credential-openbao` | `openbao-seed-credential.hcl` (policy `ztd-seed-credential`) | `ztd-seed-credential`: signs with the issuer key, reads the wallet key's public half |
| Kubernetes auth role `ztd-verification-service`: ServiceAccount `verification-service` of `ztd-mgmt`, audience `openbao`, ttl 1 h | `openbao-verification-service.hcl` | `ztd-verification-service` |
| the policy `ztd-m3-token-store` of the store's role `ztd-m3-token-store`, replaced | `openbao-token-store.hcl` | the store: reads and signs with `ocm/zone-b/keys/wallet-zone-b` |

Nothing renews the two tokens: they lapse 768 h after the install, which outlasts the demonstrator's
run; a back-out and a new install issue new ones. Each OpenBao restart is agreed in advance: the zone's TRAIN
writer logs in to this OpenBao, and it is confirmed to complete a cycle afterwards. While the store's
new policy is applied, the recovery tool's `--tokens-only` and `--configure-kubernetes-auth` modes
refuse to run on this zone (they compare the live policy with `deployment/m3/openbao-token-store.hcl`).

## Install, in the window

Not before S6 of the zone window ([`docs/environments/zone-window.md`](../../../../../docs/environments/zone-window.md)), and in a window of its own. Each step reads back what it
changed before the next. Every command runs against zone B's context:

```bash
CTX=<zone B's context>
export KUBE_CONTEXT=$CTX ZONE_VALUES=deployment/helm/ztd/zones/zone-b.yaml \
  PROVISION_ZONE_FILE=deployment/helm/ztd/zones/zone-b.yaml PROVISION_VALUES_DIR=deployment/helm/values/token-path/zone-b
```

1. Record what the steps change, kept outside the repository: `helm --kube-context "$CTX" history`
   of `ocm-wallet` (`-n ztd-mgmt`), `ztd-token-store` and `ztd-connector` (`-n ztd-m3-b`);
   `helm --kube-context "$CTX" -n ztd-m3-b get values ztd-token-store -o yaml`;
   `kubectl --context "$CTX" -n ztd-m3-b get configmap ztd-token-store-acquisition ztd-connector-verification -o yaml`.
   What steps 3 to 7 create may already be there: `helm --kube-context "$CTX" -n ztd-mgmt history` of
   `verification-postgres`, `ztd-status-list`, `ztd-verification-service` and `ztd-seed-credential`
   (a release not found is recorded as absent);
   `kubectl --context "$CTX" -n ztd-mgmt get pvc/ztd-postgres secret/verification-postgres-init secret/verification-service-database --ignore-not-found -o name`,
   for `ztd-m3-b/seeded-credential`, two records: whether it exists, by its UID,
   `kubectl --context "$CTX" -n ztd-m3-b get secret seeded-credential --ignore-not-found -o jsonpath='{.metadata.uid}'`
   (nothing printed: absent; a Secret with no keys, as the chart creates it before its Job runs, is
   present), and apart from that the names of its keys, never their values,
   `kubectl --context "$CTX" -n ztd-m3-b get secret seeded-credential --ignore-not-found -o go-template='{{range $k, $v := .data}}{{$k}}{{"\n"}}{{end}}'`; and
   `kubectl --context "$CTX" -n ztd-mgmt get configmap verification-service-trust --ignore-not-found -o yaml`
   (step 4 replaces it);
   in the zone file, the values of `statusList.install`, `verificationService.install` and
   `seedCredential.install`.
   The store's OpenBao policy is recorded by the recovery tool in step 2 (no token on the zone may
   read it otherwise).
2. The OpenBao objects above: the recovery tool's `plan`, reviewed, then
   `run --approved-zone-b-recovery --wstack-presentation` with that plan. It refuses while a file
   token of the store's policy from its other modes is live (revoke it with `revoke-self` or let it
   lapse). Keep its residual-state file (`revocation.json` of its `--private-dir`, outside the
   repository): the back-out needs it.
3. The verifier's database: `scripts/install-zone/provision-revocation.sh [--apply] databases`, then
   `secrets`, which keeps the two token Secrets of step 2 and asks for no token file. Zone B declares
   no scenario-hook runner: the runner's objects and `ztd-data` are left alone. Without `--apply` each
   phase prints its plan. Every phase stops, before it writes, while `ztd-m3-b/seeded-credential`
   holds `holder-key.pem`: a credential bound to a generated holder key, which step 7 would replace
   with one bound to the wallet's key, removing that key, and which the back-out, keeping the Secret,
   would not bring back. That credential's use is settled before the window goes on (a copy of both
   keys kept, or the seed written into another Secret). Step 7's Job checks it again when it writes:
   bound to the wallet, it refuses a Secret that holds a holder key (even beside a credential it would
   keep), and its write is conditional on
   the Secret's `resourceVersion` as it read it ([seed-credential](../../../../../docs/seed-credential.md#where-it-goes)).
   A password of the verifier's database lost with its Secret while the claim `ztd-postgres` holds the
   database also stops `databases`: restore the Secret from a backup, or rerun with
   `PROVISION_ROTATE_VERIFIER_DATABASE=yes`, which, holding the lock ConfigMap
   `ztd-mgmt/verifier-database-rotation` (one rotation at a time; a lock left by a run that died is
   deleted by hand), sets new passwords in the running database, checks each by a login and a wrong one
   refused, and only then writes the Secrets (a kept URL Secret must be unchanged since it was read); a running `verification-service` is then restarted, as its pods hold the old URL.
4. In the zone file, `statusList.install: true` with the digest;
   `scripts/install-zone/install.sh install ztd-status-list`. Then the phase `trust-issuer`, which
   writes `verification-service-trust`, with `BAO_TOKEN_FILE` a private file (mode 0600, outside the
   repository) holding the status list's token, read from the Secret `ztd-mgmt/status-list-openbao`
   (key `openbao-token`; it may read `transit/keys/demonstrator-issuer`), and deleted after the phase.
5. The wallet:
   `helm --kube-context "$CTX" -n ztd-mgmt upgrade ocm-wallet deployment/helm/ocm-wallet -f deployment/helm/values/ocm-wallet/zone-b/ocm-wallet.yaml -f deployment/helm/values/ocm-wallet/zone-b/ocm-wallet-presentation.yaml --wait --wait-for-jobs --timeout 10m`.
   Read back: the `sdjwt` pod ready, the signer's log carrying no JWS.
6. `verificationService.install: true` with the digest; `install.sh install ztd-verification-service`.
   Its outcome key:
   `kubectl --context "$CTX" -n ztd-mgmt exec deploy/verification-service -c server -- /verification-service trust-set`.
   Then a wrong password is refused on the verifier's own path (step 3 checked the pod's address only,
   and the database trusts its loopback, which a sidecar in its pod shares): a pod with the verifier's
   ServiceAccount and name label, which the database's NetworkPolicy and mesh policy admit (without the
   `instance` label no Service or policy of the verifier selects it), the SPIRE identity label (without
   it the pod gets no workload certificate and its proxy cannot reach the database under STRICT), and
   the database image
   (`repository@digest` of `verification-postgres.yaml`):

   ```sh
   IMAGE=<repository>@<digest>   # of verification-postgres.yaml
   kubectl --context "$CTX" -n ztd-mgmt run vs-wrong-password --rm -i --restart=Never \
     --image="$IMAGE" --labels=app.kubernetes.io/name=verification-service,spiffe.io/spire-managed-identity=true \
     --annotations=sidecar.istio.io/nativeSidecar=true \
     --overrides='{"spec":{"serviceAccountName":"verification-service"}}' \
     -- psql -w "postgres://verification:not-the-password@ztd-postgres.ztd-mgmt.svc:5432/verification?sslmode=disable" -c 'SELECT 1'
   ```

   Only `password authentication failed for user "verification"` counts; a timeout or a connection
   error is no refusal: stop and find why before step 7.
7. `seedCredential.install: true` with the digest; `install.sh install ztd-seed-credential`: the
   Secret `ztd-m3-b/seeded-credential`, key `credential.sdjwt`, bound to `wallet-zone-b`.
8. The connector, in `ztd-connector-verification`: `trusted-issuers.json` gains the verifier's issuer
   and key (the output of step 6), beside the fixture verifier; `scope-map.json` gains
   `{"role": "participant", "entitlement": "read", "scopes": ["report:summary"]}`, the seeded
   credential's claims (cmd/seed-credential). Read the file first: the connector refuses to start on
   a role and entitlement pair listed twice. Then a restart of `deploy/ztd-connector`.
9. The store, in two moves, so that no pod of the old build ever reads the new configuration (it
   refuses fields it does not know, and `report-read` and the Participant's path would go down with
   it):
   - first, the release's `networkPolicy.egress` as recorded in step 1 must be the list in
     `ztd-token-store-presentation.yaml` without its last rule (a list in a values file replaces the
     release's: a rule the file lacks would be dropped); if it differs, stop and amend the file;
   - the build and the holder's mount, with the configuration unchanged:
     `helm --kube-context "$CTX" -n ztd-m3-b upgrade ztd-token-store deployment/helm/token-store --reset-then-reuse-values -f deployment/helm/values/token-path/zone-b/ztd-token-store-presentation.yaml --wait`;
   - then `ztd-token-store-acquisition`: the key `verifier.pem` (the verifier's outcome key as PEM); in
     `acquisition.json`, `trusted_issuers` gains
     `{"issuer": "https://verification.zone-b.trust.facis.cloud", "kid": "<kid of step 6>", "public_key_file": "/etc/token-store/verifier.pem"}`,
     and the route `report-summary` loses `fixture_outcomes` and takes
     `"verification_outcomes": {"url": "http://verification-service.ztd-mgmt.svc.cluster.local:8080", "timeout_seconds": 5, "holder": {"kind": "transit", "credential_file": "/var/run/token-store/holder/credential.sdjwt", "transit_mount": "ocm/zone-b", "transit_key": "wallet-zone-b"}}`;
     then a restart of the store.
10. The checks: an acquisition on `report-summary` gives a token whose outcome the verifier signed,
    with the W-Stack's answer in its record; `report-read` and the Participant's call still answer as
    before; the signer's log carries no presentation.

## Back-out

In the reverse order, each to its recorded state, never by uninstalling the wallet (its edge's
address is the one the DNS record names):

1. The store, configuration first: `ztd-token-store-acquisition` restored from step 1 (the recorded
   YAML without its `resourceVersion`, `uid` and `creationTimestamp`, with `kubectl replace`) and a restart
   (the new build reads the old configuration), then
   `helm --kube-context "$CTX" -n ztd-m3-b rollback ztd-token-store <revision of step 1> --wait`. An
   older build runs on the schema the new one migrated (migrations only add).
2. The connector: `ztd-connector-verification` restored from step 1 in the same way, a restart.
3. The four releases of `ztd-mgmt` (`ztd-seed-credential`, `ztd-verification-service`,
   `ztd-status-list`, `verification-postgres`), each to its state in step 1: one that was there,
   `helm --kube-context "$CTX" -n ztd-mgmt rollback <release> <revision of step 1> --wait`; one that
   was absent, `helm uninstall`. Then the objects an uninstall leaves, deleted by hand only when step 1
   recorded them absent: the Secret `ztd-m3-b/seeded-credential` (kept by the chart; absent means step 1
   printed no UID, and a Secret with no keys is not absent); the database's
   claim `ztd-postgres` (kept by the chart) and the Secrets `verification-postgres-init` and
   `verification-service-database`; the hook objects of a release that was absent (the Job
   `ztd-seed-credential-seed`, the ServiceAccount `status-list-init` and the AuthorizationPolicy
   `allow-status-list-init-to-openbao`). What step 1 found is kept: the database's data and the
   passwords stay with the release they belong to. The ConfigMap `verification-service-trust`: deleted
   when step 1 recorded none, else restored from its recorded YAML as in step 1 of the back-out. In
   the zone file, the three install flags go back to their values of step 1. The Secrets
   `status-list-openbao` and `seed-credential-openbao`, which step 3 keeps, are step 2's: step 5 takes
   them away.
4. The wallet: `helm --kube-context "$CTX" -n ztd-mgmt rollback ocm-wallet <revision of step 1> --wait`.
5. OpenBao: the recovery tool's `run --approved-zone-b-recovery --wstack-back-out --install-state
   <the residual-state file of step 2>`, with a new reviewed plan. It closes the role
   `ztd-verification-service` and revokes the logins it let in, puts the policy
   `ztd-m3-token-store` back to the text it replaced, revokes the two tokens, deletes their Secrets
   and the three policies. The two transit keys and the list's state at
   `secret/data/status-list/participant` stay: nothing else signs with the keys, and a later install
   keeps a credential the list marked revoked revoked. It reads the store's policy back as the text
   it replaced, the reviewed M3 text (the install refuses any other).
