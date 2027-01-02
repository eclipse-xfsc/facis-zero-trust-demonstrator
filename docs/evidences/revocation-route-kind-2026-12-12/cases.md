== 1 zone
PASS  1 the zone is laid out by scripts/verify-token-path-zone/verify.sh (TOKEN_PATH_STOP_AFTER_ZONE, this directory's zone-extra.yaml)
== 2 slice
PASS  2a install-token-path install exits 0 on the kind values
PASS  2b prove before the switch: token path on kind-ztd-revocation-route (4bc55e98-f3bc-4375-a507-6d1f7d31065f): PASS (14 case(s) passed, 0 failed) at 2026-12-13T00:01:41Z
== 3 provision (provision-revocation.sh, the four releases between its phases)
PASS  3a the provisioning's three OpenBao tokens, logged in with the kind-only roles of zone-extra.yaml (the policies of deployment/zone-a/openbao-status-list.hcl and openbao-seed-credential.hcl, and a public-key reader)
PASS  3b install-zone render wrote the four releases' values from the kind copy of zone A's file
PASS  3c provision-revocation.sh --apply databases
PASS  3c provision-revocation.sh --apply secrets
PASS  3d ztd-status-list installed (its init Job: the issuer key and the list)
PASS  3e provision-revocation.sh --apply trust-issuer
PASS  3f ztd-verification-service installed (Kubernetes auth, FIXTURE trust)
PASS  3g provision-revocation.sh --apply trust-outcome
PASS  3h ztd-seed-credential installed: the Job wrote ztd-data/seeded-credential
PASS  3i ztd-scenario-hooks installed and rolled out
== 4 switch (install.sh revocation-route)
PASS  4a revocation-route --dry-run: its preflight ready, the plan printed, nothing written (the store's acquisition unchanged)
PASS  4b revocation-route: switched: route participant-reader presents through http://verification-service.ztd-mgmt.svc.cluster.local:8080; next: prove (the fixture routes), then the runner's revoke and reset
PASS  4c the store's acquisition has the route participant-reader (verification_outcomes, holder kind file), its pod mounts Secret seeded-credential and runs sha256:eee47c784bbb (the rc.5 store: sha256:eee47c784bbb)
PASS  4d run again: the client is kept (not registered twice) and the switch rewritten from the pre-switch copies
== 5 revoke
PASS  5- acquire-route activated before the revoke: the route has a live token to retire
PASS  5a read-status before the revoke: 200 0
PASS  5b publish-status 1: 200 1
PASS  5c read-status after the revoke: 200 1
PASS  5d cache-expiry: 200 true
PASS  5e the wait was real: 60s
PASS  5f retire-fixture-token: 200 true
PASS  5g verify-revocation: 200 "revoked"
PASS  5h acquire-route refused: 200 {"cause":"CRED-REVOKED","code":"CRED-OUTCOME-NOT-VERIFIED","outcome":"refused"}
PASS  5i no request reached the protected resource during the revoke (0c9bde76-9c25-4b91-a2b9-31e40c354fbc/0:1 records before and after)
== 6 reset
PASS  6a publish-status 0: 200 0
PASS  6b read-status 0: 200 0
PASS  6c cache-expiry: 200 true
PASS  6d reset-resource: 200 {"seedVersion":"v1","status":"reset"}
PASS  6e reset-participant: idle with one reset entry
PASS  6f observe-bootstrap: 200 "ready"
PASS  6g acquire-route activated after the reset
== 7 prove on the switched slice
PASS  7 prove on the switched slice: token path on kind-ztd-revocation-route (4bc55e98-f3bc-4375-a507-6d1f7d31065f): PASS (14 case(s) passed, 0 failed) at 2026-12-13T00:08:33Z
== 8 rollback (install.sh revocation-route --rollback)
PASS  8a revocation-route --rollback exits 0
PASS  8b the store's acquisition and the connector's ConfigMap are byte for byte their pre-switch data
PASS  8c the store runs its base image again without the holder mount, and the pre-switch copies are removed
PASS  8e the runner's grants are gone: no reset AuthorizationPolicy on the Participant or the resource (read: NotFound), no retire or acquire callers on the store
PASS  8d prove after the rollback: token path on kind-ztd-revocation-route (4bc55e98-f3bc-4375-a507-6d1f7d31065f): PASS (14 case(s) passed, 0 failed) at 2026-12-13T00:10:41Z
PASS  9 no record under --out holds a value of the run's private directory (tokens, bearer, keys), a private key or an OpenBao token
