# The OCM wallet lane's values for zone B

The two releases of the wallet lane on zone B, in the management plane (`ztd-mgmt`), with the
edge in its own namespace (`ztd-wallet`): what [OCM wallet, installing on a zone](../../../../../docs/ocm-wallet.md#installing-on-a-zone)
asks for, stated for this zone.

| File | Release | Chart |
|---|---|---|
| `ocm-backbone.yaml` | `ocm-backbone` | `deployment/helm/ocm-backbone` |
| `ocm-wallet.yaml` | `ocm-wallet` | `deployment/helm/ocm-wallet` |

From the repository's root, every command naming the zone's context:

```bash
CTX=zerotrust-b; V=deployment/helm/values/ocm-wallet/zone-b
# 1. The backbone.
helm --kube-context "$CTX" -n ztd-mgmt upgrade --install ocm-backbone deployment/helm/ocm-backbone \
  -f $V/ocm-backbone.yaml --wait --wait-for-jobs --timeout 10m
# 2. The wallet's OpenBao token: the recovery of docs/secrets.md (service tokens), once. Needed
#    before step 4 only; the Service-first step needs neither it nor the certificate.
# 3. The edge's namespace and its Service, alone.
kubectl --context "$CTX" create namespace ztd-wallet        # no plane label, no injection label
helm --kube-context "$CTX" -n ztd-mgmt upgrade --install ocm-wallet deployment/helm/ocm-wallet \
  -f $V/ocm-wallet.yaml --set edge.serviceOnly=true --wait --timeout 5m
#    The command returning does not mean the address exists: read it, and again until it is there.
kubectl --context "$CTX" -n ztd-wallet get service ocm-wallet-edge \
  -o jsonpath='{.status.loadBalancer.ingress[0].ip}'
#    The zone owner: the DNS record of tenant.host to that address, then the certificate Secret.
# 4. The wallet.
kubectl --context "$CTX" -n ztd-mgmt get secret ztd-openbao-ocm-wallet \
  -o jsonpath='{.data.policy-sha256}' | base64 -d           # bf838cdcd64e280b, as zone-b.yaml's entry renders
helm --kube-context "$CTX" -n ztd-mgmt upgrade --install ocm-wallet deployment/helm/ocm-wallet \
  -f $V/ocm-wallet.yaml --wait --wait-for-jobs --timeout 10m
```

From step 3 on the release lays a default deny over every pod of `ztd-wallet` and opens the edge's
TLS port only: a certificate challenge over HTTP, or a pod of another purpose started there, gets
no traffic. The certificate comes from a DNS challenge or from outside the cluster.

The zone's public-route check (`scripts/verify-connector-routing`, `declared/zone-b.txt`) lists the
edge: it fails for that entry until step 4 has published the documents.

## Retrying and backing out

Each step is retried with its own command. A step that failed and is to be undone:

```bash
# Step 1. The claim only for a full back-out: deleting it empties the store.
helm --kube-context "$CTX" -n ztd-mgmt uninstall ocm-backbone --wait --timeout 5m
kubectl --context "$CTX" -n ztd-mgmt delete job ocm-cassandra-keyspace --ignore-not-found
kubectl --context "$CTX" -n ztd-mgmt delete persistentvolumeclaim data-ocm-cassandra-0
# Step 3. This releases the edge's address.
helm --kube-context "$CTX" -n ztd-mgmt uninstall ocm-wallet --wait
kubectl --context "$CTX" delete namespace ztd-wallet        # only while nothing of the zone owner's is in it
# Step 4, keeping the Service and its address, which the DNS record names: back to the revision of
# step 3, never an uninstall (it would free the address), and not `edge.serviceOnly` again (the
# chart refuses it on an installed wallet).
helm --kube-context "$CTX" -n ztd-mgmt history ocm-wallet
helm --kube-context "$CTX" -n ztd-mgmt rollback ocm-wallet <the revision of step 3> --wait --timeout 5m
kubectl --context "$CTX" -n ztd-mgmt delete job ocm-wallet-key ocm-wallet-publisher --ignore-not-found
```

The rollback of step 4 is not proven on kind. An uninstall of the wallet leaves its two hook Jobs,
the namespace `ztd-wallet` with the certificate Secret, the Secret `ztd-openbao-ocm-wallet`, the
engines and the key in OpenBao and the wallet's tables in Cassandra; it deletes the published
documents, which a reinstall publishes again, and the Service.

## What must exist before, and who creates it

| Object | Where | Who |
|---|---|---|
| Secret `ztd-openbao-ocm-wallet` (keys `openbao-token`, `policy-sha256`) | `ztd-mgmt` | the recovery of [Secrets, service tokens](../../../../../docs/secrets.md#service-tokens), run once on this zone, whose store was bootstrapped before the wallet's entry |
| Namespace `ztd-wallet`, without a label | cluster | by hand, before the Service-first step; the chart does not create it |
| Secret `ocm-wallet-edge-tls` (`kubernetes.io/tls`), a public certificate for `wallet.zone-b.trust.facis.cloud` | `ztd-wallet` | the zone's owner, once the DNS record points at the edge's Service; also its renewal |

## What differs from the kind proofs

- The certificate is a public one, and the name resolves in public DNS: the proofs stand in for both
  with a test CA and a rewrite. `retrieval.trustedCAConfigMap` is therefore empty here.
- The edge's Service is of type LoadBalancer, with the provider's address.
- The API server's port behind the `kubernetes` Service is 443.
- The wallet's token comes from the recovery, not from the bootstrap of a new store.
- `networkPolicy.issuerEgress` is empty: the retrieval service has no way out of the zone, to an
  issuer or to the wallet's own public name. The proofs give it one inside the cluster. It gets a
  value here when an issuer exists.
