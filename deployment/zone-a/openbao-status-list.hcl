# The status-list service on zone A (deployment/helm/status-list): reads and signs with the demonstrator
# issuer's transit key, which it may not create or change (signingKeys creates it); each list's state in KV v2 at
# status-list/<name>, written create-only by the init Job and check-and-set by the server.
# The policy of the Kubernetes auth role ztd-status-list, which admits the server's account and the init
# Job's (openbaoKubernetesAuth in deployment/helm/ztd/zones/zone-a.yaml, the text that is applied).
path "transit/keys/demonstrator-issuer" {
  capabilities = ["read"]
}
path "transit/sign/demonstrator-issuer" {
  capabilities = ["update"]
}
path "secret/data/status-list/participant" {
  capabilities = ["create", "read", "update"]
}
