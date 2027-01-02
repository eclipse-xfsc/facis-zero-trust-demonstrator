# The seed-credential Job on zone A (deployment/helm/seed-credential): reads and signs with the
# demonstrator issuer's key, which it may not create or change. The policy of the Kubernetes auth role
# ztd-seed-credential (openbaoKubernetesAuth in deployment/helm/ztd/zones/zone-a.yaml, the text that is
# applied).
path "transit/keys/demonstrator-issuer" {
  capabilities = ["read"]
}
path "transit/sign/demonstrator-issuer" {
  capabilities = ["update"]
}
