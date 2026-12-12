# The verification service's token policy (deployment/helm/verification-service): its own outcome-signing
# transit key, created at first start when missing, then read and signed with. No KV. The scenario-hook
# proof on kind issues it as a periodic orphan token (no default policy) in Secret
# verification-service-openbao. Zone A's verifier has no token: it logs in with the role
# ztd-verification-service of the zone file's openbaoKubernetesAuth, which reads and signs only.
path "transit/keys/verification-service-outcome" {
  capabilities = ["read", "update"]  # transit creates a key on update; there is no create operation
}
path "transit/sign/verification-service-outcome" {
  capabilities = ["update"]
}
