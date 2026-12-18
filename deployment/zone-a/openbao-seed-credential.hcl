# The seed-credential Job on zone A (deployment/helm/seed-credential): reads and signs with the
# demonstrator issuer's key, which the status list created first; it may not create or change it.
# Applied by the OpenBao owner with a periodic orphan token (no default policy) in Secret seed-credential-openbao.
path "transit/keys/demonstrator-issuer" {
  capabilities = ["read"]
}
path "transit/sign/demonstrator-issuer" {
  capabilities = ["update"]
}
