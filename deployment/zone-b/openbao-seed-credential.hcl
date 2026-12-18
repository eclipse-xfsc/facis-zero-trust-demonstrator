# The seed-credential Job on zone B (deployment/helm/seed-credential): reads and signs with the
# demonstrator issuer's key, and reads the public key of the wallet's transit key it binds the
# credential to (ocm-wallet's tenant: engine ocm/zone-b, key wallet-zone-b). It may not create or
# change either key, nor sign with the wallet's. Issued by the zone's OpenBao administrator as an
# orphan token (no default policy, not renewable) in Secret seed-credential-openbao.
path "transit/keys/demonstrator-issuer" {
  capabilities = ["read"]
}
path "transit/sign/demonstrator-issuer" {
  capabilities = ["update"]
}
path "ocm/zone-b/keys/wallet-zone-b" {
  capabilities = ["read"]
}
