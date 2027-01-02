path "transit/keys/release-signing" {
  capabilities = ["read"]
}
path "transit/sign/release-signing" {
  capabilities = ["update"]
}
path "transit/sign/release-signing/*" {
  capabilities = ["update"]
}
