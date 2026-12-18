# Applied by the OpenBao owner; isolated token values and orphan cleanup only.
path "transit/keys/ztd-m3-zone-b-store" {
  capabilities = ["read"]
}
path "transit/sign/ztd-m3-zone-b-store" {
  capabilities = ["update"]
}
path "secret/data/ztd/m3/zone-b/upstream/*" {
  capabilities = ["create", "read"]
}
path "secret/metadata/ztd/m3/zone-b/upstream/*" {
  capabilities = ["read", "list", "delete"]
}
