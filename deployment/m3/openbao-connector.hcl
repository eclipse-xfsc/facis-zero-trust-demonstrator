# Applied by the OpenBao owner. No key creation, rotation, export, or global access.
path "transit/keys/ztd-m3-zone-b-connector" {
  capabilities = ["read"]
}
path "transit/sign/ztd-m3-zone-b-connector" {
  capabilities = ["update"]
}
