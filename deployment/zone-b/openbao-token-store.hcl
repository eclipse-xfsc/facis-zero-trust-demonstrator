# The M3 token store of ztd-m3-b on zone B, presenting the seeded credential with the wallet's key:
# the policy ztd-m3-token-store (its Kubernetes auth role of the same name), replaced by the zone's
# OpenBao administrator with this text: the reviewed M3 text (deployment/m3/openbao-token-store.hcl)
# plus read on the wallet's transit key and sign with it (the route's holder {kind: transit}),
# nothing else in that engine. The live text is recorded before and restored on back-out. While this
# text is applied, scripts/m3-closeout/openbao_recover.py refuses its tokens-only mode on this zone
# (it compares the live policy with the M3 file).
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
path "ocm/zone-b/keys/wallet-zone-b" {
  capabilities = ["read"]
}
path "ocm/zone-b/sign/wallet-zone-b" {
  capabilities = ["update"]
}
