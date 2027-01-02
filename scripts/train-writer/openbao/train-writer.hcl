# The train-writer's OpenBao policy (docs/train-trust-lists.md, D7): read the two secrets it needs,
# at their current version, and nothing else. No list, no metadata, no write: the key of the
# receipt App and the TSPA client are put and rotated by an administrator (role.sh, README).
path "secret/data/train/receipt-app" {
  capabilities = ["read"]
}

path "secret/data/train/tspa-client" {
  capabilities = ["read"]
}
