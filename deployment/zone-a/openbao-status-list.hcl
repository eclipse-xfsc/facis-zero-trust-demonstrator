# The status-list service on zone A (deployment/helm/status-list): the demonstrator issuer's transit key,
# created by the init Job when missing, then read and signed with; each list's state in KV v2 at
# status-list/<name>, written create-only by the init Job and check-and-set by the server.
# Applied by the OpenBao owner with a periodic orphan token (no default policy) in Secret status-list-openbao.
path "transit/keys/demonstrator-issuer" {
  capabilities = ["read", "update"]  # transit creates a key on update; there is no create operation
}
path "transit/sign/demonstrator-issuer" {
  capabilities = ["update"]
}
path "secret/data/status-list/*" {
  capabilities = ["create", "read", "update"]
}
