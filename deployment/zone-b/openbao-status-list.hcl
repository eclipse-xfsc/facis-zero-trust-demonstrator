# The status-list service on zone B (deployment/helm/status-list): the demonstrator issuer's transit key,
# then read and signed with; the state of the zone's one list, participant, in KV v2 at
# status-list/participant, written create-only by the init Job and check-and-set by the server. Zone B
# holds no root token: the recovery tool's temporary administrator (scripts/m3-closeout/openbao_recover.py,
# run --wstack-presentation) creates the key and issues this policy as an orphan token (no default
# policy, not renewable) in Secret status-list-openbao. The service may not create or change the key:
# unlike zone A's policy, no update on the key. Another list needs its own path here.
path "transit/keys/demonstrator-issuer" {
  capabilities = ["read"]
}
path "transit/sign/demonstrator-issuer" {
  capabilities = ["update"]
}
path "secret/data/status-list/participant" {
  capabilities = ["create", "read", "update"]
}
