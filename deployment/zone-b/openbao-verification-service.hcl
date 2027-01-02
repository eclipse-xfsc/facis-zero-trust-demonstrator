# The verification service's role on zone B (deployment/helm/verification-service): Kubernetes auth,
# role ztd-verification-service, bound to the ServiceAccount verification-service of ztd-mgmt only,
# audience openbao, ttl 1 h. Reads and signs with its outcome key, which the zone's OpenBao
# administrator creates (the role may not). No KV.
path "transit/keys/verification-service-outcome" {
  capabilities = ["read"]
}
path "transit/sign/verification-service-outcome" {
  capabilities = ["update"]
}
