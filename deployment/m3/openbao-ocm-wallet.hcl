# Applied by the OpenBao owner. The text below, without these comment lines, is what the ztd-openbao
# chart renders for a service token of the engine ocm/zone-b (its helper ztd-openbao.servicePolicy);
# the first 16 hex digits of its SHA-256 are what the chart's bootstrap compares.
path "sys/mounts" { capabilities = ["read"] }
path "sys/mounts/ocm/zone-b/tune" { capabilities = ["read"] }
path "ocm/zone-b/keys" { capabilities = ["list"] }
path "ocm/zone-b/keys/*" { capabilities = ["create", "read", "update", "list"] }
path "ocm/zone-b/keys/+/config" { capabilities = ["deny"] }
path "ocm/zone-b/keys/+/rotate" { capabilities = ["deny"] }
path "ocm/zone-b/keys/+/trim" { capabilities = ["deny"] }
path "ocm/zone-b/keys/+/import" { capabilities = ["deny"] }
path "ocm/zone-b/keys/+/import_version" { capabilities = ["deny"] }
path "ocm/zone-b/export/*" { capabilities = ["deny"] }
path "ocm/zone-b/sign/*" { capabilities = ["update"] }
path "ocm/zone-b/verify/*" { capabilities = ["update"] }
path "sys/mounts/ocm/zone-b-storage/tune" { capabilities = ["read"] }
path "ocm/zone-b-storage/keys" { capabilities = ["list"] }
path "ocm/zone-b-storage/keys/*" { capabilities = ["create", "read", "update", "list"] }
path "ocm/zone-b-storage/keys/+/config" { capabilities = ["update"] }
path "ocm/zone-b-storage/export/*" { capabilities = ["deny"] }
path "ocm/zone-b-storage/sign/*" { capabilities = ["update"] }
path "ocm/zone-b-storage/verify/*" { capabilities = ["update"] }
path "ocm/zone-b-storage/encrypt/*" { capabilities = ["update"] }
path "ocm/zone-b-storage/decrypt/*" { capabilities = ["update"] }
path "auth/token/renew-self" { capabilities = ["update"] }
path "auth/token/lookup-self" { capabilities = ["read"] }
path "auth/token/revoke-self" { capabilities = ["update"] }
path "sys/capabilities-self" { capabilities = ["update"] }
