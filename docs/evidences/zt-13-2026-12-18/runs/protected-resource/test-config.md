# protected-resource
- Role: zone A `ztd-resource` (deployment/helm/values/token-path/zone-a/ztd-resource.yaml): token mode on :8080 with the zone's issuer, JWKS URL, audience and public base URL.
- Test configuration: those values as they are, except PROTECTED_RESOURCE_ADAPTER_MODE=sample instead of cloud-api (the cloud adapter calls the docked cloud API with a credential at start; no credential and no egress here). The JWKS is fetched per request, so the server starts without the connector.
- Local docker (--network none): running, 0 restarts after 45 s, `"protected resource starting","address":":8080","mode":"token"`.
