# API dock against the GitHub REST API, 3 December 2026

The protected resource's `cloud-api` adapter now docks the GitHub REST API (the open pull requests of
this project's public repository, read-only) in place of the IONOS Cloud API. IONOS cannot issue a
read-only token, so a live IONOS call would need an administrator credential for every FACIS cluster.
The interface and the journey are described in [API dock](../../api-dock.md).

| | |
|---|---|
| Source | branch `candidate/dec-integration`, commits `38d68585` and `a14a7e2e` |
| Services | local Docker PostgreSQL and OpenBao (dev server with transit), the real `connector` binary |
| Credential | a GitHub App installation token restricted to `metadata: read`, valid one hour, read from a file the test deleted afterwards; it appears in no log, body or record |
| Run | `apidock-20261203T105332Z` (BDD report `apidock-cluster-report.json`) and the live journey record `api-dock.txt` |

## Result

- `TestAPIDockLive` passed: the supplied Participant's journey and a replacement participant backend
  registered through DCR both read the live API through the unchanged Connector (32 open pull
  requests on the first page). The Connector's JWKS and the Resource's trust settings were the same
  before and after the dock.
- `TestAPIDockJourney` (local stand-in) passed, including the refusal at configuration time of an API
  that answers another interface.
- The API Dock row passed (3 steps). The Mock Replaceable row stays `@pending` and was not run: the
  live test replaces the resource side with a real API, while the row asks for each mock. Closing it
  needs the participant side replaced by a real-world integration too, or the scope agreed.

## Limits

The local runs above have no cluster, guard or mesh; the zone B run below has all three.

## On zone B

Release `ztd-resource` (namespace `ztd-m3-b`) now runs the `cloud-api` adapter on image
`protected-resource@sha256:b1f70eb8…` with egress to `api.github.com` only (`egressHttps`, DNS on the
CoreDNS pod port 8053). The token is a fine-grained personal access token with read-only access to
public repositories, in Secret `protected-resource-cloud-api`. The Resource started, so its
configuration-time interface check passed against the live API. The hosted Participant's
`POST /demo` (11:56 UTC) returned `200 RESOURCE_REPORT_RETURNED` with report `CLOUD-PULL-REQUESTS`
("33 open pull requests on the first page of at most 100"), and the Resource logged
`"adapter":"cloud-api"` for the request.
