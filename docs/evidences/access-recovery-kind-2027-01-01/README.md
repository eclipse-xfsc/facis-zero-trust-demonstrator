# Break-glass and Keycloak recovery after the bootstrap is closed

| | |
|---|---|
| Tested SHA | `7f22c82ad85afefe291c2842ca5973b50b11a525`, clean tree |
| Run | 1 January 2027, 18:03 to 18:12 UTC, exit 0 |
| Command | `scripts/verify-access-runner/verify.sh` |
| Environment | macOS arm64 workstation, one throwaway kind cluster, Keycloak and PostgreSQL containers |

This run completes the [17 December evidence](../zt-48-2026-12-17/README.md), which documented both
recoveries without exercising them. It repeats that proof and then recovers and closes again.

| Step | Observed |
|---|---|
| The bootstrap is closed | the import, the bootstrap administrator and the administrator kubeconfig are refused ([after-close.txt](after-close.txt)) |
| Kubernetes break-glass | with the node's own credential the binding is recreated, and the administrator kubeconfig works again |
| Keycloak recovery | with Keycloak stopped, `kc.sh bootstrap-admin user` creates a recovery administrator; it gets a token and the realm import succeeds |
| Closed again | the recovery and bootstrap administrators get `invalid_grant`, and the administrator kubeconfig gets `Forbidden` ([recovery.txt](recovery.txt)) |

Limits: one local cluster. Nothing ran on a zone. A managed cluster's provider keeps its own
administrator kubeconfig, which this closing does not cover.
