# verify-gateway-resumption

The check that the zone entry (`deployment/helm/connector-gateway`, ingress) resumes no TLS session, so
each connection makes the full handshake, and where the entry requires a client certificate (the allow
list on) it is checked again on each one (Envoy advisory
GHSA-cgpp-6xcr-2533: a resumed session skips the client-certificate checks of the handshake it replaces,
so it can outlive a change to them). The chart sets `disable_stateless_session_resumption` and
`disable_stateful_session_resumption` on the entry's `DownstreamTlsContext`, in every mode, with or
without the TRAIN allow list ([README of the chart](../../deployment/helm/connector-gateway/README.md),
"Ingress").

```bash
scripts/verify-gateway-resumption/kind.sh                       # every check must pass
scripts/verify-gateway-resumption/kind.sh --allow-resumption    # no-ticket and second-full must fail, both entries
scripts/verify-gateway-resumption/kind.sh --envoy-image docker.io/envoyproxy/envoy:vX.Y.Z@sha256:...
```

It creates one kind cluster (`ztd-resumption`, the pinned node image) and a throwaway registry on the
kind network, and removes both on exit (`KEEP=1` keeps them). A cluster or a container that already
has one of those names stops the run before it creates anything, and is left as it is. The images: the gateway's Envoy
(`ENVOY_IMAGE` of `scripts/tools/pins.env`, or `--envoy-image`), pulled by the node by digest; the
connector (`admit-peers`) built from the working tree; a client of the pinned test base with OpenSSL. A
throwaway CA issues the entry's server certificate and a client certificate.

Two entries are rendered by the chart with `ci/values.yaml` and a variant, each in a namespace of its
own: `allowlist` (`ci/allowlist-values.yaml`: the allow list on, so the entry demands a client
certificate of `clientCaCert`, here the run's CA) and `ingress` (`ci/ingress-values.yaml`: no client
certificate). Only their ConfigMap, Deployment, Service and ServiceAccount are applied: the network and
mesh policies are not, since this check is about the listener's TLS. The allow list itself has no TSPA
to read here, so it refuses every request; the TLS handshake, which comes before it, is what is checked.

From the client pod, to each entry's one pod by its address, a first connection saves its session when
the entry sends a ticket (`openssl s_client -tls1_3 -sess_out`), and a second offers that session for
resumption (`-sess_in`) when one was saved: the client resumes whenever the entry lets it. The entry
speaks only TLS 1.3, where a session resumes only from a ticket the server sent (RFC 8446, section 2.2),
so `no-ticket` is the check that shows the entry resumes nothing: with the two settings in place the
second connection has no session to offer, and it offers one only under `--allow-resumption`. A TLS 1.2
connection checks that no older version, with its session-id resumption, is accepted.

| Check | Passes when |
|---|---|
| `<entry> first-full` | the first connection prints `New, TLSv1.3`, verifies the entry's certificate (`Verify return code: 0 (ok)`) and gets an HTTP status line |
| `<entry> no-ticket` | the entry sends no session ticket on it (no `Post-Handshake New Session Ticket arrived`) and the client saves no session |
| `<entry> second-full` | the second connection does not print `Reused, TLSv1.3`, and makes the full handshake as the first did; its PASS line says whether it offered a session (only when the first one saved one) |
| `<entry> same-pod` | the entry's pod (its UID and address) and the restart count of its Envoy are the same before the first connection and after the second |
| `allowlist no-certificate-refused` | a third connection, without a client certificate, gets no HTTP status line, and the client reports the entry's `alert certificate required` (a failure on the client's side shows no such alert) |
| `<entry> tls12-refused` | a TLS 1.2 connection (`-tls1_2`) prints no `New, TLSv1.x` or `Reused, TLSv1.x` line and no HTTP status line, and the client reports the entry's `alert protocol version` |

`--allow-resumption` removes the two settings from the rendered listeners before they are applied (the
chart as it was before them): `no-ticket` and `second-full` of each entry must then fail, and nothing else.
That shows the check sees a resumption when there is one: the same client, offering the saved session,
then resumes it. `run.txt` then carries `CONTROL: as expected`, or `CONTROL: NOT as expected` and the
checks that failed, just before its `VERDICT` line. An expected control ends with
`VERDICT: FAIL (4 check(s) failed, with --allow-resumption)`, and its exit status is 4.

It writes, into `--out DIR` (default `.dev/gateway-resumption`, git-ignored; a relative `DIR` is taken
from where the script is run, and only the files named here are replaced in it), `run.txt` (the commit,
PASS/FAIL lines and the verdict), the client's output of each connection (`<entry>-<n>.txt`), the TLS settings of each
rendered listener (`listener-<entry>.txt`) and the Envoy version the pods ran (`envoy-version.txt`). The
client's output carries the pods' cluster addresses, and under `--allow-resumption` the throwaway
sessions' `Resumption PSK` lines: mask the addresses and leave those lines out before a record is
committed. Exit status: the number of failed checks, or 125 when the set-up fails or any command fails
outside a check. It needs `docker`, `kind`, `kubectl`, `helm`, `openssl`, `git` and `python3` with
PyYAML.
