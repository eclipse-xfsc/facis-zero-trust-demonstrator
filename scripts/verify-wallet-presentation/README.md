# A verified presentation behind the token path

`verify.sh` shows, on one throwaway meshed kind zone, that the token store obtains the upstream
token it substitutes from a verified presentation, and that the Participant's request through the
guard is then answered with the resource's data:

- the token store's route presents, through its presentation hook with the holder of kind
  `transit` ([docs/token-store.md](../../docs/token-store.md#presentation-hook)), an SD-JWT VC issued
  by the fixture issuer and bound to the OCM wallet's key; the key-binding JWT is signed by that key
  in OpenBao (`ocm/<tenant>/keys/wallet-<tenant>`, `ecdsa-p256`, not exportable), which never leaves it;
- the verification service ([docs/verification-service.md](../../docs/verification-service.md)) runs in
  the zone's management plane, logs in to OpenBao with Kubernetes auth and judges the presentation;
- the connector grants the store's route its token on the outcome that service signed.

```bash
BIN=<dir with kind and kubectl> scripts/verify-wallet-presentation/verify.sh --out .dev/wallet-presentation-evidence
```

## How it is built

It reuses the two pieces that already install the token path, and adds only what the presentation
needs:

1. `scripts/verify-token-path-zone/verify.sh` with `TOKEN_PATH_STOP_AFTER_ZONE=1` builds the kind
   cluster (Cilium, the registry, the slice's images from the working tree) and lays out the zone
   with `scripts/install-zone/install.sh`. With `TOKEN_PATH_ZONE_EXTRA` it merges this proof's
   [`values/zone-extra.yaml`](#records) into the slice's zone additions before OpenBao's first
   install: the wallet's service token (`openbaoServiceTokens`, as on zone B), the role and outcome
   key of the verification service (`openbaoKubernetesAuth`), the token store role's `read` on
   `ocm/zone-a/keys/wallet-zone-a` and `update` on `ocm/zone-a/sign/wallet-zone-a` and nothing else
   in that engine. The verifier's mesh rule to OpenBao is its chart's own
   (`allow-verification-service-to-openbao`); the zone adds no pair for it, since two objects of
   that name would collide. A named list item replaces the item of that name, so the file restates
   the store's role; it is read from the token path proof when the file is written, not copied, and
   case 1d reads it back from the merge; this proof stops if that role no longer has the five
   policy lines it extends. Without `TOKEN_PATH_ZONE_EXTRA` the token path proof runs and prints
   exactly as it does on its own.
2. `scripts/install-token-path/install.sh install` installs the slice on the values that run wrote,
   with the store's route on fixture outcomes, and no request is made.
3. In `ztd-mgmt`: a status-list server (`sdjwt-fixture serve-status`, an image built from the tree,
   release `ztd-status-list` of the application-service chart, its one caller the verifier), a second
   `ztd-postgres` release for the verifier, and `verification-service` with
   `openbao.auth.method: kubernetes`, the FIXTURE trust list naming the fixture issuer, and the
   status lists of `sdjwt-fixture regenerate --status-uri <that server>` (never
   `features/fixtures`).
4. The OCM wallet lane, `ocm-backbone` and `ocm-wallet`, under the mesh, one install each
   (`scripts/verify-ocm-wallet/mesh.sh` installs the edge's Service alone first; this proof does
   not). If the lane does not come up beside the rest (Pending or OOMKilled pods: the
   record shows which, `wallet-lane-pods.txt`, `memory.txt`), it is removed and the wallet chart's
   own key Job alone creates the key (`helm template --show-only`, applied with its ServiceAccount
   and its rules). `WALLET_LANE=key` goes there directly.
5. The wallet key is read with the token store's own role, its public JWK given to
   `sdjwt-fixture issue --holder-jwk`, and a second credential is issued for a key generated in the
   run. The connector's `trusted-issuers.json` gains the key `verification-service trust-set`
   prints, the store's route loses `fixture_outcomes` and gains `verification_outcomes` with
   `holder.kind: transit`, and the credential goes into the store's credentials Secret.
6. `scripts/install-token-path/install.sh prove` decides ZT-73 on the switched slice; the request's
   acquisition is then followed through the store's log, the verifier's log and table and the
   connector's ledger. Then the refusals, each restored.

The case groups and what each reads are at the top of `verify.sh`. About an hour on a first run
(the token path's eight images and two more); the wallet lane's Cassandra wants 1.5 GiB on top of
the zone. Needs OpenSSL 3 or newer as the first `openssl` on `PATH` (the edge's test certificate
uses `x509 -copy_extensions`; macOS's `/usr/bin/openssl` is LibreSSL), and refuses to start
without it. Only a run that reaches the end of group 8 can pass: a run stopped before, by a failed
step or a signal (INT, TERM, HUP), writes a `FAIL` verdict naming the group it stopped in. Never
run by CI.

| Variable | Default | What it is |
|---|---|---|
| `BIN` | `.tools/bin` | directory with kind and kubectl, put first on `PATH`; on macOS one holding the Homebrew kind and kubectl only, so that the first `python3` stays one with PyYAML |
| `KEEP` | unset | leave the cluster and the registry behind |
| `WALLET_PRESENTATION_KIND_CLUSTER` | `ztd-wallet-presentation` | the kind cluster's name |
| `WALLET_PRESENTATION_REGISTRY_NAME` | `kind-registry-wallet-presentation` | the registry container's name |
| `WALLET_PRESENTATION_HOST_REGISTRY` | `127.0.0.1:5009` | the registry's address on the host |
| `WALLET_LANE` | `full` | `full` or `key` (anything else is refused): `key` does not try the whole lane and creates the wallet key by the chart's key Job alone |
| `WSTACK` | unset | `1`: also the W-Stack's check, [below](#the-w-stacks-check); needs `WALLET_LANE=full` |

Every secret of the run is generated in it and kept in private directories removed at the end,
also with `KEEP`: this script's (the two credentials, the second holder's key, the verifier's
database passwords, also the bare one, and URL, the edge's test CA and certificate keys) and those of the token path's
two scripts (client secrets, database passwords and URLs, HMACs, the registrar secret). Case 9a,
written at the end of every run, looks for each value of this script's private directory and,
while the cluster is there, of every Secret of `ztd-data`, `ztd-mgmt` and `ztd-wallet` (which is
where the token path's secrets, OpenBao's unseal key and verify token and the wallet's service
token end up; Helm's release records, keys named for a hash or a certificate and the bootstrap's
state word are left out) in every file under `--out`: each line, each part of a line between
tildes, the password of a URL (`scheme://user:PASSWORD@`), a quoted SQL password, every string
member of a JSON document whose name says secret, password, token or key, and the base64 of each,
from 16 characters (a client id is not a secret and is in the records). It also looks for the
shapes of a private key, an OpenBao login answer or token and an SD-JWT with disclosures. In a run
that reached its end, Secrets that could not be read fail 9a. A log of the token store, the
verifier, the connector or the status server that a case read and that could not be read in full
(`kubectl logs` failed, even after a part of it, or found no pod) fails the run, with a line that
names the read; the case that read it may still have passed on what it got. Once the cleanup has begun, a second
INT, TERM or HUP is ignored, so only a SIGKILL leaves the private directory, the cluster and the
registry behind.

## The refusals

The store holds one live token per route, renewed by a new presentation at 75 % of its lifetime
(the connector's tokens live 5 minutes): a credential swapped in is presented at the next renewal,
and the request after a failed renewal acquires on demand. So each refusal waits for that renewal
(up to 10 minutes), then sends one request:

- **another key**: the Secret holds a credential bound to a key generated in the run; the store
  logs the holder stage as the one that failed (not which of the holder's refusals it was), and the
  verifier consumes none of the requests the hook opened (`refusal-other-key-verifier.txt`), so
  nothing was presented to it; with only
  the credential changed back, the store presents again;
- **revoked**: the status server answers the list in which the credential's entry is set; the
  verifier signs `revoked` / `CRED-REVOKED`, the store refuses it with `CRED-OUTCOME-NOT-VERIFIED`
  and the cause `CRED-REVOKED`, and the renewal ends at that attempt.

In both the Participant answers `502` with its own `TOKEN_RESOURCE_INVALID`. Each is restored and
the request answered 200 again. The store and the status server are restarted
after their Secret or ConfigMap changes, so the change is read at once.

## The W-Stack's check

With `WSTACK=1` the verifier also asks the W-Stack, after its own policy
([docs/verification-service.md](../../docs/verification-service.md#w-stack-second-check)):

- the wallet lane is installed with `presentationVerify` on: sd-jwt-service 1.2.14 (`OCM_SDJWT_IMAGE`),
  the verification service as the signer's one caller, the status-list server as sd-jwt-service's
  one egress (its mesh rule and network policy admit sd-jwt-service too), and the signer run under
  `log-redact`, an image built here from `deployment/docker/log-redact`;
- the verifier gets `wstack.url`, the signer's Service, and the egress to its port;
- Cassandra's memory request is its heap, 1024Mi, not 1536Mi (its limit stays 2560Mi): with
  sd-jwt-service the lane's requests otherwise leave one kind node no room for the publisher Job's
  pod, and the run falls back to the key Job;
- the credentials and the status lists carry the issuer's public key beside the kid
  (`sdjwt-fixture --header-jwk`), as sd-jwt-service needs (4f);
- 6c wants the outcome signed with the W-Stack's acceptance; 7b wants no revoked presentation sent
  to it (the policy refuses first); 7c presents a credential bound to the wallet key but without
  the key in its header, which the policy verifies and the W-Stack refuses: the outcome is `failed`
  / `CRED-INVALID` with the detail `wstack-refused`, the store refuses it and the Participant
  answers `502`; then it is restored; 7d reads the signer's log over the run: no JWS, compact or
  base64, and no piece of the run's credentials (their issuer JWTs and disclosures), at least one
  notice of lines removed, and every other line a record of the redactor's fields only, every value
  a text without U+FFFD and its level one of zap's; a log it cannot read in full, a signer pod or
  container other than the one before the first presentation, or one that restarted (their earlier
  lines are not read), or a count grep fails to make, fails it. The log itself is not kept: its
  copy and the pieces of the credentials it looked for are removed at the end of every run, also
  with `KEEP` or when the run stopped in 7d.

`environment.json` then also names the log-redact and sd-jwt-service images.

## Records

`--out` holds `cases.md`, `verdict.txt`, `environment.json` (the verifier's and the status-list
server's digests, Docker's version and memory), `memory.txt` (the node's memory and scheduled
requests at each stage), `objects.txt`, the install logs, `verification-service-start.log` (3c),
`zone/` (the token path proof's records of its group 1, `openbao-bootstrap.log` among them (1d),
and the values it wrote), `install-token-path/` (its install log, the records of `prove` and its
`environment.json`, with the slice's digests), `values/` (every values file and `zone-extra.yaml`;
names of Secrets only),
`trust-set.json`, `wallet-key.json` and `wallet-key-read.txt` (the key's public description and
what the store's role was answered), `jwks.json` (with the lane), `acquisition.json`,
`connector-trusted-issuers.json`, the store's, verifier's and connector's records of the path
(`token-store-acquisition.jsonl`, `verification-service-path.jsonl`,
`connector-token-requests.jsonl`) and of the refusals (`refusal-*`), and the answers
(`*.http`). The credentials are never written there.

## What it does not show

- A credential of record: the issuer is the fixture issuer, whose key is in the source; the trust
  list is a FIXTURE file, not TRAIN.
- The presentation itself: neither the store nor the verifier logs it. That the key-binding JWT
  verifies under the wallet key is read from the outcome (the credential it names, whose `cnf` is
  the wallet key) and the verifier's policy (case 6e).
- Which of the holder's refusals stopped the presentation with the other key: the store logs the
  stage only (7a).
- The OpenBao policies as OpenBao holds them, beyond what the store's role is answered (4c).
- The network policy lists of the values files: the plane's intra-plane lane and the umbrella's
  `allowMatrix` lanes admit the calls at the network layer; the mesh rules are what is exercised.
- Two zones: the connector, the verifier and the store are in one cluster.
