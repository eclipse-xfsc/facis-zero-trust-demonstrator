# Seeded credential

The live revocation hook acts on one seeded credential ([Scenario decisions](scenarios.md#revocation)):
the `participant-reader` profile's SD-JWT VC, issued by the demonstrator issuer, presented by the token
store's file holder (or, [bound to the wallet](#bound-to-the-wallet), by its transit holder). `cmd/seed-credential` issues it; the chart `deployment/helm/seed-credential` runs it
as a Job. It is demonstration issuance, not OCM W-Stack issuance, and the publicly known fixture issuer
(`https://issuer.fixture.invalid`) is never used for it.

## The issuer

- A transit key in the zone's OpenBao (`openbao.signingKey`, default `demonstrator-issuer`), created
  `ecdsa-p256` and not exportable if missing. The version is `openbao.keyVersion` (`--key-version`; 0 = the
  latest for that run), the same setting as the status list's: with a pinned version a rotation of the key
  does not make the next run reissue the credential under a version the list and the verifier do not use.
  The kid is `<name>-v<version>`; issuance, `issuer-key` and the keep check all use that version.
- `seed-credential issuer-key` prints `{"<issuer>": {"keys": [<JWK with kid>]}}`, the trust-set entry for
  the verification service's issuer-keys file. On zone A that file and a pinned FIXTURE trust list naming
  the issuer are the verifier's trust (a declared limit), not TRAIN.

## The credential

| Claim | Value |
|---|---|
| `iss` | `issuer` (e.g. `https://issuer.zone-a.trust.facis.cloud`) |
| `vct` | `https://facis.example/credentials/participant` |
| `jti` | `credential.jti`, stable |
| `role`, `entitlement`, `organisation` | `credential.role`, `credential.entitlement`, `credential.organisation` (default `participant`, `read`, `Zone A GmbH`), selectively disclosable, all disclosed; no `entitlement` when `credential.entitlement` is empty |
| `cnf` | the holder key the Job generates (P-256), or the organisational wallet's key ([Bound to the wallet](#bound-to-the-wallet)) |
| `status.status_list` | `{uri: credential.statusURI, idx: credential.statusIndex}` (default 0) |
| `iat`, `nbf`, `exp` | now, now, now + `credential.validity` (default 90 days) |

The credential reference the verifier records is `<issuer>#<jti>`.

The connector's scope map turns the verified `role` and `entitlement` into scopes, matching both
exactly, and a client gets only those of its own scopes ([Application services](application-services.md#scope-table)
for the resource's answer to each). So a second role is a setting: `credential.role` and
`credential.entitlement` (`--role`, `--entitlement`; on a zone, `seedCredential.values.credential` in
its file, with a seed-credential image that has the two flags) issue a credential whose presentation
gets the scopes the map gives that pair within the client's, or none. The chart passes a pair other
than `participant`/`read` as the two flags, never as variables, so an older image fails on them
instead of issuing the default pair. An empty `credential.entitlement` (`--entitlement=`) issues a
role only, for a map entry without an entitlement; `SEED_CREDENTIAL_ENTITLEMENT` cannot, as an empty
variable counts as unset. Each is 1 to 128 letters, digits, `.`, `_`, `:` or `-`, starting with a letter or digit;
the role `unverified` is refused, as the role a verifier writes when it read no credential.

The JWT header carries `typ` and the `kid`. With `openbao.headerJWK: true` (`--header-jwk true`) it
also carries the issuer's public key as a `jwk`, for a verifier that takes the key from the header
only: the W-Stack's sd-jwt-service ([W-Stack second check](verification-service.md#w-stack-second-check)).
The demonstrator's own verifiers still take the key the `kid` resolves to, and refuse a `jwk` that is
not that key. The status list must then be written with the same setting
([Status-list service](status-list.md)); the zone file's `demonstrator.headerJWK` sets both.

## Bound to the wallet

With `holder.transitMount` and `holder.transitKey` (`--holder-transit-mount`,
`--holder-transit-key`; both or neither) the credential's `cnf` is the latest version of the
organisational wallet's transit key, the ocm-wallet release's `tenant.transitMount` and `tenant.key`
(e.g. `ocm/zone-b` and `wallet-zone-b`). The Job only reads that key's public part
(`<transitMount>/keys/<transitKey>`, which its OpenBao token or role must allow); it never creates,
rotates or signs with it. The Secret then gets the credential only. A Secret that holds a holder key
(an earlier generated binding's) is refused before anything is kept or written, even beside a
credential that would be kept: replacing its credential would remove that key with it, so the run
fails and both stay until the key is removed deliberately (a copy kept if it is still needed). The
token store presents with its `transit` holder (a route's holder `{kind: transit, transit_mount,
transit_key}`, the same mount and key) and mounts only `credential.sdjwt` (the token-store chart's `runtime.holderKeyInSecret: false`).

The keep check cannot present without the wallet's private key: it checks what a holder can
(issuer signature and kid, type, validity) and that the `cnf` is the wallet key's latest version, so
a rotation of the wallet key reissues the credential at the next run.

Two things follow from the Secret having no holder key:

- Set the token store's `runtime.holderKeyInSecret: false` before the Job first runs in this mode.
  A token store that still mounts `holder-key.pem` does not start again once the key is gone (the
  kubelet refuses a Secret volume item that does not exist).
- The scenario-hook runner's revocation run presents the seeded credential itself, with the file
  holder (`revocation.holderKeyKey`): it cannot run on a credential bound to the wallet. A zone that
  runs the revocation hook (zone A) keeps the generated holder key.

## Where it goes

The Job writes two keys of one Secret in the token store's namespace (`secret.namespace`, `secret.name`):
the credential (`credential.sdjwt`) and the holder key as a PEM `EC PRIVATE KEY` (`holder-key.pem`), the
files the store's `verification_outcomes` holder reads (`credential_file`, `key_file`; list them in the
store's `runtime.credentialKeys` with Kubernetes auth). Bound to the wallet, it writes the credential
only, and refuses a Secret that holds a holder key. Each write carries the Secret's `resourceVersion`
as read: when the Secret changed between the read and the write (another writer, a resumed install),
the API server refuses the patch (409) and nothing is written. The chart creates that Secret empty
and keeps it on uninstall (`secret.create`),
or names an existing one; the Job merge-patches only its two keys.

The Job runs in the management plane, where OpenBao and the API lane are. Its Role in the store's namespace
grants `get` and `patch` on that one Secret name, never `create`; the write is an API call, not a mesh path
into the data plane. Its one mesh pair is to OpenBao on 8200 (`mesh.enabled`).

## OpenBao authentication

Exactly one of `--openbao-token-file` and `--openbao-auth-role` (with `--openbao-auth-mount`,
`--openbao-jwt-file`), for `issue` and `issuer-key` alike; in the chart `openbao.auth`, with the settings of
the [status list](status-list.md)'s. Both zone files use `kubernetes` with the role `ztd-seed-credential`,
which admits the Job's ServiceAccount `seed-credential`: no OpenBao token is stored. The token it logs in
with is mounted for OpenBao's audience only and is not the Kubernetes API token with which the Job writes
the Secret.

## Kept or reissued

A run keeps the stored credential when it still verifies as a verifier would (issuer signature and kid,
type, holder binding, validity), carries the configured `jti`, status reference, `role` and `entitlement` (or none), and expires later than
`credential.minRemaining` (default 7 days) from now, and has the `jwk` header exactly when
`openbao.headerJWK` asks for it. Otherwise, or with `--rotate`, it issues a new one with
a new holder key (bound to the wallet: to the wallet key's latest version). The credential and the holder
key are never logged; the log names the action, issuer, kid, jti, role, entitlement, status reference, Secret, holder
(`generated`, or the wallet's mount and key) and whether the header carries the `jwk`.

## Rotation on demand

`seed-credential serve` answers `POST /rotate` by reissuing the credential as `issue --rotate` does, with
the release's own configuration: the request names nothing. It answers
`{"credentialDigest": "sha256:…", "issuedAt": "…"}`, the digest of the Secret's new credential, never the
credential; its record names the request id, the caller and that digest. Refusals are
`403 SEED-CALLER-DENIED` and `503 SEED-ROTATION-FAILED`. A caller whose request times out cannot tell
whether the credential was reissued; asking again is safe, as each answer describes its own write.

In the chart, `rotation.enabled` adds it as a Deployment and the Service `seed-credential:8080` under the
Job's ServiceAccount, for one caller, `rotation.caller`: the scenario-hook runner. The NetworkPolicy admits
the runner's pods, the mesh its identity on port 8080 (the plane lane's rule, which the chart's own rule for
`POST /rotate` does not narrow), and the program checks the identity again and answers that one path. The
zone installer enables it where the zone installs the runner. The issuer's key stays in the management
plane. It is off by default, and needs the mesh and an image with the command.

## Order on a zone

The token store reads its holder files at every presentation, so a credential issued again is presented
from the next acquisition on. But a running pod sees a Secret's new or changed keys only after the
kubelet's next sync, which can take a minute or more. A token store already running when the seed Job
first writes the holder Secret refuses at its holder until then: the acquisition answers
`ACQ-OUTCOME-UNAVAILABLE` (stage `holder`), not the verifier's outcome. Run the seed Job before the token
store starts, or restart the token store once the Job has completed (`kubectl rollout restart`), before the
first acquisition or scenario hook.
