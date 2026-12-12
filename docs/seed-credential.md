# Seeded credential

The live revocation hook acts on one seeded credential ([Scenario decisions](scenarios.md#revocation)):
the `participant-reader` profile's SD-JWT VC, issued by the demonstrator issuer, presented by the token
store's file holder. `cmd/seed-credential` issues it; the chart `deployment/helm/seed-credential` runs it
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
| `role`, `entitlement`, `organisation` | `participant`, `read`, `Zone A GmbH`, selectively disclosable, all disclosed |
| `cnf` | the holder key the Job generates (P-256) |
| `status.status_list` | `{uri: credential.statusURI, idx: credential.statusIndex}` (default 0) |
| `iat`, `nbf`, `exp` | now, now, now + `credential.validity` (default 90 days) |

The credential reference the verifier records is `<issuer>#<jti>`.

## Where it goes

The Job writes two keys of one Secret in the token store's namespace (`secret.namespace`, `secret.name`):
the credential (`credential.sdjwt`) and the holder key as a PEM `EC PRIVATE KEY` (`holder-key.pem`), the
files the store's `verification_outcomes` holder reads (`credential_file`, `key_file`; list them in the
store's `runtime.credentialKeys` with Kubernetes auth). The chart creates that Secret empty and keeps it on
uninstall (`secret.create`), or names an existing one; the Job merge-patches only its two keys.

The Job runs in the management plane, where OpenBao and the API lane are. Its Role in the store's namespace
grants `get` and `patch` on that one Secret name, never `create`; the write is an API call, not a mesh path
into the data plane. Its one mesh pair is to OpenBao on 8200 (`mesh.enabled`).

## Kept or reissued

A run keeps the stored credential when it still verifies as a verifier would (issuer signature and kid,
type, holder binding, validity), carries the configured `jti` and status reference, and expires later than
`credential.minRemaining` (default 7 days) from now. Otherwise, or with `--rotate`, it issues a new one with
a new holder key. The credential and the holder key are never logged; the log names the action, issuer,
kid, jti and status reference.

## Order on a zone

The token store reads its holder files at every presentation, so a credential issued again is presented
from the next acquisition on. But a running pod sees a Secret's new or changed keys only after the
kubelet's next sync, which can take a minute or more. A token store already running when the seed Job
first writes the holder Secret refuses at its holder until then: the acquisition answers
`ACQ-OUTCOME-UNAVAILABLE` (stage `holder`), not the verifier's outcome. Run the seed Job before the token
store starts, or restart the token store once the Job has completed (`kubectl rollout restart`), before the
first acquisition or scenario hook.
