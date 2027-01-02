# Tamper scenario hook

The hook behind `POST /scenario/tamper` ([Scenario decisions](../../docs/scenarios.md#tamper)): for the
tampered-measurement journey it replaces the published measurement of `gateway-b` by a value outside
its set, and afterwards puts the baseline back. It ships in the first-party ORCE image
(`deployment/docker/orce/Dockerfile`) as three parts:

| Part | Where | What it does |
|---|---|---|
| Flow | `flows/lifecycle.json`, tab *ZTD scenario hooks* | Routes the three endpoints to the node |
| Node | `ui/nodes/ztd-scenario-tamper/` | Validates the call, verifies the viewer's access token and role, starts the worker, answers |
| Worker | `scripts/scenario-tamper/tamper.sh` | Baseline check, the writer's Lease, the replacement through `scripts/train-publish/publish.sh`, read-backs, cache window, restore |

## Endpoints

All three sit behind the image's HTTP Basic credential for flow endpoints, and each call carries the
viewer's Keycloak access token in `X-Forwarded-Access-Token`, forwarded by the UI backend.

| Call | Body | Role |
|---|---|---|
| `POST /scenario/tamper` | `{"requestId", "gateway": "gateway-b", "measurement": "<64 lowercase hex>"}` | `ztd-operator` |
| `POST /scenario/tamper/restore` | `{"requestId"}` | `ztd-operator` |
| `GET /scenario/tamper?requestId=<id>` | | `ztd-operator` or `ztd-observer` |

The restore is the tamper hook's half of reset step 2. It has its own endpoint because this image has
no `POST /scenario/reset` yet; a reset calls it, or runs the worker's `restore`.

## The order of a call

1. **Shape.** A body that is not the object above is `400 HOOK-REQUEST-INVALID`.
2. **Viewer.** The token is verified against the realm's keys: RS256 signature, issuer, audience
   `ztd-ui`, expiry ([Identity model](../../docs/identity-model.md#tokens-and-claims)). No usable token is
   `401 HOOK-UNAUTHENTICATED`. A viewer without exactly the operator role is `403 UI-NOT-AUTHORISED`.
   In both cases the worker is not started.
3. **Baseline** (tamper). The gateway's entry is read from the public trust list. It must hold exactly
   one `TEEM-sha256` value, that of the gateway's measurement record, and the verifier must accept the
   running gateway under it: the probe opens one new channel and the verifier's own record must say
   `established` through this entry against one expected value. Otherwise `409`, and nothing was
   changed. A measurement already in the set is `400`. A tamper already recorded and not restored is
   `409 TAMPER-SCENARIO-LOCKED`.
   The record's `publication`, when it names one, is left out: that id is of one deployment and the hook is none.
   Both the tamper and the restore leave the entry's own as it is.
4. **Answer.** `202` with the baseline. What follows runs in the background and is read with the status
   call: the job's events and its final result.
5. **Replacement.** With `TAMPER_LEASE` set, the trust-list writer's Lease is taken first (below). The
   whole set is replaced through the measurement publisher (`publish.sh prune`) and read back from the
   public list.
6. **Cache window.** `TAMPER_TTL_SECONDS` is waited out and the entry read again. The run that follows
   opens the new channel; the hook opens none after the replacement.

The restore takes the Lease again if it was lost, publishes the baseline back unless it is already
there, reads it back, waits the cache window, and passes only when the probe shows the verifier
accepting the gateway under the baseline. Then it releases the Lease. An entry that holds neither the
tampered value nor the baseline was written by someone else: it is left alone and the restore is
refused (`409 TAMPER-ENTRY-CHANGED`). While a restore has not succeeded the lock stays.

Any operator may restore, not only the one who tampered. The archived run names both and says
whether the lock was taken over (`takenOver`). A restore by another operator is the part of the
contract's recovery reset that restores the measurement, not the whole reset.

A restore with no tamper recorded is not an error, but it does not answer from the missing record
alone. It reads each gateway's entry from the public list, compares it with the gateway's measurement
record, and reads the Lease's holder. If an entry holds one value that is not its record's, or the
Lease still names a scenario, a tamper is in place and its record was lost: `409 TAMPER-STATE-LOST`,
nothing is written, and the answer shows the record's value beside the published one. The recovery
is by hand: publish the gateway's measurement record with the publisher (`publish.sh prune`) and
clear the Lease's holder.

## Answers

| Status | Code | Meaning |
|---|---|---|
| `202` | | Baseline accepted, the change is running |
| `200` | | Status; or a restore with nothing recorded and nothing left of a tamper, with what it read |
| `400` | `HOOK-REQUEST-INVALID` | Malformed call, a gateway outside the list, a measurement in the published set |
| `400` | | A body ORCE cannot read (for example in a charset it cannot decode): refused before the hook, in the same shape as `413` (`errors.fields.command` `could not be read`) |
| `401` | `HOOK-UNAUTHENTICATED` | No valid access token of the viewer |
| `403` | `UI-NOT-AUTHORISED` | The viewer does not hold `ztd-operator` |
| `409` | `TAMPER-BASELINE-NOT-SINGLE` | No published value, or more than one (a rollout) |
| `409` | `TAMPER-BASELINE-MISMATCH` | The entry is not the gateway's measurement record |
| `409` | `TAMPER-BASELINE-NOT-REPORTED` | The verifier does not accept the running gateway under the published value |
| `409` | `TAMPER-SCENARIO-LOCKED` | A tamper is recorded and not restored, or a restore is running |
| `409` | `TAMPER-ENTRY-CHANGED` | Restore: the entry is neither the tampered value nor the baseline |
| `409` | `TAMPER-STATE-LOST` | Restore: nothing is recorded, but an entry holds one value that is not its record's, or the Lease names a scenario |
| `409` | `HOOK-REQUEST-CONFLICT` | The `requestId` was already used |
| `413` | | The body is larger than 5 MB: ORCE refuses it before the hook, in the lifecycle result shape (`errors.fields.command`, [ORCE flows](../../docs/flows.md)) |
| `415` | | A `Content-Encoding` other than a single `identity`: ORCE does not accept compressed request bodies, and refuses the request before reading its body; a `POST` in the same shape as `413`, a `GET` as plain text |
| `502` | `TAMPER-LEASE-FAILED`, `TAMPER-LIST-UNREADABLE`, `TAMPER-PUBLISHER-FAILED` | Nothing was changed |
| `502` | `TAMPER-NOT-PROVEN`, `TAMPER-RESTORE-NOT-PROVEN` | A write or its read-back was not proven: run the restore |
| `503` | `HOOK-STEP-UNAVAILABLE`, `HOOK-AUTH-UNAVAILABLE` | The hook or the realm's keys are not configured or not reachable, or the probe could not run (it could not read the caller or the gateway's log): nothing changed |

## Records

Every tamper and restore the worker receives, refused or not, is one line of `<state>/calls.jsonl`:
the operator's `preferred_username` and subject, the input, the baseline, the times, the outcome and
the value read back. A status read is not a call of the hook and is not recorded. A restored scenario
is archived whole under `<state>/runs/<requestId>.json`. Calls refused before
the worker (shape, token, role) are kept in the flow context under `scenarioTamper.refused` and logged
as one JSON line each. No token and no secret is written anywhere.

`<state>/state.json` is the scenario lock: it exists from the baseline check to the successful
restore and names its holder and the baseline. The state directory must outlive a restart of ORCE:
it is the only place the baseline and the lock are kept. `deployment/helm/orce` mounts no volume
there today, so on that chart a restart of the container during a scenario loses both; the restore
then answers `409 TAMPER-STATE-LOST` (above) and the baseline goes back by hand.

## The trust-list writer's Lease

Every TSPA write rewrites the whole list with no precondition, and the trust-list writer
(`scripts/train-writer`) may write at any pass. With `TAMPER_LEASE=<namespace>/<name>` the hook holds
the writer's own Lease from the tamper to the end of the restore:

- it swaps the Lease to itself by compare-and-swap on the `resourceVersion` it read, and tries again
  on a conflict, never forcing it;
- when the holder it replaced was live, it waits `TAMPER_LEASE_QUIET_SECONDS` (90 s: the writer's lease
  duration minus its clock-skew margin) before its first write, after which every request of a writer
  pass in flight has been executed or discarded;
- it checks the Lease again immediately before each write;
- the writer finds the Lease held and ends each pass with `not-leader`, writing nothing;
- after the restore's positive check the hook clears the holder, and the writer's next pass takes it.

The hook's account needs `get` and `update` on that one Lease, and nothing else of the writer's. Without
`TAMPER_LEASE` no other writer is excluded, and the result says so.

## By hand, from a workstation

Where ORCE does not run the hook in a zone, an operator runs the same worker from a workstation that
holds the kubeconfigs of both zones, with `by-hand.sh`, while the journey itself is driven from ORCE.
The worker is the one ORCE runs; `by-hand.sh` only brings within its reach what a workstation lacks.

| The worker needs | `by-hand.sh` takes it from |
|---|---|
| Which list, and the TSPA's and the token issuer's addresses | The writer's Deployment in zone B: its `TRAIN_FRAMEWORK`, `TSPA_URL` and `OIDC_TOKEN_URL`, as they are. The hook writes where the writer whose Lease it holds would have written |
| A path to those addresses, which are inside zone B | A `kubectl port-forward` to each Service they name, kept open for the length of the call, and a curl configuration (`connect-to`) that sends requests for the in-cluster name to it. The URL and the `Host` header stay the in-cluster ones |
| The writer's Lease | Zone B's kubeconfig; the Lease is `train-writer-<framework>` in the writer's namespace |
| The probe | `probe-kubectl.sh` through zone A's kubeconfig |
| The publisher's client | The writer's own, from the zone's OpenBao, where the writer reads it (`secret/train/tspa-client`, [scripts/train-writer](../train-writer/README.md)). It is never given as a value or a file: the worker reads it through a command, below |
| The scenario lock and the baseline | `TAMPER_STATE_DIR` on the workstation, default `~/.local/state/ztd-scenario-tamper`. The restore runs on the machine that tampered, with the same directory |

```sh
export ZONE_A_KUBECONFIG=<zone A's kubeconfig> ZONE_B_KUBECONFIG=<zone B's kubeconfig>
export TAMPER_LIST_URL=<the public trust list, where zone A's resolver reads it>
read -rs BAO_TOKEN && export BAO_TOKEN     # an OpenBao token that may read the writer's client; typed, not stored

scripts/scenario-tamper/by-hand.sh preflight                                    # reads only
scripts/scenario-tamper/by-hand.sh tamper --measurement <64 lowercase hex> --operator <name>
#   ... the tampered-measurement journey, from ORCE ...
scripts/scenario-tamper/by-hand.sh restore --operator <name>
scripts/scenario-tamper/by-hand.sh status                                        # the lock this machine holds
```

- **`preflight`** changes nothing in either zone and sends no credential. It prints one line per
  point, `ok` or `no`: both API servers, the writer and its Lease with its holder, the record, the
  TSPA and the token issuer through the forwards, the public list's value for `gateway-b`, zone A's
  verifying gateway and the probe's caller, and the lock on this machine. It ends `0` only when a
  tamper could start.
- **`tamper`** and **`restore`** run the same reads first and stop (exit `2`) when a point they need
  does not hold. Then they show what will be written and where, and ask for the framework's name to
  be typed; `--yes` skips the question, for a rehearsal. The worker's lines follow, and its exit
  status. They are kept in `<state>/by-hand/<request id>.log`.
- **The publisher's client** is used under the writer's Lease alone and kept nowhere outside the
  secret store. The worker reads it through a command (`TAMPER_CLIENT_CMD` of `tamper.sh`) each time
  it calls the publisher: twice in a tamper, once in a restore, only while the Lease names the
  scenario, and it hands the client to that one publisher process. With `BAO_TOKEN` set the command
  is `client-openbao.sh`: one `bao kv get` inside the OpenBao pod of the writer's zone
  (`ztd-mgmt/ztd-openbao-0`) through `kubectl exec`, the token on standard input. Another store is
  another command, in `TAMPER_CLIENT_CMD`, that prints `{"client_id": …, "client_secret": …}`.
  `by-hand.sh` refuses a client given as `OIDC_CLIENT_SECRET`, `OIDC_CLIENT_SECRET_FILE` or
  `TSPA_TOKEN_FILE`. Two things follow. The worker takes the Lease **before** it checks the baseline
  (that check asks the publisher), so a tamper that is refused at the baseline has taken the Lease
  from the writer and given it back. And a client or token that does not work is found only once the
  Lease is held: the tamper answers `503`, has written nothing and has released the Lease.
- With the zones' figures a tamper takes about six and a half minutes before its result: 90 s after
  taking the Lease from the live writer, then the 300 s cache window. A restore takes the cache window
  again, then its probe. The Lease is written for an hour: a scenario left without a restore keeps the
  writer out for that long at most.
- An interrupt (Ctrl-C) before the worker's write leaves nothing: the worker releases the Lease and
  drops its record. After the write it leaves the tamper recorded, the tampered value published and
  the Lease held: `status` shows it, and `restore` puts the baseline back. The forwards end with the
  script either way.
- Any operator may restore, but only from the machine that holds the record. Without the record
  `by-hand.sh` stops when the public list does not hold the record's value alone for the gateway, and
  the worker answers `409 TAMPER-STATE-LOST` when the Lease still names a scenario; the recovery is
  the one above.
- The probe's caller is a workload with `curl` that is admitted on the way to the verifying gateway's
  egress (`TAMPER_PROBE_CALLER`, `TAMPER_PROBE_CALLER_CONTAINER`, `TAMPER_PROBE_URL`, in
  `probe-kubectl.sh`). `preflight` says when zone A has none. On the two kind zones the egress admits
  a caller of its own, and `probe-caller.yaml` is that workload under the probe's default names:
  applied in the verifying zone's data plane, and named in the gateway's `egress.callers` by the
  proof's values (`scripts/verify-atls-gateway/verify.sh`) as `{serviceAccount: ztd-caller,
  podSelector: {app.kubernetes.io/name: ztd-caller}}`. On a participant zone the file has no place:
  the attested egress admits the Connector's zone gateway alone, and the probe's request goes through
  that gateway (Not done here, below).
  Zone A from S6 is the exception, by the decision of 10 December 2026: there the
  [zone window](../../docs/environments/zone-window.md#the-tamper-probes-caller-from-s6)
  applies `probe-caller.yaml` as a caller of zone A's zone gateway, `ztd-connector-gateway`, with the
  entry above in that gateway's `egress.callers`, never in the attested egress's, and
  `TAMPER_PROBE_URL=http://ztd-connector-gateway:8080/echo`, and removes both after the scenario.
- For a journey on the two kind zones, `scripts/verify-atls-gateway/train-tamper-by-hand.sh --out
  <kept run> --prepare` sets them up (the stand-ins, the caller, an OpenBao that holds the client,
  the writer's objects) and writes the settings to source before the commands above. It may be run
  again on the same kept run: it sets the earlier run's records aside and makes its stand-ins again.

## Configuration

| Variable | Meaning |
|---|---|
| `ZTD_VIEWER_ISSUER` | The realm's issuer, as the tokens carry it. Without it every call is `503` |
| `ZTD_VIEWER_JWKS_URL` | The realm's keys: an `https:` or `http:` URL, or a `file:` URL of the same document. Default: the issuer's `/protocol/openid-connect/certs` |
| `ZTD_VIEWER_AUDIENCE` | Default `ztd-ui` |
| `TAMPER_GATEWAYS` | JSON file: `{"gateway-b": {"record": "<path of its measurement record>"}}` |
| `TAMPER_PROBE_CMD` | Command that opens one new channel and prints the verifier's decision record. `probe-kubectl.sh` is one, for a cluster where the hook's account may exec into a caller and read the verifying gateway's log |
| `TAMPER_STATE_DIR` | Default `/data/scenario-tamper` |
| `TAMPER_TTL_SECONDS` | The verifier's trust-list cache window. Default 300 |
| `TAMPER_LIST_URL` | The public trust list. Default: the TSPA's own read endpoint |
| `TAMPER_LEASE`, `TAMPER_LEASE_QUIET_SECONDS`, `TAMPER_LEASE_SECONDS`, `TAMPER_LEASE_KUBECONFIG` | The writer's Lease, above |
| `TSPA_URL`, `TSPA_FRAMEWORK`, `OIDC_TOKEN_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | The measurement publisher's own ([scripts/train-publish](../train-publish/README.md)) |
| `TAMPER_CLIENT_CMD` | Instead of `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET`: a command that prints the client as `{"client_id": …, "client_secret": …}`. The worker runs it for each publisher call, only while the Lease names the scenario, and keeps the client nowhere. It needs `TAMPER_LEASE`; the Lease is then taken before the baseline is checked, and a restore with no recorded tamper reads the Lease's holder but not the entries. ORCE's hook does not set it: its client is its own, in its Secret |

## Checks

```sh
scripts/scenario-tamper/tamper_test.sh          # the worker against the TSPA stand-in, the real publisher in between;
                                                #   one case reads /proc on Linux and ps elsewhere, so run it on both
                                                #   (it runs inside the ORCE image)
node --test ui/nodes/*/test/*.test.mjs          # the node and the token verification
ORCE_IMAGE=<image> scripts/verify-atls-gateway/train-tamper-hook.sh --out <kept run>   # two kind zones, through the image
scripts/verify-atls-gateway/train-tamper-by-hand.sh --out <kept run>                   # two kind zones, the worker by hand,
                                                #   the client read from an OpenBao under the Lease
```

## Not done here

- The hook needs to reach the TSPA's write port and the writer's Lease. On the two kind zones the ORCE
  pod reaches both. Where ORCE runs on another cluster than the TSPA, the worker is run by hand from a
  workstation (above); a deployment in which ORCE itself reaches them is not made here.
- The probe on a participant zone. The zone files admit the Connector's zone gateway alone to the
  attested gateway's egress (`atlsGateway.values.egress.callers`; ZT-26, which
  `scripts/ci/check-policy-l7-owner.sh` holds every zone file to), so `probe-caller.yaml` is not
  applied there and no entry is added for it. The probe's request goes through the zone gateway
  instead, once that gateway is in its channel mode (after the A → B cutover,
  `docs/environments/osc.md`): `TAMPER_PROBE_CALLER` names a workload the zone gateway admits and
  that has `curl`, `TAMPER_PROBE_URL` the zone gateway's address. That path was not run, and two
  points are open on it. Which workload sends the request is not settled. And the zone gateway keeps
  a connection to the attested egress for up to 14 minutes, one connection being one channel
  (`docs/atls-gateway.md`): a request sent on a connection already open would start no handshake, so
  the egress would record no decision and the probe would print nothing. The worker answers a probe
  that prints nothing with `409 TAMPER-BASELINE-NOT-REPORTED` at a tamper's start, nothing written
  and no Lease kept, and with `502 TAMPER-RESTORE-NOT-PROVEN` at a restore's end, the baseline
  published and the Lease still the hook's until a later restore is proven. The journey's own call
  is under the same rule: after a tamper it is refused only once it opens a new channel.
  Zone A from S6 is the exception, by the decision of 10 December 2026: there the zone window page
  (above) applies `probe-caller.yaml` as a caller of the zone gateway, never of the attested egress,
  and adds no entry to the attested egress's callers. Which workload sends the request is settled for
  zone A from S6 by that decision, and only there: `ztd-caller`. Against the zone gateway's pooled
  channel the page restarts the zone gateway before each probe and before the journey's call: that is
  the page's choice of mitigation, and which one the window uses is left to the project (measured on
  kind on 10 December 2026 with `gateway-pool-kind.sh`, not on the zones:
  [record](../../docs/evidences/tamper-probe-zone-gateway-kind-2026-12-10/README.md)).
- A token for the operator in a zone's OpenBao. `client-openbao.sh` needs one that may read
  `secret/data/train/tspa-client`; the writer's own role is bound to the writer's account and is not
  the operator's.
- The trust-list entries of measurements carry no `managed-by` marker, so the hook recognises its
  entry by the publisher's entry UUID and the record's lookup key, not by a marker.
- `gateway-a` is refused, as in the contract.
