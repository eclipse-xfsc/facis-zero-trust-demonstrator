# Stopping and starting the zones

What to do when zone A and zone B ([T-Systems OSC](osc.md)) are stopped for a while, for example
when the provider powers the clusters down outside working hours, and started again. A Kubernetes
cluster that starts again is expected to bring most of the demonstrator back without help: the
controllers restart the pods, the connector and the token store log in to OpenBao again on their
own, and SPIRE issues new SVIDs. Three things do not come back on their own:

- **OpenBao is sealed.** It seals itself on every restart and stays not ready until it is unsealed
  by hand ([Secrets, after a restart](../secrets.md#after-a-restart-manual-unseal)). Until then the
  token path refuses.
- **Dates run out during the stop.** The trust zone's DNS signatures, the trust list's credential
  and the gateways' attestation material carry expiry dates. A stopped cluster renews none of them.
  The DNS signatures are renewed on a fixed schedule, not at start, and the credential on the
  writer's next pass once it is due. Of the dated items, only the TSPA's did-configuration is issued
  again at start.
- **Tokens lapse.** Some of OpenBao's tokens are renewed only by an install or an upgrade, and some
  are not renewable.

This page is a procedure. It has not been run on the zones. A stop and start of zone B that follows
it is its test ([The rehearsal](#the-rehearsal-on-zone-b)), before any stop of the zones. The IONOS cluster
is not covered: it has one node, and its mesh comes back when its DaemonSets do
([IONOS](ionos.md)).

## How long a stop can last

Each item below expires on a date or after a lifetime. A planned stop ends before the first of
them expires, with a margin, as set out below. Renewing an item after it has expired is a
recovery, not the plan: until then validating resolvers refuse the zone's DNS answers, the zone
entry refuses every request, and the credential waits for a pass of the writer that goes through.

| Item | Lifetime | Renewed by | When it runs out | Source |
| --- | --- | --- | --- | --- |
| DNS signatures of the trust zone (zone B) | 28 days from the last write or re-sign | the zone manager's `keeper` sidecar, every day at 00:05 UTC, never at start | validating resolvers refuse the zone's answers: the parent zone publishes a DS (read on zone B on 28 December 2026) | [TRAIN DNS](../train-dns.md), `deployment/docker/train-zone-manager/zone-keeper.sh` |
| The trust list's credential (zone B) | 30 days from the last publication (`P30D`) | the TRAIN writer, on a pass once the credential is older than six days (`resign.enabled`); on zone B the CronJob `tspa-republish` is suspended (read on zone B on 28 December 2026) | the zone entry's allow list refuses every request (503, `CHAN-TRUST-UNREACHABLE`); the TCR does not check the date | `deployment/helm/train-writer/README.md`, `internal/trustlist/trustlist.go` |
| The TSPA's did-configuration (zone B) | 30 days from issue | the TSPA, at every start and on a read once half the period has passed | gateways with `requireDidVerified: true` refuse their peer | [Publishing to TRAIN](../tspa-publish-api.md), [the zone window](zone-window.md#the-tspas-well-knownvalidity) |
| Signed attestation material (both zones) | 30 days from the release's signing | a new release, or a run of the release workflow on a `candidate/*` branch, then its delivery | the attested channel closes, and the gateway's attestation check fails | [Attestation provisioning](../attestation-provisioning.md) |
| OpenBao verification token (both zones) | 768 h (32 days), periodic | the bootstrap and the verification hook, so only an install or an upgrade of `ztd-openbao` | the hook fails, and the next upgrade stops | [Secrets](../secrets.md) |
| OCM wallet's service token (zone B) | 768 h, periodic | the wallet chart's daily renewal CronJob, and every bootstrap run | the wallet's signer cannot sign | [Secrets, service tokens](../secrets.md#service-tokens) |
| W-Stack status-list and seed-credential tokens (zone B, once installed) | 768 h from the install, not renewable | nothing: a back-out and a new install issue new ones | the status list and the seeded credential cannot sign | [Secrets](../secrets.md) |
| X.509 SVIDs, SPIRE's CA | 4 h, and `ca_ttl` 24 h as read on the zones on 9 December 2026 | SPIRE, while the cluster runs | see [Not stated](#not-stated-in-the-repository) | [the zone window](zone-window.md#1-spire-crds-first) |

The DNS signatures, the trust list's credential and the attestation material carry absolute dates,
so their time runs during a stop. Whether OpenBao counts a token's lifetime while the server is
stopped is not stated in the repository. This page assumes it does, and the rehearsal confirms it.

The longest stop is set by the first of these dates to expire, counted from the stop, with a margin
for the start and its checks. The dates of the zones are recorded [before the stop](#before-the-stop),
outside the repository; this page gives none. A lapsed token is not renewed by this page:

- the W-Stack tokens come back only with a back-out and a new install
  ([Secrets](../secrets.md#kubernetes-auth));
- the verification token and the wallet's token need a recovery. On a participant zone that is a
  mode of `scripts/m3-closeout/openbao_recover.py`, not the five steps of
  [Secrets](../secrets.md#service-tokens), and the repository states no mode that issues the
  verification token again.

## Who holds what

- **The unseal key.** Each zone's OpenBao has one unseal key and no automatic unseal. There are no
  shares held by people. The key is held by the zone's cluster administrators and the bindings
  listed in [Who can unseal the store](../secrets.md#who-can-unseal-the-store).
  `scripts/secrets/unseal.sh` reads it without printing it.
- **The zone operator** runs the steps on a zone. One person changes a cluster at a time, and says
  so to the team before starting and when done.
- **The owner of the TRAIN publication** runs or confirms the TRAIN steps on zone B: the re-sign,
  the credential's renewal and the writer's cycle.

## Reading a date

A read of a date can come back empty or wrong without an error: a missing annotation, a document
without the field, an object the query does not match. Every date this page reads goes through
`date_or_fail`, in the shell that runs the steps (bash or zsh, with Python 3.11 or later). It
refuses an empty, partial or impossible date, or one without a time zone, and prints a valid one
in UTC, so that two dates compare as text. `not_before <date> <other>` refuses a date earlier than
the other, or either one empty, and `container_started <context> <namespace> <deployment>` reads
when the first container of the Deployment's pod started. Without a valid
date the zone is not stopped, and after the start the step fails:

```bash
date_or_fail() { python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null || { echo "date_or_fail needs Python 3.11 or later, found: $(python3 -V 2>&1)" >&2; return 1; }; python3 -c 'import sys, datetime as d; t = d.datetime.fromisoformat(sys.argv[1]); sys.exit(1) if t.tzinfo is None else print(t.astimezone(d.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$1" 2>/dev/null || { echo "no valid date: '$1'" >&2; return 1; }; }
not_before() { [[ -n $1 && -n $2 && ! $1 < $2 ]] || { echo "'$1' is empty or earlier than '$2'" >&2; return 1; }; }
container_started() {
  local sel name
  sel=$(kubectl --context "$1" -n "$2" get deploy "$3" -o go-template='{{range $k, $v := .spec.selector.matchLabels}}{{$k}}={{$v}},{{end}}') &&
    name=$(kubectl --context "$1" -n "$2" get deploy "$3" -o jsonpath='{.spec.template.spec.containers[0].name}') &&
    date_or_fail "$(kubectl --context "$1" -n "$2" get pods -l "${sel%,}" -o jsonpath="{.items[0].status.containerStatuses[?(@.name==\"$name\")].state.running.startedAt}")"
}
```

## The TRAIN renewal

Run before the stop and after the start, on zone B, by the owner of the TRAIN publication. The zone
manager runs in `ztd-train`, with its `keeper` sidecar (read on zone B on 28 December 2026). `<dir>` is an absolute path outside
the repository, and `<phase>` is `before` or `after`, so that the start does not overwrite what the
stop recorded:

```bash
mkdir -p <dir>/<phase> &&
  kubectl --context zerotrust-b -n ztd-train exec deploy/train-zone-manager -c keeper -- zone-keeper resign-now &&
  ZONE=trust.facis.cloud OUT=<dir>/<phase>/train-dns.md scripts/verify-train-dns/verify.sh &&
  date_or_fail "$(curl -sS --fail https://tspa.facis.cloud/tspa-service/tspa/v1/trust.facis.cloud/vc/trust-list | jq -r '.expirationDate // empty')" > <dir>/<phase>/trust-list-vc-expiry.txt
```

- `resign-now` fails unless the expiry of the served signatures moves. `verify.sh` fails when fewer
  than 7 days of signatures are left (`MIN_SIG_DAYS`). It writes its record to `OUT`, which by
  default is a file beside the script, in the checkout.
- The trust list's credential is renewed by the writer, not by this page: on a pass once the
  credential is older than six days (less than 24 days before its expiry, since it lasts `P30D`),
  it re-publishes the list and logs `resigned` with the expiry before and after (`expiresBefore`,
  `expiresAfter`), or `resign-failed` or `resign-refused` (`scripts/train-writer/writer.py`). Its
  expiry is always read on the credential the public entry serves
  (`deployment/helm/tspa-public/README.md`), before the stop and after the start: the
  `expirationDate` above.
- After the start the writer has made a pass once its `ready` file is newer than its container's
  start. The file sits in an `emptyDir` and the writer never removes it, so a container restarted
  in a pod that was kept shows the old file: the writer then looks ready before its first pass,
  and so does a writer that exits with status 3, each time it starts again. Once it has made a pass, the
  `curl` line above runs again, since the first read can come before that pass, and the writer's
  records since its start are saved, and filtered only once the read has worked:

  ```bash
  started=$(container_started zerotrust-b ztd-train-writer train-writer) &&
    ready=$(date_or_fail "$(kubectl --context zerotrust-b -n ztd-train-writer exec deploy/train-writer -c writer -- python3 -c 'import os, datetime as d; print(d.datetime.fromtimestamp(os.path.getmtime("/tmp/train-writer/ready"), d.timezone.utc).isoformat())')") &&
    not_before "$ready" "$started" &&
    kubectl --context zerotrust-b -n ztd-train-writer logs deploy/train-writer -c writer --since-time="$started" > <dir>/<phase>/train-writer.log &&
    { grep -E '"event":"(resigned|resign-failed|resign-refused|pass-failed|history-lost)"' <dir>/<phase>/train-writer.log || echo "none of the five lines since $started"; }
  ```

  - When a renewal was due, the last of the `resigned`, `resign-failed` and `resign-refused` lines
    is `resigned`, with an `expiresAfter` later than the expiry recorded before the stop and the
    same instant as the one served now. Any other last line, or none, fails the step: the log can
    hold less than the pod's life (read on zone B on 28 December 2026: it began at midnight, with
    no restart), so a missing line is never taken for a renewal. When none was due there is no
    `resigned` line, but a `resign-refused` or `resign-failed` still fails the step: the writer
    checks its placeholder entry on every pass, before it looks at the credential's age.
  - A `history-lost` line fails the step.
  - `pass-failed` lines are expected while OpenBao is sealed
    ([After the start](#after-the-start), step 4). One whose `ts` is later than the `ready` file's
    time means the last pass failed: the step is read again after the next pass.

## Before the stop

1. **Agree the window.** The stop's start and end, and who is the zone operator for each zone. No
   step of another window (a release, the zone window) runs while the zones are stopped or starting.
2. **Run [the TRAIN renewal](#the-train-renewal)** with `<phase>` `before`, right before the stop, so that the stop starts with
   the most time left.
3. **Record what the start is compared with**, outside the repository, since it holds addresses:
   - each zone's `kube-system` namespace UID;
   - the addresses of the LoadBalancer Services: each zone's `ztd-atls-gateway-ingress`, zone B's
     `ztd-edge` where it still has one, the OCM wallet's edge in `ztd-wallet`, the zone manager's DNS
     Service and the TSPA's public entry.
     The trust zone's own DNS records were written with the DNS address at the zone manager's first
     start, and the gateways' values hold the peer's address
     ([B → A on the zones](osc.md#b-a-on-the-zones)). A DNS address that changes means a new trust
     zone with new keys (`deployment/helm/train-zone-manager/README.md`), and a gateway address that
     changes means upgrading the gateways that name it: each is a repair, not a check;
   - `helm list -A` of each zone, with the revisions;
   - the expiry of the DNS signatures (`verify.sh`'s record in `<dir>/before`) and of the trust list's
     credential (`<dir>/before/trust-list-vc-expiry.txt`);
   - the remaining time of the OpenBao tokens, which no script reads. Each is counted from its last
     renewal that succeeded, not from the stop and not from Helm's `UPDATED` column, which a failed
     upgrade changes too.
     - The verification token ends 768 h after the start of the verification hook's last run, if
       that run succeeded. The hook's Job `ztd-verify-openbao` is kept until the next run replaces
       it, and it succeeds only when it renewed the token
       (`deployment/helm/ztd-openbao/templates/verify-hook.yaml`). Its pod, and so its log, can be
       gone (read on both zones on 28 December 2026), so the Job itself is read:

       ```bash
       [ "$(kubectl --context <context> -n ztd-mgmt get job ztd-verify-openbao -o jsonpath='{.status.succeeded}')" = 1 ] &&
         date_or_fail "$(kubectl --context <context> -n ztd-mgmt get job ztd-verify-openbao -o jsonpath='{.status.startTime}')"
       ```

       Without that success, whether the token was renewed, and so the time left, is not known.
     - The wallet's token ends 768 h after the start of the renewal CronJob's last Job that
       succeeded, which the CronJob keeps (`deployment/helm/ocm-wallet/templates/renew-cronjob.yaml`).
       The CronJob's `lastSuccessfulTime` is that Job's end, not its start:

       ```bash
       date_or_fail "$(kubectl --context zerotrust-b -n ztd-mgmt get jobs -o json | jq -r '[.items[] | select(any(.metadata.ownerReferences[]?; .name == "ocm-wallet-renew") and .status.succeeded == 1) | .status.startTime] | max // empty')"
       ```

     - The W-Stack tokens end 768 h after their install. The repository gives no read of that
       time: it is the one recorded by whoever installed them.

     A token that would end before the stop does, with its margin, is renewed first where it can
     be: the verification token by an upgrade of `ztd-openbao` with the release's own chart and
     values, since the verification hook renews it on every upgrade ([Secrets](../secrets.md)),
     checked by the hook's Job as above. The W-Stack tokens cannot be renewed, so they limit the
     stop;
   - the end of validity of each zone's attestation material:

     ```bash
     date_or_fail "$(kubectl --context <context> -n ztd-mgmt get secret cmcd-material -o jsonpath='{.metadata.annotations.ztd\.facis\.io/metadata-not-after}')"
     ```

4. **Check that the realm the Keycloak of `ztd-train` imports at start holds what the running server
   has.** That Keycloak has no volume and no external database (read on zone B on 28 December 2026):
   a change made by hand on the running server and missing from the realm it imports is lost at the
   restart.
5. **Check the TRAIN reads pass now**, so that a failure after the start is known to be new. Each
   zone gets its own directory, since the read replaces the files of a directory it is given:

   ```bash
   KUBE_CONTEXT=zerotrust-b ZONE=b scripts/train-resolve/zone-read.sh --out <dir>/before/zone-b &&
     KUBE_CONTEXT=zerotrust-a ZONE=a scripts/train-resolve/zone-read.sh --out <dir>/before/zone-a
   ```

6. **Do not stop at 00:05 UTC**, when the daily re-sign runs.

Nothing in the repository needs the workloads stopped in a given order before the cluster stops.

## After the start

Check in the order the zone is installed ([The zone layout](osc.md#2-the-zone-layout)): each layer
needs the one before it. Do zone B first, because zone A's TRAIN checks read zone B's trust list.

1. **The cluster.** All nodes `Ready`, and the `kube-system` UID and the LoadBalancer addresses equal
   to the ones recorded.
2. **SPIRE.** The server and an agent on every node are ready, and the agents are attested again:

   ```bash
   kubectl --context <context> -n spire-system exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server agent list
   ```

   A meshed pod in `Init:1/2` or `ContainerCreating` is waiting for SPIRE or istiod
   ([Troubleshooting](../troubleshooting.md)).
3. **Istio.** istiod and the CNI DaemonSet ready. On the zones the proxies take their certificates
   from SPIRE, not from istiod.
4. **OpenBao.** `ztd-openbao-0` is `Running` but not ready: it is sealed. `unseal.sh` uses the
   current context. Each command runs only if the one before it passed: a failed `use-context`
   leaves the previous zone current, and the script would unseal that one. The UID is the one
   recorded before the stop:

   ```bash
   kubectl config use-context <context> &&
     [ "$(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}')" = "<kube-system UID>" ] &&
     scripts/secrets/unseal.sh &&
     kubectl -n ztd-mgmt exec ztd-openbao-0 -c openbao -- bao status ||
     { echo "stopped: wrong zone, or OpenBao is still sealed" >&2; false; }
   ```

   `bao status` shows `Sealed false`.

   The connector and the token store log in again on their own, and their pods become ready without
   a restart ([Kubernetes auth](../secrets.md#kubernetes-auth)). For the verification service a
   refused login fails its start or the one outcome, not its readiness, so a verification service
   that started while OpenBao was sealed is checked by its logs. The OCM wallet reads its token at
   start, so its pods need no restart unless the token was issued again. The TRAIN writer logs in
   to OpenBao and reads its secrets on every pass (`scripts/train-writer/writer.py`): while OpenBao
   is sealed each pass logs `pass-failed`, and after the unseal the next pass goes through, with no
   restart.
5. **TRAIN, on zone B.** The zone manager's readiness checks that it serves the zone, not that the
   signatures are fresh. Run [the TRAIN renewal](#the-train-renewal) with `<phase>` `after`, with
   its read of the writer once the writer has made a pass, then check the did-configuration the TSPA issued at
   start. It is not recorded before the stop, since the TSPA issues it again at every start:

   ```bash
   curl -sS --fail https://tspa.facis.cloud/.well-known/did-configuration.json > <dir>/after/did-configuration.json &&
     issued=$(date_or_fail "$(jq -r '[.. | objects | .issuanceDate? | strings] | min // empty' <dir>/after/did-configuration.json)") &&
     expires=$(date_or_fail "$(jq -r '[.. | objects | .expirationDate? | strings] | min // empty' <dir>/after/did-configuration.json)") &&
     { [ "$expires" = "$(python3 -c 'import sys, datetime as d; print((d.datetime.strptime(sys.argv[1], "%Y-%m-%dT%H:%M:%SZ") + d.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$issued")" ] || { echo "expiry $expires is not 30 days after the issuance $issued" >&2; false; }; } &&
     tspa_started=$(container_started zerotrust-b ztd-train tspa-service) &&
     not_before "$issued" "$tspa_started"
   ```

   The issuance is not before the start of the TSPA's container, and the expiry is 30 days after
   it. An issuance from before that start means the TSPA did not issue it again.

   The TRAIN writer's readiness is its `ready` file, which a pass that held its Lease writes
   (`deployment/helm/train-writer/templates/deployment.yaml`, `scripts/train-writer/README.md`); a
   file left by an earlier pass makes it ready too, which is why the renewal reads the file's time.
   A writer that exits with status 3 (`history-lost`) cannot follow its history: its checkpoint is
   more than 200 first-parent commits back, or no longer on the first-parent history, for example
   after a force push or after the branch was fast-forwarded to one that had merged the candidate
   (`scripts/train-writer/writer.py`). Such a writer never writes its `ready` file again, so the
   renewal's read stops before the log; its `history-lost` line is in the log of the container
   before the restart (`kubectl logs --previous`). It needs the operator recovery in
   `scripts/train-writer/README.md`.
6. **The TRAIN reads**, zone B first, then zone A, as before the stop:

   ```bash
   KUBE_CONTEXT=zerotrust-b ZONE=b scripts/train-resolve/zone-read.sh --out <dir>/after/zone-b &&
     KUBE_CONTEXT=zerotrust-a ZONE=a scripts/train-resolve/zone-read.sh --out <dir>/after/zone-a
   ```

7. **The gateways.** The attested gateway's startup check fails closed (exit 2 or 3), and its
   `/healthz` opens only after the check passes ([aTLS gateway](../atls-gateway.md)). Attestation
   material past its end of validity fails it, and a restart does not renew it: that needs a new
   release. The check of a gateway's own measurement in TRAIN at start does not run on the zones
   yet: the images the zone files pin predate it ([Publishing to TRAIN](../train-publish.md)).
8. **Admission.** The image verifier's cache is empty after a start. Its first answers can come
   too late, and a pod creation in a namespace under the admission label is refused with
   `ADM-PROVIDER-DOWN`. The controllers try again within seconds. A `helm upgrade` refused this
   way is run again.
9. **The read-only checks** of each zone, with `--zone zone-a` or `--zone zone-b`:

   ```bash
   KUBE_CONTEXT=<context> EXPECTED_CLUSTER_UID=<kube-system UID> \
     scripts/verify-zone-dependencies/check.sh --manifest <manifest dir> --tag <release tag> --zone <zone-a|zone-b>
   ```

   Zone A adds the `--known` options of `scripts/verify-zone-dependencies/README.md`. After the
   first call from zone A to zone B has gone over the attested channel, the channel's record at both
   ends:

   ```bash
   ZONE_A_CONTEXT=zerotrust-a ZONE_B_CONTEXT=zerotrust-b scripts/verify-atls-gateway/zone-record.sh --out <dir>/after/channel
   ```

   It passes only on a channel recorded as established at both ends, and the gateways' pods are new,
   so before that call it fails.

**Do not** use the following as checks after a start. Each one changes the zone:

- `scripts/install-zone/install.sh install`. It upgrades releases back to the committed values and
  replaces changes made at install time (`scripts/install-zone/README.md`).
- `verify-mesh-identity`, which uninstalls the zone.
- `verify-observability`, which stops the SPIRE server, an agent and a node collector, and then
  restores them.
- An uninstall of any release. A LoadBalancer address does not survive one on this cloud.

## The rehearsal on zone B

Before any stop of the zones, however short, zone B is stopped and started once with this page.
The rehearsal records the time each step took, and these points:

- that the nodes, the volumes and the LoadBalancer addresses come back the same;
- that OpenBao comes back sealed with its data, and is ready after `unseal.sh`;
- that the zone's tokens keep their remaining lifetime across the stop;
- that the TRAIN renewal and the writer's cycle pass;
- that zone A's TRAIN read passes against zone B afterwards;
- that it ends with a new call from zone A to zone B answered 200, the A → B call of
  [The attested channel between the zones](osc.md#the-attested-channel-between-the-zones).

A rehearsal shorter than 4 hours does not show what happens once the SVIDs have expired, and one
shorter than 24 hours does not show SPIRE's CA after it has expired. Neither does it show a lapsed
DNS signature, trust-list credential or attestation material. Those are covered only by the
renewals and the records above.

## Not stated in the repository

- Whether the provider's stop keeps the nodes, the volumes and the LoadBalancer addresses. Only an
  uninstall is described ([B → A on the zones](osc.md#b-a-on-the-zones)).
- What SPIRE does after a stop longer than the SVIDs' 4 hours or the CA's 24 hours: the SPIRE outage
  proofs ran for minutes, on kind. Whether the current SPIRE values still give a 24 hour CA.
- Whether OpenBao counts token lifetimes while the server is stopped.
- A script that reads the remaining time of a zone's OpenBao tokens.
- A start order for the workloads. The controllers start them as they come; the checks above follow
  the install order.
