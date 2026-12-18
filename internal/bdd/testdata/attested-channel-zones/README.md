# Fixture: a record of the attested channel on the zones

**This is a fixture, not a run on the zones.** Its digests and bindings are a made-up repeated hex
pattern, its TRAIN entries made-up identifiers and its trust list's location a name under `.example`.
It is never evidence and is never placed under `docs/evidences/`.

It is the output of the matching case of `scripts/verify-atls-gateway/zone-record_test.sh`, which runs
`scripts/verify-atls-gateway/zone-record.sh` against a stand-in `kubectl` serving canned gateway logs;
that test fails when the script's output and these files differ, the times and the `fixture` note of
`environment.json` aside. `UPDATE_FIXTURE=1 scripts/verify-atls-gateway/zone-record_test.sh` rewrites
it. The gateway identities are the zones' as the zone files give them
(`deployment/helm/ztd/zones/zone-a.yaml` and `zone-b.yaml`, `zone.trustDomain`).

| File | Holds |
|---|---|
| `decisions-a-egress.jsonl` | zone A's attested egress decisions, one JSON object per line: an established decision with the gateway event's fields only, any other with its role, decision and reason only |
| `decisions-b-ingress.jsonl` | zone B's attested ingress decisions, in the same form |
| `environment.json` | the proof's name (`attested-channel-zones`), start and end, the CMC version, each zone's attested gateway image digest, the count of failures, and the `fixture` note |
| `verdict.txt` | one PASS or FAIL line per check, ending in the verdict line |

`TestZoneRecordDecider` (`internal/bdd/attested_channel_decide_test.go`) accepts this fixture and
refuses copies of it with one fact changed. The row's steps refuse it as a fixture when it is named in
`BDD_ATLS_ZONE_RECORD`, unless the unit test that passes it allows it (`TestReportFormatSteps`).
