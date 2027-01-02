# cmcd - service
- Role: the zone's attester, CMC cmcd v0.9.15 gRPC API on :9955, `--config /etc/cmcd/cmcd.json` (deployment/helm/cmcd/templates/cmcd.yaml:25 config, :102 args, :104-105 env).
- Pod runs: `/cmcd --config /etc/cmcd/cmcd.json` with the chart's exact config keys (sw driver, ctr log, metadata URL, rootCas, est enrollment never contacted), SSL_CERT_FILE/SSL_CERT_DIR as in the chart.
- Test config: measurements.json rendered by `attestation-provision render --zone deployment/attestation/zone-a.json` (repo tool, built locally); metadata-ca.pem and estserver-ca.pem = a fresh throwaway test CA cert (no key shipped); metadataUrl https://estserver.ztd-imagecheck.svc.cluster.local:9000/metadata-signed (nothing there); /var/cmcd = emptyDir.
- The chart's init container `wait-for-metadata` (curl image, not in missing.txt) is omitted: cmcd "starts all the same without it" (cmcd.yaml:79).
- Local docker (`--network none --read-only`, tmpfs /var/cmcd uid 65532): Running for 144 s, 0 restarts. Logs:
  `Running cmc v0.9.15` / `failed to fetch .../metadata-signed ... network is unreachable` / `failed to retrieve any metadata` / `Performing SW provisioning` / `Waiting for grpc requests on [::]:9955`.
- Expected cluster outcome: Running service (DNS lookup fails instead of "network unreachable"; same path). Its evidence would not verify without metadata: not part of this check.
