# estserver - service
- Role: the zone's enrolment server (CMC estserver v0.9.15), serving the signed reference metadata over TLS on :9000, enrolling nothing (deployment/helm/estserver/templates/estserver.yaml:21 config, :78 args, :79-108 mounts).
- Pod runs: `/estserver --config /etc/estserver/estserver.json` with the chart's exact config (TLS pair doubles as EST CA slot, token auth with an empty token dir).
- Test config: fresh throwaway self-signed P-256 TLS pair (SAN estserver.ztd-imagecheck.svc.cluster.local, made like scripts/install-zone/install.sh:1607-1611) in Secret `-tls`;
  metadata = the unsigned manifest.json / image-description.json from `attestation-provision render` of zone-a (ConfigMap `-metadata`, subPath mounts as in the chart); tokens = memory emptyDir.
- Local docker (`--network none --read-only`, tmpfs tokens): Running for 113 s, 0 restarts. Logs:
  `Starting EST server..` / `Serving Directory: /srv/metadata-signed` / `Waiting for EST requests on 0.0.0.0:9000 (https)`.
- Expected cluster outcome: Running service. The served metadata is unsigned test data; estserver does not validate it.
