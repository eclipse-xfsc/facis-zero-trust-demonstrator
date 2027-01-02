# train-zone-manager — service, Running
- Real role: container `zone-manager` of deployment/helm/train-zone-manager/templates/deployment.yaml:88-130: the image CMD (`script.sh $PORT_ENV`) starting NSD (authoritative DNS for the trust zone) and the zone-manager API (gunicorn :16001), zone settings from ConfigMap env (templates/config.yaml), auth.conf from a Secret via subPath.
- Pod runs the image CMD unchanged, as root with the chart's capability set (drop ALL; add NET_BIND_SERVICE, SETUID, SETGID, CHOWN, FOWNER, DAC_OVERRIDE, KILL, all within PSS baseline), allowPrivilegeEscalation false. Only the main container; the chart's restore/address init containers and keeper sidecar are left out (address needs the API server; restore/keeper need the backup PVC).
- Test config: zone trust.ztd.test, all server IPs 192.0.2.53 (TEST-NET), auth.conf with ISSUER_URL https://issuer.invalid (the same throwaway the Dockerfile self-check and scripts/train-zone-manager/image_test.sh use); /var/lib/zonemgr and /run/nsd on emptyDir.
- Local docker (--network none, same env/caps/mounts, no-new-privileges): running, 0 restarts after > 240 s; `zone-ready` (the chart's readiness probe) exit 0.
  - `nsd is running.` / `ZONE MANAGER SERVICE STARTED`
  - `Listening at: http://0.0.0.0:16001`; DS printed once: `trust.ztd.test. 3600 IN DS ...`
- Expected cluster outcome: Running service, ready (no network needed: zone created and signed locally).
