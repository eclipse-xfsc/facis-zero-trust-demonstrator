# tsa-git
- Role: native sidecar `git` in the TSA pod: creates an empty bootstrap repo and execs `git daemon` on 127.0.0.1:9418 (helm/tsa-policy/templates/workload.yaml:55-77). The image entrypoint `git` is overridden by the chart's own `sh -ec` command, reproduced verbatim.
- Pod: that command, HOME=/srv, emptyDir at /srv, the chart's startupProbe (`git ls-remote -q git://127.0.0.1/bootstrap`); no config/secrets needed.
- Local docker (--network none, no-new-privileges, read-only rootfs, tmpfs /srv uid 65532): Running after 72 s, 0 restarts; `git ls-remote -q git://127.0.0.1/bootstrap` inside the container rc=0, listing HEAD and refs/heads/main.
- The daemon logs nothing on success.
- Expected cluster outcome: Running service (startupProbe passes).
