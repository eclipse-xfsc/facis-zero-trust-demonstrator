# tcr — service, Running
- Real role: the zone's TRAIN Trust Content Resolver, `java -jar /app/tcr.jar` (Spring Boot 3.5.16) configured whole by SPRING_APPLICATION_JSON plus /etc/tcr/{logback.xml,uni-resolver-config.json,root-anchors} (deployment/helm/tcr/templates/tcr.yaml:12-52, 99-129).
- Earlier logback failure: the image's default logback-spring.xml writes ./logs/; the chart replaces it with a console-only /etc/tcr/logback.xml (logging.config), reproduced here.
- Test config: ConfigMap ztd-ic-tcr-config = the chart's rendered config with port 8087, dns.hosts 192.0.2.53 (TEST-NET, unreachable by design), the IANA root DS anchors from values.yaml, did:web driver template; JAVA_TOOL_OPTIONS `-Djava.io.tmpdir=/tmp -Xmx768m`; uid 65532, read-only root, /tmp emptyDir; limit 1536Mi.
- Local docker (--network none, same env/files, --read-only, cap-drop ALL, -m 1536m): running, 0 restarts after > 260 s.
  - `Tomcat started on port 8087 (http) with context path '/'`
  - `Started TCRServiceApplication in 12.159 seconds`
  - GET /actuator/health -> `HTTP/1.1 200` `{"status":"UP",...}`
- Expected cluster outcome: Running service (resolutions would fail without DNS egress, but startup and health need none).
