{{- define "gateway.validate" -}}
{{- $v := .Values -}}
{{- if eq $v.egress.enabled $v.ingress.enabled -}}{{ fail "exactly one of egress.enabled and ingress.enabled: a release is one role" }}{{- end -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" $v.image.digest) -}}{{ fail "image.digest must be a sha256 digest" }}{{- end -}}
{{- if hasKey $v.podAnnotations "proxy.istio.io/config" -}}{{ fail "podAnnotations: proxy.istio.io/config is refused at admission in a plane namespace (zone-policy)" }}{{- end -}}
{{- if $v.egress.enabled -}}
{{- if not $v.trustDomain -}}{{ fail "trustDomain is required for the egress role" }}{{- end -}}
{{- if empty $v.egress.callers -}}{{ fail "egress.callers: at least one caller" }}{{- end -}}
{{- range $v.egress.callers -}}
{{- if or (not .serviceAccount) (empty .podSelector) -}}{{ fail "every egress caller needs serviceAccount and podSelector" }}{{- end -}}
{{- include "gateway.caller" (list "egress.callers" .) -}}
{{- end -}}
{{- include "gateway.trustDomain" $v.trustDomain -}}
{{- $p := $v.egress.peer -}}
{{- if not $p.name -}}{{ fail "egress.peer.name is required" }}{{- end -}}
{{- if $v.egress.channel.enabled -}}
{{- if not $p.serverName -}}{{ fail "egress.peer.serverName is required in the channel mode: the DNS name on the peer entry's certificate" }}{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$" $p.serverName) -}}{{ fail "egress.peer.serverName must be a DNS name in the channel mode, not an address" }}{{- end -}}
{{- if regexMatch "^[0-9.]+$" $p.serverName -}}{{ fail "egress.peer.serverName must be a DNS name in the channel mode, not an address" }}{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]*[a-z0-9])?$" (toString $v.egress.channel.service)) -}}{{ fail "egress.channel.service must be the attested egress Service of this namespace" }}{{- end -}}
{{- include "gateway.port" (list "egress.channel.port" $v.egress.channel.port) -}}
{{- $d := $v.egress.channel.dns -}}
{{- if or (not $d.namespace) (empty $d.podSelector) (empty $d.ports) -}}{{ fail "egress.channel.dns needs namespace, podSelector and ports" }}{{- end -}}
{{- range $d.ports -}}{{- include "gateway.port" (list "egress.channel.dns.ports" .) -}}{{- end -}}
{{- $mc := toString $v.egress.channel.maxConnections -}}
{{- if or (not (regexMatch "^[1-9][0-9]{0,2}$" $mc)) (ge (atoi $mc) 128) -}}{{ fail "egress.channel.maxConnections must be an integer from 1 to 127: the attested gateway accepts at most 128 connections per role" }}{{- end -}}
{{- else -}}
{{- if not (regexMatch "^([0-9]{1,3}\\.){3}[0-9]{1,3}$" $p.address) -}}{{ fail "egress.peer.address must be the peer entry's IPv4 address" }}{{- end -}}
{{- include "gateway.port" (list "egress.peer.port" $p.port) -}}
{{- end -}}
{{- if not (contains "BEGIN CERTIFICATE" $p.caCert) -}}{{ fail "egress.peer.caCert must hold the PEM CA certificate of the peer entry" }}{{- end -}}
{{- if and $p.connectTimeout (not (regexMatch "^[1-9][0-9]*(ms|s)$" (toString $p.connectTimeout))) -}}{{ fail "egress.peer.connectTimeout must be a duration in ms or s, e.g. 15s" }}{{- end -}}
{{- $mcd := include "gateway.maxConnectionSeconds" . -}}
{{- if and $v.egress.channel.enabled (ge (atoi $mcd) 870) -}}{{ fail "egress.peer.maxConnectionDuration must be below 14m30s in the channel mode: the channel's 15 minutes minus the route's 30 s, so a connection ends before its channel is cut" }}{{- end -}}
{{- $tn := $v.egress.tunnel -}}
{{- if $tn.enabled -}}
{{- if not $v.egress.channel.enabled -}}{{ fail "egress.tunnel needs egress.channel.enabled: outside the channel mode `peer` is the peer entry's address outside the cluster, and the trust-list read would leave the attested channel" }}{{- end -}}
{{- include "gateway.authority" (list "egress.tunnel.authority" $tn.authority) -}}
{{- include "gateway.port" (list "egress.tunnel.port" $tn.port) -}}
{{- if eq (toString $tn.port) (toString $v.egress.port) -}}{{ fail "egress.tunnel.port must differ from egress.port: the tunnel port is opaque to the sidecars, the application port is HTTP" }}{{- end -}}
{{- $c := $tn.caller -}}
{{- if or (not (kindIs "map" $c)) (not $c.serviceAccount) (empty $c.podSelector) -}}{{ fail "egress.tunnel.caller needs serviceAccount and podSelector: the zone's entry, the tunnel's one caller" }}{{- end -}}
{{- include "gateway.caller" (list "egress.tunnel.caller" $c) -}}
{{- /* One workload, by its name label: another label alone (a part-of, a tier) could be carried by many. */ -}}
{{- if not (hasKey $c.podSelector "app.kubernetes.io/name") -}}{{ fail "egress.tunnel.caller.podSelector must name the caller's workload by app.kubernetes.io/name: the zone's entry, the tunnel's one caller" }}{{- end -}}
{{- $sd := include "gateway.tunnelStreamSeconds" . -}}
{{- if ge (atoi $sd) 870 -}}{{ fail "egress.tunnel.maxStreamDuration must be below 14m30s: a tunnel ends before the attested channel under it is cut (15 minutes)" }}{{- end -}}
{{- end -}}
{{- end -}}
{{- if and $v.egress.tunnel.enabled (not $v.egress.enabled) -}}{{ fail "egress.tunnel is a mode of the egress role" }}{{- end -}}
{{- if and $v.ingress.tunnel.enabled (not $v.ingress.enabled) -}}{{ fail "ingress.tunnel is a mode of the ingress role" }}{{- end -}}
{{- if and $v.egress.channel.enabled (not $v.egress.enabled) -}}{{ fail "egress.channel is a mode of the egress role" }}{{- end -}}
{{- if and $v.ingress.behindChannel.enabled (not $v.ingress.enabled) -}}{{ fail "ingress.behindChannel is a mode of the ingress role" }}{{- end -}}
{{- if $v.ingress.enabled -}}
{{- if $v.ingress.behindChannel.enabled -}}
{{- if or (not $v.ingress.tlsSecret) (not $v.ingress.upstream.name) -}}{{ fail "ingress.tlsSecret and ingress.upstream.name are required" }}{{- end -}}
{{- if not $v.trustDomain -}}{{ fail "trustDomain is required behind the channel: the attested ingress's principal" }}{{- end -}}
{{- include "gateway.trustDomain" $v.trustDomain -}}
{{- if ne (toString $v.ingress.service.type) "ClusterIP" -}}{{ fail "ingress.service.type must be ClusterIP behind the channel: the zone's public address belongs to the attested ingress" }}{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]*[a-z0-9])?$" (toString $v.ingress.behindChannel.serviceAccount)) -}}{{ fail "ingress.behindChannel.serviceAccount must be the attested ingress's service account" }}{{- end -}}
{{- else if or (not $v.ingress.tlsSecret) (not $v.ingress.upstream.name) (empty $v.ingress.sourceRanges) -}}{{ fail "ingress.tlsSecret, ingress.upstream.name and ingress.sourceRanges are required" }}{{- end -}}
{{- include "gateway.port" (list "ingress.port" $v.ingress.port) -}}
{{- $a := $v.ingress.peerAllowList -}}
{{- if $a.enabled -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" $a.image.digest) -}}{{ fail "ingress.peerAllowList.image.digest must be a sha256 digest" }}{{- end -}}
{{- if not (has $a.zone (list "a" "b")) -}}{{ fail "ingress.peerAllowList.zone must be a or b" }}{{- end -}}
{{- /* https only, as the reader: `connector admit-peers` refuses to start with any other scheme. */ -}}
{{- if not (regexMatch "^https://[^/]+" (toString $a.tspaUrl)) -}}{{ fail "ingress.peerAllowList.tspaUrl must be an https URL: the trust-list reader fetches https only and refuses to start with another scheme" }}{{- end -}}
{{- if and $a.proxy (not (regexMatch "^http://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*:[1-9][0-9]{0,4}$" (toString $a.proxy))) -}}{{ fail "ingress.peerAllowList.proxy must be http://host:port, the zone gateway's tunnel port" }}{{- end -}}
{{- if or (not $a.framework) (not (hasPrefix "did:web:" $a.issuerDid)) -}}{{ fail "ingress.peerAllowList.framework and a did:web issuerDid are required" }}{{- end -}}
{{- if not (contains "BEGIN CERTIFICATE" $a.clientCaCert) -}}{{ fail "ingress.peerAllowList.clientCaCert must hold the PEM CA certificate of the counter-connectors" }}{{- end -}}
{{- if empty $a.egress -}}{{ fail "ingress.peerAllowList.egress: the lane to the trust list is required" }}{{- end -}}
{{- /* Every rule names its destinations and its ports: a rule without them would open every address or
port. A destination is selectors only: the entry has no lane out of the cluster (ZT-25). Zone A's entry
reads through its zone gateway's tunnel port (peerAllowList.proxy), by a selector of the zone gateway. */ -}}
{{- range $r := $a.egress -}}
{{- if not (and (kindIs "map" $r) (kindIs "slice" $r.to) $r.to (kindIs "slice" $r.ports) $r.ports) -}}{{ fail "ingress.peerAllowList.egress: every rule names its destinations (to) and its ports: a rule without them opens every address or port" }}{{- end -}}
{{- range $t := $r.to -}}
{{- if or (not (kindIs "map" $t)) (hasKey $t "ipBlock") (not (or (hasKey $t "podSelector") (hasKey $t "namespaceSelector"))) -}}{{ fail "ingress.peerAllowList.egress: a destination is selectors (podSelector, namespaceSelector), never an address: the entry has no lane out of the cluster; zone A's entry reads through its zone gateway's tunnel port (peerAllowList.proxy)" }}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $t := $v.ingress.tunnel -}}
{{- if $t.enabled -}}
{{- if not $a.enabled -}}{{ fail "ingress.tunnel needs ingress.peerAllowList.enabled: the client certificate and the allow list decide on every tunnel" }}{{- end -}}
{{- if not $v.ingress.behindChannel.enabled -}}{{ fail "ingress.tunnel needs ingress.behindChannel.enabled: only the attested channel carries the tunnel" }}{{- end -}}
{{- include "gateway.authority" (list "ingress.tunnel.authority" $t.authority) -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]*[a-z0-9])?$" (toString $t.service)) -}}{{ fail "ingress.tunnel.service must be the Service name of TRAIN's public read-only entry" }}{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]*[a-z0-9])?$" (toString $t.namespace)) -}}{{ fail "ingress.tunnel.namespace must be the namespace of TRAIN's public read-only entry" }}{{- end -}}
{{- include "gateway.port" (list "ingress.tunnel.port" $t.port) -}}
{{- if has (toString $t.service) (list "tspa" "tspa-service") -}}{{ fail (printf "ingress.tunnel.service: never %s, the TSPA's API: the tunnel ends at TRAIN's public read-only entry only" $t.service) }}{{- end -}}
{{- if eq (toString $t.port) "16003" -}}{{ fail "ingress.tunnel.port: never 16003, the TSPA's API port: the tunnel ends at TRAIN's public read-only entry only" }}{{- end -}}
{{- /* The end is fixed, not a list of what it may not be: the Service of TRAIN's public read-only entry,
ztd-train/tspa-public, on a port of that Service; and with the tunnel every lane of the entry out of its
namespace has the shape of a lane to that Service's pods (the namespace ztd-train by its name, a podSelector
of matchLabels, single TCP ports, never 16003), since the lane carries the peer's tunnelled read. Which pods
the labels select is not known to a render: that is the operator's read on the zone. */ -}}
{{- $end := include "gateway.tunnelEnd" . | fromJson -}}
{{- if or (ne (toString $t.service) $end.service) (ne (toString $t.namespace) $end.namespace) -}}{{ fail (printf "ingress.tunnel ends at %s/%s, not at the Service %s of %s: the tunnel's end is fixed, the Service %s of the namespace %s (TRAIN's public read-only entry)" $t.namespace $t.service $end.service $end.namespace $end.service $end.namespace) }}{{- end -}}
{{- $ns := dict "matchLabels" (dict "kubernetes.io/metadata.name" $end.namespace) | toJson -}}
{{- range $r := $a.egress -}}
{{- range $d := $r.to -}}
{{- $ps := $d.podSelector -}}
{{- if or (ne (len $d) 2) (ne (toJson $d.namespaceSelector) $ns) (not (kindIs "map" $ps)) (ne (len $ps) 1) (not (kindIs "map" $ps.matchLabels)) (empty $ps.matchLabels) -}}{{ fail (printf "ingress.peerAllowList.egress: on an entry that ends the tunnel every destination is the pods of TRAIN's public read-only entry: a namespaceSelector of the namespace %s by kubernetes.io/metadata.name and a podSelector of matchLabels; another namespace, every namespace or every pod is refused, since the lane carries the peer's tunnelled read" $end.namespace) }}{{- end -}}
{{- range $k, $val := $ps.matchLabels -}}{{- include "gateway.label" (list "ingress.peerAllowList.egress" $k $val) -}}{{- end -}}
{{- end -}}
{{- range $q := $r.ports -}}
{{- if or (not (kindIs "map" $q)) (ne (toString (get $q "protocol")) "TCP") (hasKey $q "endPort") -}}{{ fail "ingress.peerAllowList.egress: on an entry that ends the tunnel a lane's port is one TCP port of the public entry's pods, by its number" }}{{- end -}}
{{- include "gateway.port" (list "ingress.peerAllowList.egress ports" (get $q "port")) -}}
{{- if eq (toString (get $q "port")) "16003" -}}{{ fail "ingress.peerAllowList.egress: never the port 16003, the TSPA's API port, on an entry that ends the tunnel" }}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The one end of the trust-list tunnel: the Service of TRAIN's public read-only entry. The zones and the
kind composition's stand-in carry this name and namespace. */}}
{{- define "gateway.tunnelEnd" -}}{{ dict "service" "tspa-public" "namespace" "ztd-train" | toJson }}{{- end -}}

{{/* A caller, (list <value name> <caller>): one service account by its exact name and its pods by labels with
values. The account goes into a mesh principal, where a `*` is a wildcard (`*`, `ztd-*`), and an empty
label selector is every pod of the namespace. */}}
{{- define "gateway.caller" -}}
{{- $name := index . 0 -}}{{- $c := index . 1 -}}
{{- if or (not (kindIs "string" $c.serviceAccount)) (not (regexMatch "^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$" $c.serviceAccount)) -}}{{ fail (printf "%s: serviceAccount must be one service account's exact name: a wildcard or an empty name would admit other identities" $name) }}{{- end -}}
{{- if or (not (kindIs "map" $c.podSelector)) (empty $c.podSelector) -}}{{ fail (printf "%s: podSelector must be labels with values: an empty selector is every pod of the namespace" $name) }}{{- end -}}
{{- range $k, $val := $c.podSelector -}}{{- include "gateway.label" (list $name $k $val) -}}{{- end -}}
{{- end -}}

{{/* One label, (list <value name> <key> <value>): a label key and a non-empty label value, as Kubernetes
writes them. */}}
{{- define "gateway.label" -}}
{{- $name := index . 0 -}}{{- $k := index . 1 -}}{{- $val := index . 2 -}}
{{- if or (not (regexMatch "^([a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?/)?[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" (toString $k))) (not (kindIs "string" $val)) (not (regexMatch "^[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" (toString $val))) -}}{{ fail (printf "%s: the label %v: %v is not a label key with a non-empty label value: a selector names labels exactly, never a wildcard or an empty value" $name $k $val) }}{{- end -}}
{{- end -}}

{{/* The mesh trust domain, the first part of every principal the chart renders: a name, never a wildcard. */}}
{{- define "gateway.trustDomain" -}}
{{- if or (not (kindIs "string" .)) (not (regexMatch "^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$" .)) -}}{{ fail "trustDomain must be the mesh's trust domain, a name of lower-case letters, digits, dots and dashes: it is the first part of every principal the chart admits, where a wildcard would admit other meshes' identities" }}{{- end -}}
{{- end -}}

{{/* An exact CONNECT authority: one host name and port, never a list, a wildcard or an address range. */}}
{{- define "gateway.authority" -}}
{{- $name := index . 0 -}}{{- $a := index . 1 -}}
{{- if or (not (kindIs "string" $a)) (not (regexMatch "^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*:[1-9][0-9]{0,4}$" $a)) -}}{{ fail (printf "%s must be exactly one authority, host:port (the TRAIN public entry's name and port)" $name) }}{{- end -}}
{{- include "gateway.port" (list $name (last (splitList ":" $a))) -}}
{{- end -}}

{{/* A policy port is one TCP port, 1-65535: a zero, empty or absent port would open every port. */}}
{{- define "gateway.port" -}}
{{- $name := index . 0 -}}{{- $p := toString (index . 1) -}}
{{- if not (regexMatch "^[1-9][0-9]{0,4}$" $p) -}}{{ fail (printf "%s must be one TCP port, 1-65535" $name) }}{{- end -}}
{{- if gt (atoi $p) 65535 -}}{{ fail (printf "%s must be one TCP port, 1-65535" $name) }}{{- end -}}
{{- end -}}

{{/* The peer cluster's maximum connection duration, in seconds: egress.peer.maxConnectionDuration (<n>m,
<n>s or <n>m<n>s, at most four digits each, so the sum cannot wrap), 14m when empty in the channel mode,
nothing when empty in the direct mode. */}}
{{- define "gateway.maxConnectionSeconds" -}}
{{- $v := .Values -}}
{{- $d := toString ($v.egress.peer.maxConnectionDuration | default "") -}}
{{- if and (not $d) $v.egress.channel.enabled -}}{{- $d = "14m" -}}{{- end -}}
{{- if $d -}}
{{- if not (regexMatch "^([0-9]{1,4}m)?([0-9]{1,4}s)?$" $d) -}}{{ fail "egress.peer.maxConnectionDuration must be a duration in m and s of at most four digits each, e.g. 14m" }}{{- end -}}
{{- $total := add (mul (atoi (trimSuffix "m" (regexFind "^[0-9]+m" $d))) 60) (atoi (trimSuffix "s" (regexFind "[0-9]+s$" $d))) -}}
{{- if lt $total 1 -}}{{ fail "egress.peer.maxConnectionDuration must be a duration in m and s, e.g. 14m" }}{{- end -}}
{{- $total -}}
{{- end -}}
{{- end -}}

{{/* The tunnel's maximum stream duration, in seconds: egress.tunnel.maxStreamDuration (<n>m, <n>s or
<n>m<n>s, at most four digits each), 5m when empty. */}}
{{- define "gateway.tunnelStreamSeconds" -}}
{{- $d := toString (.Values.egress.tunnel.maxStreamDuration | default "5m") -}}
{{- if not (regexMatch "^([0-9]{1,4}m)?([0-9]{1,4}s)?$" $d) -}}{{ fail "egress.tunnel.maxStreamDuration must be a duration in m and s of at most four digits each, e.g. 5m" }}{{- end -}}
{{- $total := add (mul (atoi (trimSuffix "m" (regexFind "^[0-9]+m" $d))) 60) (atoi (trimSuffix "s" (regexFind "[0-9]+s$" $d))) -}}
{{- if lt $total 1 -}}{{ fail "egress.tunnel.maxStreamDuration must be a duration in m and s, e.g. 5m" }}{{- end -}}
{{- $total -}}
{{- end -}}

{{/* The subject alternative name checked on the peer entry's certificate. */}}
{{- define "gateway.peerName" -}}{{ default .Values.egress.peer.address .Values.egress.peer.serverName }}{{- end -}}

{{/* One JSON line per request on stdout: the record that application traffic crossed the zone boundary
here. No credential, body or header beyond these is logged. Called with (dict "role" <role>) or, for the
egress role, (dict "role" <role> "peer" <server name>): `peer` names the peer entry in both egress modes,
since `upstream` is the local attested egress Service's address in the channel mode. "authority" true adds
the request's authority, which a tunnel's record (a CONNECT has no path) is told apart by. "tls" UPSTREAM
or DOWNSTREAM adds the TLS version of the hop between the zone gateway and the entry, on the side this
gateway is (in the channel and behind-channel modes; the hop is pinned to TLS 1.3 in every mode). */}}
{{- define "gateway.accessLog" -}}
access_log:
  - name: envoy.access_loggers.stdout
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
      log_format:
        json_format:
          time: "%START_TIME%"
          role: {{ .role | quote }}
          {{- if .peer }}
          peer: {{ .peer | quote }}
          {{- end }}
          method: "%REQ(:METHOD)%"
          {{- if .authority }}
          authority: "%REQ(:AUTHORITY)%"
          {{- end }}
          path: "%REQ(:PATH)%"
          {{- with .tls }}
          tls: {{ printf "%%%s_TLS_VERSION%%" . | quote }}
          {{- end }}
          status: "%RESPONSE_CODE%"
          flags: "%RESPONSE_FLAGS%"
          upstream: "%UPSTREAM_HOST%"
          user_agent: "%REQ(USER-AGENT)%"
          request_id: "%REQ(X-REQUEST-ID)%"
{{- end -}}
