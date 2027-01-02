{{- define "atls-gateway.validate" -}}
{{- $v := .Values -}}
{{- if not (regexMatch "^ztd-[a-z0-9-]+$" $v.name) -}}{{ fail "name must match ^ztd-[a-z0-9-]+$ (the zone's naming rule)" }}{{- end -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" $v.image.digest) -}}{{ fail "image.digest must be a sha256 digest" }}{{- end -}}
{{- if and (not $v.ingress.enabled) (not $v.egress.enabled) -}}{{ fail "at least one of ingress.enabled and egress.enabled: a release without a role serves nothing" }}{{- end -}}
{{- include "atls-gateway.port" (list "healthPort" $v.healthPort) -}}
{{- if hasKey $v.podAnnotations "proxy.istio.io/config" -}}{{ fail "podAnnotations: proxy.istio.io/config is refused at admission in a plane namespace (zone-policy)" }}{{- end -}}
{{- if hasKey $v.podAnnotations "sidecar.istio.io/proxyImage" -}}{{ fail "podAnnotations: sidecar.istio.io/proxyImage is refused at admission in a plane namespace (zone-policy); a namespace's own proxy runtime comes from the injector" }}{{- end -}}
{{- if not $v.tlsSecret -}}{{ fail "tlsSecret is required: the gateway's zone certificate" }}{{- end -}}
{{- if not (contains "BEGIN CERTIFICATE" $v.trustCaCert) -}}{{ fail "trustCaCert must hold the PEM CA certificate(s) of the zones' gateway certificates" }}{{- end -}}
{{- if not (regexMatch "^[^:/ ]+:[0-9]{1,5}$" $v.cmcd.address) -}}{{ fail "cmcd.address must be host:port of the zone's cmcd" }}{{- end -}}
{{- if $v.attestation.enabled -}}
{{- if not (and (kindIs "map" $v.attestation.zone) $v.attestation.zone.zone) -}}{{ fail "attestation.zone must be the zone's attestation configuration (deployment/attestation/<zone>.json)" }}{{- end -}}
{{- if not (contains "BEGIN CERTIFICATE" $v.attestation.metadataCaCert) -}}{{ fail "attestation.metadataCaCert must hold the PEM metadata CA certificate" }}{{- end -}}
{{- if lt (int $v.attestation.timeoutSeconds) 1 -}}{{ fail "attestation.timeoutSeconds must be at least 1" }}{{- end -}}
{{- end -}}
{{- if $v.train.enabled -}}
{{- if not $v.attestation.enabled -}}{{ fail "train.enabled needs attestation.enabled: the gateway asks TRAIN for its own measurement, from the evidence its startup check verifies, before it serves" }}{{- end -}}
{{- $tcr := toString $v.train.tcr -}}
{{- if not (regexMatch "^https?://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$" $tcr) -}}{{ fail "train.tcr must be the resolver's origin by name, scheme and host only, e.g. http://tcr.ztd-mgmt.svc.cluster.local:8080" }}{{- end -}}
{{- if regexMatch "^https?://[0-9.]+(:[0-9]+)?$" $tcr -}}{{ fail "train.tcr must name the resolver by Service name, never an address" }}{{- end -}}
{{- if and (hasPrefix "https://" $tcr) (not (contains "BEGIN CERTIFICATE" $v.train.caCert)) -}}{{ fail "train.caCert must hold the PEM CA certificate of the resolver for an https origin" }}{{- end -}}
{{- if and (hasPrefix "http://" $tcr) $v.train.caCert -}}{{ fail "train.caCert needs an https train.tcr" }}{{- end -}}
{{- if lt (int $v.train.ttlSeconds) 1 -}}{{ fail "train.ttlSeconds must be at least 1" }}{{- end -}}
{{- if or (lt (int $v.train.resolveTimeoutSeconds) 1) (gt (int $v.train.resolveTimeoutSeconds) 9) -}}{{ fail "train.resolveTimeoutSeconds must be 1 to 9, below the handshake timeout (10 s)" }}{{- end -}}
{{- range $v.train.pointers -}}
{{- if not (regexMatch "^[a-z0-9.-]+$" (toString .)) -}}{{ fail "train.pointers must be lowercase DNS names, the zone domains" }}{{- end -}}
{{- end -}}
{{- end -}}
{{- if $v.ingress.enabled -}}
{{- include "atls-gateway.identity" (list "ingress.peerIdentity" $v.ingress.peerIdentity) -}}
{{- if or (not $v.ingress.upstream.name) (empty $v.ingress.sourceRanges) -}}{{ fail "ingress.upstream.name and ingress.sourceRanges are required" }}{{- end -}}
{{- if gt (len $v.ingress.sourceRanges) 8 -}}{{ fail (printf "ingress.sourceRanges: %d ranges, at most 8: the list names the peer zone's egress addresses, and every range is a rule at the balancer and in the entry's lane" (len $v.ingress.sourceRanges)) }}{{- end -}}
{{- range $v.ingress.sourceRanges -}}{{- include "atls-gateway.sourceRange" . -}}{{- end -}}
{{- include "atls-gateway.port" (list "ingress.port" $v.ingress.port) -}}
{{- include "atls-gateway.port" (list "ingress.upstream.port" $v.ingress.upstream.port) -}}
{{- if not (has (toString ($v.ingress.upstream.protocol | default "tcp")) (list "tcp" "tls")) -}}{{ fail "ingress.upstream.protocol must be tcp or tls: the upstream port is opaque to the sidecar (tcp-…, tls-… or https…), never http or grpc" }}{{- end -}}
{{- include "atls-gateway.port" (list "ingress.service.port" $v.ingress.service.port) -}}
{{- if not (has $v.ingress.service.type (list "LoadBalancer" "NodePort" "ClusterIP")) -}}{{ fail "ingress.service.type must be LoadBalancer, NodePort or ClusterIP" }}{{- end -}}
{{- if ne (toString $v.ingress.service.externalTrafficPolicy) "Local" -}}{{ fail "ingress.service.externalTrafficPolicy must be Local: Cluster rewrites the source of a connection that crossed nodes to a node's address, which the entry's lane would then have to admit" }}{{- end -}}
{{- with $v.ingress.service.loadBalancerIP -}}
{{- if ne $v.ingress.service.type "LoadBalancer" -}}{{ fail "ingress.service.loadBalancerIP is for a LoadBalancer Service only" }}{{- end -}}
{{- include "atls-gateway.ipv4" (list "ingress.service.loadBalancerIP" . "an IPv4 address") -}}
{{- end -}}
{{- /* A string "false" is truthy in a template and would render a DaemonSet. */ -}}
{{- if not (or (kindIs "bool" $v.ingress.perNode) (kindIs "invalid" $v.ingress.perNode)) -}}{{ fail (printf "ingress.perNode must be true or false, not the %s %q%s" (kindOf $v.ingress.perNode) (toString $v.ingress.perNode) (ternary " (--set-string makes a string)" "" (kindIs "string" $v.ingress.perNode))) }}{{- end -}}
{{- if and $v.ingress.perNode (not (empty $v.nodeSelector)) -}}{{ fail "ingress.perNode with a nodeSelector is refused: under externalTrafficPolicy Local the nodes it leaves out drop their share of the calls" }}{{- end -}}
{{- end -}}
{{- if $v.egress.enabled -}}
{{- if not $v.trustDomain -}}{{ fail "trustDomain is required for the egress role" }}{{- end -}}
{{- if empty $v.egress.callers -}}{{ fail "egress.callers: at least one caller" }}{{- end -}}
{{- range $v.egress.callers -}}
{{- if or (not .serviceAccount) (empty .podSelector) -}}{{ fail "every egress caller needs serviceAccount and podSelector" }}{{- end -}}
{{- end -}}
{{- $p := $v.egress.peer -}}
{{- if not $p.name -}}{{ fail "egress.peer.name is required" }}{{- end -}}
{{- include "atls-gateway.ipv4" (list "egress.peer.address" $p.address "the peer ingress's IPv4 address") -}}
{{- include "atls-gateway.identity" (list "egress.peer.identity" $p.identity) -}}
{{- include "atls-gateway.port" (list "egress.port" $v.egress.port) -}}
{{- include "atls-gateway.port" (list "egress.peer.port" $p.port) -}}
{{- end -}}
{{- end -}}

{{/* A policy port is one TCP port, 1-65535: a zero, empty or absent port would open every port. */}}
{{- define "atls-gateway.port" -}}
{{- $name := index . 0 -}}{{- $p := toString (index . 1) -}}
{{- if not (regexMatch "^[1-9][0-9]{0,4}$" $p) -}}{{ fail (printf "%s must be one TCP port, 1-65535" $name) }}{{- end -}}
{{- if gt (atoi $p) 65535 -}}{{ fail (printf "%s must be one TCP port, 1-65535" $name) }}{{- end -}}
{{- end -}}

{{/* An IPv4 address: four octets 0-255, not 0.0.0.0. */}}
{{- define "atls-gateway.ipv4" -}}
{{- $name := index . 0 -}}{{- $a := toString (index . 1) -}}{{- $what := index . 2 -}}
{{- $octet := "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])" -}}
{{- if or (not (regexMatch (printf "^%s(\\.%s){3}$" $octet $octet) $a)) (eq $a "0.0.0.0") -}}{{ fail (printf "%s must be %s (four octets 0-255, not 0.0.0.0)" $name $what) }}{{- end -}}
{{- with include "atls-gateway.unroutable" $a -}}{{ fail (printf "%s: %s is %s, never a peer's address" $name $a .) }}{{- end -}}
{{- end -}}

{{/* The ranges no peer zone's address is in, named for an IPv4 address or a CIDR's network address
(at most /16 wide, so its first two octets decide): this network (0.0.0.0/8), loopback (127.0.0.0/8),
link-local (169.254.0.0/16), multicast (224.0.0.0/4), and reserved with the broadcast address
(240.0.0.0/4). Empty for any other address. */}}
{{- define "atls-gateway.unroutable" -}}
{{- $o := splitList "." (toString .) -}}{{- $a := atoi (index $o 0) -}}{{- $b := atoi (index $o 1) -}}
{{- if eq $a 0 -}}in 0.0.0.0/8 (this network)
{{- else if eq $a 127 -}}in 127.0.0.0/8 (loopback)
{{- else if and (eq $a 169) (eq $b 254) -}}in 169.254.0.0/16 (link-local)
{{- else if and (ge $a 224) (lt $a 240) -}}in 224.0.0.0/4 (multicast)
{{- else if ge $a 240 -}}in 240.0.0.0/4 (reserved, with the broadcast address 255.255.255.255)
{{- end -}}
{{- end -}}

{{/* One source range of the ingress: an IPv4 CIDR no wider than /16. The ingress has 8 handshake slots
and a silent connection holds one for up to 10 s, so an open or very wide range (0.0.0.0/0, ::/0, a /1)
lets anyone who reaches it delay or refuse the peer's channels. */}}
{{- define "atls-gateway.sourceRange" -}}
{{- $r := toString . -}}
{{- $octet := "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])" -}}
{{- if not (regexMatch (printf "^%s(\\.%s){3}/(1[6-9]|2[0-9]|3[0-2])$" $octet $octet) $r) -}}{{ fail (printf "ingress.sourceRanges: %s must be an IPv4 CIDR no wider than /16 (the peer zone's egress address, e.g. 192.0.2.10/32): an open range lets anyone hold the ingress's 8 handshake slots" $r) }}{{- end -}}
{{- /* Host bits set (192.0.2.10/24): the reader cannot tell whether one address or the network was
meant, so the network form is required. */ -}}
{{- $parts := splitList "/" $r -}}{{- $o := splitList "." (index $parts 0) -}}
{{- $addr := add (mul (atoi (index $o 0)) 16777216) (mul (atoi (index $o 1)) 65536) (mul (atoi (index $o 2)) 256) (atoi (index $o 3)) -}}
{{- $size := 1 -}}{{- range until (sub 32 (atoi (index $parts 1)) | int) -}}{{- $size = mul $size 2 -}}{{- end -}}
{{- $host := mod $addr $size -}}
{{- if ne (int64 $host) (int64 0) -}}
{{- $net := sub $addr $host -}}
{{- fail (printf "ingress.sourceRanges: %s has host bits set; write its network, %d.%d.%d.%d/%s" $r (div $net 16777216) (mod (div $net 65536) 256) (mod (div $net 256) 256) (mod $net 256) (index $parts 1)) -}}
{{- end -}}
{{- with include "atls-gateway.unroutable" (index $parts 0) -}}{{ fail (printf "ingress.sourceRanges: %s is %s, never a peer zone's egress address" $r .) }}{{- end -}}
{{- end -}}

{{/* A peer identity is a URI: the subject alternative name the peer's certificate must carry. */}}
{{- define "atls-gateway.identity" -}}
{{- $name := index . 0 -}}{{- $id := toString (index . 1) -}}
{{- if not (regexMatch "^[a-z][a-z0-9+.-]*://[^ ]+$" $id) -}}{{ fail (printf "%s must be the peer gateway's identity URI, e.g. spiffe://zone-b/gateway" $name) }}{{- end -}}
{{- end -}}

{{/* The labels every gateway pod carries: the umbrella's contract plus the role. */}}
{{- define "atls-gateway.podLabels" -}}
app.kubernetes.io/name: atls-gateway
app.kubernetes.io/component: {{ . }}
app.kubernetes.io/part-of: facis-zero-trust-demonstrator
spiffe.io/spire-managed-identity: "true"
{{- end -}}

{{/* What a pod reads at start besides its configuration file: the trust anchors, the startup
check's inputs and the TRAIN check's CA. Their digest is a pod annotation, so a change of any of
them rolls the pod. */}}
{{- define "atls-gateway.material" -}}
{{- $v := .Values -}}
{{- $v.trustCaCert -}}
{{- if $v.attestation.enabled -}}{{ toPrettyJson $v.attestation.zone }}{{ $v.attestation.metadataCaCert }}{{- end -}}
{{- if $v.train.enabled -}}{{ $v.train.caCert }}{{- end -}}
{{- end -}}

{{/* The configuration file of one role, as mounted. */}}
{{- define "atls-gateway.config" -}}
{{- $role := index . 0 -}}{{- $v := (index . 1).Values -}}
{{- $cfg := dict "role" $role "certificate" "/etc/gateway/tls/tls.crt" "key" "/etc/gateway/tls/tls.key" "ca" "/etc/gateway/trust/ca.pem" "cmcd" $v.cmcd.address "health" (printf "0.0.0.0:%v" $v.healthPort) -}}
{{- if eq $role "ingress" -}}
{{- $_ := set $cfg "listen" (printf "0.0.0.0:%v" $v.ingress.port) -}}
{{- $_ := set $cfg "target" (printf "%s:%v" $v.ingress.upstream.name $v.ingress.upstream.port) -}}
{{- $_ := set $cfg "peerIdentity" $v.ingress.peerIdentity -}}
{{- else -}}
{{- $_ := set $cfg "listen" (printf "0.0.0.0:%v" $v.egress.port) -}}
{{- $_ := set $cfg "target" (printf "%s:%v" $v.egress.peer.address $v.egress.peer.port) -}}
{{- $_ := set $cfg "peerIdentity" $v.egress.peer.identity -}}
{{- end -}}
{{- if $v.attestation.enabled -}}
{{- $_ := set $cfg "attestation" (dict "zone" "/etc/gateway/attestation/zone.json" "metadataCA" (list "/etc/gateway/attestation/metadata-ca.pem") "timeoutSeconds" (int $v.attestation.timeoutSeconds)) -}}
{{- end -}}
{{- if $v.train.enabled -}}
{{- $train := dict "tcr" $v.train.tcr "ttlSeconds" (int $v.train.ttlSeconds) "resolveTimeoutSeconds" (int $v.train.resolveTimeoutSeconds) -}}
{{- if $v.train.requireDidVerified -}}{{- $_ := set $train "requireDidVerified" true -}}{{- end -}}
{{- if $v.train.pointers -}}{{- $_ := set $train "pointers" $v.train.pointers -}}{{- end -}}
{{- if $v.train.caCert -}}{{- $_ := set $train "ca" "/etc/gateway/train/ca.pem" -}}{{- end -}}
{{- $_ := set $cfg "train" $train -}}
{{- end -}}
{{ toPrettyJson $cfg }}
{{- end -}}
