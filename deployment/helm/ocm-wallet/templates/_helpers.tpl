{{- define "wallet.name" -}}ocm-wallet{{- end -}}

{{- define "wallet.labels" -}}
app.kubernetes.io/name: {{ include "wallet.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: ocm
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
ztd.facis.io/tenant: {{ .Values.tenant.id | quote }}
{{- end -}}

{{/* The pods of one component of this release, and only them. */}}
{{- define "wallet.selector" -}}
app.kubernetes.io/name: {{ include "wallet.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{/* Pod labels of one component: the release labels, the component and the identity label. */}}
{{- define "wallet.podLabels" -}}
{{ include "wallet.labels" . }}
app.kubernetes.io/component: {{ .component }}
{{- if .Values.identity.spireManagedIdentity }}
spiffe.io/spire-managed-identity: "true"
{{- end }}
{{- end -}}

{{/*
Pod annotations under the zone's mesh: the proxy as a native sidecar, so that it is up before the
pod's own init containers call out and exits with a one-shot pod. The zone's istiod injects it that
way for every pod; the annotation keeps a pod of the lane from depending on that default.
*/}}
{{- define "wallet.meshAnnotations" -}}
{{- if .Values.mesh.enabled -}}
sidecar.istio.io/nativeSidecar: "true"
{{- end -}}
{{- end -}}

{{/* A component's resource name: <release>-<component>. */}}
{{- define "wallet.component" -}}{{ printf "%s-%s" .Release.Name .component }}{{- end -}}

{{/* The ConfigMap in the edge's namespace that holds the published pair. */}}
{{- define "wallet.documents" -}}{{ printf "%s-edge-documents" .Release.Name }}{{- end -}}

{{- define "wallet.did" -}}did:web:{{ .Values.tenant.host }}{{- end -}}
{{- define "wallet.key" -}}{{ .Values.tenant.key | default (printf "wallet-%s" .Values.tenant.id) }}{{- end -}}
{{- define "wallet.mount" -}}{{ .Values.tenant.transitMount | default (printf "ocm/%s" .Values.tenant.id) }}{{- end -}}
{{/* The storage service's engine, <mount>-storage (the plugin joins namespace and group with "/"; an empty group leaves the namespace as the engine path). */}}
{{- define "wallet.storageMount" -}}{{ printf "%s-storage" (include "wallet.mount" .) }}{{- end -}}
{{- define "wallet.prefix" -}}{{ .Values.messaging.prefix | default .Values.tenant.id }}{{- end -}}

{{- define "wallet.image" -}}
{{- $img := index .Values.images .image -}}
{{ $img.repository }}@{{ $img.digest }}
{{- end -}}

{{/* The security context every container shares. */}}
{{- define "wallet.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}

{{/* Egress to the cluster resolver, the one lane every pod of the lane has. */}}
{{- define "wallet.dnsEgress" -}}
- to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
      podSelector:
        matchLabels:
          k8s-app: kube-dns
  ports:
    - { port: 53, protocol: UDP }
    - { port: 53, protocol: TCP }
    - { port: 8053, protocol: UDP }
    - { port: 8053, protocol: TCP }
{{- end -}}

{{/* Fail early on values the wallet cannot run with. */}}
{{- define "wallet.validate" -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$" (.Values.tenant.id | toString)) -}}
{{- fail "tenant.id must be a short lowercase name (letters, digits, hyphens)" -}}
{{- end -}}
{{- if not (regexMatch "^([a-z0-9-]+\\.)+[a-z0-9-]+$" (.Values.tenant.host | toString)) -}}
{{- fail (printf "tenant.host must be the DNS name of the did:web document, without scheme, port or path (got %q)" (.Values.tenant.host | toString)) -}}
{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9_-]*[a-z0-9])?$" (include "wallet.key" .)) -}}
{{- fail "tenant.key must be a transit key name" -}}
{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9_-]*[a-z0-9])?(/[a-z0-9]([a-z0-9_-]*[a-z0-9])?)*$" (include "wallet.mount" .)) -}}
{{- fail "tenant.transitMount must be a transit engine path" -}}
{{- end -}}
{{- if not (kindIs "bool" .Values.presentationVerify.enabled) -}}{{- fail "presentationVerify.enabled must be a boolean, not a string" -}}{{- end -}}
{{- /* The sd-jwt-service and the log redactor run only with presentation verification, and need their digests only then. */ -}}
{{- range $name, $img := .Values.images -}}
{{- if or (not (has $name (list "sdjwt" "logRedact"))) $.Values.presentationVerify.enabled -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" ($img.digest | toString)) -}}
{{- fail (printf "images.%s.digest must be a sha256 digest; the wallet is deployed by digest only" $name) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if .Values.presentationVerify.enabled -}}
{{- /*
A caller is named twice, by the same facts: as a NetworkPolicy peer (its namespace and its pods'
labels) and, under the mesh, as a principal (its namespace and its ServiceAccount). An empty label
map would admit every pod of the namespace.
*/ -}}
{{- $dnsLabel := "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" -}}
{{- if not (kindIs "slice" .Values.presentationVerify.callers) -}}
{{- fail "presentationVerify.callers must be a list of {namespace, serviceAccount, podLabels}" -}}
{{- end -}}
{{- range $i, $c := .Values.presentationVerify.callers -}}
{{- if not (kindIs "map" $c) -}}{{- fail (printf "presentationVerify.callers[%d] must be a map {namespace, serviceAccount, podLabels}" $i) -}}{{- end -}}
{{- if not (and (kindIs "string" $c.namespace) (regexMatch $dnsLabel ($c.namespace | toString))) -}}
{{- fail (printf "presentationVerify.callers[%d].namespace must be a namespace name (a DNS label): the caller's NetworkPolicy peer and its mesh identity name it" $i) -}}
{{- end -}}
{{- if not (and (kindIs "string" $c.serviceAccount) (regexMatch $dnsLabel ($c.serviceAccount | toString))) -}}
{{- fail (printf "presentationVerify.callers[%d].serviceAccount must be a ServiceAccount name (a DNS label): the caller's identity under the mesh" $i) -}}
{{- end -}}
{{- if not (and (kindIs "map" $c.podLabels) $c.podLabels) -}}
{{- fail (printf "presentationVerify.callers[%d].podLabels must be a non-empty label map: an empty selector would admit every pod of the caller's namespace" $i) -}}
{{- end -}}
{{- range $k, $v := $c.podLabels -}}
{{- if not (kindIs "string" $v) -}}{{- fail (printf "presentationVerify.callers[%d].podLabels.%s must be a string: label values are strings" $i $k) -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- /*
Each status-list rule names its peers and its ports: a rule without peers opens every destination,
a port entry without a number every port.
*/ -}}
{{- if not (kindIs "slice" .Values.presentationVerify.statusListEgress) -}}
{{- fail "presentationVerify.statusListEgress must be a list of NetworkPolicy egress rules ({to, ports}); empty, the default, the sd-jwt-service reaches no status list" -}}
{{- end -}}
{{- range $i, $rule := .Values.presentationVerify.statusListEgress -}}
{{- if not (and (kindIs "map" $rule) (kindIs "slice" $rule.to) $rule.to (kindIs "slice" $rule.ports) $rule.ports) -}}
{{- fail (printf "presentationVerify.statusListEgress[%d] must list its peers (to) and its ports: a rule without either opens every destination or every port" $i) -}}
{{- end -}}
{{- range $peer := $rule.to -}}
{{- if not (and (kindIs "map" $peer) (or (hasKey $peer "podSelector") (hasKey $peer "namespaceSelector") (hasKey $peer "ipBlock"))) -}}
{{- fail (printf "presentationVerify.statusListEgress[%d].to entries are NetworkPolicyPeer objects (podSelector / namespaceSelector / ipBlock)" $i) -}}
{{- end -}}
{{- range $sel := list "podSelector" "namespaceSelector" -}}
{{- if hasKey $peer $sel -}}{{- $v := index $peer $sel -}}{{- if not (and (kindIs "map" $v) (or (and (kindIs "map" $v.matchLabels) $v.matchLabels) (and (kindIs "slice" $v.matchExpressions) $v.matchExpressions))) -}}{{- fail (printf "presentationVerify.statusListEgress[%d].to: %s must hold a non-empty matchLabels or matchExpressions (an empty selector admits every pod)" $i $sel) -}}{{- end -}}{{- end -}}
{{- end -}}
{{- if hasKey $peer "ipBlock" -}}
{{- if not (and (kindIs "map" $peer.ipBlock) (regexMatch "^[0-9A-Fa-f:.]+/[0-9]{1,3}$" ($peer.ipBlock.cidr | toString)) (not (regexMatch "/0+$" ($peer.ipBlock.cidr | toString)))) -}}
{{- fail (printf "presentationVerify.statusListEgress[%d].to: ipBlock must name the status list's own range (cidr), never /0" $i) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- range $port := $rule.ports -}}
{{- if not (and (kindIs "map" $port) (or (kindIs "float64" $port.port) (kindIs "int" $port.port) (kindIs "int64" $port.port) (and (kindIs "string" $port.port) $port.port))) -}}
{{- fail (printf "presentationVerify.statusListEgress[%d].ports entries must name a port: without one the rule opens every port" $i) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if not (regexMatch "^https?://(\\[[0-9A-Fa-f:.]+\\]|[A-Za-z0-9.-]+)(:[0-9]{1,5})?$" (.Values.openbao.address | toString)) -}}
{{- fail "openbao.address must be the key-value store's base URL, http(s)://host[:port], without a path or a trailing slash" -}}
{{- end -}}
{{- if not (and (kindIs "string" .Values.edge.namespace) (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" (.Values.edge.namespace | toString))) -}}
{{- fail "edge.namespace must be a namespace name: the edge runs in its own namespace, which exists before the install" -}}
{{- end -}}
{{- if eq (.Values.edge.namespace | toString) .Release.Namespace -}}
{{- fail (printf "edge.namespace must not be the release namespace (%s): the edge runs outside the planes and the mesh, in a namespace without a plane label or sidecar injection" .Release.Namespace) -}}
{{- end -}}
{{- /* The release lays a default deny over every pod of the edge's namespace: never a system
namespace, and never one that carries a plane, a mesh or an admission label. */ -}}
{{- if or (regexMatch "^(kube-.*|default|istio-.*|spire-.*|cilium.*|gatekeeper-.*|cert-manager|argocd)$" (.Values.edge.namespace | toString)) -}}
{{- fail (printf "edge.namespace must be a namespace of the edge's own, not a system namespace (%s): the release lays a default deny over every pod in it" .Values.edge.namespace) -}}
{{- end -}}
{{- $edgeNamespace := lookup "v1" "Namespace" "" (.Values.edge.namespace | toString) -}}
{{- if $edgeNamespace -}}
{{- range $label, $_ := ($edgeNamespace.metadata.labels | default dict) -}}
{{- if or (hasPrefix "ztd.facis.io/" $label) (hasPrefix "facis.ztd/" $label) (hasPrefix "istio.io/" $label) (eq $label "istio-injection") -}}
{{- fail (printf "edge.namespace %s carries the label %s: the edge runs outside the planes and the mesh, in a namespace without a plane, mesh or admission label" $.Values.edge.namespace $label) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if not (kindIs "bool" .Values.edge.serviceOnly) -}}{{- fail "edge.serviceOnly must be a boolean, not a string" -}}{{- end -}}
{{- /* The Service-only step is the first one. On an installed wallet it would remove everything else. */ -}}
{{- if and .Values.edge.serviceOnly (lookup "apps/v1" "Deployment" .Release.Namespace (printf "%s-signer" .Release.Name)) -}}
{{- fail (printf "edge.serviceOnly on an installed wallet would remove it: the Deployment %s-signer exists in %s. Upgrade without edge.serviceOnly; to take the wallet down, uninstall the release" .Release.Name .Release.Namespace) -}}
{{- end -}}
{{- range $k := list "enabled" "cilium" -}}
{{- if not (kindIs "bool" (index $.Values.networkPolicy $k)) -}}{{- fail (printf "networkPolicy.%s must be a boolean, not a string" $k) -}}{{- end -}}
{{- end -}}
{{- $apiPorts := .Values.networkPolicy.kubeApi.ports -}}
{{- if not (and (kindIs "slice" $apiPorts) $apiPorts) -}}
{{- fail "networkPolicy.kubeApi.ports must list the API server's ports (the zone's networkPolicy.kubeApi.ports): without them the publisher's lane would open every port of the API server's node" -}}
{{- end -}}
{{- range $apiPorts -}}
{{- if not (regexMatch "^([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$" (toString .)) -}}
{{- fail (printf "networkPolicy.kubeApi.ports: %v is not a port (1 to 65535)" .) -}}
{{- end -}}
{{- end -}}
{{- if not (kindIs "bool" .Values.mesh.enabled) -}}{{- fail "mesh.enabled must be a boolean, not a string" -}}{{- end -}}
{{- if not (kindIs "bool" .Values.identity.spireManagedIdentity) -}}{{- fail "identity.spireManagedIdentity must be a boolean, not a string" -}}{{- end -}}
{{- if .Values.mesh.enabled -}}
{{- if or (not (kindIs "string" .Values.trustDomain)) (not (regexMatch "^[a-z0-9]([-a-z0-9_]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9_]*[a-z0-9])?)*$" (.Values.trustDomain | toString))) (not .Values.trustDomain) -}}
{{- fail "trustDomain must be the zone's SPIFFE trust domain (zone.trustDomain: lowercase DNS labels, without a scheme) with mesh.enabled: the allow rules name each caller by its identity" -}}
{{- end -}}
{{- if not .Values.identity.spireManagedIdentity -}}
{{- fail "identity.spireManagedIdentity must be true with mesh.enabled: a pod without the label gets no identity from the zone, and its sidecar holds it back" -}}
{{- end -}}
{{- if not (hasPrefix "http://" (.Values.openbao.address | toString)) -}}
{{- fail "openbao.address must be http:// with mesh.enabled: the mesh carries the call as mutual TLS, and the signer's LIST translator forwards plain HTTP to its sidecar (an OpenBao outside the zone's mesh is not supported on a meshed zone)" -}}
{{- end -}}
{{- if regexMatch "^http://(\\[|((0[xX][0-9A-Fa-f]+|[0-9]+)\\.?)+(:[0-9]+)?$)" (.Values.openbao.address | toString) -}}
{{- fail "openbao.address must name the zone's OpenBao Service with mesh.enabled, not an address: a sidecar routes by name, and a call to an address leaves in the clear and is refused" -}}
{{- end -}}
{{- if not (and (kindIs "map" .Values.networkPolicy.openbaoSelector) .Values.networkPolicy.openbaoSelector) -}}
{{- fail "networkPolicy.openbaoSelector must be a non-empty label map with mesh.enabled: the OpenBao allow rule selects the server pods by it" -}}
{{- end -}}
{{- end -}}
{{- if kindIs "map" .Values.networkPolicy.openbaoSelector -}}
{{- range $k, $v := .Values.networkPolicy.openbaoSelector -}}
{{- if not (kindIs "string" $v) -}}{{- fail (printf "networkPolicy.openbaoSelector.%s must be a string: label values are strings" $k) -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- if not (kindIs "bool" .Values.retrieval.disableTLS) -}}{{- fail "retrieval.disableTLS must be a boolean, not a string" -}}{{- end -}}
{{- if .Values.networkPolicy.enabled -}}
{{- if not (kindIs "slice" .Values.networkPolicy.edgeIngress.cidrs) -}}
{{- fail "networkPolicy.edgeIngress.cidrs must be a list of CIDRs; empty, the default, admits every source to the document's TLS port" -}}
{{- end -}}
{{- /*
A CIDR: an IPv4 address, or an IPv6 address written in full (eight groups, or six and an IPv4
tail) or with one "::", which stands for at least one group: with i groups before it, at most 6-i
after it, or at most 4-i and an IPv4 tail.
*/ -}}
{{- $octet := "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])" -}}
{{- $v4 := printf "%s(\\.%s){3}" $octet $octet -}}
{{- $h := "[0-9A-Fa-f]{1,4}" -}}
{{- $v6 := list (printf "(%s:){7}%s" $h $h) (printf "(%s:){6}%s" $h $v4) -}}
{{- range $i := until 8 -}}
{{- $left := ternary "" (printf "%s(:%s){%d}" $h $h (sub $i 1)) (eq $i 0) -}}
{{- $v6 = append $v6 (printf "%s::%s" $left (ternary "" (printf "(%s(:%s){0,%d})?" $h $h (sub 6 $i)) (eq $i 7))) -}}
{{- if le $i 5 -}}
{{- $v6 = append $v6 (printf "%s::(%s:){0,%d}%s" $left $h (sub 5 $i) $v4) -}}
{{- end -}}
{{- end -}}
{{- range $cidr := .Values.networkPolicy.edgeIngress.cidrs -}}
{{- if not (and (kindIs "string" $cidr) (regexMatch (printf "^(%s/([0-9]|[12][0-9]|3[0-2])|(%s)/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8]))$" $v4 (join "|" $v6)) ($cidr | toString))) -}}{{- fail (printf "networkPolicy.edgeIngress.cidrs entries must be CIDRs, an address and a prefix length (got %v)" $cidr) -}}{{- end -}}
{{- end -}}
{{- if not (and (kindIs "map" .Values.networkPolicy.openbaoSelector) .Values.networkPolicy.openbaoSelector) -}}
{{- fail "networkPolicy.openbaoSelector must be a non-empty label map; an empty selector would admit every pod" -}}
{{- end -}}
{{- if not (kindIs "slice" .Values.networkPolicy.edgeIngress.inCluster) -}}{{- fail "networkPolicy.edgeIngress.inCluster must be a list of NetworkPolicyPeer objects" -}}{{- end -}}
{{- range $peer := .Values.networkPolicy.edgeIngress.inCluster -}}
{{- if not (and (kindIs "map" $peer) (or (hasKey $peer "podSelector") (hasKey $peer "namespaceSelector")) (not (hasKey $peer "ipBlock"))) -}}{{- fail "networkPolicy.edgeIngress.inCluster entries select pods (podSelector / namespaceSelector); addresses go in edgeIngress.cidrs" -}}{{- end -}}
{{- range $sel := list "podSelector" "namespaceSelector" -}}
{{- if hasKey $peer $sel -}}{{- $v := index $peer $sel -}}{{- if not (and (kindIs "map" $v) (or (hasKey $v "matchLabels") (hasKey $v "matchExpressions"))) -}}{{- fail (printf "networkPolicy.edgeIngress.inCluster: %s must hold matchLabels or matchExpressions (an empty selector admits every pod)" $sel) -}}{{- end -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- if not (kindIs "slice" .Values.networkPolicy.issuerEgress.cidrs) -}}{{- fail "networkPolicy.issuerEgress.cidrs must be a list" -}}{{- end -}}
{{- range $peer := .Values.networkPolicy.issuerEgress.peers -}}
{{- if not (or (hasKey $peer "podSelector") (hasKey $peer "namespaceSelector") (hasKey $peer "ipBlock")) -}}{{- fail "networkPolicy.issuerEgress.peers entries are NetworkPolicyPeer objects (podSelector / namespaceSelector / ipBlock)" -}}{{- end -}}
{{- range $sel := list "podSelector" "namespaceSelector" -}}
{{- if hasKey $peer $sel -}}{{- $v := index $peer $sel -}}{{- if not (and (kindIs "map" $v) (or (hasKey $v "matchLabels") (hasKey $v "matchExpressions"))) -}}{{- fail (printf "networkPolicy.issuerEgress.peers: %s must hold matchLabels or matchExpressions" $sel) -}}{{- end -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if not .Values.openbao.existingSecret -}}
{{- fail "openbao.existingSecret must name the Secret holding this release's OpenBao token (ztd-openbao-<serviceTokens name>); the chart never carries a token" -}}
{{- end -}}
{{- if not (regexMatch "^[A-Za-z0-9._-]+$" (.Values.openbao.secretKey | toString)) -}}
{{- fail "openbao.secretKey must be a Secret data key" -}}
{{- end -}}
{{- if not .Values.edge.tls.existingSecret -}}
{{- fail "edge.tls.existingSecret must name the kubernetes.io/tls Secret for tenant.host; the chart issues no certificate" -}}
{{- end -}}
{{- if not (has .Values.edge.service.type (list "LoadBalancer" "NodePort" "ClusterIP")) -}}
{{- fail "edge.service.type must be LoadBalancer, NodePort or ClusterIP" -}}
{{- end -}}
{{- if not (regexMatch "^[a-z][a-z0-9_]{0,47}$" (.Values.backbone.keyspace | toString)) -}}
{{- fail "backbone.keyspace must be a CQL identifier" -}}
{{- end -}}
{{- if not (regexMatch "^[a-z0-9-]+(\\.[a-z0-9-]+)*$" (include "wallet.prefix" .)) -}}
{{- fail "messaging.prefix must be a NATS subject prefix: dot-separated tokens of lowercase letters, digits and hyphens, no empty token" -}}
{{- end -}}
{{- $w := int .Values.hooks.weight -}}
{{- if or (lt $w 40) (gt $w 58) -}}
{{- fail "hooks.weight must be 40 to 58: the key Job runs at it and the publisher one step later, both inside the platform band (40 to 59)" -}}
{{- end -}}
{{- if not (has (.Values.logLevel | toString) (list "debug" "info" "warn" "error")) -}}
{{- fail "logLevel must be debug, info, warn or error" -}}
{{- end -}}
{{- end -}}
