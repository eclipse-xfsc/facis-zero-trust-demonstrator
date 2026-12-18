{{- define "postgres.labels" -}}
app.kubernetes.io/name: ztd-postgres
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
{{- define "postgres.selector" -}}
app.kubernetes.io/name: ztd-postgres
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "postgres.validate" -}}
{{- if not .Values.image.repository -}}{{ fail "image.repository is required" }}{{- end -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.image.digest | toString)) -}}
{{- fail "image.digest must be a sha256 digest" -}}
{{- end -}}
{{- if not .Values.init.existingSecret -}}
{{- fail "init.existingSecret must name the Secret with password and init.sql; the chart carries no password" -}}
{{- end -}}
{{- if .Values.networkPolicy.enabled -}}
{{- $from := .Values.networkPolicy.ingressFrom -}}
{{- if not (and (kindIs "slice" $from) $from) -}}
{{- fail "networkPolicy.ingressFrom must name the database's clients with networkPolicy.enabled, as a list of peers" -}}
{{- end -}}
{{- range $from -}}
{{- if not (kindIs "map" .) -}}{{ fail "networkPolicy.ingressFrom entries are peers: podSelector, namespaceSelector or both" }}{{- end -}}
{{- if hasKey . "ipBlock" -}}{{ fail "networkPolicy.ingressFrom entries select pods or namespaces, never an address (ipBlock)" }}{{- end -}}
{{- if not (or (hasKey . "podSelector") (hasKey . "namespaceSelector")) -}}{{ fail "networkPolicy.ingressFrom entries are peers: podSelector, namespaceSelector or both" }}{{- end -}}
{{- range $key, $selector := . -}}
{{- if not (has $key (list "podSelector" "namespaceSelector")) -}}{{ fail (printf "networkPolicy.ingressFrom: %s is not a peer field (podSelector, namespaceSelector)" $key) }}{{- end -}}
{{- if not (and (kindIs "map" $selector) (or (index $selector "matchLabels") (index $selector "matchExpressions"))) -}}
{{- fail (printf "networkPolicy.ingressFrom: an empty %s admits every pod it could name; give it matchLabels or matchExpressions" $key) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if .Values.callers -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$" (.Values.trustDomain | toString)) -}}
{{- fail "trustDomain is required with callers: the zone's SPIFFE trust domain, lowercase DNS labels, without a scheme or a wildcard" -}}
{{- end -}}
{{- range .Values.callers -}}
{{- if not (kindIs "map" .) -}}{{ fail "callers entries need namespace and name (the caller's service account)" }}{{- end -}}
{{- if not (and (kindIs "string" .namespace) (kindIs "string" .name) (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" .namespace) (regexMatch "^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$" .name)) -}}
{{- fail "callers entries need namespace and name (the caller's service account), each one name: a wildcard would admit every account" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
