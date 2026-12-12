{{- define "orce.labels" -}}
app.kubernetes.io/name: orce
app.kubernetes.io/part-of: facis-ztd
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* The selector of the hand-installed Deployment, kept so the release can adopt it: a selector is immutable. */}}
{{- define "orce.selector" -}}
app.kubernetes.io/name: orce
{{- end -}}

{{- define "orce.validate" -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.image.digest | toString)) -}}
{{- fail "image.digest must be a sha256 digest; ORCE is deployed by digest only" -}}
{{- end -}}
{{- if not .Values.credentialsSecret -}}
{{- fail "credentialsSecret must name the Secret holding ORCE's credentials; the chart never carries them" -}}
{{- end -}}
{{- if not .Values.serviceAccountName -}}
{{- fail "serviceAccountName must name the ServiceAccount ORCE deploys with" -}}
{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)+$" (.Values.ingress.host | toString)) -}}
{{- fail "ingress.host must be a fully qualified DNS name" -}}
{{- end -}}
{{- if or (not .Values.ingress.clusterIssuer) (not .Values.ingress.tlsSecretName) -}}
{{- fail "ingress.clusterIssuer and ingress.tlsSecretName are required: the endpoint is HTTPS only" -}}
{{- end -}}
{{- $feed := .Values.feed | default dict -}}
{{- if or $feed.baseUrl $feed.caSecret -}}
{{- $url := $feed.baseUrl | toString -}}
{{- if or (not (regexMatch "^https://[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*(:([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?(/[A-Za-z0-9._~-]+)*$" $url)) (regexMatch "/[.]{1,2}(/|$)" $url) -}}
{{- fail "feed.baseUrl must be the feed's address, https://<host>[:<port 1-65535>][/<path>] without a trailing slash or a '.' or '..' segment: the feed is read over TLS only" -}}
{{- end -}}
{{- $ca := $feed.caSecret | toString -}}
{{- if or (gt (len $ca) 253) (not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$" $ca)) -}}
{{- fail "feed.caSecret must name the Secret in the release namespace whose ca.crt is the feed's CA: the feed's certificate comes from a private CA" -}}
{{- end -}}
{{- end -}}
{{- end -}}
