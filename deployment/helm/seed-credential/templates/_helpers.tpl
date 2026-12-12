{{- define "seed-credential.labels" -}}
app.kubernetes.io/name: seed-credential
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* Fail early on values the Job cannot run with. */}}
{{- define "seed-credential.validate" -}}
{{- if not (regexMatch "^[0-9]+$" (.Values.openbao.keyVersion | toString)) -}}
{{- fail "openbao.keyVersion must be a non-negative integer" -}}
{{- end -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.image.digest | toString)) -}}
{{- fail "image.digest must be a sha256 digest; the Job runs by digest only" -}}
{{- end -}}
{{- if not .Values.openbao.existingSecret -}}
{{- fail "openbao.existingSecret is required: the Secret holding the OpenBao token" -}}
{{- end -}}
{{- if not (regexMatch "^https://[^/?#]+" (.Values.issuer | toString)) -}}
{{- fail "issuer must be an https URI" -}}
{{- end -}}
{{- if not .Values.credential.jti -}}
{{- fail "credential.jti is required: the seeded credential's stable id" -}}
{{- end -}}
{{- if not (regexMatch "^https?://[^/?#]+/" (.Values.credential.statusURI | toString)) -}}
{{- fail "credential.statusURI must be the status list's absolute URL" -}}
{{- end -}}
{{- range $d := list .Values.credential.validity .Values.credential.minRemaining -}}
{{- if not (regexMatch "^[1-9][0-9]*(s|m|h)$" ($d | toString)) -}}
{{- fail "credential.validity and credential.minRemaining must be positive durations (s, m or h)" -}}
{{- end -}}
{{- end -}}
{{- if or (not .Values.secret.namespace) (not .Values.secret.name) (eq .Values.secret.credentialKey .Values.secret.holderKeyKey) -}}
{{- fail "secret.namespace and secret.name are required, and its two keys must differ" -}}
{{- end -}}
{{- if .Values.mesh.enabled -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$" (.Values.mesh.trustDomain | toString)) -}}
{{- fail "mesh.trustDomain must be the zone's literal trust domain" -}}
{{- end -}}
{{- end -}}
{{- end -}}
