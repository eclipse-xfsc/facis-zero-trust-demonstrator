{{- define "train-writer.labels" -}}
app.kubernetes.io/name: train-writer
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "train-writer.selector" -}}
app.kubernetes.io/name: train-writer
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* The checkpoint's name: one per framework. */}}
{{- define "train-writer.checkpoint" -}}train-writer-{{ .Values.framework }}{{- end -}}

{{/* Fail early on values the writer cannot run with. */}}
{{- define "train-writer.validate" -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$" (.Values.framework | toString)) -}}
{{- fail "framework must be a framework name (the trust-list contract's grammar)" -}}
{{- end -}}
{{- range $k, $v := dict "upstream.repo" .Values.upstream.repo "mirrorRepo" .Values.mirrorRepo -}}
{{- if not (regexMatch "^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$" ($v | toString)) -}}
{{- fail (printf "%s must be owner/name" $k) -}}
{{- end -}}
{{- end -}}
{{- range $k, $v := dict "tspa.url" .Values.tspa.url "tspa.tokenUrl" .Values.tspa.tokenUrl "openbao.address" .Values.openbao.address -}}
{{- if not (regexMatch "^https?://" ($v | toString)) -}}
{{- fail (printf "%s must be an http(s) URL" $k) -}}
{{- end -}}
{{- end -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.image.digest | toString)) -}}
{{- fail "image.digest must be a sha256 digest; the writer is deployed by digest only" -}}
{{- end -}}
{{- range $k := list "tspa" "keycloak" -}}
{{- if not (and (index $.Values.networkPolicy $k).namespace (index $.Values.networkPolicy $k).podSelector) -}}
{{- fail (printf "networkPolicy.%s.namespace and podSelector must name where the writer may connect (an empty podSelector would open every pod of the namespace)" $k) -}}
{{- end -}}
{{- end -}}
{{- if not .Values.networkPolicy.kubeApi.ports -}}
{{- fail "networkPolicy.kubeApi.ports must name the API server's ports" -}}
{{- end -}}
{{- end -}}
