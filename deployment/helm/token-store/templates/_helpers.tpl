{{- define "token-store.name" -}}ztd-token-store{{- end -}}

{{- define "token-store.labels" -}}
app.kubernetes.io/name: {{ include "token-store.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/*
The service's pods, and only them: the migration Jobs' pods carry the same name and instance
labels, so the component keeps them out of the Service and the Deployment's selector.
*/}}
{{- define "token-store.selector" -}}
app.kubernetes.io/name: {{ include "token-store.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: server
{{- end -}}

{{/* Fail early on values the store cannot run with. */}}
{{- define "token-store.validate" -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.image.digest | toString)) -}}
{{- fail "image.digest must be a sha256 digest; the store is deployed by digest only" -}}
{{- end -}}
{{- if not .Values.database.existingSecret -}}
{{- fail "database.existingSecret must name the Secret holding the connection URL; the chart never carries the credential" -}}
{{- end -}}
{{- if not .Values.database.secretKey -}}
{{- fail "database.secretKey must name the key of the connection URL in the Secret" -}}
{{- end -}}
{{- $w := int .Values.schema.hookWeight -}}
{{- if or (lt $w 40) (gt $w 59) -}}
{{- fail "schema.hookWeight must be inside the platform band, 40 to 59" -}}
{{- end -}}
{{- if not (regexMatch "^https?://(\\[[0-9A-Fa-f:.]+\\]|[A-Za-z0-9.-]+)(:[0-9]{1,5})?/?$" (.Values.openbao.address | toString)) -}}
{{- fail "openbao.address must be the key-value store's base URL, http(s)://host[:port] with a DNS name or an IP, nothing more" -}}
{{- end -}}
{{- if not (kindIs "bool" .Values.runtime.holderKeyInSecret) -}}
{{- fail "runtime.holderKeyInSecret must be true or false" -}}
{{- end -}}
{{- if and (eq .Values.openbao.auth.method "kubernetes") (not .Values.openbao.auth.role) -}}
{{- fail "openbao.auth.method kubernetes needs openbao.auth.role" -}}
{{- end -}}
{{- if not (has .Values.openbao.auth.method (list "token" "kubernetes")) -}}
{{- fail "openbao.auth.method must be token or kubernetes" -}}
{{- end -}}
{{- if eq .Values.openbao.auth.method "kubernetes" -}}
{{- $mount := .Values.openbao.auth.mount | toString -}}
{{- if or (not (regexMatch "^[A-Za-z0-9._-]{1,128}(/[A-Za-z0-9._-]{1,128})*$" $mount)) (regexMatch "(^|/)[.]{1,2}(/|$)" $mount) -}}
{{- fail "openbao.auth.mount must be a mount path: segments of 1-128 characters from A-Z, a-z, 0-9, '.', '_' and '-', joined by '/', none of them '.' or '..'" -}}
{{- end -}}
{{- if not (and (kindIs "string" .Values.openbao.auth.audience) (regexMatch "^[!-~]{1,256}$" (.Values.openbao.auth.audience | toString))) -}}
{{- fail "openbao.auth.audience must be 1-256 printable characters without spaces" -}}
{{- end -}}
{{- $exp := int .Values.openbao.auth.expirationSeconds -}}
{{- if or (lt $exp 600) (gt $exp 86400) -}}
{{- fail "openbao.auth.expirationSeconds must be 600 or more (the kubelet's minimum) and at most 86400 (a day: the login token stays short-lived)" -}}
{{- end -}}
{{- end -}}
{{- if not .Values.serviceAccount.name -}}
{{- fail "serviceAccount.name must name the ServiceAccount the service runs as; it is the last segment of the store's SPIFFE ID" -}}
{{- end -}}
{{- if not .Values.serviceAccount.schemaName -}}
{{- fail "serviceAccount.schemaName must name the ServiceAccount the migration Jobs run as" -}}
{{- end -}}
{{- if lt (int .Values.replicas) 1 -}}
{{- fail "replicas must be 1 or more" -}}
{{- end -}}
{{- if lt (int .Values.server.readinessTimeoutSeconds) 1 -}}
{{- fail "server.readinessTimeoutSeconds must be a whole number of seconds, 1 or more" -}}
{{- end -}}
{{- if lt (int .Values.server.shutdownTimeoutSeconds) 1 -}}
{{- fail "server.shutdownTimeoutSeconds must be a whole number of seconds, 1 or more" -}}
{{- end -}}
{{- if lt (int .Values.server.drainDelaySeconds) 0 -}}
{{- fail "server.drainDelaySeconds must be a whole number of seconds, 0 or more" -}}
{{- end -}}
{{- if not (has (.Values.server.logLevel | toString) (list "debug" "info" "warn" "error")) -}}
{{- fail "server.logLevel must be debug, info, warn or error" -}}
{{- end -}}
{{- if .Values.runtime.enabled -}}
{{- if not (and .Values.runtime.existingConfigMap .Values.runtime.configKey .Values.runtime.credentialsSecret .Values.runtime.openbaoTokenKey) -}}
{{- fail "runtime requires acquisition ConfigMap and credential Secret key references" -}}
{{- end -}}
{{- if not (regexMatch "^[A-Za-z0-9._-]+$" .Values.runtime.openbaoTokenKey) -}}{{ fail "runtime.openbaoTokenKey must be a Secret data key" }}{{- end -}}
{{- range .Values.runtime.credentialKeys -}}
{{- if not (regexMatch "^[A-Za-z0-9._-]+$" .) -}}{{ fail "runtime.credentialKeys must be Secret data keys" }}{{- end -}}
{{- if and (eq $.Values.openbao.auth.method "kubernetes") (eq . $.Values.runtime.openbaoTokenKey) -}}{{ fail "runtime.credentialKeys must not list the OpenBao token key with openbao.auth.method kubernetes" }}{{- end -}}
{{- end -}}
{{- if not .Values.identity.spireManagedIdentity -}}{{ fail "runtime requires SPIRE-managed identity" }}{{- end -}}
{{- if not .Values.networkPolicy.enabled -}}{{ fail "runtime requires networkPolicy.enabled" }}{{- end -}}
{{- range .Values.runtime.replayCallers -}}
{{- if not (regexMatch "^spiffe://[^/]+/ns/[^/]+/sa/[^/]+$" .) -}}{{ fail "runtime.replayCallers must contain SPIFFE service account identities" }}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Per-pod overrides, and native sidecars in runtime mode. The inbound XFCC prerequisite (SANITIZE_SET) is
mesh-wide (zone-policy, EnvoyFilter xfcc-sanitize-set): zone-policy refuses
a per-pod proxy configuration in a plane namespace. */}}
{{- define "token-store.annotations" -}}
{{- $annotations := deepCopy .Values.podAnnotations -}}
{{- if hasKey $annotations "proxy.istio.io/config" -}}{{ fail "podAnnotations: proxy.istio.io/config is refused at admission in a plane namespace (zone-policy); XFCC sanitization is mesh-wide, the EnvoyFilter xfcc-sanitize-set of zone-policy" }}{{- end -}}
{{- if .Values.runtime.enabled -}}
{{- $_ := set $annotations "sidecar.istio.io/nativeSidecar" "true" -}}
{{- end -}}
{{- if $annotations }}
annotations:
  {{- toYaml $annotations | nindent 2 }}
{{- end -}}
{{- end -}}

{{/* The migration container: one definition for the install/upgrade Job and the uninstall Job. */}}
{{- define "token-store.migrateContainer" -}}
- name: migrate
  image: "{{ .root.Values.image.repository }}@{{ .root.Values.image.digest }}"
  args:
    {{- range .args }}
    - {{ . | quote }}
    {{- end }}
    - --timeout={{ .root.Values.schema.timeout }}
  env:
    - name: TOKEN_STORE_DATABASE_URL
      valueFrom:
        secretKeyRef:
          name: {{ .root.Values.database.existingSecret | quote }}
          key: {{ .root.Values.database.secretKey | quote }}
  resources:
    {{- toYaml .root.Values.resources | nindent 4 }}
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities:
      drop: [ALL]
{{- end -}}
