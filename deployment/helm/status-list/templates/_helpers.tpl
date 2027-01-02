{{- define "status-list.name" -}}status-list{{- end -}}

{{- define "status-list.labels" -}}
app.kubernetes.io/name: {{ include "status-list.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "status-list.selector" -}}
app.kubernetes.io/name: {{ include "status-list.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* The service's own SPIFFE ID: what every caller's proxy must see in the server certificate. */}}
{{- define "status-list.spiffeID" -}}
spiffe://{{ .Values.mesh.trustDomain }}/ns/{{ .Release.Namespace }}/sa/{{ .Values.serviceAccount.name }}
{{- end -}}

{{/* The canonical base of the list URIs (sub of each list, and what a credential's status names). */}}
{{- define "status-list.base" -}}
http://{{ include "status-list.name" . }}.{{ .Release.Namespace }}.svc.cluster.local:8080
{{- end -}}

{{- define "status-list.lists" -}}
{{- $out := list -}}
{{- range .Values.lists -}}{{- $out = append $out (printf "%s:%v" .name .size) -}}{{- end -}}
{{- join "," $out -}}
{{- end -}}

{{/* The pod-level environment shared by the server and the init hook. */}}
{{- define "status-list.env" -}}
- {name: STATUS_LIST_OPENBAO_URL, value: {{ .Values.openbao.address | quote }}}
{{- if eq .Values.openbao.auth.method "kubernetes" }}
- {name: STATUS_LIST_OPENBAO_AUTH_ROLE, value: {{ .Values.openbao.auth.role | quote }}}
- {name: STATUS_LIST_OPENBAO_AUTH_MOUNT, value: {{ .Values.openbao.auth.mount | quote }}}
- {name: STATUS_LIST_OPENBAO_JWT_FILE, value: /var/run/secrets/openbao/token}
{{- else }}
- {name: STATUS_LIST_OPENBAO_TOKEN_FILE, value: {{ printf "/var/run/status-list/credentials/%s" .Values.openbao.tokenKey | quote }}}
{{- end }}
- {name: STATUS_LIST_SIGNING_KEY, value: {{ .Values.openbao.signingKey | quote }}}
- {name: STATUS_LIST_KEY_VERSION, value: {{ .Values.openbao.keyVersion | quote }}}
- {name: STATUS_LIST_ISSUER, value: {{ .Values.issuer | quote }}}
- {name: STATUS_LIST_HEADER_JWK, value: {{ .Values.openbao.headerJWK | toString | quote }}}
{{- end -}}

{{/* What the server and the init hook authenticate to OpenBao with: the mount and its volume. */}}
{{- define "status-list.credentialsMount" -}}
{{- if eq .Values.openbao.auth.method "kubernetes" -}}
- {name: openbao-sa-token, mountPath: /var/run/secrets/openbao, readOnly: true}
{{- else -}}
- {name: credentials, mountPath: /var/run/status-list/credentials, readOnly: true}
{{- end -}}
{{- end -}}
{{- define "status-list.credentialsVolume" -}}
{{- if eq .Values.openbao.auth.method "kubernetes" -}}
# An audience-bound token for the OpenBao login only: the API server refuses it (wrong audience),
# and the pod still mounts no API token (automountServiceAccountToken: false).
- name: openbao-sa-token
  projected:
    defaultMode: 0440
    sources:
      - serviceAccountToken:
          audience: {{ .Values.openbao.auth.audience | quote }}
          expirationSeconds: {{ int .Values.openbao.auth.expirationSeconds }}
          path: token
{{- else -}}
- name: credentials
  secret:
    secretName: {{ .Values.openbao.existingSecret | quote }}
    defaultMode: 0440
{{- end -}}
{{- end -}}

{{- define "status-list.ids" -}}
{{- range . -}}
{{- if not (regexMatch "^spiffe://[A-Za-z0-9.-]+/ns/[a-z0-9-]+/sa/[a-z0-9-]+$" (. | toString)) -}}{{ fail "writers and readers must be SPIFFE service account identities, without wildcards" }}{{- end -}}
{{- end -}}
{{- end -}}

{{/* Fail early on values the service cannot run with. */}}
{{- define "status-list.validate" -}}
{{- if not (kindIs "bool" .Values.openbao.headerJWK) -}}
{{- fail "openbao.headerJWK must be true or false" -}}
{{- end -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.image.digest | toString)) -}}
{{- fail "image.digest must be a sha256 digest; the service is deployed by digest only" -}}
{{- end -}}
{{- if not (regexMatch "^https?://[^/?#]+" (.Values.issuer | toString)) -}}
{{- fail "issuer must be the absolute URI of the lists' iss (the credentials' issuer)" -}}
{{- end -}}
{{- if not .Values.lists -}}
{{- fail "lists must name at least one list: [{name, size}]" -}}
{{- end -}}
{{- range .Values.lists -}}
{{- if not (regexMatch "^[a-z0-9-]{1,63}$" (.name | toString)) -}}{{ fail "lists[].name must match [a-z0-9-]{1,63}" }}{{- end -}}
{{- if not (and (regexMatch "^[0-9]+$" (.size | toString)) (ge (int .size) 1) (le (int .size) 65536)) -}}{{ fail "lists[].size must be an integer 1..65536" }}{{- end -}}
{{- end -}}
{{- if not .Values.writers -}}
{{- fail "writers must name the scenario-hook runner's SPIFFE ID; nobody else sets entries" -}}
{{- end -}}
{{- if not .Values.readers -}}
{{- fail "readers must name the SPIFFE IDs that read the lists (the verifiers' at least); the mesh refuses every other reader" -}}
{{- end -}}
{{- include "status-list.ids" .Values.writers -}}
{{- include "status-list.ids" .Values.readers -}}
{{- if not (regexMatch "^https?://(\\[[0-9A-Fa-f:.]+\\]|[A-Za-z0-9.-]+)(:[0-9]{1,5})?/?$" (.Values.openbao.address | toString)) -}}
{{- fail "openbao.address must be http(s)://host[:port]" -}}
{{- end -}}
{{- if not (has .Values.openbao.auth.method (list "token" "kubernetes")) -}}
{{- fail "openbao.auth.method must be token or kubernetes" -}}
{{- end -}}
{{- if and (eq .Values.openbao.auth.method "kubernetes") (not .Values.openbao.auth.role) -}}
{{- fail "openbao.auth.method kubernetes needs openbao.auth.role" -}}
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
{{- if and (eq .Values.openbao.auth.method "token") (not (and .Values.openbao.existingSecret (regexMatch "^[A-Za-z0-9._-]+$" (.Values.openbao.tokenKey | toString)))) -}}
{{- fail "openbao.existingSecret and openbao.tokenKey are required with openbao.auth.method token" -}}
{{- end -}}
{{- if not .Values.openbao.signingKey -}}
{{- fail "openbao.signingKey is required" -}}
{{- end -}}
{{- if not (regexMatch "^[0-9]+$" (.Values.openbao.keyVersion | toString)) -}}
{{- fail "openbao.keyVersion must be a non-negative integer" -}}
{{- end -}}
{{- if not (regexMatch "^[A-Za-z0-9.-]+$" (.Values.mesh.trustDomain | toString)) -}}
{{- fail "mesh.trustDomain must be the zone's SPIFFE trust domain" -}}
{{- end -}}
{{- if not .Values.identity.spireManagedIdentity -}}
{{- fail "identity.spireManagedIdentity must stay on: the writer check reads the mesh identity" -}}
{{- end -}}
{{- if not (and (regexMatch "^[0-9]+$" (.Values.replicas | toString)) (ge (int .Values.replicas) 1)) -}}
{{- fail "replicas must be an integer, 1 or more (entries are written check-and-set, so replicas agree)" -}}
{{- end -}}
{{- end -}}

{{- define "status-list.initAccount" -}}
{{ printf "%s-init" .Values.serviceAccount.name }}
{{- end -}}
