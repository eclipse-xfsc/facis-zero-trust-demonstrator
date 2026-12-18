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
- {name: STATUS_LIST_OPENBAO_TOKEN_FILE, value: {{ printf "/var/run/status-list/credentials/%s" .Values.openbao.tokenKey | quote }}}
- {name: STATUS_LIST_SIGNING_KEY, value: {{ .Values.openbao.signingKey | quote }}}
- {name: STATUS_LIST_KEY_VERSION, value: {{ .Values.openbao.keyVersion | quote }}}
- {name: STATUS_LIST_ISSUER, value: {{ .Values.issuer | quote }}}
- {name: STATUS_LIST_HEADER_JWK, value: {{ .Values.openbao.headerJWK | toString | quote }}}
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
{{- if not (and .Values.openbao.existingSecret (regexMatch "^[A-Za-z0-9._-]+$" (.Values.openbao.tokenKey | toString)) .Values.openbao.signingKey) -}}
{{- fail "openbao.existingSecret, openbao.tokenKey and openbao.signingKey are required" -}}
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
