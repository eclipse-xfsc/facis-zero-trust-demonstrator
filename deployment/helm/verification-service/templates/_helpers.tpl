{{- define "verification-service.name" -}}verification-service{{- end -}}

{{- define "verification-service.labels" -}}
app.kubernetes.io/name: {{ include "verification-service.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "verification-service.selector" -}}
app.kubernetes.io/name: {{ include "verification-service.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* The service's own SPIFFE ID: what every caller's proxy must see in the server certificate. */}}
{{- define "verification-service.spiffeID" -}}
spiffe://{{ .Values.mesh.trustDomain }}/ns/{{ .Release.Namespace }}/sa/{{ .Values.serviceAccount.name }}
{{- end -}}

{{/* Fail early on values the service cannot run with. */}}
{{- define "verification-service.validate" -}}
{{- /* A null wstack or wstack.url reaches the template as a missing key (Helm drops a key set to
   null), which would turn off a check a lower values file turned on; the chart's defaults give
   both keys, so a missing one was set to null. */ -}}
{{- if not (kindIs "map" .Values.wstack) -}}
{{- fail "wstack must be a map (url, timeout): any other value, null included, would leave the W-Stack check off unseen" -}}
{{- end -}}
{{- $w := .Values.wstack -}}
{{- if not (hasKey $w "url") -}}
{{- fail "wstack.url must be set: the signer's base URL, or \"\" to leave the W-Stack check off; null would turn it off unseen" -}}
{{- end -}}
{{- /* Off only when empty: any other value (false, 0) is a URL to check, not a way to turn the
   W-Stack check off unseen. */ -}}
{{- $url := $w.url -}}
{{- if not (and (kindIs "string" $url) (eq $url "")) -}}
{{- if not (and (kindIs "string" $url) (regexMatch "^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?/?$" $url)) -}}
{{- fail "wstack.url must be the signer's base URL, http(s)://host[:port], or empty to leave the W-Stack check off" -}}
{{- end -}}
{{- /* The range the service takes (--wstack-timeout), in milliseconds or whole seconds. */ -}}
{{- $t := $w.timeout | toString -}}
{{- $ms := -1 -}}
{{- if regexMatch "^[0-9]{1,5}ms$" $t -}}
{{- $ms = atoi (trimSuffix "ms" $t) -}}
{{- else if regexMatch "^[0-9]{1,2}s$" $t -}}
{{- $ms = mul 1000 (atoi (trimSuffix "s" $t)) -}}
{{- end -}}
{{- if or (lt (int $ms) 100) (gt (int $ms) 8000) -}}
{{- fail "wstack.timeout must be a duration from 100ms to 8s, in ms or whole seconds, e.g. 2s" -}}
{{- end -}}
{{- end -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.image.digest | toString)) -}}
{{- fail "image.digest must be a sha256 digest; the service is deployed by digest only" -}}
{{- end -}}
{{- if not (regexMatch "^https?://[^/?#]+" (.Values.issuer | toString)) -}}
{{- fail "issuer must be the absolute URI of the outcomes' iss" -}}
{{- end -}}
{{- if not .Values.callers -}}
{{- fail "callers must name at least one SPIFFE ID; the service refuses every other caller" -}}
{{- end -}}
{{- range .Values.callers -}}
{{- if not (regexMatch "^spiffe://[^/]+/ns/[^/]+/sa/[^/]+$" .) -}}{{ fail "callers must be SPIFFE service account identities" }}{{- end -}}
{{- end -}}
{{- if and .Values.database.namespace (ne .Values.database.namespace .Release.Namespace) -}}
{{- fail (printf "database.namespace %s: the service's PostgreSQL runs in its own namespace (%s, the management plane); a database elsewhere would be a path the zone denies" .Values.database.namespace .Release.Namespace) -}}
{{- end -}}
{{- if and .Values.networkPolicy.enabled (not .Values.database.podSelector) -}}
{{- fail "networkPolicy.enabled needs database.podSelector: the egress lane to the service's PostgreSQL" -}}
{{- end -}}
{{- if .Values.trust.fixtureTrustListKey -}}
{{- range .Values.networkPolicy.egress -}}
{{- if contains "ipBlock" (toJson .) -}}{{ fail "with the FIXTURE trust list the service reaches nothing outside the cluster: networkPolicy.egress may carry no ipBlock" }}{{- end -}}
{{- end -}}
{{- end -}}
{{- if not (and .Values.database.existingSecret .Values.database.secretKey) -}}
{{- fail "database.existingSecret and database.secretKey must name the connection URL's Secret and key; the chart never carries the credential" -}}
{{- end -}}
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
{{- if not (and .Values.trust.existingConfigMap .Values.trust.issuerKeysKey) -}}
{{- fail "trust.existingConfigMap and trust.issuerKeysKey must name the issuer keys" -}}
{{- end -}}
{{- if eq (empty .Values.trust.tcr.url) (empty .Values.trust.fixtureTrustListKey) -}}
{{- fail "set exactly one trust source: trust.tcr.url (TRAIN) or trust.fixtureTrustListKey (fixture)" -}}
{{- end -}}
{{- if and .Values.trust.tcr.url (not .Values.trust.tcr.trustSchemePointers) -}}
{{- fail "trust.tcr.url needs trust.tcr.trustSchemePointers" -}}
{{- end -}}
{{- if not (and .Values.acceptedVCT .Values.statusPrefixes) -}}
{{- fail "acceptedVCT and statusPrefixes must not be empty" -}}
{{- end -}}
{{- if not (regexMatch "^[A-Za-z0-9.-]+$" (.Values.mesh.trustDomain | toString)) -}}
{{- fail "mesh.trustDomain must be the zone's SPIFFE trust domain" -}}
{{- end -}}
{{- if not .Values.identity.spireManagedIdentity -}}
{{- fail "identity.spireManagedIdentity must stay on: the caller check reads the mesh identity" -}}
{{- end -}}
{{- if lt (int .Values.replicas) 1 -}}
{{- fail "replicas must be 1 or more" -}}
{{- end -}}
{{- end -}}
