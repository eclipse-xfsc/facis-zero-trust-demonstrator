{{- define "connector.labels" -}}
app.kubernetes.io/name: ztd-connector
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
{{- define "connector.selector" -}}
app.kubernetes.io/name: ztd-connector
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{/*
The migration Job's pods: another name than the connector's, whose selector (name and instance) is
the Deployment's, the Service's and the policies', so none of them takes a Job pod for the service.
*/}}
{{- define "connector.schemaLabels" -}}
app.kubernetes.io/name: ztd-connector-schema
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
{{- define "connector.validate" -}}
{{- if not .Values.image.repository -}}{{ fail "image.repository is required" }}{{- end -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" .Values.image.digest) -}}
{{- fail "image.digest must be a sha256 digest" -}}
{{- end -}}
{{- if not (has (.Values.zone | toString) (list "a" "b")) -}}
{{- fail "zone must be a or b: the source of the connector's security-state events" -}}
{{- end -}}
{{- if not (and .Values.database.existingSecret .Values.database.secretKey .Values.credentials.existingSecret) -}}
{{- fail "database and credentials existingSecret references are required" -}}
{{- end -}}
{{- range $name, $key := .Values.credentials.keys -}}
{{- if not (regexMatch "^[A-Za-z0-9_.-]+$" $key) -}}{{ fail (printf "invalid credentials key reference: %s" $name) }}{{- end -}}
{{- end -}}
{{- if not (regexMatch "^https://[A-Za-z0-9.-]+(:[0-9]+)?/?$" .Values.oauth.issuer) -}}
{{- fail "oauth.issuer must be an https base URL without credentials" -}}
{{- end -}}
{{- if not (regexMatch "^https?://[A-Za-z0-9.-]+(:[0-9]+)?/oauth2/register$" .Values.oauth.registrationEndpoint) -}}
{{- fail "oauth.registrationEndpoint must be an absolute /oauth2/register URL" -}}
{{- end -}}
{{- if not (has .Values.oauth.registrationEndpoint .Values.oauth.registrarAudiences) -}}
{{- fail "oauth.registrarAudiences must include the registration endpoint" -}}
{{- end -}}
{{- if not (has "connector:client_registration" .Values.oauth.registrarScopes) -}}
{{- fail "oauth.registrarScopes must include connector:client_registration" -}}
{{- end -}}
{{- if has "connector:client_registration" .Values.oauth.registrarDelegableScopes -}}
{{- fail "registration scope cannot be delegated" -}}
{{- end -}}
{{- if not (regexMatch "^https?://[A-Za-z0-9.-]+(:[0-9]+)?/?$" .Values.openbao.address) -}}
{{- fail "openbao.address must be a base URL without credentials" -}}
{{- end -}}
{{- if and (eq .Values.openbao.auth.method "kubernetes") (not .Values.openbao.auth.role) -}}
{{- fail "openbao.auth.method kubernetes needs openbao.auth.role" -}}
{{- end -}}
{{- /* The token-store and verification-service charts' checks, here too so that --skip-schema-validation keeps them. */ -}}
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
{{- if not (regexMatch "^[A-Za-z0-9_-]+$" .Values.openbao.signingKey) -}}{{ fail "openbao.signingKey is required" }}{{- end -}}
{{- if lt (int .Values.openbao.signingKeyVersion) 1 -}}{{ fail "openbao.signingKeyVersion must be positive" }}{{- end -}}
{{- if not .Values.serviceAccount.name -}}{{ fail "serviceAccount.name is required" }}{{- end -}}
{{- if .Values.schema.enabled -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.schema.image.digest | toString)) -}}
{{- fail "schema.image.digest must be the sha256 digest of the token-store image that carries the migrations" -}}
{{- end -}}
{{- if eq .Values.schema.serviceAccountName .Values.serviceAccount.name -}}
{{- fail "schema.serviceAccountName must differ from serviceAccount.name: the hook replaces the schema account on every upgrade" -}}
{{- end -}}
{{- if not .Values.schema.egress -}}{{ fail "schema.egress must include the database lane when schema.enabled is true" }}{{- end -}}
{{- end -}}
{{- if not .Values.oauth.registrarID -}}{{ fail "oauth.registrarID is required" }}{{- end -}}
{{- if lt (int .Values.replicas) 1 -}}{{ fail "replicas must be positive" }}{{- end -}}
{{- if not .Values.dpop.enforce -}}{{ fail "the protected-service Connector requires dpop.enforce" }}{{- end -}}
{{- if or (lt (int .Values.server.readinessTimeoutSeconds) 1) (lt (int .Values.server.shutdownTimeoutSeconds) 1) (lt (int .Values.server.drainDelaySeconds) 0) (lt (int .Values.oauth.accessTokenLifespanSeconds) 10) (gt (int .Values.oauth.accessTokenLifespanSeconds) 900) -}}
{{- fail "server timeout and token lifetime values must be positive; drain delay may be zero" -}}
{{- end -}}
{{- if not (has .Values.server.logLevel (list "debug" "info" "warn" "error")) -}}{{ fail "invalid server.logLevel" }}{{- end -}}
{{- if and .Values.verifiedPresentation.enabled (not (and .Values.verifiedPresentation.existingConfigMap .Values.verifiedPresentation.issuersKey .Values.verifiedPresentation.scopeMapKey)) -}}
{{- fail "verifiedPresentation requires existingConfigMap and both JSON key names" -}}
{{- end -}}
{{- end -}}
