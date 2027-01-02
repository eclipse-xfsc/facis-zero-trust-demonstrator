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
{{- if not (regexMatch "^https://[^/?#]+" (.Values.issuer | toString)) -}}
{{- fail "issuer must be an https URI" -}}
{{- end -}}
{{- if not .Values.credential.jti -}}
{{- fail "credential.jti is required: the seeded credential's stable id" -}}
{{- end -}}
{{- $name := "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$" -}}
{{- if or (not (regexMatch $name (.Values.credential.role | toString))) (and (ne (.Values.credential.entitlement | toString) "") (not (regexMatch $name (.Values.credential.entitlement | toString)))) -}}
{{- fail "credential.role and credential.entitlement (empty: a role only) must each be 1 to 128 letters, digits, '.', '_', ':' or '-', starting with a letter or digit" -}}
{{- end -}}
{{- if eq (.Values.credential.role | toString) "unverified" -}}
{{- fail "credential.role unverified is the role a verifier writes when it read no credential; issue another" -}}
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
{{- if not (kindIs "bool" .Values.openbao.headerJWK) -}}
{{- fail "openbao.headerJWK must be true or false" -}}
{{- end -}}
{{- $h := .Values.holder | default dict -}}
{{- if or $h.transitMount $h.transitKey -}}
{{- if or (not (regexMatch "^[A-Za-z0-9._-]{1,128}(/[A-Za-z0-9._-]{1,128})*$" ($h.transitMount | toString))) (regexMatch "(^|/)\\.{1,2}(/|$)" ($h.transitMount | toString)) -}}
{{- fail "holder.transitMount must be the wallet's transit mount path, e.g. ocm/zone-a, set with holder.transitKey" -}}
{{- end -}}
{{- if or (not (regexMatch "^[A-Za-z0-9._-]{1,128}$" ($h.transitKey | toString))) (has ($h.transitKey | toString) (list "." "..")) -}}
{{- fail "holder.transitKey must be the wallet's transit key name, e.g. wallet-zone-a, set with holder.transitMount" -}}
{{- end -}}
{{- end -}}
{{- if or (not (kindIs "bool" .Values.rotation.enabled)) (not (kindIs "bool" .Values.mesh.enabled)) -}}
{{- fail "rotation.enabled and mesh.enabled must be true or false" -}}
{{- end -}}
{{- if .Values.rotation.enabled -}}
{{- if not .Values.mesh.enabled -}}
{{- fail "rotation.enabled needs mesh.enabled: the endpoint knows its caller by its mesh identity" -}}
{{- end -}}
{{- if not (regexMatch "^spiffe://[A-Za-z0-9.-]+/ns/[a-z0-9-]+/sa/[a-z0-9.-]+$" (.Values.rotation.caller | toString)) -}}
{{- fail "rotation.caller must be the scenario-hook runner's SPIFFE service account identity" -}}
{{- end -}}
{{- end -}}
{{- if .Values.mesh.enabled -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$" (.Values.mesh.trustDomain | toString)) -}}
{{- fail "mesh.trustDomain must be the zone's literal trust domain" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The command and its flags. Another pair than the default goes as flags, never as variables: an
image without --role and --entitlement then fails on them, where it would ignore the variables and
issue participant/read. An empty entitlement (a role only) needs the flag anyway. */}}
{{- define "seed-credential.args" -}}
{{- $v := (index . 1).Values.credential -}}
{{- $role := $v.role | toString -}}
{{- $entitlement := $v.entitlement | toString -}}
{{ index . 0 | quote }}
{{- if not (and (eq $role "participant") (eq $entitlement "read")) -}}
, {{ printf "--role=%s" $role | quote }}, {{ printf "--entitlement=%s" $entitlement | quote }}
{{- end -}}
{{- end -}}

{{/* What the Job and the rotation endpoint share: one configuration, so both issue the same credential. */}}
{{- define "seed-credential.env" -}}
- {name: SEED_CREDENTIAL_OPENBAO_URL, value: {{ .Values.openbao.address | quote }}}
{{- if eq .Values.openbao.auth.method "kubernetes" }}
- {name: SEED_CREDENTIAL_OPENBAO_AUTH_ROLE, value: {{ .Values.openbao.auth.role | quote }}}
- {name: SEED_CREDENTIAL_OPENBAO_AUTH_MOUNT, value: {{ .Values.openbao.auth.mount | quote }}}
- {name: SEED_CREDENTIAL_OPENBAO_JWT_FILE, value: /var/run/secrets/openbao/token}
{{- else }}
- {name: SEED_CREDENTIAL_OPENBAO_TOKEN_FILE, value: {{ printf "/openbao/%s" .Values.openbao.tokenKey | quote }}}
{{- end }}
- {name: SEED_CREDENTIAL_SIGNING_KEY, value: {{ .Values.openbao.signingKey | quote }}}
- {name: SEED_CREDENTIAL_KEY_VERSION, value: {{ .Values.openbao.keyVersion | quote }}}
- {name: SEED_CREDENTIAL_ISSUER, value: {{ .Values.issuer | quote }}}
- {name: SEED_CREDENTIAL_VCT, value: {{ .Values.credential.vct | quote }}}
- {name: SEED_CREDENTIAL_JTI, value: {{ .Values.credential.jti | quote }}}
- {name: SEED_CREDENTIAL_ORGANISATION, value: {{ .Values.credential.organisation | quote }}}
- {name: SEED_CREDENTIAL_STATUS_URI, value: {{ .Values.credential.statusURI | quote }}}
- {name: SEED_CREDENTIAL_STATUS_INDEX, value: {{ .Values.credential.statusIndex | toString | quote }}}
- {name: SEED_CREDENTIAL_VALIDITY, value: {{ .Values.credential.validity | quote }}}
- {name: SEED_CREDENTIAL_MIN_REMAINING, value: {{ .Values.credential.minRemaining | quote }}}
- {name: SEED_CREDENTIAL_NAMESPACE, value: {{ .Values.secret.namespace | quote }}}
- {name: SEED_CREDENTIAL_SECRET, value: {{ .Values.secret.name | quote }}}
- {name: SEED_CREDENTIAL_CREDENTIAL_KEY, value: {{ .Values.secret.credentialKey | quote }}}
- {name: SEED_CREDENTIAL_HOLDER_KEY_KEY, value: {{ .Values.secret.holderKeyKey | quote }}}
- {name: SEED_CREDENTIAL_HEADER_JWK, value: {{ .Values.openbao.headerJWK | toString | quote }}}
{{- $holder := .Values.holder | default dict }}
{{- with $holder.transitKey }}
- {name: SEED_CREDENTIAL_HOLDER_TRANSIT_MOUNT, value: {{ $holder.transitMount | quote }}}
- {name: SEED_CREDENTIAL_HOLDER_TRANSIT_KEY, value: {{ . | quote }}}
{{- end }}
{{- end -}}

{{- define "seed-credential.mounts" -}}
{{- if eq .Values.openbao.auth.method "kubernetes" }}
- {name: openbao-sa-token, mountPath: /var/run/secrets/openbao, readOnly: true}
{{- else }}
- {name: openbao, mountPath: /openbao, readOnly: true}
{{- end }}
{{- end -}}

{{- define "seed-credential.volumes" -}}
{{- if eq .Values.openbao.auth.method "kubernetes" }}
# For the OpenBao login only (its own audience); the Job's API token above is another one.
- name: openbao-sa-token
  projected:
    defaultMode: 0440
    sources:
      - serviceAccountToken:
          audience: {{ .Values.openbao.auth.audience | quote }}
          expirationSeconds: {{ int .Values.openbao.auth.expirationSeconds }}
          path: token
{{- else }}
- name: openbao
  secret:
    secretName: {{ .Values.openbao.existingSecret }}
    items:
      - {key: {{ .Values.openbao.tokenKey }}, path: {{ .Values.openbao.tokenKey }}}
{{- end }}
{{- end -}}

{{/* The rotation endpoint's pods, never the Job's: both carry the release's labels. */}}
{{- define "seed-credential.rotationSelector" -}}
app.kubernetes.io/name: seed-credential
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: rotation
{{- end -}}
