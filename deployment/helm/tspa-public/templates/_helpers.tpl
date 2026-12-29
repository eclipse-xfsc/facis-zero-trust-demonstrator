{{/* The TSPA the entry passes its read routes to. */}}
{{- define "tspa-public.upstream" -}}
{{ .Values.tspa.service }}.{{ .Release.Namespace }}.svc.cluster.local:{{ .Values.tspa.port }}
{{- end }}

{{/* The DID whose document releaseKeys.path serves: did:web:<host>:<path segments> (W3C did:web). */}}
{{- define "tspa-public.releaseKeysDid" -}}
did:web:{{ .Values.host }}:{{ .Values.releaseKeys.path | replace "/" ":" }}
{{- end }}

{{/* The Caddyfile, as the ConfigMap holds it. */}}
{{- define "tspa-public.caddyfile" -}}
{{ tpl (.Files.Get "files/Caddyfile") . | trimSuffix "\n" }}
{{- end }}

{{/*
What the chart refuses to render. The release document is checked for what a wrong file would break
silently: a document of another DID is served where no resolver looks for it, and anything beyond
public keys would be published with it. So the document may hold only what cmd/didweb writes: the
context, the DID, verification methods with a public JWK each, and relationships that name those
methods. Every other member is refused by name, a private key in any of its forms among them.
*/}}
{{- define "tspa-public.validate" -}}
{{- if or (not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.image.digest | toString))) (not (regexMatch "^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$" (.Values.image.tag | toString))) }}{{ fail "image.tag must be a tag and image.digest a sha256 digest" }}{{ end }}
{{- if not (regexMatch "^([a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]+)?/)?[a-z0-9]+([._/-][a-z0-9]+)*$" (.Values.image.repository | toString)) }}{{ fail "image.repository must be an image repository, without tag or digest" }}{{ end }}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$" (.Values.host | toString)) }}{{ fail "host is required: the entry's public host name, lower case, without scheme or port" }}{{ end }}
{{- if not (kindIs "bool" .Values.tls.acme) }}{{ fail "tls.acme must be true or false, not a string" }}{{ end }}
{{- if not (regexMatch "^[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$" (.Values.releaseKeys.path | toString)) }}{{ fail "releaseKeys.path must be path segments of letters, digits, '.', '_' and '-', none starting with a dot, without a leading or trailing slash" }}{{ end }}
{{- if regexMatch "^tspa-service(/|$)" .Values.releaseKeys.path }}{{ fail "releaseKeys.path must not lie under tspa-service: those paths are the TSPA's" }}{{ end }}
{{- if or (not .Values.rootDid.configMap) (not .Values.persistence.existingClaim) }}{{ fail "rootDid.configMap and persistence.existingClaim are required: the TSPA's DID document and the certificate's claim exist beside the release" }}{{ end }}
{{- $name := "^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$" }}
{{- if or (not (regexMatch $name (.Values.rootDid.configMap | toString))) (not (regexMatch $name (.Values.persistence.existingClaim | toString))) }}{{ fail "rootDid.configMap and persistence.existingClaim must be object names" }}{{ end }}
{{- if not (regexMatch "^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$" (.Values.tspa.service | toString)) }}{{ fail "tspa.service must be the name of the TSPA's Service" }}{{ end }}
{{- if not (regexMatch "^[1-9][0-9]{0,4}$" (.Values.tspa.port | toString)) }}{{ fail "tspa.port must be a port number" }}{{ end }}
{{- if .Values.releaseKeys.document }}
{{- $did := include "tspa-public.releaseKeysDid" . }}
{{- $doc := fromJson .Values.releaseKeys.document }}
{{- if hasKey $doc "Error" }}{{ fail "releaseKeys.document is not a JSON object" }}{{ end }}
{{- if ne (get $doc "id" | toString) $did }}{{ fail (printf "releaseKeys.document is the document of %q; this entry serves it where %s resolves" (get $doc "id" | toString) $did) }}{{ end }}
{{- $relationships := list "assertionMethod" "authentication" "capabilityInvocation" "capabilityDelegation" }}
{{- range $member, $value := $doc }}
{{- if has $member $relationships }}
{{- if not (kindIs "slice" $value) }}{{ fail (printf "releaseKeys.document: %s must be a list of the methods it names" $member) }}{{ end }}
{{- range $value }}{{ if not (kindIs "string" .) }}{{ fail (printf "releaseKeys.document embeds a verification method under %s; the release's did.json names its methods there and keeps every key under verificationMethod" $member) }}{{ end }}{{ end }}
{{- else if not (has $member (list "@context" "id" "verificationMethod")) }}{{ fail (printf "releaseKeys.document carries the member %q; the release's did.json holds only @context, id, verificationMethod and the relationships that name its methods" $member) }}
{{- end }}
{{- end }}
{{- $methods := get $doc "verificationMethod" }}
{{- if or (not (kindIs "slice" $methods)) (not $methods) }}{{ fail "releaseKeys.document names no verification method" }}{{ end }}
{{- range $methods }}
{{- if not (kindIs "map" .) }}{{ fail "releaseKeys.document: a verification method is not an object" }}{{ end }}
{{- range $member, $_ := . }}{{ if not (has $member (list "id" "type" "controller" "publicKeyJwk")) }}{{ fail (printf "releaseKeys.document: a verification method carries the member %q; only id, type, controller and publicKeyJwk are served" $member) }}{{ end }}{{ end }}
{{- $jwk := get . "publicKeyJwk" }}
{{- if not (kindIs "map" $jwk) }}{{ fail "releaseKeys.document: a verification method carries no publicKeyJwk" }}{{ end }}
{{- range $member, $_ := $jwk }}
{{- if has $member (list "d" "p" "q" "dp" "dq" "qi" "oth" "k") }}{{ fail (printf "releaseKeys.document carries a private key member (%q); only the release's did.json, which holds public keys, is served" $member) }}{{ end }}
{{- if not (has $member (list "kty" "crv" "x" "y" "n" "e" "alg" "kid" "use")) }}{{ fail (printf "releaseKeys.document: a publicKeyJwk carries the member %q; only the members of a public key are served" $member) }}{{ end }}
{{- end }}
{{- if not (has (get $jwk "kty" | toString) (list "EC" "OKP" "RSA")) }}{{ fail (printf "releaseKeys.document: a publicKeyJwk of key type %q; only EC, OKP and RSA public keys are served" (get $jwk "kty" | toString)) }}{{ end }}
{{- /* A key without its public value is no key: a verifier finds the method and can check nothing with it. */ -}}
{{- $required := dict "EC" (list "crv" "x" "y") "OKP" (list "crv" "x") "RSA" (list "n" "e") }}
{{- range (get $required (get $jwk "kty" | toString)) }}
{{- $v := get $jwk . }}
{{- if or (not (kindIs "string" $v)) (not $v) }}{{ fail (printf "releaseKeys.document: a publicKeyJwk of key type %s carries no %q; an %s public key needs %s" (get $jwk "kty") . (get $jwk "kty") (get $required (get $jwk "kty" | toString) | join ", ")) }}{{ end }}
{{- if and (ne . "crv") (not (regexMatch "^[A-Za-z0-9_-]+$" $v)) }}{{ fail (printf "releaseKeys.document: the %q of a publicKeyJwk is not base64url; a public key's value is base64url without padding" .) }}{{ end }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}
