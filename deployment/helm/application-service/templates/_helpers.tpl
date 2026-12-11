{{- define "app.labels" -}}
app.kubernetes.io/name: {{ .Values.name }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "app.selector" -}}
app.kubernetes.io/name: {{ .Values.name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* The Connector route hops this chart serves, each with its single L7 owner. Agrees with HOPS in
scripts/ci/check-policy-l7-owner.sh; the owner is never a value. */}}
{{- define "app.connectorHops" -}}
entry-to-upstream: sidecar
{{- end -}}

{{/* The L7 owner of connectorRoute.hop. */}}
{{- define "app.connectorOwner" -}}
{{- index (include "app.connectorHops" . | fromYaml) (toString .Values.connectorRoute.hop) -}}
{{- end -}}

{{/* Fail early on values the release cannot run with. */}}
{{- define "app.validate" -}}
{{- if .Values.eventSource -}}
{{- if not (has .Values.eventSource (list "participant-a" "participant-b" "protected-resource-a" "protected-resource-b")) -}}
{{- fail "eventSource must be participant-a/b or protected-resource-a/b" -}}
{{- end -}}
{{- if or (hasKey .Values.env "IF01_SOURCE") (hasKey .Values.secretEnv "IF01_SOURCE") -}}
{{- fail "set eventSource or IF01_SOURCE, not both" -}}
{{- end -}}
{{- end -}}

{{- if not (regexMatch "^[a-z][a-z0-9-]{0,62}$" (.Values.name | toString)) -}}
{{- fail "name must be a DNS label" -}}
{{- end -}}
{{- if not .Values.image.repository -}}
{{- fail "image.repository is required" -}}
{{- end -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.image.digest | toString)) -}}
{{- fail "image.digest must be a sha256 digest; services are deployed by digest only" -}}
{{- end -}}
{{- if and .Values.ingress.enabled (not .Values.ingress.host) -}}
{{- fail "ingress.host is required when the ingress is enabled" -}}
{{- end -}}
{{- if and (or .Values.serviceAccount.create .Values.identity.spireManagedIdentity) (not .Values.serviceAccount.name) -}}
{{- fail "serviceAccount.name is required for a created or SPIRE-managed identity" -}}
{{- end -}}
{{- range $name, $ref := .Values.secretEnv -}}
{{- if or (hasKey $.Values.env $name) (not $ref.name) (not $ref.key) -}}
{{- fail "secretEnv requires name/key and must not duplicate env" -}}
{{- end -}}
{{- end -}}
{{- $names := dict -}}
{{- $paths := dict -}}
{{- range concat .Values.secretMounts .Values.configMapMounts -}}
{{- if or (not .name) (not (hasPrefix "/" .mountPath)) (eq .mountPath "/") (hasKey $names .name) (hasKey $paths .mountPath) -}}
{{- fail "mounts require unique names and unique absolute non-root paths" -}}
{{- end -}}
{{- $_ := set $names .name true -}}{{- $_ := set $paths .mountPath true -}}
{{- end -}}
{{- range .Values.secretMounts -}}{{- if not .secretName -}}{{ fail "secretMounts requires secretName" }}{{- end -}}{{- end -}}
{{- range .Values.configMapMounts -}}{{- if not .configMapName -}}{{ fail "configMapMounts requires configMapName" }}{{- end -}}{{- end -}}
{{- include "app.validateConnectorRoute" . -}}
{{- end -}}

{{/* connectorRoute: a known hop, a bare podSelector peer by matchLabels only, and a principal that is one of
the callers in the release namespace: the -entry policies open access, so they stay within what -callers
allows. matchExpressions are refused: DoesNotExist, NotIn or Exists can match every pod of the namespace
while the selector looks narrow, and a matchLabels-only selector is always compared with the entry's
own policy by scripts/ci/check-policy-l7-owner.sh (selectors with expressions only when equal). The
principal and the trust domain are DNS names, never an Istio wildcard or a path. */}}
{{- define "app.validateConnectorRoute" -}}
{{- $r := .Values.connectorRoute | default dict -}}
{{- if $r.hop -}}
{{- $hops := include "app.connectorHops" . | fromYaml -}}
{{- if not (hasKey $hops (toString $r.hop)) -}}
{{- fail (printf "connectorRoute.hop %q is not a hop of this chart; the accepted hops: %s" (toString $r.hop) (keys $hops | sortAlpha | join ", ")) -}}
{{- end -}}
{{- if not $r.route -}}
{{- fail "connectorRoute.route is required when connectorRoute.hop is set" -}}
{{- end -}}
{{- $from := $r.from | default dict -}}
{{- if or (not (kindIs "map" $from)) (ne (keys $from | sortAlpha | join ",") "podSelector") (not (kindIs "map" $from.podSelector)) (not $from.podSelector) -}}
{{- fail "connectorRoute.from must be a bare podSelector peer, e.g. {podSelector: {matchLabels: {app.kubernetes.io/name: ztd-edge}}}" -}}
{{- end -}}
{{- $sel := $from.podSelector -}}
{{- if or (ne (keys $sel | sortAlpha | join ",") "matchLabels") (not (kindIs "map" $sel.matchLabels)) (empty $sel.matchLabels) -}}
{{- fail "connectorRoute.from must be a bare podSelector peer that selects by a non-empty matchLabels only, never every pod of the namespace: matchExpressions are refused (DoesNotExist, NotIn or Exists can match every pod), and an empty matchLabels is {podSelector: {}}" -}}
{{- end -}}
{{- range $k, $v := $sel.matchLabels -}}
{{- if not (kindIs "string" $v) -}}
{{- fail (printf "connectorRoute.from.podSelector.matchLabels %s must be a string" $k) -}}
{{- end -}}
{{- end -}}
{{- $p := $r.principal | default dict -}}
{{- if or (not (kindIs "map" $p)) (not $p.namespace) (not $p.serviceAccount) -}}
{{- fail "connectorRoute.principal requires namespace and serviceAccount" -}}
{{- end -}}
{{- if not .Values.trustDomain -}}
{{- fail "trustDomain is required with connectorRoute.hop" -}}
{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$" (toString $p.namespace)) -}}
{{- fail (printf "connectorRoute.principal.namespace %q must be a DNS label (no wildcard, no /)" (toString $p.namespace)) -}}
{{- end -}}
{{- if or (gt (len (toString $p.serviceAccount)) 253) (not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$" (toString $p.serviceAccount))) -}}
{{- fail (printf "connectorRoute.principal.serviceAccount %q must be a DNS subdomain name (no wildcard, no /)" (toString $p.serviceAccount)) -}}
{{- end -}}
{{- if or (gt (len (toString .Values.trustDomain)) 255) (not (regexMatch "^[a-z0-9._-]+$" (toString .Values.trustDomain))) -}}
{{- fail (printf "trustDomain %q must be a SPIFFE trust domain name (lowercase letters, digits, ., -, _; no wildcard, no /) with connectorRoute.hop" (toString .Values.trustDomain)) -}}
{{- end -}}
{{- if ne (toString $p.namespace) .Release.Namespace -}}
{{- fail (printf "connectorRoute.principal %s/%s is not in the release namespace %s: connectorRoute.from admits pods of that namespace only" $p.namespace $p.serviceAccount .Release.Namespace) -}}
{{- end -}}
{{- $caller := false -}}
{{- range .Values.callers -}}
{{- if and (eq (toString .namespace) (toString $p.namespace)) (eq (toString .name) (toString $p.serviceAccount)) -}}{{- $caller = true -}}{{- end -}}
{{- end -}}
{{- if not $caller -}}
{{- fail (printf "connectorRoute.principal %s/%s is not one of callers: the entry policies admit no caller that %s-callers does not" $p.namespace $p.serviceAccount .Values.name) -}}
{{- end -}}
{{- end -}}
{{- end -}}
