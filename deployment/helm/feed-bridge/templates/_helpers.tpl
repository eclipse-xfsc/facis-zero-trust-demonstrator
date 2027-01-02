{{- define "feed-bridge.validateTLSProxy" -}}
{{- $t := .Values.tlsProxy }}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" $t.image.digest) }}{{ fail "tlsProxy.image.digest must be a sha256 digest" }}{{ end }}
{{- if not $t.readers }}{{ fail "tlsProxy.readers is required: the feed port admits those pods only" }}{{ end }}
{{- range $t.readers }}
{{- if or (not .namespace) (not .podLabels) }}{{ fail "each of tlsProxy.readers needs a namespace and podLabels" }}{{ end }}
{{- end }}
{{- if not .Values.forwarder.zones }}{{ fail "forwarder.zones is required: the sources approved per zone of the entry" }}{{ end }}
{{- range $zone, $sources := .Values.forwarder.zones }}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$" $zone) }}{{ fail (printf "forwarder.zones: %q is not a zone name" $zone) }}{{ end }}
{{- if not $sources }}{{ fail (printf "forwarder.zones.%s: no approved source" $zone) }}{{ end }}
{{- range $sources }}
{{- if not (regexMatch "^[a-z0-9-]+(@[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)?$" .) }}{{ fail (printf "forwarder.zones.%s: %q is not source[@namespace]" $zone .) }}{{ end }}
{{- end }}
{{- end }}
{{- end }}
