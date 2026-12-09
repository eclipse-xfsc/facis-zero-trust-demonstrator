{{- define "puller.name" -}}ztd-policy-puller{{- end -}}

{{- define "puller.labels" -}}
app.kubernetes.io/name: {{ include "puller.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "puller.selector" -}}
app.kubernetes.io/name: {{ include "puller.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* Fail early on values the puller cannot run with. */}}
{{- define "puller.validate" -}}
{{- if ne .Release.Namespace .Values.argocd.namespace -}}
{{- fail (printf "install into %s (Argo CD's namespace, where the Application is), not %s" .Values.argocd.namespace .Release.Namespace) -}}
{{- end -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.image.digest | toString)) -}}
{{- fail "image.digest must be a sha256 digest; the puller is deployed by digest only" -}}
{{- end -}}
{{- if not (regexMatch "^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+$" (.Values.package.repository | toString)) -}}
{{- fail "package.repository must be the package's repository as host/path, without a scheme or a tag" -}}
{{- end -}}
{{- if not (contains "BEGIN PUBLIC KEY" .Values.trust.publicKeys) -}}
{{- fail "trust.publicKeys must hold at least one PEM public key" -}}
{{- end -}}
{{- $e := .Values.egress -}}
{{- $port := toString $e.registryPort -}}
{{- if or (not (regexMatch "^[1-9][0-9]{0,4}$" $port)) (gt (atoi $port) 65535) -}}
{{- fail "egress.registryPort must be one TCP port, 1-65535 (0 opens every port)" -}}
{{- end -}}
{{- if and $e.cilium $e.registryCIDRs -}}
{{- fail "egress.cilium and egress.registryCIDRs are two forms of one lane: set the registry by name (cilium) or by address (registryCIDRs), not both" -}}
{{- end -}}
{{- if and (not $e.cilium) (not $e.registryCIDRs) -}}
{{- fail "the lane to the registry needs egress.cilium (by name, where the CNI is Cilium) or egress.registryCIDRs (by address, where it is not): the chart opens no lane to every address" -}}
{{- end -}}
{{- if $e.cilium -}}
{{- if regexMatch "^[0-9.]+$" (include "puller.registryHost" .) -}}
{{- fail "package.repository names the registry by address: with egress.cilium the lane is by name, so the host must be a DNS name" -}}
{{- end -}}
{{- if or (not $e.dns.namespace) (not $e.dns.podSelector) (not $e.dns.ports) -}}
{{- fail "egress.dns needs the namespace, a non-empty podSelector and the pod ports of the cluster DNS: toFQDNs learns the registry's addresses from lookups sent through Cilium's DNS proxy" -}}
{{- end -}}
{{- range $e.dns.ports -}}
{{- $p := toString . -}}
{{- if or (not (regexMatch "^[1-9][0-9]{0,4}$" $p)) (gt (atoi $p) 65535) -}}
{{- fail "egress.dns.ports must be ports, 1-65535 (0 opens every port)" -}}
{{- end -}}
{{- end -}}
{{- else -}}
{{- range $e.registryCIDRs -}}
{{- if not (regexMatch "^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])/32$" (toString .)) -}}
{{- fail "egress.registryCIDRs: each entry is one address of the registry, an IPv4 /32 (a wider block opens other hosts, 0.0.0.0/0 every address)" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The registry's host: package.repository without its path and its port. */}}
{{- define "puller.registryHost" -}}
{{- splitList "/" (toString .Values.package.repository) | first | splitList ":" | first -}}
{{- end -}}
