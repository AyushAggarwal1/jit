{{- define "jit-agent.name" -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- end -}}

{{- define "jit-agent.labels" -}}
app.kubernetes.io/name: jit-agent
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "jit-agent.selectorLabels" -}}
app.kubernetes.io/name: jit-agent
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* The agent's user name as the API server sees it. */}}
{{- define "jit-agent.username" -}}
system:serviceaccount:{{ .Release.Namespace }}:{{ include "jit-agent.name" . }}
{{- end -}}

{{/* Names of the ClusterRoles that may be granted, as a list. */}}
{{- define "jit-agent.roles" -}}
{{- $roles := list -}}
{{- range $name := list "view" "debug" "edit" "admin" -}}
{{- if index $.Values.ceiling.roles $name -}}
{{- $roles = append $roles (printf "jit-%s" $name) -}}
{{- end -}}
{{- end -}}
{{- range .Values.ceiling.roles.additional -}}
{{- $roles = append $roles . -}}
{{- end -}}
{{- if not $roles -}}
{{- fail "ceiling.roles enables no role: nothing could ever be granted" -}}
{{- end -}}
{{- toJson $roles -}}
{{- end -}}

{{/* Whether to install the admission policies. */}}
{{- define "jit-agent.policies" -}}
{{- $have := .Capabilities.APIVersions.Has "admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy" -}}
{{- $want := toString .Values.guardrails.admissionPolicies -}}
{{- if eq $want "true" -}}
{{- if not $have -}}
{{- fail "guardrails.admissionPolicies is true, but this cluster does not serve ValidatingAdmissionPolicy v1 (Kubernetes 1.30 or later)" -}}
{{- end -}}
true
{{- else if and (eq $want "auto") $have -}}
true
{{- end -}}
{{- end -}}
