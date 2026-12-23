{{- define "copperhound.name" -}}
{{- .Values.nameOverride | default .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "copperhound.fullname" -}}
{{- $name := include "copperhound.name" . -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "copperhound.labels" -}}
app.kubernetes.io/name: {{ include "copperhound.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "copperhound.selector" -}}
app.kubernetes.io/name: {{ include "copperhound.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "copperhound.adminSecret" -}}
{{- if .Values.existingAdminSecret -}}{{ .Values.existingAdminSecret }}{{- else -}}{{ include "copperhound.fullname" . }}-admin{{- end -}}
{{- end -}}

{{/* URL people open, unless an environment entry sets it; empty when unknown.
     Without ingress.tls the scheme is not known here. */}}
{{- define "copperhound.publicUrl" -}}
{{- $set := hasKey (.Values.env | default dict) "COPPERHOUND_PUBLIC_URL" -}}
{{- range .Values.extraEnv -}}{{- if eq .name "COPPERHOUND_PUBLIC_URL" -}}{{- $set = true -}}{{- end -}}{{- end -}}
{{- if and .Values.ingress.enabled .Values.ingress.tls .Values.ingress.host (not $set) -}}
https://{{ .Values.ingress.host }}
{{- end -}}
{{- end -}}
