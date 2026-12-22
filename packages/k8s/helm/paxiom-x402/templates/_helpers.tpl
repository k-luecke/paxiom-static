{{- define "paxiom-x402.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "paxiom-x402.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "paxiom-x402.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "paxiom-x402.labels" -}}
helm.sh/chart: {{ include "paxiom-x402.chart" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/part-of: paxiom-x402
{{- end }}

{{- define "paxiom-x402.webhookSelectorLabels" -}}
app.kubernetes.io/name: {{ include "paxiom-x402.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: mutating-webhook
{{- end }}

{{- define "paxiom-x402.gatewaySelectorLabels" -}}
app.kubernetes.io/name: {{ include "paxiom-x402.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: standalone-gateway
{{- end }}

{{- define "paxiom-x402.image" -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}

{{- define "paxiom-x402.leaseSecretName" -}}
{{- if .Values.leaseAuth.existingSecretName }}
{{- .Values.leaseAuth.existingSecretName }}
{{- else if .Values.leaseAuth.createSecret }}
{{- printf "%s-lease-keys" (include "paxiom-x402.fullname" .) }}
{{- else }}
{{- "" }}
{{- end }}
{{- end }}
