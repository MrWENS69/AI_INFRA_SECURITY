{{- define "aisec.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "aisec.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "aisec.labels" -}}
app.kubernetes.io/name: {{ include "aisec.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "aisec.selectorLabels" -}}
app.kubernetes.io/name: {{ include "aisec.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "aisec.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "aisec.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "aisec.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{/* The pod: shared by the Deployment and the CronJob. */}}
{{- define "aisec.podSpec" -}}
serviceAccountName: {{ include "aisec.serviceAccountName" . }}
automountServiceAccountToken: true
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  runAsGroup: 10001
  fsGroup: 10001
  seccompProfile:
    type: RuntimeDefault
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
containers:
  - name: aisec
    image: {{ include "aisec.image" . }}
    imagePullPolicy: {{ .Values.image.pullPolicy }}
    args:
      {{- if .Values.verbose }}
      - -v
      {{- end }}
      {{- if eq .Values.mode "cycle" }}
      - watch
      - -c
      - /config/aisec.yaml
      - --max-cycles
      - "1"
      {{- else }}
      - watch
      - -c
      - /config/aisec.yaml
      - --interval
      - {{ .Values.watchInterval | quote }}
      {{- end }}
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      privileged: false
      capabilities:
        drop: [ALL]
    {{- if or .Values.existingSecret .Values.env }}
    {{- with .Values.env }}
    env:
      {{- toYaml . | nindent 6 }}
    {{- end }}
    {{- with .Values.existingSecret }}
    envFrom:
      - secretRef:
          name: {{ . }}
    {{- end }}
    {{- end }}
    resources:
      {{- toYaml .Values.resources | nindent 6 }}
    volumeMounts:
      - {name: config, mountPath: /config, readOnly: true}
      - {name: data, mountPath: /data}
      - {name: tmp, mountPath: /tmp}
volumes:
  - name: config
    configMap:
      name: {{ include "aisec.fullname" . }}
      {{- if .Values.configFragments }}
      # the fragments are files of /config/config.d/, where aisec reads them after aisec.yaml
      items:
        - {key: aisec.yaml, path: aisec.yaml}
        {{- range $name, $fragment := .Values.configFragments }}
        - {key: {{ printf "config.d__%s" $name | quote }}, path: {{ printf "config.d/%s" $name | quote }}}
        {{- end }}
      {{- end }}
  - name: data
    {{- if .Values.persistence.enabled }}
    persistentVolumeClaim:
      claimName: {{ default (include "aisec.fullname" .) .Values.persistence.existingClaim }}
    {{- else }}
    emptyDir: {}
    {{- end }}
  - name: tmp
    emptyDir: {}
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}
