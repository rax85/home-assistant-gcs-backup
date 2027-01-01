#!/command/with-contenv bashio
set -euo pipefail

log_level=$(bashio::config 'log_level' 'info')
if ! ingress_port=$(bashio::app.ingress_port) || [ -z "$ingress_port" ]; then
  ingress_port=8099
fi

export LOG_LEVEL="$log_level"
export INGRESS_PORT="$ingress_port"
export DATA_DIR="/data"
export PUBLIC_DIR="/app/public"
export SUPERVISOR_URL="${SUPERVISOR_URL:-http://supervisor}"
export NODE_OPTIONS="--max-old-space-size=256${NODE_OPTIONS:+ ${NODE_OPTIONS}}"

run_as=()
if [ "$(id -u)" -eq 0 ]; then
  mkdir -p "$DATA_DIR"
  chown -R gcsbackup:gcsbackup "$DATA_DIR"
  chmod 700 "$DATA_DIR"
  export HOME="$DATA_DIR"
  run_as=(su-exec gcsbackup:gcsbackup)
fi

bashio::log.info "Starting GCS Archival Snapshot Backup (port=${INGRESS_PORT}, log_level=${LOG_LEVEL})"
exec ${run_as[@]+"${run_as[@]}"} /usr/local/bin/node /app/dist/index.js
