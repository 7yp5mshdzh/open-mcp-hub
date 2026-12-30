#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
PY="${MCPHUB_PYTHON:-python3}"
"$PY" -u server/main.py &
HUB_PID=$!
trap 'kill "$HUB_PID" 2>/dev/null || true' EXIT
if [ "${MCPHUB_ENABLE_TUNNEL:-0}" = "1" ]; then
  sleep 3
  "$PY" -u tunnel.py &
  wait
else
  wait "$HUB_PID"
fi
