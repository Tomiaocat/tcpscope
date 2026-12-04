#!/bin/sh
set -eu
if [ "${TCPSCOPE_HF_PRIVATE:-}" != "1" ]; then
  echo "Private Space required. Set TCPSCOPE_HF_PRIVATE=1 only after verifying Space visibility." >&2
  exit 1
fi
host="${SPACE_HOST:-${HF_SPACE_HOST:-}}"
if ! printf '%s\n' "$host" | grep -Eq '^[a-z0-9][a-z0-9-]*\.hf\.space$'; then
  echo "Missing or invalid Hugging Face Space host." >&2
  exit 1
fi
exec env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/app TCPSCOPE_CONTROL_ORIGIN="https://$host" tcpscope -control 0.0.0.0:7860 -demo 127.0.0.1:9527 -data-dir /home/app/data -open=false
