#!/usr/bin/env bash
set -euo pipefail

mkdir -p "${DATA_DIR:-/app/data}"
rm -f /tmp/.X99-lock

exec /usr/bin/supervisord -c /app/docker/supervisord.conf
