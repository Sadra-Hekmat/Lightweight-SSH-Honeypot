#!/bin/bash
# One-command setup. Safe to re-run: it never regenerates an existing host key
# (the app creates one on first start).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p logs reports keys
export HONEYPOT_UID="$(id -u)" HONEYPOT_GID="$(id -g)"
echo "HONEYPOT_UID=$HONEYPOT_UID
HONEYPOT_GID=$HONEYPOT_GID" > .env.uid   # reference only; export these before later 'docker compose' calls
if docker compose version >/dev/null 2>&1; then DC="docker compose"; else DC="docker-compose"; fi
$DC up -d --build
echo "Honeypot running on port 2222. Logs: ./logs  Reports: ./reports"
echo "Follow logs: docker logs -f ssh_honeypot"
