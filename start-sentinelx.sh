#!/bin/zsh

set -e

PROJECT_DIR="${SENTINELX_PROJECT_DIR:-$(cd "$(dirname "$0")" && pwd)}"
SSH_KEY="${SENTINELX_SSH_KEY:-$HOME/.ssh/sentinelx-wazuh}"
WAZUH_HOST="${SENTINELX_WAZUH_HOST:-}"
WAZUH_SSH_USER="${SENTINELX_WAZUH_SSH_USER:-ubuntu}"

cd "$PROJECT_DIR"

if [[ -n "$WAZUH_HOST" ]] && ! lsof -nP -iTCP:19200 -iTCP:15500 -sTCP:LISTEN >/dev/null 2>&1; then
    ssh -f -N \
        -o BatchMode=yes \
        -o ConnectTimeout=10 \
        -o ExitOnForwardFailure=yes \
        -i "$SSH_KEY" \
        -L 127.0.0.1:19200:127.0.0.1:9200 \
        -L 127.0.0.1:15500:127.0.0.1:55000 \
        "$WAZUH_SSH_USER@$WAZUH_HOST"
fi

if ! curl --fail --silent --max-time 3 http://127.0.0.1:8501/_stcore/health >/dev/null 2>&1; then
    nohup "$PROJECT_DIR/.venv/bin/python" -m streamlit run \
        "$PROJECT_DIR/src/sentinelx/dashboard.py" \
        --server.address 127.0.0.1 \
        --server.port 8501 \
        >/tmp/sentinelx-dashboard.log 2>&1 &
fi

if ! ps -ax -o command= | grep -F "$PROJECT_DIR/.venv/bin/python -m sentinelx ingest" | grep -v grep >/dev/null; then
    nohup "$PROJECT_DIR/.venv/bin/python" -m sentinelx ingest \
        >/tmp/sentinelx-ingest.log 2>&1 &
fi

for attempt in {1..20}; do
    if curl --fail --silent --max-time 3 http://127.0.0.1:8501/_stcore/health >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

echo "SentinelX dashboard: http://127.0.0.1:8501"
