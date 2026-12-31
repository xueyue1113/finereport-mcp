#!/usr/bin/env bash
set -euo pipefail

# One-click Linux deployment script for finereport-mcp
# Supports both Docker Compose (--mode docker) and Native Python + systemd (--mode systemd)

MODE="auto"
FR_URL=""
PORT="8000"
WORKERS="1"
ADMIN_USERS="admin"
PIP_INDEX="https://pypi.tuna.tsinghua.edu.cn/simple"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      MODE="${2:-auto}"
      shift 2
      ;;
    --fr-url)
      FR_URL="${2:-}"
      shift 2
      ;;
    --port)
      PORT="${2:-8000}"
      shift 2
      ;;
    --workers)
      WORKERS="${2:-1}"
      shift 2
      ;;
    --admin-users)
      ADMIN_USERS="${2:-admin}"
      shift 2
      ;;
    --pip-index)
      PIP_INDEX="${2:-$PIP_INDEX}"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
Usage:
  sudo bash deploy_linux.sh [options]

Options:
  --mode <auto|docker|systemd>   Deploy mode (default: auto, prefers docker compose if available)
  --fr-url <URL>                 FineReport decision URL, e.g. http://10.0.0.10:8075/webroot/decision
  --port <PORT>                  Gateway listen port (default: 8000)
  --workers <N>                  Number of Uvicorn worker processes (default: 1)
  --admin-users <USERS>          Bootstrap admin usernames, comma-separated (default: admin)
  --pip-index <URL>              PyPI mirror URL (default: Tsinghua mirror)
EOF
      exit 0
      ;;
    *)
      echo "Unknown argument: $1"
      exit 1
      ;;
  esac
done

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$APP_DIR"

echo "=========================================="
echo "  finereport-mcp Linux One-Click Deploy"
echo "  Directory: $APP_DIR"
echo "=========================================="

# Detect mode
if [[ "$MODE" == "auto" ]]; then
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    MODE="docker"
  else
    MODE="systemd"
  fi
fi
echo "[1/4] Deploy mode: $MODE"

# Interactive fallback for FineReport URL if .env does not exist and --fr-url not provided
if [[ -z "$FR_URL" && ! -f "$APP_DIR/.env" ]]; then
  DEFAULT_HINT="http://127.0.0.1:8075/webroot/decision"
  if [[ "$MODE" == "docker" ]]; then
    DEFAULT_HINT="http://host.docker.internal:8075/webroot/decision"
  fi
  read -r -p "请输入 FineReport 决策系统地址 [默认: ${DEFAULT_HINT}]: " INPUT_URL || true
  FR_URL="${INPUT_URL:-$DEFAULT_HINT}"
fi

# Generate or preserve .env
if [[ ! -f "$APP_DIR/.env" ]]; then
  cat > "$APP_DIR/.env" <<EOF
HOST=0.0.0.0
PORT=${PORT}
DB_PATH=data/finereport_mcp.db
TOKEN_ENCRYPTION_KEY=
DEFAULT_FR_BASE_URL=${FR_URL}
BOOTSTRAP_ADMIN_USERS=${ADMIN_USERS}
FR_MCP_WORKERS=${WORKERS}
EOF
  echo "[2/4] Created $APP_DIR/.env"
else
  if [[ -n "$FR_URL" ]]; then
    if grep -q '^DEFAULT_FR_BASE_URL=' "$APP_DIR/.env"; then
      sed -i "s|^DEFAULT_FR_BASE_URL=.*|DEFAULT_FR_BASE_URL=${FR_URL}|" "$APP_DIR/.env"
    else
      echo "DEFAULT_FR_BASE_URL=${FR_URL}" >> "$APP_DIR/.env"
    fi
  fi
  if grep -q '^PORT=' "$APP_DIR/.env"; then
    sed -i "s|^PORT=.*|PORT=${PORT}|" "$APP_DIR/.env"
  else
    echo "PORT=${PORT}" >> "$APP_DIR/.env"
  fi
  if grep -q '^FR_MCP_WORKERS=' "$APP_DIR/.env"; then
    sed -i "s|^FR_MCP_WORKERS=.*|FR_MCP_WORKERS=${WORKERS}|" "$APP_DIR/.env"
  else
    echo "FR_MCP_WORKERS=${WORKERS}" >> "$APP_DIR/.env"
  fi
  echo "[2/4] Updated existing $APP_DIR/.env"
fi

mkdir -p "$APP_DIR/data" "$APP_DIR/logs" "$APP_DIR/backups"

if [[ "$MODE" == "docker" ]]; then
  echo "[3/4] Building and starting Docker container..."
  if [[ "$PORT" != "8000" ]]; then
    sed -i "s|\"[0-9]*:8000\"|\"${PORT}:8000\"|" "$APP_DIR/docker-compose.yml"
  fi
  docker compose build --build-arg "PIP_INDEX_URL=${PIP_INDEX}"
  docker compose up -d
elif [[ "$MODE" == "systemd" ]]; then
  echo "[3/4] Setting up Python venv and systemd service..."
  PY_BIN=""
  for cand in python3.12 python3.11 python3.10 python3; do
    if command -v "$cand" >/dev/null 2>&1; then
      if "$cand" -c 'import sys; assert sys.version_info >= (3, 10)' >/dev/null 2>&1; then
        PY_BIN="$(command -v "$cand")"
        break
      fi
    fi
  done
  if [[ -z "$PY_BIN" ]]; then
    echo "ERROR: Python 3.10+ is required. Please install python3.10+ or use --mode docker."
    exit 1
  fi
  echo "Using Python: $PY_BIN ($("$PY_BIN" --version))"
  "$PY_BIN" -m venv "$APP_DIR/.venv"
  "$APP_DIR/.venv/bin/pip" install --upgrade pip -i "$PIP_INDEX" || "$APP_DIR/.venv/bin/pip" install --upgrade pip
  "$APP_DIR/.venv/bin/pip" install "$APP_DIR" -i "$PIP_INDEX" || "$APP_DIR/.venv/bin/pip" install "$APP_DIR"

  SERVICE_FILE="/etc/systemd/system/finereport-mcp.service"
  cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=FineReport MCP & AI Security Gateway
After=network.target

[Service]
Type=simple
WorkingDirectory=${APP_DIR}
EnvironmentFile=${APP_DIR}/.env
ExecStart=${APP_DIR}/.venv/bin/finereport-mcp serve --host 0.0.0.0 --port ${PORT} --workers ${WORKERS}
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now finereport-mcp
  systemctl restart finereport-mcp
else
  echo "ERROR: Unsupported mode '$MODE'. Use auto, docker, or systemd."
  exit 1
fi

echo "[4/4] Verifying health endpoint..."
HEALTH_OK=0
for i in $(seq 1 15); do
  if curl -fsS "http://127.0.0.1:${PORT}/api/health" >/dev/null 2>&1; then
    HEALTH_OK=1
    break
  fi
  sleep 1
done

if [[ "$HEALTH_OK" -eq 1 ]]; then
  echo ""
  echo "SUCCESS! finereport-mcp is running:"
  curl -sS "http://127.0.0.1:${PORT}/api/health"
  echo ""
  echo "Web Portal : http://<Linux-IP>:${PORT}"
  echo "MCP HTTP   : http://<Linux-IP>:${PORT}/mcp"
  echo "OpenAPI    : http://<Linux-IP>:${PORT}/docs"
  if [[ "$MODE" == "docker" ]]; then
    echo "Logs cmd   : docker compose logs -f"
  else
    echo "Logs cmd   : journalctl -u finereport-mcp -f"
  fi
else
  echo "WARNING: Health check did not respond within 15s."
  if [[ "$MODE" == "docker" ]]; then
    docker compose logs --tail=40
  else
    journalctl -u finereport-mcp -n 40 --no-pager
  fi
  exit 1
fi
