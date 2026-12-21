#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/rebecca-ops-bot}"
SERVICE_NAME="rebecca-ops-bot"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
BIN_PATH="/usr/local/bin/rebecca-ops-bot"
PURGE=0

for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root:  curl ... | sudo bash" >&2
  exit 1
fi

echo "==> Stopping and disabling $SERVICE_NAME ..."
systemctl disable --now "$SERVICE_NAME" 2>/dev/null || true
rm -f "$SERVICE_FILE" "$BIN_PATH"
systemctl daemon-reload 2>/dev/null || true

if [ "$PURGE" -eq 1 ]; then
  echo "==> Purging $INSTALL_DIR (including config and backups)..."
  rm -rf "$INSTALL_DIR"
  echo "==> Uninstalled completely."
else
  if [ -d "$INSTALL_DIR" ]; then
    TS="$(date +%Y%m%d-%H%M%S)"
    BACKUP="/root/rebecca-ops-bot-backup-${TS}"
    mkdir -p "$BACKUP"
    [ -f "$INSTALL_DIR/config.json" ] && cp -a "$INSTALL_DIR/config.json" "$BACKUP/"
    [ -d "$INSTALL_DIR/backups" ] && cp -a "$INSTALL_DIR/backups" "$BACKUP/"
    rm -rf "$INSTALL_DIR"
    echo "==> Service and $INSTALL_DIR removed."
    echo "==> Config/backups saved to: $BACKUP"
  fi
fi
