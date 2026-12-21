#!/usr/bin/env bash
set -euo pipefail

BRANCH="${BRANCH:-main}"
INSTALL_DIR="${INSTALL_DIR:-/opt/rebecca-ops-bot}"
SERVICE_NAME="rebecca-ops-bot"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
BIN_PATH="/usr/local/bin/rebecca-ops-bot"

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root:  curl ... | sudo bash" >&2
  exit 1
fi

if [ ! -d "$INSTALL_DIR/.git" ]; then
  echo "ERROR: $INSTALL_DIR is not a git installation. Run install.sh first." >&2
  exit 1
fi

echo "==> Updating code to origin/$BRANCH ..."
git -C "$INSTALL_DIR" fetch --depth 1 origin "$BRANCH"
git -C "$INSTALL_DIR" reset --hard "origin/$BRANCH"

echo "==> Updating dependencies..."
if [ ! -x "$INSTALL_DIR/.venv/bin/pip" ]; then
  python3 -m venv "$INSTALL_DIR/.venv"
fi
"$INSTALL_DIR/.venv/bin/pip" install --upgrade pip -q
"$INSTALL_DIR/.venv/bin/pip" install -r "$INSTALL_DIR/requirements.txt" -q

echo "==> Refreshing service/management files..."
sed "s#/opt/rebecca-ops-bot#$INSTALL_DIR#g" "$INSTALL_DIR/systemd/${SERVICE_NAME}.service" > "$SERVICE_FILE"
chmod 644 "$SERVICE_FILE"
install -m 755 "$INSTALL_DIR/scripts/rebecca-ops-bot" "$BIN_PATH"
systemctl daemon-reload

echo "==> Restarting $SERVICE_NAME ..."
systemctl restart "$SERVICE_NAME"
sleep 2
systemctl --no-pager --full status "$SERVICE_NAME" | head -25 || true
echo
echo "==> Update complete. Version: $(git -C "$INSTALL_DIR" log --oneline -1)"
