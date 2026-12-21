#!/usr/bin/env bash
set -euo pipefail

REPO_URL="${REPO_URL:-https://github.com/hayousef68/Rebecca-Ops-Bot.git}"
BRANCH="${BRANCH:-main}"
INSTALL_DIR="${INSTALL_DIR:-/opt/rebecca-ops-bot}"
SERVICE_NAME="rebecca-ops-bot"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
BIN_PATH="/usr/local/bin/rebecca-ops-bot"

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root:  curl ... | sudo bash" >&2
  exit 1
fi

echo "==> Installing dependencies..."
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq python3 python3-venv python3-pip git curl ca-certificates
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q python3 python3-pip git curl ca-certificates
elif command -v yum >/dev/null 2>&1; then
  yum install -y -q python3 python3-pip git curl ca-certificates
else
  echo "WARNING: unsupported package manager; make sure python3, python3-venv, git and curl are installed." >&2
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 not found." >&2
  exit 1
fi

if [ -d "$INSTALL_DIR/.git" ]; then
  echo "==> Existing installation found at $INSTALL_DIR, updating code..."
  git -C "$INSTALL_DIR" fetch --depth 1 origin "$BRANCH"
  git -C "$INSTALL_DIR" reset --hard "origin/$BRANCH"
else
  echo "==> Cloning $REPO_URL ..."
  rm -rf "$INSTALL_DIR"
  git clone --depth 1 --branch "$BRANCH" "$REPO_URL" "$INSTALL_DIR"
fi

echo "==> Creating Python virtualenv and installing requirements..."
python3 -m venv "$INSTALL_DIR/.venv"
"$INSTALL_DIR/.venv/bin/pip" install --upgrade pip -q
"$INSTALL_DIR/.venv/bin/pip" install -r "$INSTALL_DIR/requirements.txt" -q

if [ ! -f "$INSTALL_DIR/config.json" ]; then
  cp "$INSTALL_DIR/config.example.json" "$INSTALL_DIR/config.json"
  chmod 600 "$INSTALL_DIR/config.json"
  echo "==> Created $INSTALL_DIR/config.json from example."
else
  chmod 600 "$INSTALL_DIR/config.json"
fi

echo "==> Installing systemd service and management command..."
sed "s#/opt/rebecca-ops-bot#$INSTALL_DIR#g" "$INSTALL_DIR/systemd/${SERVICE_NAME}.service" > "$SERVICE_FILE"
chmod 644 "$SERVICE_FILE"
install -m 755 "$INSTALL_DIR/scripts/rebecca-ops-bot" "$BIN_PATH"
systemctl daemon-reload

TOKEN="$(python3 -c 'import json,sys
try:
    d=json.load(open(sys.argv[1]))
    print(d.get("telegram",{}).get("token","") or "")
except Exception:
    print("")' "$INSTALL_DIR/config.json" 2>/dev/null || true)"

if [ -z "$TOKEN" ] || [ "${TOKEN#PUT_}" != "$TOKEN" ]; then
  cat <<MSG

==> Installation complete, but the Telegram token is not configured yet.

1) Edit the config:
     nano $INSTALL_DIR/config.json
   Set:
     - telegram.token            (from @BotFather)
     - telegram.allowed_user_ids ([your numeric Telegram ID])

2) Enable and start the service:
     systemctl enable --now $SERVICE_NAME
     rebecca-ops-bot status

MSG
else
  systemctl enable --now "$SERVICE_NAME"
  sleep 2
  systemctl --no-pager --full status "$SERVICE_NAME" || true
  echo
  echo "==> Installed and started successfully."
  echo "    Logs:   rebecca-ops-bot logs 200"
  echo "    Follow: rebecca-ops-bot follow"
fi
