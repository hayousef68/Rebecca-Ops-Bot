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

CONFIG_FILE="$INSTALL_DIR/config.json"

if [ ! -f "$CONFIG_FILE" ]; then
  PYTHONPATH="$INSTALL_DIR" "$INSTALL_DIR/.venv/bin/python" - "$CONFIG_FILE" <<'PY'
import sys
from rebecca_bot.config import default_config, save_config
save_config(default_config(), sys.argv[1])
PY
  chmod 600 "$CONFIG_FILE"
  echo "==> Created clean $CONFIG_FILE."
else
  chmod 600 "$CONFIG_FILE"
fi

EXISTING_TOKEN="$(python3 -c 'import json,sys
try:
    d=json.load(open(sys.argv[1], encoding="utf-8"))
    print((d.get("telegram",{}).get("token") or "").strip())
except Exception:
    print("")' "$CONFIG_FILE" 2>/dev/null || true)"

EXISTING_ADMINS="$(python3 -c 'import json,sys
try:
    d=json.load(open(sys.argv[1], encoding="utf-8"))
    ids=d.get("telegram",{}).get("allowed_user_ids") or []
    print(",".join(str(x) for x in ids))
except Exception:
    print("")' "$CONFIG_FILE" 2>/dev/null || true)"

HAS_VALID_TOKEN=0
if [ -n "$EXISTING_TOKEN" ] && [ "${EXISTING_TOKEN#PUT_}" = "$EXISTING_TOKEN" ]; then
  HAS_VALID_TOKEN=1
fi

HAS_VALID_ADMINS=0
if [ -n "$EXISTING_ADMINS" ] && [ "$EXISTING_ADMINS" != "123456789" ]; then
  HAS_VALID_ADMINS=1
fi

ENV_TOKEN="${BOT_TOKEN:-${TELEGRAM_TOKEN:-}}"
ENV_ADMINS="${ADMIN_ID:-${TELEGRAM_ADMIN_ID:-}}"

TTY_AVAILABLE=0
if [ -r /dev/tty ] && [ -w /dev/tty ]; then
  TTY_AVAILABLE=1
fi

prompt_tty() {
  local prompt="$1"
  local varname="$2"
  local value=""
  if [ "$TTY_AVAILABLE" -eq 1 ]; then
    printf "%s" "$prompt" > /dev/tty
    IFS= read -r value < /dev/tty || true
  fi
  printf -v "$varname" "%s" "$value"
}

NEED_SETUP=0
if [ -n "$ENV_TOKEN" ] || [ -n "$ENV_ADMINS" ]; then
  NEED_SETUP=1
elif [ "$HAS_VALID_TOKEN" -eq 0 ] || [ "$HAS_VALID_ADMINS" -eq 0 ]; then
  NEED_SETUP=1
elif [ "$TTY_AVAILABLE" -eq 1 ]; then
  echo
  echo "==> Existing Telegram configuration detected (Admin IDs: ${EXISTING_ADMINS:-none})."
  RECONF=""
  prompt_tty "Do you want to change the Telegram Token / Admin ID? [y/N]: " RECONF
  case "$RECONF" in
    y|Y|yes|YES) NEED_SETUP=1 ;;
    *) NEED_SETUP=0 ;;
  esac
fi

NEW_TOKEN="$EXISTING_TOKEN"
NEW_ADMINS="$EXISTING_ADMINS"

if [ "$NEED_SETUP" -eq 1 ]; then
  echo
  echo "============================================================"
  echo "  Rebecca Ops Bot — Initial Telegram Setup"
  echo "============================================================"

  if [ -n "$ENV_TOKEN" ]; then
    NEW_TOKEN="$ENV_TOKEN"
  elif [ "$TTY_AVAILABLE" -eq 1 ]; then
    while true; do
      echo
      if [ "$HAS_VALID_TOKEN" -eq 1 ]; then
        prompt_tty "Enter Telegram Bot Token from @BotFather (leave empty to keep current): " INPUT_TOKEN
      else
        prompt_tty "Enter Telegram Bot Token from @BotFather: " INPUT_TOKEN
      fi
      INPUT_TOKEN="$(echo "$INPUT_TOKEN" | tr -d '[:space:]')"
      if [ -z "$INPUT_TOKEN" ] && [ "$HAS_VALID_TOKEN" -eq 1 ]; then
        NEW_TOKEN="$EXISTING_TOKEN"
        break
      fi
      if [[ "$INPUT_TOKEN" =~ ^[0-9]{6,}:[A-Za-z0-9_-]{20,}$ ]]; then
        NEW_TOKEN="$INPUT_TOKEN"
        break
      else
        echo "  [!] Invalid token format. Example: 123456789:AAHxxxxxxxxxxxxxxxxxxxxxxxxxxxx" > /dev/tty
      fi
    done
  fi

  if [ -n "$ENV_ADMINS" ]; then
    NEW_ADMINS="$ENV_ADMINS"
  elif [ "$TTY_AVAILABLE" -eq 1 ]; then
    while true; do
      echo
      if [ "$HAS_VALID_ADMINS" -eq 1 ]; then
        prompt_tty "Enter Admin Telegram Numeric ID (comma-separated for multiple, empty to keep [${EXISTING_ADMINS}]): " INPUT_ADMINS
      else
        prompt_tty "Enter your Telegram Numeric ID (from @userinfobot, comma-separated for multiple): " INPUT_ADMINS
      fi
      INPUT_ADMINS="$(echo "$INPUT_ADMINS" | tr -d '[:space:]')"
      if [ -z "$INPUT_ADMINS" ] && [ "$HAS_VALID_ADMINS" -eq 1 ]; then
        NEW_ADMINS="$EXISTING_ADMINS"
        break
      fi
      if [[ "$INPUT_ADMINS" =~ ^[0-9]+(,[0-9]+)*$ ]]; then
        NEW_ADMINS="$INPUT_ADMINS"
        break
      else
        echo "  [!] Invalid Telegram ID. Use numbers only (e.g. 123456789 or 123456789,987654321)." > /dev/tty
      fi
    done
  fi

  if [ -n "$NEW_TOKEN" ] || [ -n "$NEW_ADMINS" ]; then
    PYTHONPATH="$INSTALL_DIR" "$INSTALL_DIR/.venv/bin/python" - "$CONFIG_FILE" "$NEW_TOKEN" "$NEW_ADMINS" <<'PY'
import json, sys
from rebecca_bot.config import default_config, save_config

cfg_path, token, admins_raw = sys.argv[1], sys.argv[2].strip(), sys.argv[3].strip()
try:
    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
except Exception:
    cfg = default_config()

cfg.setdefault("telegram", {})
if token:
    cfg["telegram"]["token"] = token
if admins_raw:
    ids = []
    for part in admins_raw.split(","):
        part = part.strip()
        if part.isdigit():
            val = int(part)
            if val not in ids:
                ids.append(val)
    if ids:
        cfg["telegram"]["allowed_user_ids"] = ids

save_config(cfg, cfg_path)
PY
    chmod 600 "$CONFIG_FILE"
    echo "==> Saved Telegram credentials to $CONFIG_FILE."
  fi
fi

echo "==> Installing systemd service and management command..."
sed "s#/opt/rebecca-ops-bot#$INSTALL_DIR#g" "$INSTALL_DIR/systemd/${SERVICE_NAME}.service" > "$SERVICE_FILE"
chmod 644 "$SERVICE_FILE"
install -m 755 "$INSTALL_DIR/scripts/rebecca-ops-bot" "$BIN_PATH"
systemctl daemon-reload

FINAL_TOKEN="$(python3 -c 'import json,sys
try:
    d=json.load(open(sys.argv[1], encoding="utf-8"))
    print((d.get("telegram",{}).get("token") or "").strip())
except Exception:
    print("")' "$CONFIG_FILE" 2>/dev/null || true)"

if [ -z "$FINAL_TOKEN" ] || [ "${FINAL_TOKEN#PUT_}" != "$FINAL_TOKEN" ]; then
  cat <<MSG

==> Installation complete, but the Telegram token is not configured yet.

1) Edit the config:
     nano $CONFIG_FILE
   Set:
     - telegram.token            (from @BotFather)
     - telegram.allowed_user_ids ([your numeric Telegram ID])

2) Enable and start the service:
     systemctl enable --now $SERVICE_NAME
     rebecca-ops-bot status

MSG
else
  systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || true
  systemctl restart "$SERVICE_NAME"
  sleep 2
  systemctl --no-pager --full status "$SERVICE_NAME" | head -25 || true
  echo
  echo "============================================================"
  echo "==> Rebecca Ops Bot installed and started successfully!"
  echo "    1) Open your bot in Telegram and send /start"
  echo "    2) Tap '⚙️ تنظیمات پنل و سرورها' to connect your Panel & Servers"
  echo "    Logs:   rebecca-ops-bot logs 200"
  echo "    Follow: rebecca-ops-bot follow"
  echo "============================================================"
fi
