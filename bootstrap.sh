#!/usr/bin/env bash
#
# Install miab-sentry as a systemd service on Debian/Ubuntu.
# Usage: sudo bash bootstrap.sh
set -euo pipefail

INSTALL_DIR=/opt/miab-sentry
SERVICE_USER=miabsentry
VENV_DIR="$INSTALL_DIR/.venv"
UNIT=/etc/systemd/system/miab-sentry.service
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

error() { echo "ERROR: $*" >&2; exit 1; }
info()  { echo "==> $*"; }

[[ $EUID -eq 0 ]] || error "run with sudo"

# Refuse to copy a directory into itself.
[[ "$SRC_DIR" != "$INSTALL_DIR" ]] || error \
  "run this from the source checkout, not from $INSTALL_DIR"

# ── interpreter ─────────────────────────────────────────────────────────────
# 3.10 is the real floor (PEP 604 unions at runtime). The previous script
# demanded 3.12, which blocked stock Debian 12 and Ubuntu 22.04 for no reason.
PYTHON=""
for candidate in python3.13 python3.12 python3.11 python3.10 python3; do
  if command -v "$candidate" >/dev/null 2>&1; then
    if "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)'; then
      PYTHON="$candidate"; break
    fi
  fi
done
[[ -n "$PYTHON" ]] || error "need Python 3.10 or newer"
info "using $PYTHON ($("$PYTHON" --version))"

# `python3 -m venv` fails with a confusing ensurepip error without this package.
if ! "$PYTHON" -c 'import venv, ensurepip' >/dev/null 2>&1; then
  info "installing python venv support"
  apt-get update -qq
  apt-get install -y "${PYTHON}-venv" || apt-get install -y python3-venv \
    || error "install the venv package for $PYTHON and re-run"
fi
command -v ssh-keygen >/dev/null 2>&1 || { apt-get update -qq; apt-get install -y openssh-client; }
command -v rsync >/dev/null 2>&1 || { apt-get update -qq; apt-get install -y rsync; }

# ── service account ─────────────────────────────────────────────────────────
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  info "creating user $SERVICE_USER"
  useradd --system --create-home --home-dir "$INSTALL_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi

# ── code ────────────────────────────────────────────────────────────────────
info "installing to $INSTALL_DIR"
mkdir -p "$INSTALL_DIR"/{data,logs}
# rsync with excludes, not `cp -r .`: that copied .git and __pycache__, and
# clobbered a deployed config.yaml (with its token) on every re-run.
rsync -a --delete \
  --exclude '.git' --exclude '__pycache__' --exclude '.venv' \
  --exclude 'config.yaml' --exclude 'inventory.yaml' \
  --exclude 'data' --exclude 'logs' --exclude '*.pyc' \
  "$SRC_DIR/" "$INSTALL_DIR/"
chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR"

info "creating virtualenv"
sudo -u "$SERVICE_USER" "$PYTHON" -m venv "$VENV_DIR"
sudo -u "$SERVICE_USER" "$VENV_DIR/bin/pip" install --quiet --upgrade pip
sudo -u "$SERVICE_USER" "$VENV_DIR/bin/pip" install --quiet -r "$INSTALL_DIR/requirements.txt"

# ── SSH key ─────────────────────────────────────────────────────────────────
KEY="$INSTALL_DIR/.ssh/id_ed25519"
if [[ ! -f "$KEY" ]]; then
  info "generating SSH key"
  sudo -u "$SERVICE_USER" mkdir -p "$INSTALL_DIR/.ssh"
  sudo -u "$SERVICE_USER" chmod 700 "$INSTALL_DIR/.ssh"
  sudo -u "$SERVICE_USER" ssh-keygen -t ed25519 -N "" -C "miab-sentry" -f "$KEY" >/dev/null
fi

# ── config ──────────────────────────────────────────────────────────────────
# These hold the bot token, LLM API key and server list. The previous script
# left them root-owned and world-readable.
for name in config inventory; do
  target="$INSTALL_DIR/$name.yaml"
  if [[ ! -f "$target" ]]; then
    cp "$INSTALL_DIR/$name.yaml.example" "$target"
    info "created $target from the example"
  fi
  chown "$SERVICE_USER:$SERVICE_USER" "$target"
  chmod 600 "$target"
done

# ── systemd ─────────────────────────────────────────────────────────────────
info "writing $UNIT"
cat > "$UNIT" <<UNITEOF
[Unit]
Description=miab-sentry Telegram MailOps agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
WorkingDirectory=$INSTALL_DIR
ExecStart=$VENV_DIR/bin/python -m miab_sentry.main --config $INSTALL_DIR/config.yaml --inventory $INSTALL_DIR/inventory.yaml
Restart=on-failure
RestartSec=10

# This service holds SSH keys to production mail servers; give it as little
# of the host as it can work with.
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$INSTALL_DIR/data $INSTALL_DIR/logs
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictNamespaces=true
LockPersonality=true
MemoryDenyWriteExecute=true

[Install]
WantedBy=multi-user.target
UNITEOF

systemctl daemon-reload
systemctl enable miab-sentry >/dev/null

cat <<DONE

Installed. Next steps:

  1. Edit $INSTALL_DIR/config.yaml
       - telegram.token       (from @BotFather)
       - telegram.allowed_users  (your Telegram id, from @userinfobot)

  2. Edit $INSTALL_DIR/inventory.yaml with your servers.

  3. Authorise this key on each managed server:

$(cat "$KEY.pub")

  4. Trust each host's SSH key (strict checking is on by default):
       sudo -u $SERVICE_USER ssh-keyscan -H <host> >> $INSTALL_DIR/.ssh/known_hosts

  5. Validate, then start:
       sudo -u $SERVICE_USER $VENV_DIR/bin/python -m miab_sentry.main \\
            --config $INSTALL_DIR/config.yaml \\
            --inventory $INSTALL_DIR/inventory.yaml --dry-run
       sudo systemctl start miab-sentry
       sudo journalctl -u miab-sentry -f

DONE
