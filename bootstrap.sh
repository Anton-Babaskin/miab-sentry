#!/usr/bin/env bash
# miab-sentry bootstrap script
# Run as root on the control node (separate VPS, not the mail server).
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()  { echo -e "${GREEN}[INFO]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
error() { echo -e "${RED}[ERR]${NC}  $*"; exit 1; }

INSTALL_DIR="${INSTALL_DIR:-/opt/miab-sentry}"
VENV_DIR="$INSTALL_DIR/.venv"
SERVICE_USER="${SERVICE_USER:-miabsentry}"
PYTHON="${PYTHON:-python3.12}"

# ── Prerequisites ─────────────────────────────────────────────────────────────
info "Checking Python 3.12+"
command -v "$PYTHON" >/dev/null 2>&1 || error "Python 3.12+ not found. Install it first."
$PYTHON -c "import sys; sys.exit(0 if sys.version_info >= (3,12) else 1)" \
    || error "Python 3.12+ required."

command -v ssh-keygen >/dev/null 2>&1 || apt-get install -y openssh-client

# ── Create user ───────────────────────────────────────────────────────────────
if ! id "$SERVICE_USER" &>/dev/null; then
    info "Creating service user: $SERVICE_USER"
    useradd --system --shell /bin/false --home "$INSTALL_DIR" --create-home "$SERVICE_USER"
fi

# ── Install project ───────────────────────────────────────────────────────────
info "Installing to $INSTALL_DIR"
mkdir -p "$INSTALL_DIR"/{data,logs}

cp -r . "$INSTALL_DIR/"
chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR"

info "Creating Python virtualenv"
sudo -u "$SERVICE_USER" "$PYTHON" -m venv "$VENV_DIR"
sudo -u "$SERVICE_USER" "$VENV_DIR/bin/pip" install -q --upgrade pip
sudo -u "$SERVICE_USER" "$VENV_DIR/bin/pip" install -q -r "$INSTALL_DIR/requirements.txt"

# ── SSH key ───────────────────────────────────────────────────────────────────
SSH_KEY="$INSTALL_DIR/.ssh/id_ed25519"
if [ ! -f "$SSH_KEY" ]; then
    info "Generating SSH key for miab-sentry"
    sudo -u "$SERVICE_USER" mkdir -p "$INSTALL_DIR/.ssh"
    sudo -u "$SERVICE_USER" ssh-keygen -t ed25519 -f "$SSH_KEY" -N "" -C "miab-sentry@$(hostname)"
    chmod 700 "$INSTALL_DIR/.ssh"
    chmod 600 "$SSH_KEY"
    info "Public key (add to authorized_keys on each mail server):"
    cat "${SSH_KEY}.pub"
fi

# ── Config ────────────────────────────────────────────────────────────────────
if [ ! -f "$INSTALL_DIR/config.yaml" ]; then
    warn "config.yaml not found — copying example"
    cp "$INSTALL_DIR/config.yaml.example" "$INSTALL_DIR/config.yaml"
    warn "Edit $INSTALL_DIR/config.yaml before starting the service!"
fi

if [ ! -f "$INSTALL_DIR/inventory.yaml" ]; then
    warn "inventory.yaml not found — copying example"
    cp "$INSTALL_DIR/inventory.yaml.example" "$INSTALL_DIR/inventory.yaml"
    warn "Edit $INSTALL_DIR/inventory.yaml to add your servers!"
fi

# ── Systemd unit ─────────────────────────────────────────────────────────────
UNIT_FILE="/etc/systemd/system/miab-sentry.service"
info "Writing systemd unit: $UNIT_FILE"

cat > "$UNIT_FILE" <<EOF
[Unit]
Description=miab-sentry MailOps Telegram Agent
After=network.target

[Service]
Type=simple
User=$SERVICE_USER
WorkingDirectory=$INSTALL_DIR
ExecStart=$VENV_DIR/bin/python -m miab_sentry.main \\
    --config $INSTALL_DIR/config.yaml \\
    --inventory $INSTALL_DIR/inventory.yaml
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable miab-sentry

info ""
info "Bootstrap complete!"
info ""
info "Next steps:"
info "  1. Edit $INSTALL_DIR/config.yaml  (Telegram token, allowed users, LLM)"
info "  2. Edit $INSTALL_DIR/inventory.yaml  (add your mail servers)"
info "  3. Add the SSH public key to each mail server's authorized_keys"
info "  4. Test connectivity: ssh -i $SSH_KEY <user>@<mail-server>"
info "  5. Validate config: sudo -u $SERVICE_USER $VENV_DIR/bin/python -m miab_sentry.main --dry-run"
info "  6. Start the bot: systemctl start miab-sentry"
info "  7. Check logs:     journalctl -fu miab-sentry"
