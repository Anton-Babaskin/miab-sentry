# miab-sentry

Telegram-based MailOps agent for managing and diagnosing mail servers over SSH from a separate control node.

## Architecture

```
Control node (this VPS)
  └── miab-sentry bot
        ├── Telegram UI  (menus, inline keyboards, slash commands)
        ├── Core         (router, dispatcher)
        ├── SSH layer    (whitelisted commands only)
        ├── Checks       (system, mail, fail2ban, TLS, backup ...)
        ├── Actions      (restart, upgrade, reboot — require confirmation)
        ├── LLM layer    (optional: explain/summarize results)
        └── Audit log    (SQLite)
            │
            SSH key-based
            │
Mail servers  (MIAB, generic Linux)
```

## Quick Start

### 1. Deploy

```bash
git clone <repo> /tmp/miab-sentry
cd /tmp/miab-sentry
sudo bash bootstrap.sh
```

### 2. Configure

```bash
nano /opt/miab-sentry/config.yaml
nano /opt/miab-sentry/inventory.yaml
```

Minimum `config.yaml`:
```yaml
telegram:
  token: "YOUR_BOT_TOKEN"
  allowed_users:
    - 123456789
```

### 3. Add SSH key to mail servers

```bash
cat /opt/miab-sentry/.ssh/id_ed25519.pub
# Add this to /root/.ssh/authorized_keys on each mail server
```

### 4. Start

```bash
python -m miab_sentry.main --dry-run   # validate
systemctl start miab-sentry
journalctl -fu miab-sentry
```

## Telegram Commands

| Command | Description |
|---|---|
| `/start` | Main menu |
| `/hosts` | List servers |
| `/health <host>` | System + services + mail queue |
| `/system <host>` | CPU, memory, disk |
| `/updates <host>` | Package updates |
| `/services <host>` | Service statuses |
| `/mailq <host>` | Mail queue |
| `/mailq_deferred <host>` | Deferred queue |
| `/mail_errors_out <host>` | Outbound errors |
| `/mail_errors_in <host>` | Inbound rejections |
| `/stats_senders <host>` | Top senders |
| `/stats_domains <host>` | Top domains |
| `/fail2ban <host>` | Fail2ban status |
| `/tls <host>` | TLS cert expiry |
| `/backup <host>` | Backup freshness |
| `/restart <service> <host>` | Restart service (confirm) |
| `/upgrade <host>` | Install updates (confirm) |
| `/reboot <host>` | Reboot server (confirm) |

Host argument is optional if previously selected via menu.

## Menu UI

Persistent reply keyboard sections:
- **📬 Почта** → queue, errors, stats
- **🖥 Серверы** → health, system, services
- **🔐 Безопасность** → fail2ban, TLS
- **📦 Бэкапы** → backup status
- **⚙️ Обновления** → check + install

Section → host selection → action buttons.

## LLM Integration

```yaml
llm:
  provider: "anthropic"           # anthropic | openai | openrouter | off
  api_key: "sk-ant-..."
  model: "claude-haiku-4-5-20251001"
  summarize_commands: false
```

**Rules:**
- Never sends raw logs to LLM — only structured `CheckResult.details`
- Inputs trimmed to 1200 chars per check
- LLM only explains results after deterministic checks run
- If LLM fails, bot still works (graceful degradation)

**Cheap models:** Haiku ~$0.00025/1K in, gpt-4o-mini ~$0.00015/1K in

## Security

- Whitelist-only SSH (profile `COMMANDS` dict — no arbitrary execution)
- Telegram user allowlist (`allowed_users` in config)
- All mutating actions require inline button confirmation (60s TTL)
- Key-based SSH only (no passwords)
- Full SQLite audit log

## Extending LLM Providers

```python
# miab_sentry/llm/my_provider.py
from .base import LLMProvider, build_explain_input, build_summarize_input

class MyProvider(LLMProvider):
    def explain(self, question, results, host) -> str: ...
    def summarize(self, results) -> str: ...
```

Register in `llm/__init__.py` factory — one `if` branch.

## Testing

```bash
pip install -r requirements.txt
pytest tests/ -v
```

## What's Implemented

- All 17 Telegram commands + /start
- Inline menu UI with section/host/action navigation
- Persistent reply keyboard
- Follow-up action buttons after results
- Action confirmation with TTL
- Profiles: MIAB + Generic Linux (vpn/proxmox stubs exist for v2)
- All check types: system, updates, services, mail queue/deferred/errors/stats, fail2ban, TLS, backup
- Actions: restart, upgrade, reboot
- LLM: Anthropic, OpenAI, OpenRouter, off
- Audit log (SQLite)
- Session: remembers last host per user
- Tests: executor, profiles, checks, actions, formatting
- Bootstrap + systemd unit

## V2 Roadmap

- VPN profile + checks (WireGuard/OpenVPN) — stubs ready
- Proxmox profile + checks — stubs ready
- asyncssh for non-blocking SSH
- Multi-host checks by tag
- iRedMail + mailcow profiles
- Persistent session (SQLite/Redis)
