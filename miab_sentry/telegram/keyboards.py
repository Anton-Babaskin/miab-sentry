"""
Keyboard builders for inline menus.
All button actions are deterministic — mapped to existing check/action routes.
"""
from __future__ import annotations

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, ReplyKeyboardMarkup

# ── Reply keyboard (persistent bottom menu) ─────────────────────────────────

MAIN_MENU_KEYBOARD = ReplyKeyboardMarkup(
    [
        ["🖥 Серверы", "📬 Почта"],
        ["🔐 Безопасность", "📦 Бэкапы"],
        ["⚙️ Обновления", "📋 Все команды"],
    ],
    resize_keyboard=True,
    one_time_keyboard=False,
)

# ── Callback data prefixes ───────────────────────────────────────────────────
# Format: "prefix:payload"
# Examples:
#   section:mail              → show host list for mail section
#   host:miab-prod:mail       → user selected host for mail section
#   run:mailq:miab-prod       → run a specific check
#   confirm:uuid              → confirm a pending action
#   cancel:uuid               → cancel a pending action
#   back:mail                 → go back to host list for section
#   menu:main                 → go to main menu


def _btn(label: str, data: str) -> InlineKeyboardButton:
    return InlineKeyboardButton(label, callback_data=data)


def _kb(*rows: list[InlineKeyboardButton]) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(list(rows))


# ── Section menus (after host is selected) ──────────────────────────────────

def mail_menu(host: str) -> InlineKeyboardMarkup:
    return _kb(
        [_btn("📊 Очередь", f"run:mailq:{host}"), _btn("📭 Отложенные", f"run:mailq_deferred:{host}")],
        [_btn("📤 Ошибки исход.", f"run:mail_errors_out:{host}"), _btn("📥 Ошибки входящ.", f"run:mail_errors_in:{host}")],
        [_btn("👤 Топ отправ.", f"run:stats_senders:{host}"), _btn("🌐 Топ доменов", f"run:stats_domains:{host}")],
        [_btn("⬅️ Назад", f"back:mail"), _btn("🏠 Меню", "menu:main")],
    )


def system_menu(host: str) -> InlineKeyboardMarkup:
    return _kb(
        [_btn("❤️ Health", f"run:health:{host}"), _btn("🖥 Система", f"run:system:{host}")],
        [_btn("🔧 Сервисы", f"run:services:{host}")],
        [_btn("⬅️ Назад", "back:system"), _btn("🏠 Меню", "menu:main")],
    )


def security_menu(host: str) -> InlineKeyboardMarkup:
    return _kb(
        [_btn("🔒 Fail2ban", f"run:fail2ban:{host}"), _btn("🔐 TLS", f"run:tls:{host}")],
        [_btn("⬅️ Назад", "back:security"), _btn("🏠 Меню", "menu:main")],
    )


def backup_menu(host: str) -> InlineKeyboardMarkup:
    return _kb(
        [_btn("💿 Статус бэкапа", f"run:backup:{host}")],
        [_btn("⬅️ Назад", "back:backup"), _btn("🏠 Меню", "menu:main")],
    )


def updates_menu(host: str) -> InlineKeyboardMarkup:
    return _kb(
        [_btn("🔍 Проверить", f"run:updates:{host}")],
        [_btn("⬆️ Установить", f"action:upgrade:{host}"), ],
        [_btn("⬅️ Назад", "back:updates"), _btn("🏠 Меню", "menu:main")],
    )


# Map section name → menu builder
SECTION_MENUS: dict[str, callable] = {
    "mail": mail_menu,
    "system": system_menu,
    "security": security_menu,
    "backup": backup_menu,
    "updates": updates_menu,
}

SECTION_LABELS = {
    "mail": "📬 Почта",
    "system": "🖥 Серверы",
    "security": "🔐 Безопасность",
    "backup": "📦 Бэкапы",
    "updates": "⚙️ Обновления",
}

# ── Host selection keyboard ──────────────────────────────────────────────────

def host_selection(hosts, section: str) -> InlineKeyboardMarkup:
    rows = []
    row = []
    for h in hosts:
        row.append(_btn(f"{'⭐' if h.profile == 'miab' else '🖥'} {h.alias}", f"host:{h.alias}:{section}"))
        if len(row) == 2:
            rows.append(row)
            row = []
    if row:
        rows.append(row)
    rows.append([_btn("🏠 Меню", "menu:main")])
    return InlineKeyboardMarkup(rows)


# ── Confirmation keyboard ────────────────────────────────────────────────────

def confirmation(action_id: str) -> InlineKeyboardMarkup:
    return _kb(
        [
            _btn("✅ Подтвердить", f"confirm:{action_id}"),
            _btn("❌ Отмена", f"cancel:{action_id}"),
        ]
    )


# ── Follow-up buttons after a check result ───────────────────────────────────

def followup(host: str, check_names: list[str]) -> InlineKeyboardMarkup | None:
    followup_map = {
        "mail_queue": ("📭 Отложенные", f"run:mailq_deferred:{host}"),
        "mail_errors_out": ("📥 Ошибки вход.", f"run:mail_errors_in:{host}"),
        "system": ("⚙️ Обновления", f"run:updates:{host}"),
        "updates": ("⬆️ Установить", f"action:upgrade:{host}"),
        "services": ("📬 Очередь почты", f"run:mailq:{host}"),
        "fail2ban": ("🔐 TLS", f"run:tls:{host}"),
    }

    btns = []
    for name in check_names:
        if name in followup_map:
            label, data = followup_map[name]
            btns.append(_btn(label, data))

    if not btns:
        return None

    rows = [btns[i : i + 2] for i in range(0, len(btns), 2)]
    rows.append([_btn("🏠 Меню", "menu:main")])
    return InlineKeyboardMarkup(rows)
