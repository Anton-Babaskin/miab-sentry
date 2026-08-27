"""Check parsers, with emphasis on the false-OK class of bugs.

The rule under test throughout: when a command produces nothing usable, the
check must report `unknown`, never `ok`.
"""

from miab_sentry.checks.backup import BackupCheck
from miab_sentry.checks.fail2ban import Fail2banCheck
from miab_sentry.checks.mail import (
    MailDeferredCheck,
    MailErrorsOutCheck,
    MailQueueCheck,
    StatsSendersCheck,
)
from miab_sentry.checks.miab import MIABStatusCheck
from miab_sentry.checks.proxmox import ProxmoxGuestsCheck, ProxmoxStorageCheck
from miab_sentry.checks.services import ServicesCheck
from miab_sentry.checks.system import SystemCheck
from miab_sentry.checks.tls import TLSCheck
from miab_sentry.checks.updates import UpdatesCheck
from miab_sentry.checks.vpn import VPNStatusCheck
from miab_sentry.profiles import get_profile
from miab_sentry.ssh.executor import SSHResult

DF = (
    "Filesystem     1B-blocks       Used  Available Use% Mounted on\n"
    "/dev/sda1    52710469632 47439422668  5271046964  90% /\n"
)
FREE = (
    "              total        used        free      shared  buff/cache   available\n"
    "Mem:    8318476288  2147483648  1073741824    16777216  5097250816  5905580032\n"
)


# ── the headline regression: absent tooling must not read as healthy ────────

async def test_dead_postfix_reports_unknown_not_empty_queue(make_executor, miab_profile):
    """A missing postqueue used to parse to 0 and render 'очередь пуста, OK'."""
    ex = make_executor({"postfix_present": "NO"})
    result = await MailQueueCheck().run(ex, miab_profile)
    assert result.status == "unknown"
    assert "postfix" in result.summary.lower()


async def test_unreadable_loadavg_reports_unknown(make_executor, miab_profile):
    ex = make_executor({})  # every command returns empty with exit 1
    result = await SystemCheck().run(ex, miab_profile)
    assert result.status == "unknown"


async def test_empty_mailq_summary_reports_unknown(make_executor, miab_profile):
    ex = make_executor({"postfix_present": "YES", "mailq_summary": ""})
    result = await MailQueueCheck().run(ex, miab_profile)
    assert result.status == "unknown"


async def test_unparseable_storage_reports_unknown(make_executor):
    ex = make_executor({"pve_storage": "garbage"})
    result = await ProxmoxStorageCheck().run(ex, get_profile("proxmox"))
    assert result.status == "unknown"


# ── deferred counting, previously always zero ───────────────────────────────

async def test_deferred_counts_from_spool(make_executor, miab_profile):
    ex = make_executor(
        {
            "postfix_present": "YES",
            "mailq_deferred_count": "27\n",
            "mailq_deferred_reasons": (
                "  (host gmail.com said: 550 5.7.1 blocked A1B2C3D4)\n"
                "  (host gmail.com said: 550 5.7.1 blocked E5F6A7B8)\n"
                "  (connect to mx.foo.com timed out)\n"
            ),
        }
    )
    result = await MailDeferredCheck().run(ex, miab_profile)
    assert result.details["deferred"] == 27
    assert result.status == "warning"
    # Queue IDs are masked so the same rejection aggregates instead of
    # appearing as N distinct one-off reasons.
    top = result.details["top_reasons"][0]
    assert top["count"] == 2 and "gmail.com" in top["reason"]


async def test_zero_deferred_is_ok(make_executor, miab_profile):
    ex = make_executor(
        {"postfix_present": "YES", "mailq_deferred_count": "0\n", "mailq_deferred_reasons": ""}
    )
    result = await MailDeferredCheck().run(ex, miab_profile)
    assert result.status == "ok" and result.details["deferred"] == 0


# ── system ──────────────────────────────────────────────────────────────────

async def test_full_disk_is_error(make_executor, miab_profile):
    ex = make_executor(
        {
            "load": "0.5 0.4 0.3 1/200 999",
            "cpu_count": "4",
            "memory": FREE,
            "disk": DF.replace("90%", "97%"),
            "uptime": "up 3 days",
            "reboot_required": "NO_REBOOT",
        }
    )
    result = await SystemCheck().run(ex, miab_profile)
    assert result.status == "error"
    assert result.details["disks"][0]["used_pct"] == 97


async def test_reboot_required_downgrades_healthy_system(make_executor, miab_profile):
    ex = make_executor(
        {
            "load": "0.1 0.1 0.1 1/200 999",
            "cpu_count": "4",
            "memory": FREE,
            "disk": DF.replace("90%", "20%"),
            "uptime": "up 3 days",
            "reboot_required": "REBOOT_REQUIRED",
        }
    )
    result = await SystemCheck().run(ex, miab_profile)
    assert result.status == "warning" and result.details["reboot_required"] is True


async def test_load_is_reported_per_core(make_executor, miab_profile):
    ex = make_executor(
        {
            "load": "8.0 7.0 6.0 1/200 999",
            "cpu_count": "4",
            "memory": FREE,
            "disk": DF.replace("90%", "20%"),
            "uptime": "up",
            "reboot_required": "NO_REBOOT",
        }
    )
    result = await SystemCheck().run(ex, miab_profile)
    assert result.details["load"]["per_core"] == 2.0
    assert result.status == "warning"


# ── updates ─────────────────────────────────────────────────────────────────

async def test_security_updates_raise_severity(make_executor, miab_profile):
    ex = make_executor(
        {
            "updates_list": "Inst libssl3 [3.0] (3.1 Debian-Security:12 [amd64])\nInst curl [7.8] (7.9 Debian:12 [amd64])",
            "security_updates": "Inst libssl3 [3.0] (3.1 Debian-Security:12 [amd64])",
            "reboot_required": "NO_REBOOT",
        }
    )
    result = await UpdatesCheck().run(ex, miab_profile)
    assert result.status == "warning"
    assert result.details["security"] == 1 and result.details["total"] == 2


async def test_no_updates_is_ok(make_executor, miab_profile):
    ex = make_executor(
        {
            "updates_list": SSHResult("", "", 1, 1),  # grep found nothing
            "security_updates": SSHResult("", "", 1, 1),
            "reboot_required": "NO_REBOOT",
        }
    )
    result = await UpdatesCheck().run(ex, miab_profile)
    assert result.status == "ok" and result.details["total"] == 0


# ── services ────────────────────────────────────────────────────────────────

async def test_inactive_service_is_error(make_executor, miab_profile):
    outputs = {"service_status": "active", "service_info": "NRestarts=0"}
    ex = make_executor(outputs)
    result = await ServicesCheck().run(ex, miab_profile)
    assert result.status == "ok"

    ex2 = make_executor({"service_status": "failed"})
    result2 = await ServicesCheck().run(ex2, miab_profile)
    assert result2.status == "error" and result2.details["inactive"]


async def test_vpn_profile_watches_vpn_units_not_mail_units(make_executor):
    """Each profile supplies its own unit list.

    The old check only ever read MAIL_SERVICES, so a VPN gateway reported
    "all 0 services active" and status ok.
    """
    ex = make_executor({"service_status": "active", "service_info": "NRestarts=0"})
    result = await ServicesCheck().run(ex, get_profile("vpn"))
    watched = [kwargs["service"] for key, kwargs in ex.calls if key == "service_status"]
    assert watched == ["wg-quick@wg0", "openvpn"]
    assert result.status == "ok" and result.details["total"] == 2


async def test_profile_with_no_unit_list_reports_unknown():
    """No units configured means we cannot judge health, so: unknown."""
    from miab_sentry.profiles.generic import GenericLinuxProfile
    from tests.conftest import FakeExecutor
    from miab_sentry.config import InventoryHost

    class NoUnits(GenericLinuxProfile):
        MAIL_SERVICES: list = []

    host = InventoryHost(alias="h", host="h.example.com", user="root", key_path="/k")
    result = await ServicesCheck().run(FakeExecutor(host, {}), NoUnits())
    assert result.status == "unknown"


# ── tls ─────────────────────────────────────────────────────────────────────

async def test_certificate_expiring_today_is_critical(make_executor, miab_profile):
    from datetime import datetime, timedelta, timezone

    today = datetime.now(timezone.utc) + timedelta(hours=2)
    ex = make_executor({"tls_cert_dates": f"notAfter={today.strftime('%b %d %H:%M:%S %Y')} GMT"})
    result = await TLSCheck().run(ex, miab_profile)
    # days_left of 0 previously became 999 through a falsy-or and reported OK.
    assert result.status == "error"
    assert result.details["certificates"][0]["days_left"] <= 0


async def test_unreachable_certificate_is_unknown(make_executor, miab_profile):
    ex = make_executor({"tls_cert_dates": "connect: connection refused"})
    result = await TLSCheck().run(ex, miab_profile)
    assert result.status == "unknown"


# ── backup ──────────────────────────────────────────────────────────────────

async def test_stale_backup_is_error(make_executor, miab_profile):
    import time

    old = time.time() - 10 * 86400
    ex = make_executor(
        {
            "backup_present": "YES",
            "backup_newest": f"{old} /home/user-data/backup/old.tar",
            "backup_count": "3",
            "backup_size": "1048576",
        }
    )
    result = await BackupCheck().run(ex, miab_profile)
    assert result.status == "error"


async def test_missing_backup_dir_is_error(make_executor, miab_profile):
    ex = make_executor({"backup_present": "NO"})
    result = await BackupCheck().run(ex, miab_profile)
    assert result.status == "error"


# ── fail2ban: the injection-relevant path ───────────────────────────────────

async def test_malicious_jail_name_is_skipped_not_executed(make_executor, miab_profile):
    """Jail names come from remote output and must never build a command."""
    ex = make_executor(
        {
            "fail2ban_status": "Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, evil; rm -rf /",
            "fail2ban_jail": "|- Currently banned:\t3",
        }
    )
    result = await Fail2banCheck().run(ex, miab_profile)
    assert "evil; rm -rf /" in result.details["rejected_jail_names"]
    # Only the well-formed jail was ever queried.
    queried = [kwargs.get("jail") for key, kwargs in ex.calls if key == "fail2ban_jail"]
    assert queried == ["sshd"]


async def test_fail2ban_with_no_jails_is_warning(make_executor, miab_profile):
    ex = make_executor({"fail2ban_status": "Status\n`- Jail list:\t"})
    result = await Fail2banCheck().run(ex, miab_profile)
    assert result.status == "warning"


# ── proxmox / vpn: previously unreachable code ──────────────────────────────

async def test_pct_columns_are_read_correctly(make_executor):
    ex = make_executor(
        {
            "pve_vm_list": "VMID NAME STATUS MEM PID\n101 web running 2048 1\n",
            "pve_ct_list": "VMID       Status     Lock         Name\n201 running  mailproxy\n",
        }
    )
    result = await ProxmoxGuestsCheck().run(ex, get_profile("proxmox"))
    stopped = result.details["stopped"]
    assert result.status == "ok" and not stopped
    assert result.details["ct_count"] == 1


async def test_storage_percentage_with_suffix_parses(make_executor):
    ex = make_executor(
        {
            "pve_storage": "Name Type Status Total Used Available %\n"
            "local dir active 100000000 95000000 5000000 95.00%\n"
        }
    )
    result = await ProxmoxStorageCheck().run(ex, get_profile("proxmox"))
    assert result.status == "error" and result.details["storages"][0]["used_pct"] == 95


async def test_wireguard_peers_are_not_double_counted(make_executor, generic_host):
    from miab_sentry.config import InventoryHost

    host = InventoryHost(
        alias="vpn-gw", host="v.example.com", user="root", key_path="/k", profile="vpn"
    )
    from tests.conftest import FakeExecutor

    ex = FakeExecutor(
        host,
        {
            "iface_state": "2: wg0: <POINTOPOINT,NOARP,UP> mtu 1420 state UNKNOWN",
            "wg_peer_count": "3",
            "wg_show": "peer: A\n  endpoint: 1.2.3.4:51820\n  latest handshake: 30 seconds ago\n",
        },
    )
    result = await VPNStatusCheck().run(ex, get_profile("vpn"))
    assert result.details["peers"] == 3


# ── miab ────────────────────────────────────────────────────────────────────

async def test_miab_status_classifies_symbols(make_executor, miab_profile):
    ex = make_executor(
        {"miab_status": "✓ DNS is correct\n✖ TLS certificate expired\n?  DNSSEC not set up\n"}
    )
    result = await MIABStatusCheck().run(ex, miab_profile)
    assert result.status == "error"
    assert result.details["error_count"] == 1 and result.details["warning_count"] == 1


# ── stats: data must survive to the caller ──────────────────────────────────

async def test_sender_stats_are_returned(make_executor, miab_profile):
    ex = make_executor({"stats_senders": "    42 a@example.com\n     7 b@example.com\n"})
    result = await StatsSendersCheck().run(ex, miab_profile)
    assert result.details["top_senders"][0] == {"name": "a@example.com", "count": 42}
    assert result.details["total"] == 49


async def test_outbound_errors_extract_domains_and_codes(make_executor, miab_profile):
    log = (
        "postfix/smtp[1]: A1: to=<x@gmail.com>, relay=gmail, status=bounced "
        "(host gmail said: 550 5.7.1 blocked)\n"
        "postfix/smtp[2]: B2: to=<y@gmail.com>, status=deferred (timed out)\n"
    )
    ex = make_executor({"mail_errors_out": log})
    result = await MailErrorsOutCheck().run(ex, miab_profile)
    assert result.details["bounced"] == 1 and result.details["deferred"] == 1
    assert result.details["top_domains"][0]["domain"] == "gmail.com"
    assert result.details["top_codes"][0]["code"] == "5.7.1"
