"""Windows firewall controls for CyberShield, built on netsh advfirewall.

Every CyberShield rule uses the name prefix CyberShield_ so it can be found
and removed safely. Mode changes save the previous firewall policy first,
so the Restore action can put it back.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

import psutil

RULE_PREFIX = "CyberShield_"
STATE_DIR = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "CyberShield"
STATE_FILE = STATE_DIR / "firewall_state.json"
STEALTH_RULE = RULE_PREFIX + "Mode_StealthICMP"
CREATE_NO_WINDOW = 0x08000000

MODE_SMART = "Smart Guard"
MODE_STRICT = "Strict Lockdown"
MODE_STEALTH = "Stealth Mode"
MODE_KILL = "Emergency Kill-Switch"
MODES = [MODE_SMART, MODE_STRICT, MODE_STEALTH, MODE_KILL]

# Apps inside these folders are treated as trusted by Smart Guard.
# Anything else making an outbound connection triggers a prompt.
TRUSTED_DIRS = [
    os.environ.get("SystemRoot", r"C:\Windows").lower(),
    os.environ.get("ProgramFiles", r"C:\Program Files").lower(),
    os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)").lower(),
]

# Windows' usual default, used only if the current policy cannot be read.
DEFAULT_POLICY = "blockinbound,allowoutbound"


# ---------- basics ----------
def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _netsh(*args: str) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["netsh", "advfirewall", *args],
            capture_output=True,
            text=True,
            timeout=30,
            creationflags=CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    output = (proc.stdout + proc.stderr).strip()
    return proc.returncode == 0, output


def _load_state() -> dict:
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_state(state: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")


def _rule_name(kind: str, key: str) -> str:
    digest = hashlib.sha256(key.lower().encode("utf-8")).hexdigest()[:12]
    return f"{RULE_PREFIX}{kind}_{digest}"


# ---------- rules ----------
def list_rules() -> list[str]:
    ok, out = _netsh("firewall", "show", "rule", "name=all")
    if not ok:
        return []
    names = [n.strip() for n in re.findall(r"Rule Name:\s*(.+)", out)]
    return [n for n in names if n.startswith(RULE_PREFIX)]


def _delete_rule(name: str) -> tuple[bool, str]:
    return _netsh("firewall", "delete", "rule", f"name={name}")


def _add_rule(name: str, *fields: str) -> tuple[bool, str]:
    _delete_rule(name)  # replace any old copy so adding is repeatable
    return _netsh("firewall", "add", "rule", f"name={name}", *fields)


def block_app(exe: str) -> tuple[bool, str]:
    return _add_rule(
        _rule_name("BlockApp", exe),
        "dir=out", "action=block", f"program={exe}", "enable=yes",
    )


def block_ip(ip: str) -> tuple[bool, str]:
    return _add_rule(
        _rule_name("BlockIP", ip),
        "dir=out", "action=block", f"remoteip={ip}", "enable=yes",
    )


# ---------- firewall policy ----------
def _current_policy() -> str | None:
    ok, out = _netsh("show", "allprofiles")
    match = re.search(r"Firewall Policy\s+(\S+)", out, re.IGNORECASE)
    if not ok or not match:
        return None
    return match.group(1).lower()


def _set_policy(policy: str) -> tuple[bool, str]:
    return _netsh("set", "allprofiles", "firewallpolicy", policy)


# ---------- modes ----------
def current_mode() -> str | None:
    return _load_state().get("mode")


def clear_mode() -> tuple[bool, str]:
    """Remove mode rules and put back the saved firewall policy.

    Block rules the user added (BlockApp, BlockIP) are kept on purpose.
    """
    state = _load_state()
    for name in list_rules():
        short = name[len(RULE_PREFIX):]
        if short.startswith(("Allow_", "Mode_")):
            _delete_rule(name)

    previous = state.get("previous_policy")
    if previous:
        ok, out = _set_policy(previous)
        if not ok:
            return False, f"Could not restore the firewall policy: {out}"

    state["mode"] = None
    state["previous_policy"] = None
    _save_state(state)
    return True, "Normal connectivity restored."


def apply_mode(mode: str) -> tuple[bool, str]:
    if mode not in MODES:
        return False, "Unknown mode."
    if not is_admin():
        return False, "Run CyberShield as Administrator to change firewall settings."

    ok, msg = clear_mode()
    if not ok:
        return False, msg

    if mode == MODE_SMART:
        # Smart Guard is a monitor: it prompts on new apps but changes no policy.
        state = _load_state()
        state["mode"] = mode
        _save_state(state)
        return True, "Smart Guard is on. New apps making outbound connections will ask you first."

    previous = _current_policy()
    if previous is None:
        return False, "Could not read the current firewall policy, so nothing was changed."

    state = _load_state()
    state["mode"] = mode
    state["previous_policy"] = previous
    _save_state(state)

    if mode == MODE_STEALTH:
        steps = [
            lambda: _add_rule(
                STEALTH_RULE,
                "protocol=icmpv4:8,any", "dir=in", "action=block", "enable=yes",
            ),
            lambda: _set_policy("blockinbound,allowoutbound"),
        ]
    elif mode == MODE_STRICT:
        # Allow rules go in first so allowlisted apps are never cut off.
        steps = [
            lambda app=app: _add_rule(
                _rule_name("Allow", app),
                "dir=out", "action=allow", f"program={app}", "enable=yes",
            )
            for app in state.get("allowlist", [])
        ]
        steps.append(lambda: _set_policy("blockinbound,blockoutbound"))
    else:  # MODE_KILL
        steps = [lambda: _set_policy("blockinbound,blockoutbound")]

    for step in steps:
        ok, out = step()
        if not ok:
            clear_mode()
            return False, f"The change failed and was rolled back: {out}"

    return True, f"{mode} is on."


def add_allowed_app(exe: str) -> None:
    state = _load_state()
    allowlist = state.setdefault("allowlist", [])
    if exe not in allowlist:
        allowlist.append(exe)
    _save_state(state)


def approve_app(exe: str) -> None:
    state = _load_state()
    approved = state.setdefault("approved", [])
    if exe not in approved:
        approved.append(exe)
    _save_state(state)


def is_approved(exe: str) -> bool:
    return exe in _load_state().get("approved", [])


# ---------- live monitor ----------
@dataclass
class Connection:
    pid: int
    app: str
    exe: str
    remote_ip: str
    remote_port: int


def _process_info(pid: int) -> tuple[str, str]:
    try:
        proc = psutil.Process(pid)
        return proc.name(), proc.exe() or ""
    except psutil.Error:
        return "unknown", ""


def list_connections() -> list[Connection]:
    rows: list[Connection] = []
    try:
        raw = psutil.net_connections(kind="inet")
    except (psutil.Error, OSError):
        return rows
    for conn in raw:
        if conn.pid is None or not conn.raddr or conn.status != "ESTABLISHED":
            continue
        app, exe = _process_info(conn.pid)
        rows.append(Connection(conn.pid, app, exe, conn.raddr.ip, conn.raddr.port))
    return rows


def is_untrusted_path(exe: str) -> bool:
    """Flag apps running outside Windows and Program Files.

    This checks location only, not digital signatures. A signature check
    can be added in a later step.
    """
    if not exe:
        return False
    lower = exe.lower()
    return not any(lower.startswith(d) for d in TRUSTED_DIRS if d)


def kill_process(pid: int) -> tuple[bool, str]:
    try:
        psutil.Process(pid).kill()
        return True, "Process ended."
    except psutil.Error as exc:
        return False, str(exc)
