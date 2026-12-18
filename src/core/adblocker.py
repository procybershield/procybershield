"""Ad and tracker blocking for CyberShield.

Two free, keyless feeds are used:
  - StevenBlack Unified Hosts (ads and trackers), written into the hosts file
  - Abuse.ch Feodo Tracker (botnet C2 IPs), blocked through Windows Firewall

The hosts file section is clearly marked, so it can be removed without
touching anything the user or Windows wrote. A verified backup is made
before every change.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path

from src.core import firewall as fw

HOSTS_PATH = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
STATE_DIR = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "CyberShield"
BACKUP_PATH = STATE_DIR / "hosts.backup"
WHITELIST_FILE = STATE_DIR / "adblock_whitelist.txt"
ADBLOCK_STATE_FILE = STATE_DIR / "adblock_state.json"

BEGIN_MARKER = "# BEGIN CYBERSHIELD AD-BLOCK"
END_MARKER = "# END CYBERSHIELD AD-BLOCK"

HOSTS_FEED_URL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
C2_FEED_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
FEED_MAX_BYTES = 30 * 1024 * 1024
C2_RULE_NAME = fw.RULE_PREFIX + "C2_Feodo"
SINKHOLE_IP = "0.0.0.0"
USER_AGENT = "CyberShield/0.3"

# Hostnames that must never be sinkholed, whatever the feed says.
PROTECTED_HOSTS = {
    "localhost", "localhost.localdomain", "broadcasthost", "local",
    "windowsupdate.com", "update.microsoft.com", "download.windowsupdate.com",
}


# ---------- state & whitelist ----------
def _load_state() -> dict:
    try:
        return json.loads(ADBLOCK_STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_state(state: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    ADBLOCK_STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")


def load_whitelist() -> list[str]:
    try:
        lines = WHITELIST_FILE.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    return sorted({_clean_domain(l) for l in lines if _clean_domain(l)})


def save_whitelist(domains: list[str]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    cleaned = sorted({_clean_domain(d) for d in domains if _clean_domain(d)})
    WHITELIST_FILE.write_text("\n".join(cleaned) + "\n", encoding="utf-8")


def add_whitelist_domain(domain: str) -> tuple[bool, str]:
    cleaned = _clean_domain(domain)
    if not cleaned:
        return False, "Enter a valid domain, such as example.com."
    current = load_whitelist()
    if cleaned not in current:
        current.append(cleaned)
    save_whitelist(current)
    return True, f"{cleaned} will not be blocked after the next update."


def _clean_domain(raw: str) -> str:
    value = raw.strip().lower()
    value = re.sub(r"^https?://", "", value).split("/")[0]
    if re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", value):
        return value
    return ""


# ---------- hosts file ----------
def _read_hosts() -> str:
    return HOSTS_PATH.read_text(encoding="utf-8", errors="replace")


def _verified_backup() -> tuple[bool, str]:
    """Copy the hosts file and confirm the copy matches byte for byte."""
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(HOSTS_PATH, BACKUP_PATH)
        if hashlib.sha256(HOSTS_PATH.read_bytes()).digest() != hashlib.sha256(BACKUP_PATH.read_bytes()).digest():
            return False, "Backup verification failed. The hosts file was not changed."
    except OSError as exc:
        return False, f"Could not create a backup of the hosts file: {exc}"
    return True, "Backup verified."


def _strip_section(text: str) -> str:
    """Remove any existing CyberShield section, leaving everything else intact."""
    pattern = re.compile(
        re.escape(BEGIN_MARKER) + r".*?" + re.escape(END_MARKER) + r"\r?\n?",
        re.DOTALL,
    )
    return pattern.sub("", text)


def _write_hosts(text: str) -> tuple[bool, str]:
    """Write the hosts file via a temp file, then swap it in."""
    tmp = HOSTS_PATH.with_suffix(".cybershield.tmp")
    try:
        tmp.write_text(text, encoding="utf-8", newline="\r\n")
        os.replace(tmp, HOSTS_PATH)
    except OSError as exc:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        return False, f"Could not write the hosts file: {exc}"
    return True, "Hosts file updated."


def parse_hosts_feed(text: str) -> list[str]:
    """Return blocked domains from a hosts-format feed, skipping protected and whitelisted ones."""
    whitelist = set(load_whitelist())
    domains: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2 or parts[0] not in ("0.0.0.0", "127.0.0.1"):
            continue
        domain = parts[1].lower()
        if domain in PROTECTED_HOSTS or domain in whitelist:
            continue
        cleaned = _clean_domain(domain)
        if cleaned and not any(cleaned == w or cleaned.endswith("." + w) for w in whitelist):
            domains.add(cleaned)
    return sorted(domains)


def _download(url: str) -> tuple[bool, str]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = resp.read(FEED_MAX_BYTES + 1)
    except Exception as exc:
        return False, f"Download failed: {exc}"
    if len(data) > FEED_MAX_BYTES:
        return False, "The downloaded feed was larger than expected and was ignored."
    return True, data.decode("utf-8", errors="replace")


def enable_adblock() -> tuple[bool, str]:
    """Download the hosts feed, write the sinkhole section, and flush DNS."""
    if not fw.is_admin():
        return False, "Run CyberShield as Administrator to change the hosts file."

    ok, text = _download(HOSTS_FEED_URL)
    if not ok:
        return False, text

    domains = parse_hosts_feed(text)
    if not domains:
        return False, "The feed contained no usable entries, so the hosts file was not changed."

    ok, msg = _verified_backup()
    if not ok:
        return False, msg

    current = _strip_section(_read_hosts()).rstrip() + "\r\n"
    stamp = time.strftime("%Y-%m-%d %H:%M")
    section = [
        BEGIN_MARKER + f" (updated {stamp}, {len(domains)} domains)",
        *(f"{SINKHOLE_IP} {d}" for d in domains),
        END_MARKER,
    ]
    ok, msg = _write_hosts(current + "\r\n".join(section) + "\r\n")
    if not ok:
        return False, msg

    subprocess.run(["ipconfig", "/flushdns"], capture_output=True, creationflags=fw.CREATE_NO_WINDOW)
    _save_state({"adblock_on": True, "domains": len(domains), "updated": stamp})
    return True, f"Ad blocking is on. {len(domains)} domains are blocked."


def disable_adblock() -> tuple[bool, str]:
    if not fw.is_admin():
        return False, "Run CyberShield as Administrator to change the hosts file."
    ok, msg = _write_hosts(_strip_section(_read_hosts()).rstrip() + "\r\n")
    if not ok:
        return False, msg
    subprocess.run(["ipconfig", "/flushdns"], capture_output=True, creationflags=fw.CREATE_NO_WINDOW)
    _save_state({"adblock_on": False})
    return True, "Ad blocking is off. Your original hosts entries are unchanged."


def restore_hosts_backup() -> tuple[bool, str]:
    if not fw.is_admin():
        return False, "Run CyberShield as Administrator to restore the hosts file."
    if not BACKUP_PATH.exists():
        return False, "No backup exists yet."
    try:
        shutil.copyfile(BACKUP_PATH, HOSTS_PATH)
    except OSError as exc:
        return False, f"Restore failed: {exc}"
    _save_state({"adblock_on": False})
    return True, "The hosts file was restored from the backup."


def adblock_status() -> dict:
    state = _load_state()
    return {
        "on": bool(state.get("adblock_on")),
        "domains": state.get("domains", 0),
        "updated": state.get("updated", "never"),
        "has_backup": BACKUP_PATH.exists(),
    }


# ---------- C2 IP blocklist ----------
def _valid_ips(text: str) -> list[str]:
    ips = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            ips.append(str(ipaddress.ip_address(line)))
        except ValueError:
            continue
    return sorted(set(ips))


def enable_c2_blocking() -> tuple[bool, str]:
    """Block known botnet C2 IPs from Abuse.ch with one firewall rule."""
    if not fw.is_admin():
        return False, "Run CyberShield as Administrator to add firewall rules."

    ok, text = _download(C2_FEED_URL)
    if not ok:
        return False, text

    ips = _valid_ips(text)
    if not ips:
        return False, "The C2 feed contained no valid IP addresses."

    # One rule for the whole list (netsh accepts comma-separated remote IPs).
    # Windows has a length limit per rule, so the list is split into chunks.
    fw._netsh("firewall", "delete", "rule", f"name={C2_RULE_NAME}")
    chunk_size = 200
    chunks = [ips[i:i + chunk_size] for i in range(0, len(ips), chunk_size)]
    for index, chunk in enumerate(chunks):
        name = f"{C2_RULE_NAME}_{index}"
        fw._netsh("firewall", "delete", "rule", f"name={name}")
        ok, out = fw._netsh(
            "firewall", "add", "rule", f"name={name}",
            "dir=out", "action=block", "enable=yes",
            f"remoteip={','.join(chunk)}",
        )
        if not ok:
            disable_c2_blocking()
            return False, f"The C2 block failed and was rolled back: {out}"

    state = _load_state()
    state["c2_on"] = True
    state["c2_count"] = len(ips)
    _save_state(state)
    return True, f"C2 blocking is on. {len(ips)} botnet IPs are blocked."


def disable_c2_blocking() -> tuple[bool, str]:
    if not fw.is_admin():
        return False, "Run CyberShield as Administrator to remove firewall rules."
    for name in fw.list_rules():
        if name.startswith(C2_RULE_NAME):
            fw._delete_rule(name)
    state = _load_state()
    state["c2_on"] = False
    _save_state(state)
    return True, "C2 blocking is off."
