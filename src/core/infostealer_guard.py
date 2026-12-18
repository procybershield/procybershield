"""Infostealer and clipboard protection for CyberShield.

Alert-only by design: nothing is suspended or killed automatically.

  - Browser files: Chrome, Edge and Brave password, cookie and key files
    are listed, then every process's open files are checked. A program
    outside Windows and Program Files holding one of them is reported.
  - Clipboard: a crypto wallet address or bank IBAN that changes to a
    different value within CLIP_WINDOW seconds of the previous one is
    reported. Clipboard contents are never written to the log.
"""
from __future__ import annotations

import glob
import os
import re
from dataclasses import dataclass
from pathlib import Path

import psutil

from src.core import firewall as fw

LOCAL = Path(os.environ.get("LOCALAPPDATA", str(Path.home())))
BROWSER_ROOTS = [
    LOCAL / "Google" / "Chrome" / "User Data",
    LOCAL / "Microsoft" / "Edge" / "User Data",
    LOCAL / "BraveSoftware" / "Brave-Browser" / "User Data",
]
BROWSER_PROCESSES = {"chrome.exe", "msedge.exe", "brave.exe"}
CLIP_WINDOW = 60
LABELS = {"crypto": "crypto wallet address", "iban": "bank IBAN"}

CRYPTO_RE = re.compile(
    r"^(bc1[a-z0-9]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40})$"
)
IBAN_RE = re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$")


def _norm(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


TRUSTED_PREFIXES = tuple(_norm(p) for p in fw.TRUSTED_DIRS if p)


# ---------- browser files ----------
def protected_files() -> set[str]:
    """Return normalised paths of browser password, cookie and key files that exist."""
    found: set[str] = set()
    for root in BROWSER_ROOTS:
        if not root.exists():
            continue
        candidates = [root / "Local State"]
        profiles = [root / "Default"] + [Path(p) for p in glob.glob(str(root / "Profile *"))]
        for profile in profiles:
            candidates += [
                profile / "Cookies",
                profile / "Network" / "Cookies",
                profile / "Login Data",
                profile / "Web Data",
            ]
        for item in candidates:
            if item.exists():
                found.add(_norm(str(item)))
    return found


@dataclass
class Hit:
    pid: int
    name: str
    exe: str
    path: str


def scan_once(protected: set[str]) -> list[Hit]:
    """Report non-browser, non-Windows processes that hold protected files open."""
    hits: list[Hit] = []
    if not protected:
        return hits
    me = os.getpid()
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        info = proc.info
        pid = info.get("pid")
        name = info.get("name") or "unknown"
        if pid == me or name.lower() in BROWSER_PROCESSES:
            continue
        exe = info.get("exe") or ""
        if exe and _norm(exe).startswith(TRUSTED_PREFIXES):
            continue
        try:
            open_files = proc.open_files()
        except psutil.Error:
            continue
        for item in open_files:
            if _norm(item.path) in protected:
                hits.append(Hit(pid, name, exe, item.path))
                break
    return hits


# ---------- clipboard ----------
def classify(text: str) -> str | None:
    if not text or len(text) > 200:
        return None
    compact = text.strip().replace(" ", "")
    if CRYPTO_RE.match(compact):
        return "crypto"
    if IBAN_RE.match(compact.upper()):
        return "iban"
    return None


class ClipboardWatch:
    def __init__(self):
        self.last_text: str | None = None
        self.last_kind: str | None = None
        self.last_change = 0.0

    def check(self, text: str, now: float) -> str | None:
        """Return a warning if an address of the same kind changed too quickly."""
        if text == self.last_text:
            return None
        kind = classify(text)
        previous_kind = self.last_kind
        recent = now - self.last_change < CLIP_WINDOW
        self.last_text = text
        self.last_kind = kind
        self.last_change = now
        if kind and kind == previous_kind and recent:
            return (f"The copied {LABELS[kind]} changed within {CLIP_WINDOW} seconds. "
                    "Check it carefully before pasting.")
        return None
