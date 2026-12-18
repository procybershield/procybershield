"""Native messaging host: the bridge between the browser extension and CyberShield.

Chrome, Edge and Brave start this program for each request and talk to it over
stdin and stdout using length-prefixed JSON. Only the CyberShield extension
can start it, because the registration file lists that extension's ID.

Supported commands:
  ping                       -> confirms the desktop app is reachable
  status                     -> ad blocker and C2 state, admin flag
  whitelist_add {domain}     -> adds a domain to the system-wide whitelist
"""
import json
import os
import struct
import sys
from pathlib import Path

if sys.platform == "win32":
    import msvcrt
    msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
    msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.core import adblocker as ab  # noqa: E402
from src.core import firewall as fw  # noqa: E402

VERSION = "0.5.0"
MAX_REQUEST_BYTES = 64 * 1024
MAX_DOMAIN_LENGTH = 253


def read_message():
    """Return the next decoded message, or None when the browser closes the pipe."""
    header = sys.stdin.buffer.read(4)
    if len(header) != 4:
        return None
    (length,) = struct.unpack("<I", header)
    if length > MAX_REQUEST_BYTES:
        raise ValueError("Request too large.")
    body = sys.stdin.buffer.read(length)
    return json.loads(body.decode("utf-8"))


def send_message(obj) -> None:
    data = json.dumps(obj).encode("utf-8")
    sys.stdout.buffer.write(struct.pack("<I", len(data)) + data)
    sys.stdout.buffer.flush()


def handle(msg: dict) -> dict:
    cmd = msg.get("cmd")

    if cmd == "ping":
        return {"ok": True, "version": VERSION}

    if cmd == "status":
        return {
            "ok": True,
            "version": VERSION,
            "admin": fw.is_admin(),
            "adblock": ab.adblock_status(),
            "c2_on": bool(ab._load_state().get("c2_on")),
        }

    if cmd == "whitelist_add":
        domain = msg.get("domain", "")
        if not isinstance(domain, str) or not domain or len(domain) > MAX_DOMAIN_LENGTH:
            return {"ok": False, "error": "Invalid domain."}
        ok, text = ab.add_whitelist_domain(domain)
        return {"ok": ok, "message": text}

    return {"ok": False, "error": "Unknown command."}


def main() -> None:
    while True:
        try:
            msg = read_message()
        except (ValueError, UnicodeDecodeError) as exc:
            send_message({"ok": False, "error": f"Bad request: {exc}"})
            continue
        if msg is None:
            break
        try:
            reply = handle(msg)
        except Exception as exc:  # keep the host alive and report the problem
            reply = {"ok": False, "error": str(exc)}
        send_message(reply)


if __name__ == "__main__":
    main()
