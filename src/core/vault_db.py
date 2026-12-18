"""Encrypted password and 2FA vault for CyberShield.

Design:
  - The master password is stretched with Argon2id into a 256-bit key.
  - Each entry is serialised to JSON and sealed with AES-256-GCM.
    Titles, usernames and passwords are never stored in plain text.
  - A sealed verifier value checks the master password on unlock.
  - The key lives only in memory while the vault is unlocked.

The vault lives in the current user's profile, so no Administrator rights
are needed.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import string
import struct
import time
import urllib.request
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "CyberShield"
VAULT_PATH = VAULT_DIR / "vault.db"

KDF_TIME_COST = 3
KDF_MEMORY_KIB = 64 * 1024
KDF_PARALLELISM = 2
KEY_LEN = 32
SALT_LEN = 16
NONCE_LEN = 12
MIN_MASTER_LENGTH = 12
VERIFIER_PLAINTEXT = b"cybershield-vault-v1"
ENTRY_FIELDS = ("title", "username", "password", "url", "totp", "notes")

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{}"
USER_AGENT = "CyberShield/0.4"


class VaultError(Exception):
    """Raised for user-facing vault problems."""


class Vault:
    def __init__(self, path: Path = VAULT_PATH):
        self.path = path
        self._key: bytes | None = None
        self._conn: sqlite3.Connection | None = None

    # ---------- state ----------
    @property
    def exists(self) -> bool:
        return self.path.exists()

    @property
    def is_unlocked(self) -> bool:
        return self._key is not None and self._conn is not None

    def _require_unlocked(self) -> None:
        if not self.is_unlocked:
            raise VaultError("The vault is locked.")

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path)
        conn.execute(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS entries "
            "(id INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)"
        )
        conn.commit()
        return conn

    # ---------- crypto ----------
    @staticmethod
    def _derive_key(master: str, salt: bytes) -> bytes:
        return hash_secret_raw(
            secret=master.encode("utf-8"),
            salt=salt,
            time_cost=KDF_TIME_COST,
            memory_cost=KDF_MEMORY_KIB,
            parallelism=KDF_PARALLELISM,
            hash_len=KEY_LEN,
            type=Type.ID,
        )

    def _seal(self, plaintext: bytes, aad: bytes) -> bytes:
        self._require_unlocked()
        nonce = os.urandom(NONCE_LEN)
        return nonce + AESGCM(self._key).encrypt(nonce, plaintext, aad)

    def _open(self, blob: bytes, aad: bytes) -> bytes:
        self._require_unlocked()
        nonce, body = blob[:NONCE_LEN], blob[NONCE_LEN:]
        return AESGCM(self._key).decrypt(nonce, body, aad)

    # ---------- lifecycle ----------
    def create(self, master: str) -> None:
        if self.exists:
            raise VaultError("A vault already exists.")
        if len(master) < MIN_MASTER_LENGTH:
            raise VaultError(f"Use a master password of at least {MIN_MASTER_LENGTH} characters.")

        salt = os.urandom(SALT_LEN)
        self._key = self._derive_key(master, salt)
        conn = self._connect()
        verifier = self._seal(VERIFIER_PLAINTEXT, b"verifier")
        with conn:
            conn.execute("INSERT INTO meta (key, value) VALUES ('salt', ?)", (salt,))
            conn.execute("INSERT INTO meta (key, value) VALUES ('verifier', ?)", (verifier,))
        self._conn = conn

    def unlock(self, master: str) -> bool:
        if not self.exists:
            raise VaultError("No vault exists yet.")
        conn = self._connect()
        salt_row = conn.execute("SELECT value FROM meta WHERE key = 'salt'").fetchone()
        verifier_row = conn.execute("SELECT value FROM meta WHERE key = 'verifier'").fetchone()
        if not salt_row or not verifier_row:
            conn.close()
            raise VaultError("The vault file is damaged and cannot be opened.")

        self._key = self._derive_key(master, bytes(salt_row[0]))
        try:
            if self._open(bytes(verifier_row[0]), b"verifier") != VERIFIER_PLAINTEXT:
                raise InvalidTag()
        except InvalidTag:
            self._key = None
            conn.close()
            return False

        self._conn = conn
        return True

    def lock(self) -> None:
        if self._conn is not None:
            self._conn.close()
        self._conn = None
        self._key = None

    # ---------- entries ----------
    def list_entries(self) -> list[dict]:
        self._require_unlocked()
        rows = self._conn.execute("SELECT id, blob FROM entries ORDER BY id").fetchall()
        entries = []
        for row_id, blob in rows:
            data = json.loads(self._open(bytes(blob), b"entry").decode("utf-8"))
            data["id"] = row_id
            entries.append(data)
        return entries

    def save_entry(self, data: dict, existing_id: int | None = None) -> int:
        self._require_unlocked()
        payload = {field: str(data.get(field, "")) for field in ENTRY_FIELDS}
        blob = self._seal(json.dumps(payload).encode("utf-8"), b"entry")
        with self._conn:
            if existing_id is None:
                cursor = self._conn.execute("INSERT INTO entries (blob) VALUES (?)", (blob,))
                return int(cursor.lastrowid)
            self._conn.execute("UPDATE entries SET blob = ? WHERE id = ?", (blob, existing_id))
            return existing_id

    def delete_entry(self, entry_id: int) -> None:
        self._require_unlocked()
        with self._conn:
            self._conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))


# ---------- 2FA (RFC 6238 TOTP) ----------
def _decode_secret(secret: str) -> bytes:
    cleaned = secret.replace(" ", "").upper()
    cleaned += "=" * (-len(cleaned) % 8)
    return base64.b32decode(cleaned)


def is_valid_totp_secret(secret: str) -> bool:
    try:
        _decode_secret(secret)
        return True
    except ValueError:
        return False


def totp_code(secret: str, at: float | None = None, digits: int = 6, period: int = 30) -> str:
    """Return the current one-time code. Raises ValueError for a bad secret."""
    key = _decode_secret(secret)
    counter = int((time.time() if at is None else at) // period)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % (10 ** digits):0{digits}d}"


def totp_seconds_left(period: int = 30) -> int:
    return period - int(time.time()) % period


# ---------- password tools ----------
def generate_password(length: int = 20) -> str:
    """Create a random password with lowercase, uppercase, digits and symbols."""
    symbols = "!@#$%^&*-_=+"
    alphabet = string.ascii_letters + string.digits + symbols
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in candidate)
                and any(c.isupper() for c in candidate)
                and any(c.isdigit() for c in candidate)
                and any(c in symbols for c in candidate)):
            return candidate


def check_breach(password: str) -> int:
    """Return how many breaches contain this password (0 means none found).

    Uses the Have I Been Pwned k-anonymity range API. Only the first five
    characters of the SHA-1 hash leave this computer. Raises OSError if the
    service cannot be reached.
    """
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    req = urllib.request.Request(
        HIBP_RANGE_URL.format(prefix),
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        body = resp.read().decode("utf-8", errors="replace")
    for line in body.splitlines():
        hash_suffix, _, count_text = line.partition(":")
        if hash_suffix.strip() == suffix:
            count = int(count_text.strip() or 0)
            if count > 0:  # zero counts are padding added by the service
                return count
    return 0
