"""Signing, verification and passphrase change for the CyberShield File Vault.

  - A separate ML-DSA-65 signing keypair is stored in signing.json. Its
    secret key is wrapped with your passphrase (Argon2id + AES-256-GCM).
    Its public key is stored in plain text, so verification never needs
    your passphrase.
  - Each encrypted file can get a detached signature in a .sig sidecar.
    The signature covers a domain tag plus the SHA-256 of the whole file,
    so any change to the file breaks it.
  - Changing the passphrase re-wraps the encryption keys and the signing
    key. The recovery key is untouched, so it still works.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dilithium_py.ml_dsa import ML_DSA_65

from src.core import pqc_crypto as pq

SIGN_PATH = pq.STATE_DIR / "signing.json"
SIG_SUFFIX = ".sig"
SIG_DOMAIN = b"CyberShield sig v1|"
SIGN_AAD = b"signing"
HASH_CHUNK = 1024 * 1024


# ---------- small helpers ----------
def _read_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _write_all(items: list[tuple[Path, dict]]) -> None:
    """Write several JSON files, then swap them all in together."""
    pq.STATE_DIR.mkdir(parents=True, exist_ok=True)
    temps = []
    for path, obj in items:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(obj, indent=2), encoding="utf-8")
        temps.append((tmp, path))
    for tmp, path in temps:
        os.replace(tmp, path)


def _wrap(data: bytes, secret: str) -> dict:
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(pq._argon(secret, salt)).encrypt(nonce, data, SIGN_AAD)
    return {"salt": salt.hex(), "nonce": nonce.hex(), "ct": ct.hex()}


def _unwrap(wrap: dict, secret: str) -> bytes:
    key = pq._argon(secret, bytes.fromhex(wrap["salt"]))
    return AESGCM(key).decrypt(
        bytes.fromhex(wrap["nonce"]), bytes.fromhex(wrap["ct"]), SIGN_AAD
    )


def _sig_path(path: Path) -> Path:
    return Path(str(path) + SIG_SUFFIX)


def _digest(path: Path) -> bytes:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(HASH_CHUNK), b""):
            h.update(block)
    return h.digest()


def _message(path: Path) -> bytes:
    return SIG_DOMAIN + _digest(path)


# ---------- signing keys ----------
def signing_key_exists() -> bool:
    return SIGN_PATH.exists()


def ensure_signing_key(passphrase: str) -> None:
    """Create the signing keypair if it doesn't exist yet.

    The passphrase is checked against the keystore first, so a wrong
    passphrase can never create a signing key.
    """
    if signing_key_exists():
        return
    pq.unlock_keystore(passphrase)  # raises PQError if the passphrase is wrong
    pk, sk = ML_DSA_65.keygen()
    _write_all([(SIGN_PATH, {"v": 1, "pk": pk.hex(), "wrap": _wrap(sk, passphrase)})])


def load_signing_key(passphrase: str) -> bytes:
    data = _read_json(SIGN_PATH)
    if not data or "wrap" not in data:
        raise pq.PQError("No signing key exists yet.")
    try:
        return _unwrap(data["wrap"], passphrase)
    except InvalidTag:
        raise pq.PQError("Wrong passphrase.")


# ---------- signing and verification ----------
def sign_file(path: Path, sk: bytes) -> Path:
    """Write a detached signature next to the file and return its path."""
    signature = ML_DSA_65.sign(sk, _message(path))
    out = _sig_path(path)
    out.write_text(json.dumps({"v": 1, "sig": signature.hex()}), encoding="utf-8")
    return out


def verify_file(path: Path) -> str:
    """Return one of: 'valid', 'invalid', 'unsigned', 'no-key'."""
    if not _sig_path(path).exists():
        return "unsigned"
    data = _read_json(SIGN_PATH)
    if not data or "pk" not in data:
        return "no-key"
    sig_data = _read_json(_sig_path(path))
    try:
        signature = bytes.fromhex(sig_data["sig"])
        ok = ML_DSA_65.verify(bytes.fromhex(data["pk"]), _message(path), signature)
    except Exception:
        return "invalid"
    return "valid" if ok else "invalid"


# ---------- passphrase change ----------
def change_passphrase(old: str, new: str) -> None:
    if len(new) < pq.MIN_PASSPHRASE:
        raise pq.PQError(f"Use a passphrase of at least {pq.MIN_PASSPHRASE} characters.")
    if not pq.keystore_exists():
        raise pq.PQError("No keystore exists yet.")

    store = json.loads(pq.KEYSTORE_PATH.read_text(encoding="utf-8"))
    try:
        bundle = pq._unwrap(store["pass"], old)
    except InvalidTag:
        raise pq.PQError("The current passphrase is wrong.")
    store["pass"] = pq._wrap(bundle, new)

    writes = [(pq.KEYSTORE_PATH, store)]
    signing = _read_json(SIGN_PATH)
    if signing and "wrap" in signing:
        try:
            sk = _unwrap(signing["wrap"], old)
        except InvalidTag:
            raise pq.PQError("The current passphrase is wrong.")
        signing["wrap"] = _wrap(sk, new)
        writes.append((SIGN_PATH, signing))

    _write_all(writes)
