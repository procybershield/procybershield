"""Hybrid post-quantum file encryption for CyberShield.

Encryption:
  - An ephemeral X25519 key and an ML-KEM-768 encapsulation are both made
    against your public keys. Their shared secrets are combined with HKDF,
    so the file stays protected unless BOTH X25519 and ML-KEM are broken.
  - File data is encrypted in 1 MB chunks with AES-256-GCM. The header is
    bound to every chunk, and the final chunk is marked, so truncation or
    reordering is detected.

Keystore:
  - Your private keys are encrypted twice: once with a passphrase and once
    with a recovery key. Both wraps use Argon2id plus AES-256-GCM.
"""
from __future__ import annotations

import json
import os
import secrets
import struct
import base64
from dataclasses import dataclass
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from kyber_py.ml_kem import ML_KEM_768
from PIL import Image

STATE_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "CyberShield"
KEYSTORE_PATH = STATE_DIR / "keystore.json"
MAGIC = b"CSHIELD1"
CHUNK = 1024 * 1024
KEM_CT_LEN = 1088          # ML-KEM-768 ciphertext length in bytes
PREFIX_LEN = 8
HEADER_LEN = len(MAGIC) + 32 + KEM_CT_LEN + PREFIX_LEN
MIN_PASSPHRASE = 12
STEGO_MAGIC = b"CSSTEG1"


class PQError(Exception):
    """User-facing error for this module."""


@dataclass
class Keys:
    x_priv: X25519PrivateKey
    x_pub: bytes
    kem_ek: bytes
    kem_dk: bytes


# ---------- key derivation and wrapping ----------
def _argon(secret: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=secret.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=64 * 1024,
        parallelism=2,
        hash_len=32,
        type=Type.ID,
    )


def _wrap(bundle: bytes, secret: str) -> dict:
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(_argon(secret, salt)).encrypt(nonce, bundle, b"keystore")
    return {"salt": salt.hex(), "nonce": nonce.hex(), "ct": ct.hex()}


def _unwrap(wrap: dict, secret: str) -> bytes:
    key = _argon(secret, bytes.fromhex(wrap["salt"]))
    return AESGCM(key).decrypt(bytes.fromhex(wrap["nonce"]), bytes.fromhex(wrap["ct"]), b"keystore")


def _new_recovery_key() -> str:
    raw = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
    return "-".join(raw[i:i + 4] for i in range(0, len(raw), 4))


def _normalise_recovery(text: str) -> str:
    return text.replace("-", "").replace(" ", "").upper()


def _write_store(store: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = KEYSTORE_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(store, indent=2), encoding="utf-8")
    os.replace(tmp, KEYSTORE_PATH)


# ---------- keystore ----------
def keystore_exists() -> bool:
    return KEYSTORE_PATH.exists()


def create_keystore(passphrase: str) -> str:
    """Create keypairs and return the recovery key. Show it to the user once."""
    if keystore_exists():
        raise PQError("A keystore already exists.")
    if len(passphrase) < MIN_PASSPHRASE:
        raise PQError(f"Use a passphrase of at least {MIN_PASSPHRASE} characters.")

    x_priv = X25519PrivateKey.generate()
    x_pub = x_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    kem_ek, kem_dk = ML_KEM_768.keygen()
    bundle = json.dumps({
        "x": x_priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex(),
        "dk": kem_dk.hex(),
    }).encode("utf-8")

    recovery = _new_recovery_key()
    _write_store({
        "version": 1,
        "x_pub": x_pub.hex(),
        "ek": kem_ek.hex(),
        "pass": _wrap(bundle, passphrase),
        "recovery": _wrap(bundle, _normalise_recovery(recovery)),
    })
    return recovery


def unlock_keystore(secret: str, use_recovery: bool = False) -> Keys:
    if not keystore_exists():
        raise PQError("No keystore exists yet. Create one first.")
    store = json.loads(KEYSTORE_PATH.read_text(encoding="utf-8"))
    if use_recovery:
        secret = _normalise_recovery(secret)
    try:
        bundle = json.loads(_unwrap(store["recovery" if use_recovery else "pass"], secret))
    except (InvalidTag, ValueError):
        raise PQError("Wrong passphrase or recovery key.")
    return Keys(
        x_priv=X25519PrivateKey.from_private_bytes(bytes.fromhex(bundle["x"])),
        x_pub=bytes.fromhex(store["x_pub"]),
        kem_ek=bytes.fromhex(store["ek"]),
        kem_dk=bytes.fromhex(bundle["dk"]),
    )


# ---------- hybrid encryption ----------
def _derive(x_ss: bytes, kem_ss: bytes, header: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"CyberShield hybrid v1|" + header,
    ).derive(x_ss + kem_ss)


def _seal_stream(fin, fout, aes: AESGCM, header: bytes, prefix: bytes) -> None:
    index = 0
    current = fin.read(CHUNK)
    while True:
        nxt = fin.read(CHUNK)
        final = not nxt
        nonce = prefix + struct.pack(">I", index)
        ct = aes.encrypt(nonce, current, header + struct.pack(">QB", index, int(final)))
        fout.write(struct.pack(">I", len(ct)) + ct)
        if final:
            return
        current = nxt
        index += 1


def _open_stream(fin, fout, aes: AESGCM, header: bytes, prefix: bytes) -> None:
    index = 0
    while True:
        raw_len = fin.read(4)
        if len(raw_len) != 4:
            raise PQError("The encrypted file is truncated.")
        (length,) = struct.unpack(">I", raw_len)
        if length > CHUNK + 16:
            raise PQError("The encrypted file is damaged.")
        ct = fin.read(length)
        if len(ct) != length:
            raise PQError("The encrypted file is truncated.")
        final = fin.read(1) == b""
        if not final:
            fin.seek(-1, os.SEEK_CUR)
        nonce = prefix + struct.pack(">I", index)
        try:
            plain = aes.decrypt(nonce, ct, header + struct.pack(">QB", index, int(final)))
        except InvalidTag:
            raise PQError("Decryption failed. The file was changed or the wrong key was used.")
        fout.write(plain)
        if final:
            return
        index += 1


def encrypt_file(src: Path, dst: Path, keys: Keys) -> None:
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    x_ss = eph.exchange(X25519PublicKey.from_public_bytes(keys.x_pub))
    kem_ss, kem_ct = ML_KEM_768.encaps(keys.kem_ek)
    prefix = os.urandom(PREFIX_LEN)
    header = MAGIC + eph_pub + kem_ct + prefix
    aes = AESGCM(_derive(x_ss, kem_ss, header))
    try:
        with src.open("rb") as fin, dst.open("wb") as fout:
            fout.write(header)
            _seal_stream(fin, fout, aes, header, prefix)
    except OSError as exc:
        dst.unlink(missing_ok=True)
        raise PQError(f"Could not encrypt the file: {exc}")


def decrypt_file(src: Path, dst: Path, keys: Keys) -> None:
    with src.open("rb") as fin:
        header = fin.read(HEADER_LEN)
        if len(header) != HEADER_LEN or header[:len(MAGIC)] != MAGIC:
            raise PQError("This is not a CyberShield encrypted file.")
        pos = len(MAGIC)
        eph_pub = header[pos:pos + 32]
        pos += 32
        kem_ct = header[pos:pos + KEM_CT_LEN]
        pos += KEM_CT_LEN
        prefix = header[pos:pos + PREFIX_LEN]

        x_ss = keys.x_priv.exchange(X25519PublicKey.from_public_bytes(eph_pub))
        kem_ss = ML_KEM_768.decaps(keys.kem_dk, kem_ct)
        aes = AESGCM(_derive(x_ss, kem_ss, header))
        try:
            with dst.open("wb") as fout:
                _open_stream(fin, fout, aes, header, prefix)
        except (PQError, OSError):
            dst.unlink(missing_ok=True)
            raise


# ---------- PNG hiding (LSB steganography) ----------
def hide_in_png(payload: bytes, cover: Path, out: Path) -> None:
    img = Image.open(cover).convert("RGB")
    buf = bytearray(img.tobytes())
    data = STEGO_MAGIC + struct.pack(">I", len(payload)) + payload
    if len(data) * 8 > len(buf):
        raise PQError("The image is too small for this file. Use a larger image.")
    for i, byte in enumerate(data):
        base = i * 8
        for j in range(8):
            buf[base + j] = (buf[base + j] & 0xFE) | ((byte >> (7 - j)) & 1)
    Image.frombytes("RGB", img.size, bytes(buf)).save(out, "PNG")


def extract_from_png(image: Path) -> bytes:
    buf = Image.open(image).convert("RGB").tobytes()

    def read_bytes(start_byte: int, count: int) -> bytes:
        out = bytearray()
        for k in range(count):
            base = (start_byte + k) * 8
            if base + 8 > len(buf):
                raise PQError("The image does not contain a complete hidden file.")
            value = 0
            for j in range(8):
                value = (value << 1) | (buf[base + j] & 1)
            out.append(value)
        return bytes(out)

    header = read_bytes(0, len(STEGO_MAGIC) + 4)
    if header[:len(STEGO_MAGIC)] != STEGO_MAGIC:
        raise PQError("No hidden CyberShield data was found in this image.")
    (length,) = struct.unpack(">I", header[len(STEGO_MAGIC):])
    return read_bytes(len(header), length)
