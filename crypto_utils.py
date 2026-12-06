"""Encryption layer (uses the `cryptography` library).

* Data at rest  : every PII field is encrypted with AES-256-GCM before it
                  leaves the GUI. The column name is bound in as associated
                  data, so a ciphertext cannot be moved to another column.
* Key handling  : envelope encryption. A random 256-bit data key (DEK) is
                  wrapped by a key derived from the master password (scrypt).
                  Only the wrapped DEK is written to disk.
* In-session    : SessionVault keeps decrypted/sensitive values encrypted in
                  memory under a throw-away per-session key.
* Passwords     : account passwords are hashed (scrypt + salt), never stored
                  in a reversible form.
"""
import base64
import hmac
import json
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

import config

TOKEN_PREFIX = "v1:"


class AuthenticationError(Exception):
    """Wrong master password or tampered key store."""


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def derive_key(password: str, salt: bytes, n: int = config.SCRYPT_N) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=n, r=config.SCRYPT_R, p=config.SCRYPT_P)
    return kdf.derive(password.encode("utf-8"))


def _write_private_file(path, data: bytes) -> None:
    """Write a file readable only by the current user (0600 on POSIX)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


class KeyStore:
    """Stores the data-encryption key wrapped by the master password."""

    def __init__(self, path=config.KEYSTORE_PATH):
        self.path = path

    def exists(self) -> bool:
        return self.path.exists()

    def create(self, master_password: str) -> bytes:
        salt = secrets.token_bytes(16)
        dek = AESGCM.generate_key(bit_length=256)
        kek = derive_key(master_password, salt)
        nonce = secrets.token_bytes(12)
        wrapped = AESGCM(kek).encrypt(nonce, dek, b"keystore-v1")
        record = {
            "version": 1,
            "kdf": "scrypt",
            "n": config.SCRYPT_N,
            "r": config.SCRYPT_R,
            "p": config.SCRYPT_P,
            "salt": _b64e(salt),
            "nonce": _b64e(nonce),
            "wrapped_dek": _b64e(wrapped),
        }
        _write_private_file(self.path, json.dumps(record, indent=2).encode("utf-8"))
        return dek

    def unlock(self, master_password: str) -> bytes:
        record = json.loads(self.path.read_text(encoding="utf-8"))
        kek = derive_key(master_password, _b64d(record["salt"]), n=int(record["n"]))
        try:
            return AESGCM(kek).decrypt(_b64d(record["nonce"]),
                                       _b64d(record["wrapped_dek"]), b"keystore-v1")
        except InvalidTag as exc:
            # Same message for every failure: do not reveal why it failed.
            raise AuthenticationError("Unable to unlock key store") from exc


class FieldCipher:
    """AES-256-GCM encryption for individual database fields."""

    def __init__(self, key: bytes):
        self._aead = AESGCM(key)

    def encrypt_bytes(self, data: bytes, context: str) -> str:
        nonce = secrets.token_bytes(12)
        ciphertext = self._aead.encrypt(nonce, data, context.encode("utf-8"))
        return TOKEN_PREFIX + _b64e(nonce + ciphertext)

    def decrypt_bytes(self, token: str, context: str) -> bytes:
        if not token.startswith(TOKEN_PREFIX):
            raise ValueError("Unknown ciphertext format")
        raw = _b64d(token[len(TOKEN_PREFIX):])
        return self._aead.decrypt(raw[:12], raw[12:], context.encode("utf-8"))

    def encrypt_text(self, text: str, context: str) -> str:
        return self.encrypt_bytes(text.encode("utf-8"), context)

    def decrypt_text(self, token: str, context: str) -> str:
        return self.decrypt_bytes(token, context).decode("utf-8")


def hash_account_password(password: str) -> str:
    """One-way scrypt hash for the account_info.password column."""
    salt = secrets.token_bytes(16)
    digest = derive_key(password, salt, n=config.ACCOUNT_PW_SCRYPT_N)
    return f"scrypt${config.ACCOUNT_PW_SCRYPT_N}${_b64e(salt)}${_b64e(digest)}"


def verify_account_password(password: str, stored: str) -> bool:
    try:
        scheme, n_text, salt_b64, digest_b64 = stored.split("$")
    except ValueError:
        return False
    if scheme != "scrypt":
        return False
    candidate = derive_key(password, _b64d(salt_b64), n=int(n_text))
    return hmac.compare_digest(candidate, _b64d(digest_b64))


class SessionVault:
    """Holds in-session sensitive values encrypted under an ephemeral key.

    The key exists only in memory for the life of the login session and is
    discarded by clear(). Values are decrypted only at the moment they are
    shown, then dropped again.
    """

    def __init__(self):
        self._aead = AESGCM(AESGCM.generate_key(bit_length=256))
        self._items = {}

    def put(self, name: str, value) -> None:
        data = value.encode("utf-8") if isinstance(value, str) else bytes(value)
        nonce = secrets.token_bytes(12)
        self._items[name] = nonce + self._aead.encrypt(nonce, data, name.encode("utf-8"))

    def get_bytes(self, name: str) -> bytes:
        blob = self._items[name]
        return self._aead.decrypt(blob[:12], blob[12:], name.encode("utf-8"))

    def get_text(self, name: str) -> str:
        return self.get_bytes(name).decode("utf-8")

    def has(self, name: str) -> bool:
        return name in self._items

    def discard(self, name: str) -> None:
        self._items.pop(name, None)

    def discard_prefix(self, prefix: str) -> None:
        for key in [k for k in self._items if k.startswith(prefix)]:
            del self._items[key]

    def clear(self) -> None:
        self._items.clear()
        # Replace the key so anything still referenced can no longer be read.
        self._aead = AESGCM(AESGCM.generate_key(bit_length=256))
