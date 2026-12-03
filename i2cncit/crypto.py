"""Key management and authenticated encryption at rest.

Nothing here is custom crypto. The primitives come from ``cryptography``:

* **Argon2id** derives a key-encryption key from a passphrase.
* **AES-256-GCM** encrypts the data-encryption key that protects the secrets
  stored in the database, and encrypts those secrets directly.

Two keys, on purpose:

``KEK``  the *key-encryption key*, from ``C2_MASTER_KEY`` or derived from
         ``C2_MASTER_PASSPHRASE``. It never touches the database. Rotating it
         means re-wrapping the DEK: fast, and the encrypted data is untouched.
``DEK``  the *data-encryption key*, 32 random bytes, wrapped by the KEK and
         stored in the ``keyring`` table. Rotating it means decrypting and
         re-encrypting every secret: slower, and it invalidates every value an
         attacker may have copied out of an old backup.

A master key must be configured. Without one this module refuses to seal
anything: silently storing a TOTP secret in plaintext because an operator
forgot a variable is exactly the failure this is supposed to prevent.
"""

from __future__ import annotations

import base64
import logging
import os
import secrets
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Protocol

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

LOG = logging.getLogger("i2cncit.crypto")

AAD = b"i2cncit:v1"
NONCE_BYTES = 12
DEK_BYTES = 32
KEY_ID = 1  # the keyring holds exactly one active key


class KeyRingStore(Protocol):
    """What KeyManager needs from the database, injected to avoid a cycle."""

    def read(self) -> KeyRing | None: ...

    def create(self, ring: KeyRing) -> None: ...


class CryptoError(Exception):
    """Key material is missing, malformed, or fails to decrypt."""


# --------------------------------------------------------------------------
# key-encryption key
# --------------------------------------------------------------------------


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.strip().encode("ascii"), validate=True)


def master_key_from_env() -> tuple[bytes | None, str]:
    """Return ``(kek, source)`` where source is how it was obtained.

    Order of preference:

    1. ``C2_MASTER_KEY``   — a base64 32-byte key, ideally from a secret store.
    2. ``C2_MASTER_KEY_FILE`` — the same, read from a ``0600`` file.
    3. ``C2_MASTER_PASSPHRASE`` — a passphrase; stronger because it is not
       compared, but it must be typed every time the server starts.
    """
    raw = os.environ.get("C2_MASTER_KEY", "").strip()
    if raw:
        try:
            key = _unb64(raw)
        except Exception as exc:
            raise CryptoError("C2_MASTER_KEY is not valid base64") from exc
        if len(key) != DEK_BYTES:
            raise CryptoError(
                f"C2_MASTER_KEY must decode to {DEK_BYTES} bytes, got {len(key)}"
            )
        return key, "C2_MASTER_KEY"

    key_file = os.environ.get("C2_MASTER_KEY_FILE", "").strip()
    if key_file:
        try:
            text = Path(key_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise CryptoError(f"Could not read C2_MASTER_KEY_FILE: {exc}") from exc
        try:
            key = _unb64(text)
        except Exception as exc:
            raise CryptoError("C2_MASTER_KEY_FILE is not valid base64") from exc
        if len(key) != DEK_BYTES:
            raise CryptoError(
                f"C2_MASTER_KEY_FILE must decode to {DEK_BYTES} bytes, got {len(key)}"
            )
        return key, "C2_MASTER_KEY_FILE"

    passphrase = os.environ.get("C2_MASTER_PASSPHRASE", "")
    if passphrase.strip():
        return None, "C2_MASTER_PASSPHRASE"
    return None, "none"


def generate_master_key() -> str:
    """A fresh base64 master key, for ``C2_MASTER_KEY``."""
    return _b64(secrets.token_bytes(DEK_BYTES))


# Argon2id, the variant recommended for password-derived keys. 64 MiB and 3
# passes, tuned so an interactive derivation stays tolerable on a workstation.
ARGON_TIME_COST = 3
ARGON_MEMORY_KIB = 65536
ARGON_PARALLELISM = 4


def derive_kek(passphrase: str, salt: bytes) -> bytes:
    """Derive a key-encryption key from a passphrase and salt.

    ``hash_secret_raw`` is the point: ``hash_secret`` returns the *encoded PHC
    string* ("$argon2id$v=19$m=..."), which is 90+ bytes of ASCII, not a key —
    feeding it to AESGCM raises "key must be 128, 192, or 256 bits". The raw
    form returns exactly ``hash_len`` bytes.
    """
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=ARGON_TIME_COST,
        memory_cost=ARGON_MEMORY_KIB,
        parallelism=ARGON_PARALLELISM,
        hash_len=DEK_BYTES,
        type=Type.ID,
    )


# --------------------------------------------------------------------------
# AEAD helpers
# --------------------------------------------------------------------------


def seal(key: bytes, plaintext: str) -> str:
    """Encrypt ``plaintext`` with ``key``; returns base64 ``nonce:ciphertext``."""
    aes = AESGCM(key)
    nonce = secrets.token_bytes(NONCE_BYTES)
    blob = aes.encrypt(nonce, plaintext.encode("utf-8"), AAD)
    return f"{_b64(nonce)}:{_b64(blob)}"


def unseal(key: bytes, blob: str) -> str:
    """Decrypt a value produced by :func:`seal`. Raises on tampering."""
    try:
        nonce_b64, cipher_b64 = blob.split(":", 1)
        nonce, ciphertext = _unb64(nonce_b64), _unb64(cipher_b64)
    except (ValueError, TypeError) as exc:
        raise CryptoError("Encrypted value is malformed") from exc
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, AAD).decode("utf-8")
    except InvalidTag as exc:
        # A wrong key and a modified ciphertext are indistinguishable here.
        raise CryptoError("Decryption failed: wrong key or tampered value") from exc


# --------------------------------------------------------------------------
# key manager
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class KeyRing:
    """The stored half of the key hierarchy.

    ``wrapped_dek`` is the key in use; ``wrapped_dek_old`` holds the previous
    one *only during a rotation*, and exists so that a crash half-way through
    re-encrypting the database is recoverable instead of corrupting it. Once a
    rotation finishes, the old key is dropped and cannot decrypt anything.
    """

    kek_salt: bytes
    wrapped_dek: str
    dek_version: int
    updated_at: str
    wrapped_dek_old: str | None = None
    dek_old_version: int | None = None


class KeyManager:
    """Loads (or creates) the DEK, and rotates both layers of the hierarchy.

    Two-phase data-key rotation is deliberate: the new key is wrapped into the
    keyring *alongside* the old one, rows are re-encrypted, and only then is the
    old key dropped. A crash in the middle leaves the database readable, because
    unsealing tries every key it still holds.
    """

    def __init__(self, store: KeyRingStore):
        self._store = store
        self._lock = threading.RLock()
        self._kek: bytes | None = None
        self._kek_source = "none"
        self._keys: list[bytes] = []  # primary first; the rest stay readable
        self._load()

    # -- start-up --------------------------------------------------------

    def _load(self) -> None:
        """Mint or load the DEK, persisting the keyring row on first run."""
        kek, self._kek_source = master_key_from_env()
        ring = self._store.read()
        passphrase = os.environ.get("C2_MASTER_PASSPHRASE", "")
        # Minted for every load but only *persisted* when the ring is created;
        # the passphrase branch below derives from exactly this salt, which is
        # what makes a later start unwrap the same DEK.
        salt = secrets.token_bytes(16)

        if kek is not None:
            self._kek = kek
        elif ring is not None and passphrase.strip():
            # Passphrase mode: the salt is stored, so the same passphrase
            # re-derives the same key across restarts.
            self._kek = derive_kek(passphrase, ring.kek_salt)
        elif ring is None and passphrase.strip():
            # First run in passphrase mode: derive from the salt minted above,
            # which is the salt persisted into the keyring row below.
            self._kek = derive_kek(passphrase, salt)
        else:
            # No master key configured: seal() refuses, rather than storing
            # secrets in plaintext.
            self._kek = None
            LOG.warning(
                "No master key configured. Set C2_MASTER_KEY, "
                "C2_MASTER_KEY_FILE or C2_MASTER_PASSPHRASE; until then no "
                "secret can be stored."
            )
            return

        if ring is None:
            dek = secrets.token_bytes(DEK_BYTES)
            self._store.create(
                KeyRing(
                    kek_salt=salt,
                    wrapped_dek=seal(self._kek, _b64(dek)),
                    dek_version=1,
                    updated_at=_now(),
                )
            )
            self._keys = [dek]
            LOG.info(
                "Minted a new data-encryption key (master key from %s).",
                self._kek_source,
            )
            return

        self._keys = [_unb64(unseal(self._kek, ring.wrapped_dek))]
        if ring.wrapped_dek_old:
            # A rotation was interrupted; the old key stays readable until the
            # rows are migrated and it is dropped.
            self._keys.append(_unb64(unseal(self._kek, ring.wrapped_dek_old)))
            LOG.warning(
                "Resuming an interrupted key rotation: version %s is still "
                "readable. Run 'cli.py db finish-rotation' when convenient.",
                ring.dek_old_version,
            )
        LOG.info(
            "Loaded the data-encryption key (version %d, master key from %s).",
            ring.dek_version,
            self._kek_source,
        )

    # -- accessors -------------------------------------------------------

    @property
    def ready(self) -> bool:
        return bool(self._keys)

    @property
    def source(self) -> str:
        return self._kek_source

    @property
    def rotating(self) -> bool:
        """True while a data-key rotation is in progress."""
        return len(self._keys) > 1

    def primary(self) -> bytes:
        """The key in use: everything new is sealed with it."""
        if not self._keys:
            raise CryptoError("no data-encryption key is loaded")
        return self._keys[0]

    def all_keys(self) -> list[bytes]:
        return list(self._keys)

    def require(self) -> bytes:
        if not self._keys:
            raise CryptoError(
                "No master key configured. Set C2_MASTER_KEY, "
                "C2_MASTER_KEY_FILE or C2_MASTER_PASSPHRASE, or call "
                "'cli.py db init' to create one."
            )
        return self.primary()

    def seal(self, plaintext: str) -> str:
        with self._lock:
            return seal(self.primary(), plaintext)

    def unseal(self, blob: str) -> str:
        """Decrypt with any key still held.

        During a rotation a row may not have been migrated yet, so the old key
        is tried after the new one rather than failing the whole request.
        """
        with self._lock:
            last_error: CryptoError | None = None
            for key in self._keys:
                try:
                    return unseal(key, blob)
                except CryptoError as exc:
                    last_error = exc
            raise last_error or CryptoError("no data-encryption key is loaded")

    def describe(self) -> dict[str, object]:
        ring = self._store.read()
        return {
            "master_key_source": self._kek_source,
            "ready": self.ready,
            "dek_version": ring.dek_version if ring else None,
            "rotating": bool(ring and ring.wrapped_dek_old),
            "updated_at": ring.updated_at if ring else None,
        }

    # -- rotation --------------------------------------------------------

    def rotate_master(self, new_kek: bytes) -> None:
        """Re-wrap the DEK under a new KEK. Encrypted data is untouched.

        This is what you run after rotating the environment variable: it does
        not force every secret to be re-encrypted, and existing ciphertext
        still opens.
        """
        if not self._keys:
            raise CryptoError("No DEK to re-wrap; configure a master key first.")
        if len(self._keys) > 1:
            raise CryptoError(
                "finish or roll back the data-key rotation before rotating the "
                "master key."
            )
        with self._lock:
            ring = self._store.read()
            self._store.create(
                KeyRing(
                    kek_salt=ring.kek_salt,
                    wrapped_dek=seal(new_kek, _b64(self.primary())),
                    wrapped_dek_old=None,
                    dek_old_version=None,
                    dek_version=ring.dek_version,
                    updated_at=_now(),
                )
            )
            self._kek, self._kek_source = new_kek, "rotated"
        LOG.info("Re-wrapped the data-encryption key under a new master key.")

    def begin_dek_rotation(self) -> int:
        """Start rotating the data key, leaving the old one readable.

        The new key is wrapped into the keyring *and the old one is retained
        alongside it*, so an interrupted rotation is resumable rather than
        corrupting. Call :func:`reencrypt_all` next, then
        :func:`finish_dek_rotation`.
        """
        if not self._keys:
            raise CryptoError("No DEK to rotate; configure a master key first.")
        with self._lock:
            ring = self._store.read()
            if ring is None:
                raise CryptoError("No keyring row to rotate")
            if ring.wrapped_dek_old:
                raise CryptoError(
                    "A rotation is already in progress; run 'cli.py db "
                    "finish-rotation' or 'cli.py db rollback-rotation' first."
                )
            new_dek = secrets.token_bytes(DEK_BYTES)
            self._store.create(
                KeyRing(
                    kek_salt=ring.kek_salt,
                    wrapped_dek=seal(self._kek, _b64(new_dek)),
                    wrapped_dek_old=ring.wrapped_dek,
                    dek_old_version=ring.dek_version,
                    dek_version=ring.dek_version + 1,
                    updated_at=_now(),
                )
            )
            self._keys.insert(0, new_dek)
            LOG.info(
                "Started data-key rotation to version %d; version %d stays "
                "readable until it finishes.",
                ring.dek_version + 1,
                ring.dek_version,
            )
            return ring.dek_version + 1

    def finish_dek_rotation(self) -> bool:
        """Drop the old key. Only safe once every row has been re-encrypted."""
        with self._lock:
            ring = self._store.read()
            if ring is None or not ring.wrapped_dek_old:
                return False
            self._store.create(
                KeyRing(
                    kek_salt=ring.kek_salt,
                    wrapped_dek=ring.wrapped_dek,
                    wrapped_dek_old=None,
                    dek_old_version=None,
                    dek_version=ring.dek_version,
                    updated_at=_now(),
                )
            )
            self._keys = self._keys[:1]
            LOG.info("Finished data-key rotation; the old key is now unreadable.")
            return True

    def rollback_dek_rotation(self) -> bool:
        """Abandon a rotation, restoring the previous key as primary.

        Rows already re-encrypted under the new key stay readable, because the
        new key is kept as a secondary until it is no longer needed.
        """
        with self._lock:
            ring = self._store.read()
            if ring is None or not ring.wrapped_dek_old:
                return False
            self._store.create(
                KeyRing(
                    kek_salt=ring.kek_salt,
                    wrapped_dek=ring.wrapped_dek_old,
                    wrapped_dek_old=None,
                    dek_old_version=None,
                    dek_version=ring.dek_old_version or ring.dek_version,
                    updated_at=_now(),
                )
            )
            if len(self._keys) > 1:
                # Keep the new key readable until its rows are migrated back.
                self._keys = [self._keys[1], self._keys[0]]
            LOG.info("Rolled back the data-key rotation to the previous key.")
            return True


def reencrypt_all(
    manager: KeyManager, rows: Iterable[tuple[dict, Callable[[dict], None]]]
) -> int:
    """Re-encrypt every row under the key now primary.

    Reads fall back to the old key, so this is what migrates a database during
    a rotation started with :meth:`KeyManager.begin_dek_rotation`. Call
    :meth:`KeyManager.finish_dek_rotation` when it returns.
    """
    if not manager.ready:
        raise CryptoError("No master key configured; nothing to re-encrypt.")
    count = 0
    for row, writer in rows:
        plain = {name: manager.unseal(blob) for name, blob in row.items()}
        writer({name: manager.seal(value) for name, value in plain.items()})
        count += 1
    return count


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


__all__ = [
    "CryptoError",
    "DEK_BYTES",
    "KeyManager",
    "KeyRing",
    "derive_kek",
    "generate_master_key",
    "master_key_from_env",
    "reencrypt_all",
    "seal",
    "unseal",
]
