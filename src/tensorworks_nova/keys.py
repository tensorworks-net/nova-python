"""Signing keys, and strict verification of signatures."""

from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import _chacha, _hash
from .errors import KeyFileError

_SIGNATURE = 64
_MAX_MEMORY = 1 << 20  # KiB
_MAX_COST = 16
_NAME = re.compile(r"[A-Za-z0-9 _-]{1,40}")

# Points of small order, without the sign bit. A signature under one of them holds for many messages.
_WEAK = {
    bytes.fromhex(p)
    for p in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )
}
_P = 2**255 - 19
_D = -121665 * pow(121666, -1, _P) % _P


@runtime_checkable
class Signer(Protocol):
    """Anything that signs with Ed25519, for example a hardware module or a remote service.

    `SigningKey` is the implementation for keys in memory.
    """

    @property
    def public_key(self) -> str:
        """The public key as 64 lowercase hexadecimal digits."""

    def sign(self, message: bytes) -> bytes:
        """Return the 64-byte Ed25519 signature of the message itself, not of a digest."""


def _is_weak(point: bytes) -> bool:
    return point[:31] + bytes((point[31] & 0x7F,)) in _WEAK


def _on_curve(point: bytes) -> bool:
    y = (int.from_bytes(point, "little") & (1 << 255) - 1) % _P
    square = (y * y - 1) * pow(_D * y * y + 1, -1, _P) % _P
    return square == 0 or pow(square, (_P - 1) // 2, _P) == 1


def valid_public_key(text: str) -> bool:
    """Whether this is a usable public key: 64 lowercase hexadecimal digits of a point that is not weak."""
    raw = _hash.parse(text)
    return raw is not None and raw.hex() == text and not _is_weak(raw) and _on_curve(raw)


def verify_signature(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature strictly: no weak keys, no second form of a valid signature."""
    if len(public_key) != _hash.LEN or len(signature) != _SIGNATURE or _is_weak(public_key) or _is_weak(signature[:32]):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


class SigningKey:
    """An Ed25519 signing key in memory."""

    __slots__ = ("_key", "_public")

    def __init__(self, seed: bytes) -> None:
        """Use a 32-byte secret seed. See also `generate` and `load`."""
        if len(seed) != _hash.LEN:
            raise ValueError("a signing key has a seed of 32 bytes")
        self._key = Ed25519PrivateKey.from_private_bytes(seed)
        self._public = self._key.public_key().public_bytes_raw()

    @classmethod
    def generate(cls) -> SigningKey:
        """Make a new random key."""
        return cls(secrets.token_bytes(_hash.LEN))

    @property
    def public_key(self) -> str:
        """The public key as 64 lowercase hexadecimal digits."""
        return self._public.hex()

    @property
    def seed(self) -> bytes:
        """The secret seed. Whoever has it can sign as you."""
        return self._key.private_bytes_raw()

    def sign(self, message: bytes) -> bytes:
        """Sign a message."""
        return self._key.sign(message)

    def __repr__(self) -> str:
        """Show the public key only."""
        return f"SigningKey(public_key={self.public_key!r})"

    @classmethod
    def load(cls, path: str | os.PathLike[str], passphrase: str | None = None) -> SigningKey:
        """Read a key file of Nova, such as `keys/NAME.json` in its data folder.

        Keys that Nova protects with the system keystore, Windows Hello or Touch ID can only be opened by Nova on that
        device. Protect such a key with a passphrase first.

        Raises:
            KeyFileError: The file is damaged, the passphrase is wrong or missing, or only Nova can open it.
        """
        try:
            file = json.loads(Path(path).read_bytes())
        except ValueError as e:
            raise KeyFileError("this is not a Nova key file") from e
        try:
            key = cls(_open(file, passphrase))
            good = key.public_key == file["public_key"]
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            raise KeyFileError("the key file is damaged") from e
        if not good:
            raise KeyFileError("the public key in the file does not match the secret key")
        return key

    def save(
        self,
        path: str | os.PathLike[str],
        *,
        name: str | None = None,
        passphrase: str | None = None,
        overwrite: bool = False,
    ) -> None:
        """Write a key file that Nova can read too. Without a passphrase the secret key is stored as it is.

        Args:
            path: Where to write it. Nova expects `NAME.json`.
            name: Up to 40 letters, digits, spaces, `-` and `_`. By default the file name without `.json`.
            passphrase: Encrypt the key with Argon2id and XChaCha20-Poly1305.
            overwrite: Replace an existing file instead of raising `FileExistsError`.
        """
        name = Path(path).stem if name is None else name
        if not _NAME.fullmatch(name) or name != name.strip():
            raise ValueError("a key name has up to 40 letters, digits, spaces, '-' and '_'")
        file: dict[str, Any] = {
            "version": 1,
            "name": name,
            "algorithm": "ed25519",
            "public_key": self.public_key,
            "secret_key": self.seed.hex(),
        }
        if passphrase:
            salt, nonce = secrets.token_bytes(16), secrets.token_bytes(_chacha.NONCE)
            params = {"salt": salt.hex(), "m_cost": 19456, "t_cost": 2, "p_cost": 1}
            sealed = _chacha.seal(_stretch(passphrase, params), nonce, self.seed)
            file |= {"secret_key": sealed.hex(), "cipher": "xchacha20poly1305", "nonce": nonce.hex()}
            file |= {"kdf": "argon2id", "kdf_params": params}
        _write_private(Path(path), json.dumps(file, indent=2).encode(), overwrite=overwrite)


def _stretch(passphrase: str, params: dict[str, Any]) -> bytes:
    memory, time, lanes = (int(params[k]) for k in ("m_cost", "t_cost", "p_cost"))
    # The file chooses these, so limit what opening it can cost.
    if not (1 <= lanes <= _MAX_COST and 1 <= time <= _MAX_COST and 8 * lanes <= memory <= _MAX_MEMORY):
        raise KeyFileError("the passphrase settings of this key file are out of range")
    salt = bytes.fromhex(params["salt"])
    return hash_secret_raw(passphrase.encode(), salt, time, memory, lanes, _hash.LEN, Type.ID)


def _open(file: dict[str, Any], passphrase: str | None) -> bytes:
    if file["version"] != 1 or file["algorithm"] != "ed25519":
        raise KeyFileError("this kind of key file is not supported")
    secret = bytes.fromhex(file["secret_key"])
    if file.get("cipher") is None:
        return secret
    if file.get("kdf") != "argon2id":
        raise KeyFileError(f"only Nova on its own device can open this key ({file.get('kdf')})")
    if not passphrase:
        raise KeyFileError("this key needs its passphrase")
    nonce = bytes.fromhex(file["nonce"])
    if len(nonce) != _chacha.NONCE:
        raise KeyFileError("the key file is damaged")
    seed = _chacha.unseal(_stretch(passphrase, file["kdf_params"]), nonce, secret)
    if seed is None:
        raise KeyFileError("wrong passphrase")
    return seed


def _write_private(path: Path, data: bytes, *, overwrite: bool) -> None:
    if not overwrite and path.exists():
        raise FileExistsError(path)
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=".key-")  # readable by this user only
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        Path(name).replace(path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
