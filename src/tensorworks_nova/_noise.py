"""The two Noise handshakes that Nova uses: NN and NNpsk0 with 25519, ChaChaPoly and BLAKE2s (section 6)."""

from __future__ import annotations

import hashlib
import hmac

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .errors import NetworkError

TAG = 16
KEY = 32


def _blake2s(data: bytes) -> bytes:
    return hashlib.blake2s(data).digest()


def _hkdf(chaining: bytes, material: bytes, outputs: int) -> list[bytes]:
    secret = hmac.new(chaining, material, hashlib.blake2s).digest()
    found = [b""]
    for i in range(1, outputs + 1):
        found.append(hmac.new(secret, found[-1] + bytes((i,)), hashlib.blake2s).digest())
    return found[1:]


class CipherState:
    """One direction of a session."""

    __slots__ = ("_cipher", "_count")

    def __init__(self, key: bytes) -> None:
        """Start counting at zero."""
        self._cipher = ChaCha20Poly1305(key)
        self._count = 0

    def _nonce(self) -> bytes:
        nonce = b"\0" * 4 + self._count.to_bytes(8, "little")
        self._count += 1
        return nonce

    def encrypt(self, data: bytes, associated: bytes = b"") -> bytes:
        """Encrypt the next message."""
        return self._cipher.encrypt(self._nonce(), data, associated)

    def decrypt(self, data: bytes, associated: bytes = b"") -> bytes:
        """Decrypt the next message."""
        try:
            return self._cipher.decrypt(self._nonce(), data, associated)
        except InvalidTag as e:
            raise NetworkError("the encrypted session with a peer failed") from e


class Handshake:
    """Both sides of either handshake. Messages are written and read in turn, starting with the initiator."""

    def __init__(self, prologue: bytes, psk: bytes | None = None) -> None:
        """Use a peering key as `psk` for a private session."""
        name = b"Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s" if psk else b"Noise_NN_25519_ChaChaPoly_BLAKE2s"
        self.hash = self._chaining = _blake2s(name)
        self._mix_hash(prologue)
        self._cipher: CipherState | None = None
        self._psk = psk
        self._mine = X25519PrivateKey.generate()
        self._theirs: bytes | None = None
        self._sent = False
        if psk:
            self._chaining, mixed, key = _hkdf(self._chaining, psk, 3)
            self._mix_hash(mixed)
            self._cipher = CipherState(key)

    def _mix_hash(self, data: bytes) -> None:
        self.hash = _blake2s(self.hash + data)

    def _mix_key(self, material: bytes) -> None:
        self._chaining, key = _hkdf(self._chaining, material, 2)
        self._cipher = CipherState(key)

    def _mix_public(self, public: bytes) -> None:
        self._mix_hash(public)
        if self._psk:
            self._mix_key(public)

    def _agree(self) -> None:
        if self._theirs is not None:
            try:
                shared = self._mine.exchange(X25519PublicKey.from_public_bytes(self._theirs))
            except ValueError as e:
                raise NetworkError("a peer sent an invalid session key") from e
            self._mix_key(shared)

    def write(self, payload: bytes = b"") -> bytes:
        """Make this side's message."""
        self._sent = True
        public = self._mine.public_key().public_bytes_raw()
        self._mix_public(public)
        self._agree()
        sealed = self._cipher.encrypt(payload, self.hash) if self._cipher else payload
        self._mix_hash(sealed)
        return public + sealed

    def read(self, message: bytes) -> bytes:
        """Read the other side's message and return its payload."""
        self._theirs = message[:KEY]
        self._mix_public(self._theirs)
        if self._sent:
            self._agree()
        sealed = message[KEY:]
        payload = self._cipher.decrypt(sealed, self.hash) if self._cipher else sealed
        self._mix_hash(sealed)
        return payload

    def split(self, *, initiator: bool) -> tuple[CipherState, CipherState]:
        """The ciphers for sending and receiving."""
        first, second = (CipherState(k) for k in _hkdf(self._chaining, b"", 2))
        return (first, second) if initiator else (second, first)
