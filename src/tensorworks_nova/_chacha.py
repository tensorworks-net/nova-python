"""XChaCha20 on top of the ChaCha20 of `cryptography`."""

from __future__ import annotations

import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

NONCE = 24
_MASK = 0xFFFFFFFF
_ROUNDS = (
    (0, 4, 8, 12),
    (1, 5, 9, 13),
    (2, 6, 10, 14),
    (3, 7, 11, 15),
    (0, 5, 10, 15),
    (1, 6, 11, 12),
    (2, 7, 8, 13),
    (3, 4, 9, 14),
)


def hchacha20(key: bytes, nonce: bytes) -> bytes:
    """Derive the subkey for the first 16 bytes of an extended nonce."""
    s = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574, *struct.unpack("<8I", key), *struct.unpack("<4I", nonce)]
    for _ in range(10):
        for a, b, c, d in _ROUNDS:
            for x, y, z, turn in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
                s[x] = (s[x] + s[y]) & _MASK
                mixed = s[z] ^ s[x]
                s[z] = (mixed << turn | mixed >> (32 - turn)) & _MASK
    return struct.pack("<8I", *s[:4], *s[12:])


def xchacha20(key: bytes, nonce: bytes, data: bytes, *, skip: int = 0) -> bytes:
    """Encrypt or decrypt. `skip` is the position of `data` in the stream."""
    block, within = divmod(skip, 64)
    iv = struct.pack("<I", block) + b"\0" * 4 + nonce[16:]
    stream = Cipher(algorithms.ChaCha20(hchacha20(key, nonce[:16]), iv), mode=None).encryptor()
    if within:
        stream.update(b"\0" * within)
    return stream.update(data)


def seal(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """XChaCha20-Poly1305 without associated data."""
    return ChaCha20Poly1305(hchacha20(key, nonce[:16])).encrypt(b"\0" * 4 + nonce[16:], data, None)


def unseal(key: bytes, nonce: bytes, data: bytes) -> bytes | None:
    """Undo `seal`, or return None if the tag is wrong."""
    try:
        return ChaCha20Poly1305(hchacha20(key, nonce[:16])).decrypt(b"\0" * 4 + nonce[16:], data, None)
    except InvalidTag:
        return None
