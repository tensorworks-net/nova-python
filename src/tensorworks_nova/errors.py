"""Exceptions raised by this package. All of them derive from `NovaError`."""

from __future__ import annotations


class NovaError(Exception):
    """Base class of every error this package raises on purpose."""


class ProtocolError(NovaError):
    """Data does not follow the Nova protocol: malformed, noncanonical or beyond a limit."""


class VerificationError(NovaError):
    """Data does not match its hash, signature or proof, or a version chain is invalid."""


class UntrustedSignerError(VerificationError):
    """An index is valid, but was founded by another key than the one you trust."""

    def __init__(self, signer: str) -> None:
        """Record the public key that the index carries."""
        super().__init__(f"this index was founded by another key: {signer}")
        self.signer = signer


class PermissionDeniedError(NovaError):
    """The given signing keys may not publish this version."""


class NotFoundError(NovaError):
    """No reachable peer has the requested index, version or object."""


class NetworkError(NovaError):
    """A peer could not be reached, or broke off."""


class AccessError(NovaError):
    """A private or encrypted index needs a key that was not given, or a key does not fit."""


class KeyFileError(NovaError):
    """A signing key file cannot be read or opened."""


class PublishError(NovaError):
    """A draft cannot be published as it is."""


class UnchangedError(PublishError):
    """Nothing has changed since the last published version."""


class ConflictError(NovaError):
    """An index has two signed histories, or a store has a newer version than the one a draft continues.

    A longer history does not win. The publishers have to agree on one.
    """
