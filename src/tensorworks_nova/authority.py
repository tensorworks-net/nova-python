"""Shared publishing keys: who may sign the next version of an index (manifests with a policy, "v4").

Everything about this format is in this module. A version carries the policy that its successor is checked against.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from itertools import pairwise
from typing import TYPE_CHECKING, Any

from . import _cbor
from .errors import PermissionDeniedError, ProtocolError, VerificationError
from .keys import valid_public_key, verify_signature

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from .keys import Signer
    from .version import Version

CONTEXT = b"nova-index-v4"
MAX_ROLE_KEYS = 64
MAX_SIGNERS = 128
_ROLES = ("publish", "mint", "revoke", "root")
_FIELDS = {"policy", "next_id", "signers", "signatures"}


@dataclass(frozen=True, slots=True)
class Quorum:
    """Public keys, and how many of them have to sign together."""

    keys: tuple[str, ...]
    required: int = 1

    def __init__(self, keys: Iterable[str], required: int = 1) -> None:
        """Take keys in any order."""
        object.__setattr__(self, "keys", tuple(sorted(keys)))
        object.__setattr__(self, "required", required)

    def met_by(self, signers: Iterable[str]) -> bool:
        """Whether enough of these signers have the role."""
        return len(set(self.keys).intersection(signers)) >= self.required


NOBODY = Quorum(())


@dataclass(frozen=True, slots=True)
class Policy:
    """Which keys can do what with an index.

    Attributes:
        publish: Can publish new content.
        root: Can change every permission.
        mint: Can add publishing keys. By default only root can.
        revoke: Can remove publishing keys. By default only root can.
    """

    publish: Quorum
    root: Quorum
    mint: Quorum = NOBODY
    revoke: Quorum = NOBODY

    @classmethod
    def single(cls, public_key: str) -> Policy:
        """One key that can do everything, as in an index without a policy."""
        only = Quorum((public_key,))
        return cls(publish=only, root=only, mint=only, revoke=only)

    def validate(self) -> None:
        """Check the rules for keys and thresholds.

        Raises:
            ProtocolError: A key is invalid or repeated, or a threshold cannot be met.
        """
        for name in _ROLES:
            role: Quorum = getattr(self, name)
            keys = role.keys
            if len(keys) > MAX_ROLE_KEYS or not _ascending(keys) or not all(map(valid_public_key, keys)):
                raise ProtocolError(f"the {name} role needs up to {MAX_ROLE_KEYS} different, valid public keys")
            unused = name in {"mint", "revoke"} and not keys and role.required == 1
            if not unused and not 1 <= role.required <= len(keys):
                raise ProtocolError(f"the {name} role cannot require {role.required} of {len(keys)} keys")

    def permits_change(self, new: Policy, signers: Sequence[str]) -> bool:
        """Whether these signers may replace this policy by a new one."""
        if self.root.met_by(signers):
            return True
        before, after = set(self.publish.keys), set(new.publish.keys)
        return (
            (self.root, self.mint, self.revoke) == (new.root, new.mint, new.revoke)
            and self.publish.required == new.publish.required
            and (after <= before or self.mint.met_by(signers))
            and (before <= after or self.revoke.met_by(signers))
        )

    def _to_wire(self) -> dict[str, Any]:
        roles = {name: getattr(self, name) for name in _ROLES}
        return {name: {"keys": list(role.keys), "required": role.required} for name, role in roles.items()}

    @classmethod
    def _from_wire(cls, value: Any) -> Policy:
        if not isinstance(value, dict) or value.keys() != set(_ROLES):
            raise ProtocolError("a policy has the roles publish, mint, revoke and root")
        roles = {}
        for name, role in value.items():
            if not isinstance(role, dict) or role.keys() != {"keys", "required"}:
                raise ProtocolError(f"the {name} role is malformed")
            keys, required = role["keys"], role["required"]
            if type(required) is not int or not _texts(keys) or not _ascending(keys):
                raise ProtocolError(f"the {name} role is malformed")
            roles[name] = Quorum(keys, required)
        return cls(**roles)


@dataclass(frozen=True, slots=True)
class Authority:
    """The part of a version that holds its policy and approvals."""

    policy: Policy
    next_id: int
    signers: tuple[str, ...]
    signatures: tuple[bytes, ...]

    def to_wire(self) -> dict[str, Any]:
        """The value of the `authority` field."""
        return {
            "policy": self.policy._to_wire(),  # noqa: SLF001 - same module
            "next_id": self.next_id,
            "signers": list(self.signers),
            "signatures": list(self.signatures),
        }

    @classmethod
    def from_wire(cls, value: Any) -> Authority:
        """Read the `authority` field."""
        if not isinstance(value, dict) or value.keys() != _FIELDS:
            raise ProtocolError("the permissions of this version are malformed")
        next_id, signers, signatures = value["next_id"], value["signers"], value["signatures"]
        if type(next_id) is not int or next_id >= 1 << 63 or not _texts(signers) or not isinstance(signatures, list):
            raise ProtocolError("the permissions of this version are malformed")
        if not all(isinstance(s, bytes) for s in signatures):
            raise ProtocolError("the permissions of this version are malformed")
        policy = Policy._from_wire(value["policy"])  # noqa: SLF001 - same module
        return cls(policy, next_id, tuple(signers), tuple(signatures))


def _texts(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _ascending(keys: Sequence[str]) -> bool:
    return all(a < b for a, b in pairwise(keys))


def approval_message(version: Version) -> bytes:
    """The bytes that every signer of this version signs."""
    fields = version.to_wire()
    fields["authority"] = {**fields["authority"], "signatures": []}
    return CONTEXT + bytes((version.TYPE,)) + _cbor.encode(fields)


def verify_approvals(version: Version, authority: Authority) -> None:
    """Verify the signatures of one version. Who may sign is up to its parent, see `check_successor`."""
    signers = authority.signers
    authority.policy.validate()
    if (
        authority.next_id < 1
        or version.signature
        or not 1 <= len(signers) <= MAX_SIGNERS
        or not _ascending(signers)
        or len(signers) != len(authority.signatures)
    ):
        raise VerificationError("the approvals of this version are malformed")
    if len(version.encode()) > _cbor.MAX_OBJECT:
        raise VerificationError("this version is too large")
    if version.sequence == 0:
        policy = authority.policy
        founder = version.signer
        if (
            founder not in policy.root.keys
            or founder not in signers
            or not policy.root.met_by(signers)
            or not policy.publish.met_by(signers)
        ):
            raise PermissionDeniedError("the first version needs the approval of its root and publishing keys")
    message = approval_message(version)
    for key, signature in zip(signers, authority.signatures, strict=True):
        if not valid_public_key(key) or not verify_signature(bytes.fromhex(key), message, signature):
            raise VerificationError("an approval signature is invalid")


def check_successor(version: Version, parent: Version) -> None:
    """Check that the parent's policy allows this version."""
    now, before = version.authority, parent.authority
    if now is None:
        if before is not None:
            raise VerificationError("a version dropped the publishing permissions of the index")
        return
    old = parent.policy
    if before is not None and (now.next_id < before.next_id or (old != now.policy and now.next_id != before.next_id)):
        raise VerificationError("the counter for entry IDs is invalid")
    if old == now.policy:
        if not old.publish.met_by(now.signers):
            raise PermissionDeniedError(f"publishing needs {old.publish.required} of the authorized keys")
        return
    if (version.name, version.directory, version.count) != (parent.name, parent.directory, parent.count):
        raise VerificationError("a change of permissions cannot publish content")
    if not old.permits_change(now.policy, now.signers):
        raise PermissionDeniedError(
            "adding publishers needs a mint key, removing them a revoke key, and any other change the root keys"
        )


def approve(draft: Version, policy: Policy, next_id: int, signers: Sequence[Signer], parent: Version | None) -> Version:
    """Sign a version with all of these keys, and check that the result is valid."""
    by_key = {s.public_key: s for s in signers}
    if len(by_key) != len(signers) or not by_key:
        raise PermissionDeniedError("give one or more different signing keys")
    keys = tuple(sorted(by_key))
    unsigned = replace(draft, signature=b"", authority=Authority(policy, next_id, keys, ()))
    message = approval_message(unsigned)
    signatures = tuple(bytes(by_key[k].sign(message)) for k in keys)
    signed = replace(unsigned, authority=Authority(policy, next_id, keys, signatures))
    signed.verify()
    if parent is not None:
        check_successor(signed, parent)
    return signed
