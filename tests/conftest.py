"""Shared helpers: the golden data from the Rust implementation, and small indexes."""

from __future__ import annotations

import base64
import json
from contextlib import ExitStack, contextmanager
from functools import cached_property
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from tensorworks_nova import Client, Head, IndexKeys, Invite, MemoryStore, Server, SigningKey, Store
from tensorworks_nova.access import RecordCipher, peering_mark

if TYPE_CHECKING:
    from collections.abc import Iterator

FOLDER = Path(__file__).parent / "fixtures"


def large_bin() -> bytes:
    """The generated file in the fixtures, see their README."""
    x, out = 1, bytearray()
    while len(out) < 1_300_007:
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        out.append(x >> 16 & 255)
    return bytes(out)


class Golden:
    """Indexes that the Rust implementation published."""

    def __init__(self) -> None:
        self.info: dict[str, Any] = json.loads((FOLDER / "fixtures.json").read_text())
        self.large = large_bin()

    def objects(self, name: str = "objects") -> dict[str, bytes]:
        raw = json.loads((FOLDER / f"{name}.json").read_text())
        return {key: base64.b64decode(value) for key, value in raw.items()}

    @cached_property
    def invite(self) -> Invite:
        return Invite.parse(self.info["invite"]["invite"])

    def key(self, name: str) -> SigningKey:
        passphrase = self.info["passphrase"] if name == "locked" else None
        return SigningKey.load(FOLDER / "keys" / f"{name}.json", passphrase)

    def store(self, series: str) -> MemoryStore:
        """A store as it is after the last version of a series was published."""
        store = MemoryStore()
        keys = self.invite.keys if series == "private" else IndexKeys()
        inner = store.realm(peering_mark(keys.peering))
        for data in self.objects("private-objects" if series == "private" else "objects").values():
            inner.put(data)
        if keys.encryption:
            cipher = RecordCipher(keys.encryption)
            from tensorworks_nova._hash import digest  # noqa: PLC0415

            inner.put_stream(cipher.seal_stream(digest(self.large), [self.large]))
        else:
            inner.put(self.large)
        found = self.info[series]
        last = found if isinstance(found, dict) else found[-1]
        inner.set_head(Head(last["index_id"], last["id"], last["seq"], 100), expected=None)
        return store


@contextmanager
def following(*stores: Store, keys: IndexKeys | None = None, timeout: float = 5.0) -> Iterator[Client]:
    """A client that knows one server for each store."""
    with ExitStack() as stack:
        peering = [keys.peering] if keys and keys.peering else []
        servers = [stack.enter_context(Server(s, host="127.0.0.1", keys=peering)) for s in stores]
        yield stack.enter_context(Client(peers=[f"127.0.0.1:{s.port}" for s in servers], timeout=timeout))


@pytest.fixture(scope="session")
def golden() -> Golden:
    return Golden()


@pytest.fixture
def key() -> SigningKey:
    return SigningKey.generate()
