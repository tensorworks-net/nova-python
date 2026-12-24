"""Everything that the Rust implementation published can be read, and is made in the same way here."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
from typing import TYPE_CHECKING

import pytest

from tensorworks_nova import (
    AccessError,
    Client,
    ConflictError,
    Draft,
    Index,
    IndexKeys,
    Invite,
    KeyFileError,
    PermissionDeniedError,
    Policy,
    Quorum,
    Server,
    SigningKey,
    VerificationError,
    Version,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

    from conftest import Golden


@contextmanager
def opened(golden: Golden, series: str) -> Iterator[Index]:
    keys = golden.invite.keys if series == "private" else IndexKeys()
    index_id = golden.invite.version if series == "private" else golden.info[series][0]["index_id"]
    peering = [keys.peering] if keys.peering else []
    with (
        Server(golden.store(series), host="127.0.0.1", keys=peering) as server,
        Client(peers=[f"127.0.0.1:{server.port}"]) as client,
    ):
        yield client.open(index_id, keys=keys)


@pytest.mark.parametrize("series", ["v3", "v4", "upgraded"])
def test_versions(golden: Golden, series: str) -> None:
    objects = golden.objects()
    parent = None
    for published in golden.info[series]:
        version = Version.decode(objects[published["id"]])
        assert version.encode() == objects[published["id"]]
        assert (version.id, version.index_id, version.sequence) == (
            published["id"],
            published["index_id"],
            published["seq"],
        )
        version.verify()
        if parent:
            version.check_parent(parent)
        parent = version


@pytest.mark.parametrize("series", ["v3", "v4", "upgraded"])
def test_the_same_content_gives_the_same_directory(golden: Golden, series: str) -> None:
    draft = Draft.open(golden.store(series), golden.info[series][0]["index_id"])
    assert draft._build()[0].hex() == golden.info[series][-1]["directory"]


def test_contents(golden: Golden) -> None:
    store = golden.store("v3")
    first, second, last = (v["id"] for v in golden.info["v3"])
    with Server(store, host="127.0.0.1") as server, Client(peers=[f"127.0.0.1:{server.port}"]) as client:
        index = client.open(first, trusted_signer=golden.key("owner").public_key)
        assert index.version.id == last
        old = client.open_version(second)
        assert old.version.id == second
        entries = {e.name: e for e in old}
        assert index.entry(1) is None
        assert old.read_bytes(entries["hello.txt"]) == b"hello nova"
        assert old.read_bytes(entries["empty.bin"]) == b""
        assert old.read_bytes(entries["large.bin"]) == golden.large
        files = old.files(entries["folder"])
        assert [(f.path, old.read_bytes(f)) for f in files] == [("a.txt", b"one\n"), ("sub/b.txt", b"two\n")]
        fields = entries["hello.txt"].fields
        assert fields["big"] == 2**64 - 1
        assert type(fields["whole"]) is float


def test_encrypted_contents(golden: Golden) -> None:
    with opened(golden, "private") as index:
        entries = {e.name: e for e in index}
        assert index.read_bytes(entries["hello.txt"]) == b"hello nova"
        assert index.read_bytes(entries["large.bin"]) == golden.large
        assert entries["hello.txt"].fields == {"topic": "hidden"}
        assert [index.read_bytes(f) for f in index.files(entries["folder"])] == [b"one\n", b"two\n"]
        with index.open(entries["large.bin"]) as file:
            file.seek(1_200_001)
            assert file.read(5) == golden.large[1_200_001:1_200_006]
        # The content tree has no nonces, so it has to be the same when it is built here.
        draft = Draft.open(golden.store("private"), index.id, keys=index.keys)
        assert draft._build_directory().content == index._directory.content


def test_storage_invite_cannot_read(golden: Golden) -> None:
    store = golden.store("private")
    invite = Invite.parse(golden.info["invite_storage"]["invite"])
    assert invite.keys.peering
    with (
        Server(store, host="127.0.0.1", keys=[invite.keys.peering]) as server,
        Client(peers=[f"127.0.0.1:{server.port}"]) as client,
    ):
        index = client.open(invite)
        assert not index.readable
        assert len(list(index.entry_ids())) == len(index)
        with pytest.raises(AccessError):
            index.entry(1)


def test_key_files(golden: Golden) -> None:
    for name, info in golden.info["keys"].items():
        assert golden.key(name).public_key == info["public_key"]
    from conftest import FOLDER  # noqa: PLC0415

    for passphrase in (None, "wrong"):
        with pytest.raises(KeyFileError):
            SigningKey.load(FOLDER / "keys" / "locked.json", passphrase)


def test_altered_versions_are_rejected(golden: Golden) -> None:
    objects = golden.objects()
    for series in ("v3", "v4"):
        version = Version.decode(objects[golden.info[series][2]["id"]])
        for changed in (
            replace(version, name="Other"),
            replace(version, count=version.count + 1),
            replace(version, directory=bytes(32)),
        ):
            with pytest.raises(VerificationError):
                changed.verify()


def test_the_parent_decides_who_may_publish(golden: Golden) -> None:
    store = golden.store("v4")
    index_id = golden.info["v4"][0]["index_id"]
    draft = Draft.open(store, index_id)
    draft.add_bytes("new", b"new")
    owner, writer, second = (golden.key(n) for n in ("owner", "writer", "second"))
    for signers in ([owner], [writer], [owner, writer]):
        with pytest.raises(PermissionDeniedError):
            draft.publish(signers)
    assert draft.version
    policy = Policy(publish=Quorum([writer.public_key]), root=draft.version.policy.root)
    with pytest.raises(PermissionDeniedError):
        draft.change_policy(policy, [owner], parent=draft.version.id)
    version = draft.publish([second, writer])
    assert version.sequence == len(golden.info["v4"])
    stale = Draft.open(golden.store("v4"), index_id)
    stale._store = store.realm(None)
    stale.add_bytes("other", b"other")
    with pytest.raises(ConflictError):
        stale.publish([second, writer])
