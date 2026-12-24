"""Publishing, serving and following between this package's own peers."""

from __future__ import annotations

import os
import socket
import threading
import time
from contextlib import ExitStack, contextmanager
from typing import TYPE_CHECKING

import pytest

from tensorworks_nova import (
    AccessError,
    Client,
    ConflictError,
    DirectoryStore,
    Draft,
    Head,
    Index,
    IndexKeys,
    Invite,
    MemoryStore,
    NetworkError,
    NotFoundError,
    PermissionDeniedError,
    Policy,
    ProtocolError,
    PublishError,
    Quorum,
    SecretKey,
    Server,
    SigningKey,
    Store,
    UnchangedError,
    UntrustedSignerError,
    VerificationError,
    Version,
    _discovery,
)
from tensorworks_nova._channel import Channel, Identity
from tensorworks_nova._fetch import Peer
from tensorworks_nova.index import safe_name, safe_paths

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@contextmanager
def following(*stores: Store, keys: IndexKeys | None = None, timeout: float = 5.0) -> Iterator[Client]:
    """A client that knows one server for each store."""
    with ExitStack() as stack:
        peering = [keys.peering] if keys and keys.peering else []
        servers = [stack.enter_context(Server(s, host="127.0.0.1", keys=peering)) for s in stores]
        yield stack.enter_context(Client(peers=[f"127.0.0.1:{s.port}" for s in servers], timeout=timeout))


def test_publish_and_follow(tmp_path: Path, key: SigningKey) -> None:
    source = tmp_path / "survey"
    (source / "raw").mkdir(parents=True)
    (source / "raw" / "a.csv").write_bytes(b"1,2\n")
    (source / "notes.txt").write_bytes(b"windy")
    big = bytes(range(256)) * 12_000
    (tmp_path / "big.bin").write_bytes(big)

    store = DirectoryStore(tmp_path / "store")
    draft = Draft.create(store, "Surveys", schema={"year": "integer"})
    file = draft.add_file(tmp_path / "big.bin", fields={"year": 2026})
    folder = draft.add_folder(source, fields={"year": 2025})
    first = draft.publish(key)

    with following(DirectoryStore(tmp_path / "store")) as client:
        index = client.open(f"nova:index:{first.index_id}", trusted_signer=key.public_key)
        assert (index.name, len(index), index.sequence, index.signer) == ("Surveys", 2, 0, key.public_key)
        assert [e.id for e in index.search("big")] == [file.id]
        assert [e.id for e in index.search("CSV", where=lambda e: e.fields["year"] == 2025)] == [folder.id]
        assert index.entry(99) is None

        out = tmp_path / "out"
        out.mkdir()
        counts: list[int] = []
        saved = index.download(file, out, progress=counts.append)
        assert saved == out / "big.bin"
        assert saved.read_bytes() == big
        assert sum(counts) == len(big)
        with pytest.raises(FileExistsError):
            index.download(file, saved)
        index.download(file, saved, overwrite=True)
        index.download(folder, out)
        assert (out / "survey" / "raw" / "a.csv").read_bytes() == b"1,2\n"
        assert sorted(p.name for p in out.iterdir()) == ["big.bin", "survey"]

        entry = index.entry(file.id)
        assert entry
        again, entry_id = client.resolve(index.version_url(entry))
        assert (again.version.id, entry_id) == (first.id, file.id)


def test_next_versions(key: SigningKey) -> None:
    store = MemoryStore()
    draft = Draft.create(store, "Index")
    one = draft.add_bytes("one", b"1")
    two = draft.add_bytes("two", b"2")
    first = draft.publish(key)
    with pytest.raises(UnchangedError):
        draft.publish(key)
    draft.remove(two.id)
    second = draft.publish(key)

    draft = Draft.open(store, first.index_id)
    assert [e.id for e in draft.entries] == [one.id]
    assert draft.add_bytes("three", b"3").id == two.id + 1  # a removed ID is not used again
    draft.set_fields(one.id, {"a": 1})
    draft.name = "Renamed"
    third = draft.publish(key)

    with following(store) as client:
        index = client.open(first.id, since=second.id)
        assert index.name == "Renamed"
        assert [v.id for v in index.history] == [third.id, second.id, first.id]
        assert client.open_version(second.id).entry(two.id) is None

        # The ID stays taken for someone who only has the published versions.
        copy = Draft.checkout(MemoryStore(), client.open(second.id))
        assert copy.add_bytes("x", b"x").id == two.id + 2


def test_failed_publication_changes_nothing(key: SigningKey) -> None:
    class Broken:
        public_key = key.public_key

        def sign(self, message: bytes) -> bytes:
            raise OSError("the token was removed")

    store = MemoryStore()
    draft = Draft.create(store, "Index")
    draft.add_bytes("one", b"1")
    first = draft.publish(key)
    draft.add_bytes("two", b"2")
    with pytest.raises(OSError, match="token"):
        draft.publish(Broken())
    with pytest.raises(PermissionDeniedError):
        draft.publish(SigningKey.generate())
    head = store.head(first.index_id)
    assert head
    assert head.version == first.id
    assert len(draft) == 2
    assert draft.publish(key).sequence == 1


def test_only_one_of_two_drafts_wins(tmp_path: Path, key: SigningKey) -> None:
    for store in (MemoryStore(), DirectoryStore(tmp_path)):
        first = Draft.create(store, "Index").publish(key)
        drafts = [Draft.open(store, first.id) for _ in range(2)]
        for n, draft in enumerate(drafts):
            draft.add_bytes(f"file {n}", b"")
        drafts[0].publish(key)
        with pytest.raises(ConflictError):
            drafts[1].publish(key)


def test_shared_publishing() -> None:
    owner, writer, minter = (SigningKey.generate() for _ in range(3))
    store = MemoryStore()
    policy = Policy(Quorum([owner.public_key]), Quorum([owner.public_key]), mint=Quorum([minter.public_key]))
    draft = Draft.create(store, "Shared")
    draft.add_bytes("one", b"1")
    first = draft.publish(owner, policy=policy)
    draft.add_bytes("unpublished", b"")
    wider = Policy(Quorum([owner.public_key, writer.public_key]), policy.root, policy.mint)
    with pytest.raises(ConflictError):
        draft.change_policy(wider, minter, parent="00" * 32)
    second = draft.change_policy(wider, minter, parent=first.id)
    assert second.count == 1
    assert draft.publish(writer).signers == (writer.public_key,)
    with following(store) as client:
        index = client.open(first.id)
        assert (index.sequence, index.policy, index.signer) == (2, wider, owner.public_key)
        # A followed index can be continued elsewhere.
        copy = Draft.checkout(MemoryStore(), index)
        copy.add_bytes("elsewhere", b"")
        assert copy.publish(writer).sequence == 3


# Forks


def shared_index() -> tuple[Version, SigningKey, SigningKey, list[MemoryStore]]:
    alice, bob = SigningKey.generate(), SigningKey.generate()
    policy = Policy(Quorum([alice.public_key, bob.public_key]), Quorum([alice.public_key]))
    stores = [MemoryStore(), MemoryStore()]
    first = Draft.create(stores[0], "Index").publish(alice, policy=policy)
    with following(stores[0]) as client:
        Draft.checkout(stores[1], client.open(first.id))
    return first, alice, bob, stores


def publish(store: Store, first: Version, name: str, key: SigningKey) -> Version:
    draft = Draft.open(store, first.index_id)
    draft.add_bytes(name, name.encode())
    return draft.publish(key)


def test_a_peer_that_is_behind_is_no_fork() -> None:
    first, alice, _, stores = shared_index()
    newest = publish(stores[0], first, "a", alice)
    for order in (stores, stores[::-1]):
        with following(*order) as client:
            assert client.open(first.id).version.id == newest.id
            assert client.open(first.id, since=newest.id).version.id == newest.id


def test_a_fork_at_the_same_sequence_is_refused() -> None:
    first, alice, bob, stores = shared_index()
    ours = publish(stores[0], first, "a", alice)
    publish(stores[1], first, "b", bob)
    with following(*stores) as client:
        with pytest.raises(ConflictError):
            client.open(first.id)
        with pytest.raises(ConflictError):
            client.open(first.id, since=ours.id)
        with pytest.raises(ConflictError):
            client.open(ours.id)  # the other head has the same sequence as the known version
        assert client.open_version(ours.id).version.id == ours.id  # reading a pinned version is still possible


def test_a_longer_fork_does_not_win() -> None:
    first, alice, bob, stores = shared_index()
    ours = publish(stores[0], first, "a", alice)
    publish(stores[1], first, "b", bob)
    longer = publish(stores[1], first, "c", bob)
    for order in (stores, stores[::-1]):
        with following(*order) as client:
            for since in (None, ours.id, longer.id):
                with pytest.raises(ConflictError):
                    client.open(first.id, since=since)
    with following(stores[1]) as client, pytest.raises(VerificationError):
        client.open(first.id, since=ours.id)  # nobody has our version any more, but the other does not contain it


def test_heads_that_do_not_hold_up_are_skipped(key: SigningKey) -> None:
    good, bad = MemoryStore(), MemoryStore()
    first = Draft.create(good, "Index").publish(key)
    newest = publish(good, first, "a", key)
    bad.set_head(Head(first.id, "12" * 32, 99, 1), expected=None)  # nobody has this
    with following(bad, good) as client:
        assert client.open(first.id).version.id == newest.id
    other = Draft.create(bad, "Other").publish(key)
    bad.set_head(Head(first.id, other.id, 99, 1), expected="12" * 32)  # another index
    with following(bad, good) as client:
        assert client.open(first.id).version.id == newest.id


def test_entry_ids_beyond_the_counter_are_refused(key: SigningKey) -> None:
    policy = Policy.single(key.public_key)
    store = MemoryStore()
    draft = Draft.create(store, "Index")
    draft.add_bytes("one", b"1")
    draft.add_bytes("two", b"2")
    draft._next_id = 2  # a publisher that does not count correctly
    first = draft.publish(key, policy=policy)
    with pytest.raises(VerificationError, match="ID"):
        Draft.open(store, first.id)
    with following(store) as client, pytest.raises(VerificationError, match="ID"):
        Draft.checkout(MemoryStore(), client.open(first.id))


# Trust and access


def test_wrong_signer_and_missing_index(key: SigningKey) -> None:
    store = MemoryStore()
    first = Draft.create(store, "Index").publish(key)
    second = publish(store, first, "a", key)
    with following(store) as client:
        with pytest.raises(UntrustedSignerError) as caught:
            client.open(first.id, trusted_signer=SigningKey.generate().public_key)
        assert caught.value.signer == key.public_key
        with pytest.raises(NotFoundError):
            client.open("34" * 32)
        with pytest.raises(VerificationError):
            client.open(f"nova:index:{second.id}")
    with Client() as client, pytest.raises(NotFoundError, match="no peers"):
        client.open(first.id)
    with Client(peers=["127.0.0.1:1"]) as client, pytest.raises(NetworkError):
        client.open(first.id)


def test_private_indexes_are_hidden(key: SigningKey) -> None:
    keys = IndexKeys(SecretKey.generate(), SecretKey.generate())
    store = MemoryStore()
    draft = Draft.create(store, "Secret", keys=keys)
    entry = draft.add_bytes("plan.txt", b"attack at dawn", fields={"topic": "war"})
    first = draft.publish(key)
    everything = b"".join(store.realm(m)._objects[k] for m in store._realms for k in store.realm(m)._objects)
    assert b"plan" not in everything
    assert b"attack" not in everything
    with pytest.raises(NotFoundError):
        Draft.open(store, first.id)
    with following(store, keys=keys) as client:
        assert client.open(Invite(first.id, keys)).read_bytes(entry) == b"attack at dawn"
        with pytest.raises(NotFoundError):
            client.open(first.id)
        with pytest.raises(AccessError):
            client.open(first.id, keys=IndexKeys(SecretKey.generate()))
        with pytest.raises(AccessError):
            client.open(first.id, keys=IndexKeys(keys.peering, SecretKey.generate()))
    with following(store) as client, pytest.raises(AccessError):  # a server without the key
        client.open(Invite(first.id, keys))


def test_encryption_without_a_peering_key(key: SigningKey) -> None:
    keys = IndexKeys(encryption=SecretKey.generate())
    store = MemoryStore()
    draft = Draft.create(store, "Open but sealed", keys=keys)
    draft.add_bytes("a", b"a")
    first = draft.publish(key)
    with following(store) as client:
        assert not client.open(first.id).readable
        assert [e.name for e in client.open(first.id, keys=keys)] == ["a"]


def test_a_peer_that_sends_wrong_data(key: SigningKey) -> None:
    class Lying(MemoryStore):
        def read_at(self, key: bytes, offset: int, length: int) -> bytes:
            data = super().read_at(key, offset, length)
            return data[:-1] + bytes((data[-1] ^ 1,)) if len(data) == 9_000 else data

    stores = Lying(), MemoryStore()
    data = b"x" * 9_000
    for store in stores:
        draft = Draft.create(store, "Index")
        entry = draft.add_bytes("a", data)
        entry = draft._entries[1] = type(entry)(1, "a", 9_000, 5, root=entry.root)
        first = draft.publish(key)
    with following(stores[0]) as client:
        index = client.open(first.id)
        with pytest.raises(VerificationError):
            index.read_bytes(entry)
    with following(*stores) as client:  # another peer has the right data
        assert client.open(first.id).read_bytes(entry) == data


def test_downloads_fail_cleanly(tmp_path: Path, key: SigningKey) -> None:
    store = MemoryStore()
    draft = Draft.create(store, "Index")
    entry = draft.add_bytes("a", b"abc")
    first = draft.publish(key)
    assert entry.root
    del store._objects[entry.root]
    with following(store) as client:
        index = client.open(first.id)
        with pytest.raises(NotFoundError):
            index.download(entry, tmp_path)
    assert not list(tmp_path.iterdir())


def test_names_are_made_safe() -> None:
    assert safe_name("../../etc/passwd") == ".._.._etc_passwd"
    assert safe_name("CON.txt") == "_CON.txt"
    assert safe_name("..") == "_"
    assert safe_name("a:b. ") == "a_b"
    assert len(safe_name("é" * 500 + ".txt").encode()) <= 200
    paths = [p.as_posix() for p in safe_paths(["A/x", "a/x", "a/y:", "a/y?", "b"])]
    assert len({p.casefold() for p in paths}) == len(paths)
    assert paths[2].split("/")[0] == paths[1].split("/")[0]


def test_drafts_check_their_input(key: SigningKey) -> None:
    draft = Draft.create(MemoryStore(), "Index", schema={"year": "integer"})
    with pytest.raises(ProtocolError):
        draft.add_bytes("a", b"", fields={"year": "x"})
    with pytest.raises(PublishError):
        draft.add_folder({"../a": b""}, name="folder")
    with pytest.raises(PublishError):
        draft.add_folder({}, name="folder")
    with pytest.raises(ProtocolError):
        draft.add_bytes("", b"")
    assert not draft.entries
    with pytest.raises(PublishError):
        Draft.create(MemoryStore(), " x")


# Servers


def test_many_clients_and_a_prompt_stop(key: SigningKey) -> None:
    store = MemoryStore()
    draft = Draft.create(store, "Index")
    for n in range(200):
        draft.add_bytes(f"file {n}", str(n).encode(), fields={"n": n})
    first = draft.publish(key)
    failures: list[BaseException] = []
    with Server(store, host="127.0.0.1") as server:

        def work() -> None:
            try:
                with Client(peers=[f"127.0.0.1:{server.port}"]) as client:
                    assert sorted(e.id for e in client.open(first.id)) == list(range(1, 201))
            except BaseException as e:  # noqa: BLE001 - reported below
                failures.append(e)

        threads = [threading.Thread(target=work) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        began = time.monotonic()
    assert not failures
    assert time.monotonic() - began < 3


def test_a_server_survives_nonsense() -> None:
    with Server(MemoryStore(), host="127.0.0.1", udp_port=0, timeout=0.5) as server:
        for data in (b"", b"GET / HTTP/1.1\r\n\r\n" + bytes(40), b"NOVAID02" + bytes(32), b"NOVAID02" + b"\x09" * 32):
            with socket.create_connection(("127.0.0.1", server.port), 2) as sock:
                sock.sendall(data)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for data in (b"", b"NOVA3", b"NOVA3 PING x 1", b"\xff" * 1024, b"NOVA3 JOIN 0000000000000001 0 1"):
                sock.sendto(data, ("127.0.0.1", server.udp_port or 0))
        with socket.create_connection(("127.0.0.1", server.port), 2) as sock:
            assert Channel.connect(sock, 2, Identity.temporary()).peer_id == server.peer_id


def test_introductions(key: SigningKey) -> None:
    store = MemoryStore()
    first = Draft.create(store, "Index").publish(key)
    with Server(MemoryStore(), host="127.0.0.1", udp_port=0) as seed:
        address = f"127.0.0.1:{seed.udp_port}"
        with Server(store, host="127.0.0.1", seeds=[address]) as server, Client(seeds=[address], timeout=3) as client:
            deadline = time.monotonic() + 10
            while server.port not in {p.port for p in client.discover()} and time.monotonic() < deadline:
                time.sleep(0.3)
            assert client.open(first.id).version.id == first.id


@pytest.mark.lan
@pytest.mark.skipif(not os.environ.get("NOVA_LAN"), reason="NOVA_LAN is not set")
def test_local_network(key: SigningKey) -> None:
    store = MemoryStore()
    first = Draft.create(store, "Index").publish(key)
    with Server(store, lan=True) as server, Client(lan=True, timeout=5) as client:
        assert server.port in {p.port for p in client.discover()}
        assert client.open(first.id).version.id == first.id


def test_contacts_from_seeds_are_checked() -> None:
    outside, local = ("203.0.113.5", 40000), ("127.0.0.1", 40000)
    text = "127.0.0.1:5/00000000000000ff/6"
    assert _discovery._contact(text, outside) is None
    assert _discovery._contact(text, local) == Peer("127.0.0.1", 6, session=255)
    assert _discovery._contact("169.254.169.254:80/00000000000000ff/80", outside) is None
    assert _discovery._contact("example.com:80/00000000000000ff/80", outside) is None


def test_expected_peers_have_to_prove_it(key: SigningKey) -> None:
    store = MemoryStore()
    first = Draft.create(store, "Index").publish(key)
    with Server(store, host="127.0.0.1", identity=key) as server:
        with Client(peers=[Peer("127.0.0.1", server.port, id=server.peer_id)]) as client:
            assert isinstance(client.open(first.id), Index)
        with Client(peers=[Peer("127.0.0.1", server.port, id="00" * 32)]) as client, pytest.raises(VerificationError):
            client.open(first.id)


def test_directory_store(tmp_path: Path) -> None:
    store = DirectoryStore(tmp_path)
    key = store.put(b"data")
    assert DirectoryStore(tmp_path).get(key) == b"data"
    assert store.realm(b"\1" * 32).get(key) is None
    assert store.realm(b"\1" * 32).realm(None).get(key) == b"data"
    assert not list((tmp_path / "tmp").iterdir())
    with pytest.raises(ValueError, match="hexadecimal"):
        store.head("../../x")


def test_key_files(tmp_path: Path, key: SigningKey) -> None:
    path = tmp_path / "me.json"
    key.save(path, passphrase="correct horse")
    assert SigningKey.load(path, "correct horse").public_key == key.public_key
    assert key.seed.hex() not in path.read_text() + repr(key)
    with pytest.raises(FileExistsError):
        key.save(path)
