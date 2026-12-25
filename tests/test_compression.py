"""Compressed replies and batches, between this package's own peers and with peers that lie."""

from __future__ import annotations

import random
import socket
import threading
from contextlib import contextmanager
from itertools import cycle, islice
from typing import TYPE_CHECKING, Any

import pytest

from conftest import following
from tensorworks_nova import (
    Client,
    DirectoryStore,
    Draft,
    IndexKeys,
    Invite,
    MemoryStore,
    NetworkError,
    NotFoundError,
    SecretKey,
    Server,
    SigningKey,
    Store,
    VerificationError,
    _library,
)
from tensorworks_nova._channel import BATCH, BLOCK_FRAGMENT, HEADER, MAX_FRAME, RPC, TICKET, Channel, Identity
from tensorworks_nova._compression import ZSTD, Chooser, Taker, _compress, unpack
from tensorworks_nova._fetch import Fetcher, Peer, Pool
from tensorworks_nova._noise import TAG
from tensorworks_nova._tree import MAX_ENCODED, RANGE, Outline

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

ABSENT = b"\xff" * 4


def text(length: int) -> bytes:
    return b"".join(b"line %d of %d\n" % (i, i * i % 977) for i in range(length // 12))[:length]


def noise(length: int) -> bytes:
    return random.Random(length).randbytes(length)


def record(i: int) -> bytes:
    return b'{"name":"record %d","kind":"example","text":"%s"}' % (i, b"some words " * (i % 40))


def frame(content: int | None, *blocks: tuple[int, int, bytes]) -> bytes:
    """A zstd frame by hand, from (type, size, data). Type 0 is raw, and type 1 repeats one byte `size` times."""
    header = b"\x00\x58" if content is None else b"\xa0" + content.to_bytes(4, "little")
    parts = [
        (size << 3 | kind << 1 | (i == len(blocks) - 1)).to_bytes(3, "little") + data
        for i, (kind, size, data) in enumerate(blocks)
    ]
    return b"\x28\xb5\x2f\xfd" + header + b"".join(parts)


def reply(codec: int, payload: bytes) -> bytes:
    return bytes((codec,)) + len(payload).to_bytes(3, "big") + payload


def item(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


@contextmanager
def line(server: Server) -> Iterator[Channel]:
    with socket.create_connection(("127.0.0.1", server.port), 5) as sock:
        yield Channel.connect(sock, 5, Identity.temporary())


def ask(
    channel: Channel, key: bytes, start: int, length: int, body: bytes = b"", *, takes: int = 0
) -> tuple[int, bytes]:
    """One request as a peer sends it. `takes` is codecs and pace. Gives the codec and payload of the reply."""
    channel.send(key + start.to_bytes(8, "big") + takes.to_bytes(2, "big") + length.to_bytes(6, "big") + body)
    prefix = channel.receive(4)
    return prefix[0], channel.receive(int.from_bytes(prefix[1:], "big"))


@contextmanager
def liar(answer: bytes) -> Iterator[Peer]:
    """A peer that sends the same bytes for every request."""
    listener = socket.create_server(("127.0.0.1", 0))
    stopped = threading.Event()

    def work() -> None:
        while not stopped.is_set():
            sock, _ = listener.accept()
            with sock:
                try:
                    channel = Channel.accept(sock, 5, Identity.temporary())
                    while header := channel.receive(HEADER):
                        if int.from_bytes(header[32:40], "big") in {RPC, BATCH}:
                            channel.receive(int.from_bytes(header[42:], "big"))
                        channel.send(answer)
                except NetworkError:
                    pass

    thread = threading.Thread(target=work)
    thread.start()
    peer = Peer("127.0.0.1", listener.getsockname()[1])
    try:
        yield peer
    finally:
        stopped.set()
        with socket.create_connection((peer.host, peer.port), 5):
            pass
        thread.join(10)
        listener.close()


@contextmanager
def fetching(*peers: Peer | Server, store: Store | None = None, compression: bool = True) -> Iterator[Fetcher]:
    pool = Pool(None, 5, compression=compression)
    known = [p if isinstance(p, Peer) else Peer("127.0.0.1", p.port) for p in peers]
    try:
        yield Fetcher(pool, known, None, store)
    finally:
        pool.close()


@pytest.fixture
def requests(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """The start field of every request that a client sends."""
    seen: list[int] = []
    real = Channel.request

    def request(self: Channel, key: bytes, start: int, *rest: Any) -> bytes:
        seen.append(start)
        return real(self, key, start, *rest)

    monkeypatch.setattr(Channel, "request", request)
    return seen


# Negotiation


def test_the_reader_chooses_whether_and_the_sender_when() -> None:
    store = MemoryStore()
    data, hard = text(RANGE), noise(RANGE)
    soft = store.put(data)
    random_key = store.put(hard)
    proof = Outline(RANGE, lambda at, n: data[at : at + n]).encode_range(0, RANGE)
    zstd = 1 << 8
    with Server(store, host="127.0.0.1") as server, line(server) as channel:
        assert ask(channel, soft, 0, RANGE) == (0, proof)
        assert ask(channel, soft, 0, RANGE, takes=0xFE00) == (0, proof)  # codecs that do not exist yet
        codec, packed = ask(channel, soft, 0, RANGE, takes=zstd)
        assert codec == ZSTD
        assert len(packed) < len(proof) // 4
        assert unpack(packed, len(proof)) == proof
        with pytest.raises(VerificationError):
            unpack(packed, len(proof) - 1)
        codec, sent = ask(channel, random_key, 0, RANGE, takes=zstd)
        assert codec == 0
        assert hard[-1000:] in sent
        codec, packed = ask(channel, soft, 0, 0, takes=zstd)  # a whole object
        assert codec == ZSTD
        assert unpack(packed, 8 + MAX_ENCODED) == RANGE.to_bytes(8, "big") + proof
        assert ask(channel, soft, 0, RANGE, takes=zstd | 255)[0] == 0  # terabytes per second
        assert ask(channel, soft, 0, RANGE, takes=zstd | 80)[0] == ZSTD  # 1 MB/s
        assert ask(channel, store.put(bytes(900)), 0, 0, takes=zstd)[0] == 0  # one packet either way
    with Server(store, host="127.0.0.1", compression=False) as server, line(server) as channel:
        assert ask(channel, soft, 0, RANGE, takes=zstd) == (0, proof)


@pytest.mark.parametrize("sends", [True, False])
@pytest.mark.parametrize("takes", [True, False])
def test_any_mix_of_settings_delivers_the_same_bytes(
    key: SigningKey, monkeypatch: pytest.MonkeyPatch, *, sends: bool, takes: bool
) -> None:
    codecs = []
    real = Channel.reply

    def reply(self: Channel, codec: int, payload: bytes) -> None:
        codecs.append(codec)
        real(self, codec, payload)

    monkeypatch.setattr(Channel, "reply", reply)
    store = MemoryStore()
    draft = Draft.create(store, "Index")
    data = text(3 * RANGE + 4321)
    file = draft.add_bytes("lines", data)
    first = draft.publish(key)
    with (
        Server(store, host="127.0.0.1", compression=sends) as server,
        Client(peers=[f"127.0.0.1:{server.port}"], compression=takes) as client,
    ):
        assert client.open(first.id).read_bytes(file) == data
    assert (ZSTD in codecs) == (sends and takes)


def test_a_header_names_codecs_and_pace() -> None:
    sent: list[bytes] = []

    class Recorder(Channel):
        def __init__(self) -> None:
            self._inbox = bytearray()
            self.taker = None

        def send(self, *parts: bytes) -> None:
            sent.extend(parts)

        def receive(self, length: int, *, idle: float | None = None) -> bytes:
            return bytes(length)

    channel = Recorder()
    channel.request(bytes(32), 0, RANGE, MAX_ENCODED)
    channel.taker = Taker()
    channel.request(bytes(32), 0, RANGE, MAX_ENCODED)
    channel.taker.received(RANGE, RANGE / 6.3e6 + RANGE * 2 / 500e6)
    channel.request(bytes(32), 0, RANGE, MAX_ENCODED)
    assert [header[40:].hex() for header in sent] == ["0000000000100000", "0100000000100000", "0165000000100000"]


def test_pace_counts_only_what_arrives_after_the_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    learned: list[int] = []
    monkeypatch.setattr(Taker, "received", lambda _, size, took: learned.append(size))
    data = noise(RANGE)
    with liar(reply(0, data)) as peer, socket.create_connection((peer.host, peer.port), 5) as sock:
        channel = Channel.connect(sock, 5, Identity.temporary())
        channel.taker = Taker()
        assert channel.request(bytes(32), 0, RANGE, MAX_ENCODED) == data
    store = MemoryStore()
    key = store.put(data)
    with Server(store, host="127.0.0.1") as server, line(server) as channel:
        channel.taker = Taker()
        size = len(channel.request(key, 0, RANGE, MAX_ENCODED))
        channel.send(key + bytes(8) + bytes(2) + RANGE.to_bytes(6, "big"))
        channel.receive(4)
        assert not channel._inbox  # this server sends the prefix in its own frame
    assert learned == [RANGE + 4 - (MAX_FRAME - TAG), size]


def test_a_ticket_after_refused_requests() -> None:
    with Server(MemoryStore(), host="127.0.0.1") as server, line(server) as channel:
        for takes in (0, 0x100):
            for start, length, body in (
                (0, 0, b""),
                (0, 5, b""),
                (3, 5, b""),
                (RPC, 4, b"nope"),
                (BLOCK_FRAGMENT, 0, b""),
            ):
                assert ask(channel, bytes(32), start, length, body, takes=takes) == (0, b"")
                codec, ticket = ask(channel, bytes(32), TICKET, 0, takes=takes)
                assert (codec, len(ticket)) == (0, 48)


def test_pace() -> None:
    for wire in (1e-4, 1e-6, 2e-8):
        taker = Taker()
        taker._unpack = 0
        assert taker.pace == 0
        taker.received(1000, 9)
        assert taker.pace == 0  # too small to tell
        taker.received(RANGE, wire * RANGE)
        assert 1e-3 / 2 ** (taker.pace / 8) == pytest.approx(wire, rel=0.05)
    taker.received(RANGE, 0)
    assert 0 < taker.pace <= 255


def test_the_sender_leaves_files_alone_that_do_not_shrink() -> None:
    chooser = Chooser()
    data = noise(100_000)
    tried = 0
    for _ in range(170):
        chosen = chooser._choose(80) is not None
        tried += chosen
        assert chooser.pack(b"a", data, 80) == (0, data)
    assert 10 < tried < 25
    assert chooser.pack(b"b", text(100_000), 80)[0] == ZSTD  # another file may be different


# Bad payloads


def test_bad_payloads_are_refused_and_other_peers_asked() -> None:
    data = text(RANGE)
    store = MemoryStore()
    root = store.put(data)
    proof = _library.Library(store, None).range(root, 0, RANGE)
    whole = _compress(proof, 3)
    zeros = [(1, 1 << 17, b"\0")] * 2048
    bad = {
        "a bomb": reply(ZSTD, frame(1 << 28, *zeros)),
        "a bomb that states a small size": reply(ZSTD, frame(RANGE, *zeros)),
        "a frame that is smaller than it states": reply(ZSTD, frame(len(proof), (0, 5, b"hello"))),
        "a frame that states no size": reply(ZSTD, frame(None, (0, 5, b"hello"))),
        "other contents": reply(ZSTD, _compress(proof[:-1] + b"\0", 3)),
        "a cut frame": reply(ZSTD, whole[: len(whole) // 2]),
        "a damaged frame": reply(ZSTD, whole[:1000] + noise(1000) + whole[2000:]),
        "two frames": reply(ZSTD, whole + whole),
        "a byte after the frame": reply(ZSTD, whole + b"\0"),
        "a frame without contents": reply(ZSTD, frame(0, (0, 0, b"")) + whole),
        "no frame": reply(ZSTD, b"plain"),
        "an empty frame": reply(ZSTD, b""),
        "an unknown codec": reply(2, whole),
        "a payload that is too long": b"\0\xff\xff\xff",
    }
    with Server(store, host="127.0.0.1") as server:
        for name, answer in bad.items():
            with liar(answer) as peer:
                with fetching(peer) as fetcher:
                    with pytest.raises((VerificationError, NetworkError)):
                        fetcher.range(root, RANGE, 0)
                    assert not any(fetcher._pool._idle.values()), name
                with fetching(peer, server) as fetcher:
                    assert fetcher.range(root, RANGE, 0) == data, name
                    assert fetcher.peers[0].port == server.port, name
    with liar(reply(ZSTD, whole)) as peer:
        with fetching(peer) as fetcher:
            assert fetcher.range(root, RANGE, 0) == data
        with fetching(peer, compression=False) as fetcher, pytest.raises(VerificationError, match="not accepted"):
            fetcher.range(root, RANGE, 0)


def test_the_stated_size_is_checked_before_unpacking(monkeypatch: pytest.MonkeyPatch) -> None:
    unpacked = []
    monkeypatch.setattr("tensorworks_nova._compression._decompress", lambda *args: unpacked.append(args))
    for size in (1001, (1 << 32) - 1, None):
        with pytest.raises(VerificationError):
            unpack(frame(size, (0, 5, b"hello")), 1000)
    assert not unpacked


def test_frames_state_their_size() -> None:
    assert unpack(frame(5, (0, 5, b"hello")), 5) == b"hello"
    for level in (1, 3):
        assert unpack(_compress(text(RANGE), level), RANGE) == text(RANGE)  # refused without a size


# Batches


def batch(channel: Channel, *keys: bytes, takes: int = 0) -> tuple[int, bytes]:
    body = b"".join(keys)
    return ask(channel, bytes(32), BATCH, len(body), body, takes=takes)


def test_a_server_answers_batches_within_their_bounds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for store in (MemoryStore(), DirectoryStore(tmp_path)):
        big = [noise(400_000 + i) for i in range(4)]
        keys = [store.put(data) for data in big]
        empty = store.put(b"")
        largest, too_large = store.put(noise(RANGE)), store.put(noise(RANGE + 1))
        small = [store.put(record(i)) for i in range(512)]
        with Server(store, host="127.0.0.1") as server, line(server) as channel:
            assert batch(channel, *keys, empty) == (0, item(big[0]) + item(big[1]))  # as many as fit
            assert batch(channel, b"\7" * 32, empty, keys[2]) == (0, ABSENT + item(b"") + item(big[2]))
            assert batch(channel, too_large, largest, keys[0]) == (0, ABSENT + item(noise(RANGE)))
            assert batch(channel, keys[1], keys[1]) == (0, item(big[1]) * 2)
            plain = b"".join(item(record(i)) for i in range(512))
            assert batch(channel, *small) == (0, plain)
            codec, packed = batch(channel, *small, takes=0x100)
            assert codec == ZSTD
            assert len(packed) < len(plain) // 4
            assert unpack(packed, MAX_ENCODED) == plain
            monkeypatch.setattr(_library, "_GATHERING", -1)  # a slow disk
            assert batch(channel, *small) == (0, item(record(0)))
            monkeypatch.undo()


@pytest.mark.parametrize("length", [0, 31, 33, 513 * 32, 1 << 40])
def test_batches_of_an_invalid_length_end_the_connection(length: int) -> None:
    with Server(MemoryStore(), host="127.0.0.1") as server, line(server) as channel:
        assert batch(channel, bytes(32)) == (0, ABSENT)
        with pytest.raises(NetworkError):
            ask(channel, bytes(32), BATCH, length, bytes(min(length, 100)))


def test_small_objects_travel_together(requests: list[int]) -> None:
    full, partial = MemoryStore(), MemoryStore()
    data = [record(i) for i in range(1500)]
    keys = [full.put(d) for d in data]
    for d in data[::3]:
        partial.put(d)
    with Server(partial, host="127.0.0.1") as first, Server(full, host="127.0.0.1") as second:
        with fetching(first, second) as fetcher:
            assert list(fetcher.objects(keys)) == data
            assert fetcher.peers[0].port == second.port  # it had most of them
        assert set(requests) == {BATCH}
        assert len(requests) < 10
        requests.clear()
        kept = MemoryStore()
        with fetching(second, store=kept) as fetcher:
            assert list(fetcher.objects(keys[:10] * 2)) == data[:10] * 2
            assert list(fetcher.objects(keys[:10])) == data[:10]
            assert len(requests) == 1
            found = fetcher.objects([keys[0], b"\1" * 32, keys[11]])
            assert next(found) == data[0]
            with pytest.raises(NotFoundError):
                next(found)
        assert len(kept._objects) == 11


def test_a_reader_asks_again_for_what_did_not_fit(requests: list[int]) -> None:
    store = MemoryStore()
    data = [noise(400_000 + i) for i in range(5)] + [b""]
    keys = [store.put(d) for d in data]
    with Server(store, host="127.0.0.1") as server, fetching(server) as fetcher:
        assert list(fetcher.objects(keys)) == data
    assert requests == [BATCH] * 3


def test_a_false_batch_is_not_taken() -> None:
    store = MemoryStore()
    data = [record(i) for i in range(5)]
    keys = [store.put(d) for d in data]
    good = b"".join(map(item, data))
    false = {
        "a wrong object": good[:-1] + b"!",
        "a cut object": good[:-1],
        "a cut size": item(data[0]) + b"\0\0",
        "a size beyond the end": item(data[0]) + b"\xff\xff\xff\xfe",
        "another order": b"".join(map(item, reversed(data))),
        "more than was asked for": good + ABSENT,
    }
    with Server(store, host="127.0.0.1") as server:
        for name, payload in false.items():
            with liar(reply(0, payload)) as peer:
                with fetching(peer) as fetcher, pytest.raises(VerificationError):
                    list(fetcher.objects(keys))
                kept = MemoryStore()
                with fetching(peer, server, store=kept) as fetcher:
                    assert list(fetcher.objects(keys)) == data, name
                    assert fetcher.peers[0].port == server.port, name
                assert kept._objects.keys() == set(keys), name
        with liar(reply(0, b"")) as peer, fetching(peer, server) as fetcher:  # a peer that knows no batches
            assert list(fetcher.objects(keys)) == data


@pytest.mark.parametrize("private", [False, True])
def test_a_walk_and_a_folder_take_few_requests(
    tmp_path: Path, key: SigningKey, requests: list[int], *, private: bool
) -> None:
    keys = IndexKeys(SecretKey.generate(), SecretKey.generate()) if private else IndexKeys()
    store = MemoryStore()
    draft = Draft.create(store, "Index", keys=keys)
    for i in range(1000):
        draft.add_bytes(f"file {i}", b"", fields={"n": i})
    sizes = islice(cycle([0, 1, 300, 70_000, 300_000]), 100)
    contents = {f"part {i % 7}/{i}.txt": text(size)[: size - 1] + b"!" * (size > 0) for i, size in enumerate(sizes)}
    contents["big"] = noise(2 * RANGE + 5)
    folder = draft.add_folder(contents, name="folder")
    first = draft.publish(key)
    with following(store, keys=keys) as client:
        index = client.open(Invite(first.id, keys))
        requests.clear()
        assert sorted(e.id for e in index) == list(range(1, 1002))
        assert len(requests) < 8
        requests.clear()
        counts: list[int] = []
        saved = index.download(folder, tmp_path, progress=counts.append)
        assert {p.relative_to(saved).as_posix(): p.read_bytes() for p in saved.rglob("*") if p.is_file()} == contents
        assert sum(counts) == folder.size
        assert len(requests) < 40  # 20 files of 300 kB and one of 2 MB by themselves


def test_a_small_file_of_another_size_is_refused(
    tmp_path: Path, key: SigningKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = MemoryStore()
    draft = Draft.create(store, "Index")
    folder = draft.add_folder({"a": b"abc", "b": b"defg"}, name="folder")
    first = draft.publish(key)
    with following(store) as client:
        index = client.open(first.id)
        a, b = index.files(folder)
        lying = type(a)(a.path, 2, a.root)
        with pytest.raises(VerificationError):
            index.download(folder, tmp_path, only=[lying, b])
    assert not list(tmp_path.iterdir())


def test_sealed_indexes_are_walked_without_their_key(key: SigningKey) -> None:
    keys = IndexKeys(encryption=SecretKey.generate())
    store = MemoryStore()
    draft = Draft.create(store, "Sealed", keys=keys)
    for i in range(300):
        draft.add_bytes(f"file {i}", b"")
    first = draft.publish(key)
    with following(store) as client:
        index = client.open(first.id)
        assert sorted(index.entry_ids()) == list(range(1, 301))
        assert index.entry(999) is None
        assert len(client.open(first.id, keys=keys)) == len(list(client.open(first.id, keys=keys)))
