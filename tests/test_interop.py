"""Exchange with the reference implementation, in both directions. Set NOVA_CLI to the path of nova-cli to run these."""

from __future__ import annotations

import contextlib
import json
import os
import random
import socket
import subprocess
import time
from typing import TYPE_CHECKING, Any

import pytest

from tensorworks_nova import (
    Client,
    ConflictError,
    Draft,
    Index,
    IndexKeys,
    Invite,
    MemoryStore,
    NovaError,
    Policy,
    Property,
    Quorum,
    SecretKey,
    Semantics,
    Server,
    SigningKey,
)
from tensorworks_nova import _compression as compression
from tensorworks_nova._channel import BATCH, Channel

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

CLI = os.environ.get("NOVA_CLI")
pytestmark = [pytest.mark.interop, pytest.mark.skipif(not CLI, reason="NOVA_CLI is not set")]
BIG = random.Random(3).randbytes(2_500_000)
LINES = b"".join(b"line %d of %d\n" % (n, n * n % 977) for n in range(150_000))


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class Nova:
    """The reference CLI with its own data folder."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.port = free_port()
        self.env = {**os.environ, "NOVA_KEYSTORE": "0", "HOME": str(folder)}
        folder.mkdir()

    def command(self, *args: str, seed: str | None = None) -> list[str]:
        network = ["--bootstrap", seed] if seed else ["--seed-port", str(self.port)]
        wait = ["--wait", "2" if seed else "0"]
        return [str(CLI), "--data-dir", str(self.folder / "data"), "--no-lan", "--no-internet", *network, *wait, *args]

    def __call__(self, *args: str, seed: str | None = None, stdin: str | None = None) -> Any:
        done = subprocess.run(
            self.command(*args, seed=seed),
            env=self.env,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert done.returncode == 0, f"{args}: {done.stderr}"
        return json.loads(done.stdout)

    def key(self, name: str) -> SigningKey:
        self("keygen", name, "--unprotected")
        return SigningKey.load(self.folder / "data" / "keys" / f"{name}.json")

    @contextlib.contextmanager
    def serving(self) -> Iterator[Client]:
        """Serve in the background, and give a client that knows this seed."""
        with subprocess.Popen(
            self.command("serve"), env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ) as process:
            try:
                with Client(seeds=[f"127.0.0.1:{self.port}"], timeout=4) as client:
                    deadline = time.monotonic() + 20
                    while not client.discover():
                        assert process.poll() is None, "nova-cli stopped"
                        assert time.monotonic() < deadline, "nova-cli does not answer"
                    yield client
            finally:
                process.terminate()


@pytest.fixture
def nova(tmp_path: Path) -> Nova:
    return Nova(tmp_path / "nova")


def seed_of(server: Server) -> str:
    return f"127.0.0.1:{server.udp_port}"


def make_files(folder: Path) -> list[str]:
    tree = folder / "tree"
    (tree / "sub").mkdir(parents=True)
    (tree / "a.txt").write_bytes(b"one\n")
    (tree / "sub" / "b.txt").write_bytes(b"two\n")
    (folder / "big.bin").write_bytes(BIG)
    (folder / "empty").write_bytes(b"")
    return [str(folder / name) for name in ("big.bin", "empty", "tree")]


def check_files(index: Index, target: Path) -> None:
    entries = {e.name: e for e in index}
    assert index.read_bytes(entries["big.bin"]) == BIG
    assert index.read_bytes(entries["empty"]) == b""
    assert (index.download(entries["tree"], target / "saved") / "sub" / "b.txt").read_bytes() == b"two\n"
    with index.open(entries["big.bin"]) as file:
        file.seek(-10, os.SEEK_END)
        assert file.read() == BIG[-10:]


def test_reading_what_nova_publishes(nova: Nova, tmp_path: Path) -> None:
    owner = nova.key("owner")
    local = nova("create", "From Nova")["id"]
    nova("add", local, *make_files(tmp_path), "--fields", '{"year":2026}')
    many = tmp_path / "many"
    many.mkdir()
    for n in range(300):
        (many / f"note {n}.txt").write_text(str(n))
    nova("add", local, *map(str, sorted(many.iterdir())))
    first = nova("publish", local, "owner")
    nova("rename", local, "Renamed")
    second = nova("publish", local, "owner")
    with nova.serving() as client:
        index = client.open(first["index_id"], trusted_signer=owner.public_key, since=first["id"])
        assert (index.name, index.version.id, len(index)) == ("Renamed", second["id"], 303)
        check_files(index, tmp_path)
        (note,) = index.search("note 217")
        assert index.read_bytes(note) == b"217"


def test_nova_reads_what_this_package_publishes(nova: Nova, tmp_path: Path, key: SigningKey) -> None:
    make_files(tmp_path)
    store = MemoryStore()
    other = Draft.create(store, "Other").publish(key)
    draft = Draft.create(
        store,
        "From Python",
        schema={"year": "integer", "creator": "text"},
        semantics=Semantics("schema:Dataset", {"creator": Property("dct:creator", label="Creator")}),
    )
    big = draft.add_file(tmp_path / "big.bin", fields={"year": 2026, "creator": "Ada", "ratio": 2.0, "big": 2**64 - 1})
    tree = draft.add_folder(tmp_path / "tree")
    draft.add_index(other)
    for n in range(300):
        draft.add_bytes(f"note {n}.txt", str(n).encode())
    first = draft.publish(key)
    with Server(store, host="127.0.0.1", udp_port=0) as server:
        seed = seed_of(server)
        followed = nova("follow", first.index_id, "--trust", key.public_key, seed=seed)["index"]
        assert followed["file_count"] == 303
        assert [h["file"]["name"] for h in nova("search", "note 217", seed=seed)["hits"]] == ["note 217.txt"]
        saved = nova("download", first.index_id, str(big.id), "-o", str(tmp_path / "out"), seed=seed)["paths"][0]
        with open(saved, "rb") as file:  # noqa: PTH123 - a path from JSON
            assert file.read() == BIG
        assert [f["path"] for f in nova("files", first.index_id, str(tree.id), seed=seed)["files"]] == [
            "a.txt",
            "sub/b.txt",
        ]
        draft.remove(big.id)
        second = draft.publish(key)
        nova("follow", first.index_id, seed=seed)
        assert {v["id"] for v in nova("versions", first.index_id, seed=seed)} == {first.id, second.id}


def test_shared_publishing_in_both_directions(nova: Nova, tmp_path: Path) -> None:
    owner, writer = nova.key("owner"), nova.key("writer")
    local = nova("create", "Shared")["id"]
    nova("add", local, *make_files(tmp_path))
    role = {"keys": [owner.public_key], "required": 1}
    policy = {"publish": role, "mint": role, "revoke": role, "root": role}
    (tmp_path / "policy.json").write_text(json.dumps(policy))
    first = nova("publish", local, "owner", "--policy", str(tmp_path / "policy.json"))
    policy["publish"] = {"keys": sorted([owner.public_key, writer.public_key]), "required": 1}
    (tmp_path / "policy.json").write_text(json.dumps(policy))
    second = nova("publish", local, "owner", "--policy", str(tmp_path / "policy.json"), "--parent", first["id"])

    # Python continues what Nova started.
    store = MemoryStore()
    with nova.serving() as client:
        index = client.open(first["index_id"], trusted_signer=owner.public_key)
        assert index.version.id == second["id"]
        assert index.policy.publish == Quorum([writer.public_key, owner.public_key])
        check_files(index, tmp_path)
        draft = Draft.checkout(store, index)
    draft.add_bytes("python.txt", b"hi")
    third = draft.publish(writer)
    both = Quorum([owner.public_key, writer.public_key], required=2)
    fourth = draft.change_policy(Policy(both, both), owner, parent=third.id)
    draft.rename_entry(1, "renamed.bin")
    fifth = draft.publish([writer, owner])

    # Another Nova accepts all of it.
    reader = Nova(tmp_path / "reader")
    with Server(store, host="127.0.0.1", udp_port=0) as server:
        followed = reader("follow", first["index_id"], "--trust", owner.public_key, seed=seed_of(server))["index"]
        assert followed["file_count"] == 4
        versions = {v["id"]: v for v in reader("versions", first["index_id"], seed=seed_of(server))}
        assert versions.keys() == {first["id"], second["id"], third.id, fourth.id, fifth.id}
        assert versions[fifth.id]["approvers"] == sorted([owner.public_key, writer.public_key])
        assert versions[third.id]["approvers"] == [writer.public_key]


def test_histories_that_split_between_nova_and_python(nova: Nova, tmp_path: Path) -> None:
    nova.key("owner")
    local = nova("create", "Split")["id"]
    nova("add", local, *make_files(tmp_path))
    first = nova("publish", local, "owner")
    owner = SigningKey.load(nova.folder / "data" / "keys" / "owner.json")
    store = MemoryStore()
    with nova.serving() as client:
        draft = Draft.checkout(store, client.open(first["id"]))
    draft.name = "Ours"
    draft.publish(owner)
    nova("rename", local, "Theirs")
    nova("publish", local, "owner")
    with nova.serving() as client, Server(store, host="127.0.0.1") as server:
        client.add_peer(f"127.0.0.1:{server.port}")
        with pytest.raises(ConflictError):
            client.open(first["id"])


def test_reading_a_private_index_of_nova(nova: Nova, tmp_path: Path) -> None:
    nova.key("owner")
    local = nova("create", "Secret", "--private", "--encrypted")["id"]
    nova("add", local, *make_files(tmp_path), "--fields", '{"topic":"hidden"}')
    first = nova("publish", local, "owner")
    invite = nova("invite", local)["invite"]
    with nova.serving() as client:
        index = client.open(invite)
        assert index.version.id == first["id"]
        check_files(index, tmp_path)
        assert {e.fields["topic"] for e in index} == {"hidden"}
        with pytest.raises(NovaError):
            client.open(first["id"])
        nova_copy = client.open(Invite.parse(invite))
        assert nova_copy.name == "Secret"


def test_nova_reads_a_private_index_of_this_package(nova: Nova, tmp_path: Path, key: SigningKey) -> None:
    make_files(tmp_path)
    keys = IndexKeys(SecretKey.generate(), SecretKey.generate())
    assert keys.peering
    store = MemoryStore()
    draft = Draft.create(store, "Secret", keys=keys)
    big = draft.add_file(tmp_path / "big.bin")
    tree = draft.add_folder(tmp_path / "tree")
    first = draft.publish(key)
    invite = Invite(first.id, keys).to_text()
    with Server(store, host="127.0.0.1", udp_port=0, keys=[keys.peering]) as server:
        seed = seed_of(server)
        followed = nova("follow", "-", "--trust", key.public_key, seed=seed, stdin=invite)["index"]
        assert followed["file_count"] == 2
        saved = nova("download", first.index_id, str(big.id), "-o", str(tmp_path / "out"), seed=seed)["paths"][0]
        with open(saved, "rb") as file:  # noqa: PTH123 - a path from JSON
            assert file.read() == BIG
        nova("download", first.index_id, str(tree.id), "-o", str(tmp_path / "out"), seed=seed)
        assert (tmp_path / "out" / "tree" / "sub" / "b.txt").read_bytes() == b"two\n"


def make_text(folder: Path) -> dict[str, bytes]:
    """A large file, a folder and many entries that all compress well."""
    contents = {f"part {n % 3}/{n}.txt": f"some words {n} ".encode() * 40 for n in range(100)}
    for name, data in contents.items():
        (folder / "words" / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / "words" / name).write_bytes(data)
    (folder / "many").mkdir()
    for n in range(700):
        (folder / "many" / f"note {n}.txt").write_bytes(b"")
    (folder / "lines.txt").write_bytes(LINES)
    return contents


def saved_files(folder: Path) -> dict[str, bytes]:
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


@pytest.mark.parametrize("sends", [True, False])
@pytest.mark.parametrize("takes", [True, False])
def test_reading_compressed_replies_of_nova(
    nova: Nova, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, sends: bool, takes: bool
) -> None:
    seen: list[tuple[int, int]] = []  # what was asked for, and how much smaller the reply was
    saved = 0
    request, unpack = Channel.request, compression.unpack

    def counted(frame: bytes, most: int) -> bytes:
        nonlocal saved
        data = unpack(frame, most)
        saved = len(data) - len(frame)
        return data

    def recorded(self: Channel, key: bytes, start: int, *rest: Any) -> bytes:
        nonlocal saved
        saved = 0
        reply = request(self, key, start, *rest)
        seen.append((start, saved))
        return reply

    nova.key("owner")
    contents = make_text(tmp_path)
    local = nova("create", "Text")["id"]
    nova("add", local, str(tmp_path / "lines.txt"), str(tmp_path / "words"))
    nova("add", local, *map(str, sorted((tmp_path / "many").iterdir())))
    first = nova("publish", local, "owner")
    nova("compression", "on" if sends else "off")
    with nova.serving() as known:
        peers = known.discover()
        monkeypatch.setattr(Channel, "request", recorded)
        monkeypatch.setattr(compression, "unpack", counted)
        with Client(peers=peers, timeout=4, compression=takes) as client:
            index = client.open(first["index_id"])
            entries = {e.name: e for e in index}
            assert len(entries) == 702
            assert index.read_bytes(entries["lines.txt"]) == LINES
            assert saved_files(index.download(entries["words"], tmp_path / "out")) == contents
    batches = [smaller for start, smaller in seen if start == BATCH]
    ranges = [smaller for start, smaller in seen if start < BATCH]
    assert batches
    assert len(seen) < 40
    assert any(n > 10_000 for n in batches) == any(n > 100_000 for n in ranges) == (sends and takes)
    assert (sends and takes) or not any(batches + ranges)


@pytest.mark.parametrize("sends", [True, False])
@pytest.mark.parametrize("takes", [True, False])
def test_nova_reads_compressed_replies_of_this_package(
    nova: Nova, tmp_path: Path, key: SigningKey, monkeypatch: pytest.MonkeyPatch, *, sends: bool, takes: bool
) -> None:
    seen: list[tuple[bytes, int]] = []
    replies: list[int] = []
    pack, reply = compression.Chooser.pack, Channel.reply

    def recorded(self: compression.Chooser, of: bytes, data: bytes, pace: int) -> tuple[int, bytes]:
        codec, payload = pack(self, of, data, pace)
        seen.append((of, len(data) - len(payload)))
        return codec, payload

    def replied(self: Channel, codec: int, payload: bytes) -> None:
        replies.append(codec)
        reply(self, codec, payload)

    monkeypatch.setattr(compression.Chooser, "pack", recorded)
    monkeypatch.setattr(Channel, "reply", replied)
    contents = make_text(tmp_path)
    store = MemoryStore()
    draft = Draft.create(store, "Text")
    lines = draft.add_file(tmp_path / "lines.txt")
    words = draft.add_folder(tmp_path / "words")
    for n in range(700):
        draft.add_bytes(f"note {n}.txt", b"", fields={"creator": "Ada"})
    first = draft.publish(key)
    nova("compression", "on" if takes else "off")
    with Server(store, host="127.0.0.1", udp_port=0, compression=sends) as server:
        seed = seed_of(server)
        assert nova("follow", first.index_id, "--trust", key.public_key, seed=seed)["index"]["file_count"] == 702
        for entry in (lines, words):
            nova("download", first.index_id, str(entry.id), "-o", str(tmp_path / "out"), seed=seed)
    assert (tmp_path / "out" / "lines.txt").read_bytes() == LINES
    assert saved_files(tmp_path / "out" / "words") == contents
    if sends and takes:
        assert any(of == bytes(32) and smaller > 10_000 for of, smaller in seen)
        assert any(of == lines.root and smaller > 100_000 for of, smaller in seen)
    else:
        assert set(replies) == {0}
