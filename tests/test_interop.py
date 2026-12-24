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

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

CLI = os.environ.get("NOVA_CLI")
pytestmark = [pytest.mark.interop, pytest.mark.skipif(not CLI, reason="NOVA_CLI is not set")]
BIG = random.Random(3).randbytes(2_500_000)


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
