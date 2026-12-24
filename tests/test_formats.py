"""Encodings: the vectors of PROTOCOL.md, strictness, and hostile input."""

from __future__ import annotations

import random
from typing import TYPE_CHECKING

import pytest

from tensorworks_nova import (
    Entry,
    IndexKeys,
    IndexUrl,
    Invite,
    ProtocolError,
    SecretKey,
    VerificationError,
    VersionUrl,
    _catalog,
    _cbor,
    _chacha,
    _hash,
    _rpc,
    _tree,
    parse_url,
)
from tensorworks_nova.schema import Config

if TYPE_CHECKING:
    from conftest import Golden

LEAF = bytes.fromhex("a1646c65616680")


def test_protocol_vectors() -> None:
    assert _cbor.encode({"leaf": []}) == LEAF
    assert _hash.digest(LEAF).hex() == "7dd67c45f48f02ea6204f106047984f4b686f1a808e4b4e5d845150719d71237"
    assert _hash.digest(Config().encode()).hex() == "fce34bde629a92b8ec6c8625871dacfc62ecbe8ff4624fe407356257a761f3ac"
    # PROTOCOL.md prints the value for the older context "nova metadata v2" here.
    assert _hash.derive("nova metadata v2", bytes(7) + b"\1").hex().startswith("44f868fd5ecf21b73a48b4a6019f81f2")
    assert _catalog.file_key(1) == _hash.derive("nova metadata v3", bytes(7) + b"\1").hex()
    assert _rpc.HEAD.hex() == "6448656164"
    have = bytes.fromhex(
        "a16448617665a3656e6f6e636550000102030405060708090a0b0c0d0e0f667072656669786067636f6e74656e74f4"
    )
    assert _rpc.Have.decode(have) == _rpc.Have("", content=False)
    invite = Invite("00" * 32, IndexKeys(peering=SecretKey(b"\x11" * 32)))
    assert invite.to_text().endswith("-e09d472a")
    assert Invite.parse(invite.to_text()) == invite


def test_chacha_follows_the_published_vector() -> None:
    # draft-irtf-cfrg-xchacha, section 2.2.1
    key = bytes(range(32))
    nonce = bytes.fromhex("000000090000004a0000000031415927")
    assert _chacha.hchacha20(key, nonce).hex() == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
    data = random.Random(1).randbytes(1000)
    whole = _chacha.xchacha20(key, bytes(24), data)
    assert _chacha.xchacha20(key, bytes(24), data[128:], skip=128) == whole[128:]


@pytest.mark.parametrize(
    "value",
    [0, 23, 24, 255, 256, 65536, 2**64 - 1, -1, -(2**63), 1.0, 1.5, "", "é", b"\0", [], {"b": 1, "aa": None}, True],
)
def test_cbor_round_trip(value: object) -> None:
    again = _cbor.decode(_cbor.encode(value))
    assert again == value
    assert type(again) is type(value)


@pytest.mark.parametrize(
    "raw",
    [
        "",  # nothing
        "1800",  # not the shortest integer
        "f93c00",  # half precision
        "fb7ff8000000000000",  # not a number
        "9fff",  # indefinite length
        "a2616200616100",  # keys out of order
        "a2616100616100",  # a key twice
        "a10000",  # a key that is not text
        "61ff",  # invalid UTF-8
        "0000",  # trailing bytes
        "5b7fffffffffffffff",  # longer than the input
        "9b7fffffffffffffff",
        "c000",  # a tag
        "f7",  # undefined
        "81" * 40 + "80",  # too deep
    ],
)
def test_cbor_is_strict(raw: str) -> None:
    with pytest.raises(ProtocolError):
        _cbor.decode(bytes.fromhex(raw))


def test_random_input_only_raises_protocol_errors(golden: Golden) -> None:
    rng = random.Random(7)
    samples = [data for data in golden.objects().values() if len(data) > 60]
    for _ in range(4000):
        data = bytearray(rng.choice(samples))
        for _ in range(rng.randint(1, 3)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        raw = bytes(data)
        link = _catalog.Link(_hash.digest(raw), 3)
        for read in (
            lambda raw=raw: Entry.from_record(1, 0, raw),
            lambda raw=raw: _catalog.Directory.decode(raw, count=3, private=False),
            lambda raw=raw: Config.decode(raw),
            lambda raw=raw, link=link: _catalog.read_node(raw, link, "", content=True),
        ):
            try:
                read()
            except (ProtocolError, VerificationError):
                continue


@pytest.mark.parametrize("size", [1, 1024, 1025, 16384, 16385, 40_000, 1 << 20, (1 << 20) + 1, 2_200_000])
def test_ranges(size: int) -> None:
    rng = random.Random(size)
    data = rng.randbytes(size)
    root = _hash.digest(data)
    outline = _tree.Outline(size, lambda at, n: data[at : at + n])
    if size > _tree.GROUP:
        saved = _tree.Outline(size, lambda at, n: data[at : at + n], outline.save())
        assert saved.belongs_to(root)
        assert not saved.belongs_to(bytes(32))
        outline = saved
    ranges = [(start, min(_tree.RANGE, size - start)) for start in range(0, size, _tree.RANGE)]
    for _ in range(8):
        start = rng.randrange((size - 1) // 1024 + 1) * 1024
        ranges.append((start, rng.randint(1, min(_tree.RANGE, size - start))))
    for start, length in ranges:
        encoded = outline.encode_range(start, length)
        assert len(encoded) == _tree.encoded_len(size, start, length)
        assert _tree.decode_range(root, size, start, length, encoded) == data[start : start + length]
        broken = bytearray(encoded)
        broken[rng.randrange(len(broken))] ^= 1 << rng.randrange(8)
        for bad in (bytes(broken), encoded[:-1], encoded + b"\0", b""):
            with pytest.raises(VerificationError):
                _tree.decode_range(root, size, start, length, bad)


def test_large_trees_are_split_and_checked() -> None:
    objects: dict[bytes, bytes] = {}

    def put(data: bytes) -> bytes:
        objects[_hash.digest(data)] = data
        return _hash.digest(data)

    link = _catalog.build((_catalog.file_row(i, 5, bytes(32)) for i in range(1, 3001)), 1, put)
    found: list[int] = []

    def walk(here: _catalog.Link, prefix: str) -> None:
        node = _catalog.read_node(objects[here.root], here, prefix, content=False)
        if isinstance(node, dict):
            for digit, child in node.items():
                walk(child, prefix + digit)
        else:
            assert len(node) <= _catalog.LEAF
            found.extend(item.id for item in node if isinstance(item, _catalog.FileItem))

    walk(link, "")
    assert sorted(found) == list(range(1, 3001))
    with pytest.raises(VerificationError, match="add up"):
        _catalog.read_node(objects[link.root], _catalog.Link(link.root, 2999), "", content=False)
    child = _catalog.read_node(objects[link.root], link, "", content=False)
    assert isinstance(child, dict)
    leaf = next(data for data in objects.values() if data.startswith(b"\xa1dleaf"))
    claimed = _catalog.Link(_hash.digest(leaf), len(_cbor.decode(leaf)["leaf"]))
    with pytest.raises(VerificationError, match="wrong place"):
        _catalog.read_node(leaf, claimed, "0123456789", content=False)


def test_urls() -> None:
    index = "ab" * 32
    assert parse_url(f"nova:index:{index}") == IndexUrl(index)
    assert parse_url(f"nova:index:{index}/entry/12") == IndexUrl(index, 12)
    assert str(parse_url(f"nova:version:{index}/entry/12")) == str(VersionUrl(index, 12))
    for bad in ("", "nova:index:12", f"nova:index:{index}/entry/0", f"nova:index:{index}/entry/x", f"http:{index}"):
        with pytest.raises(ValueError, match=r".+"):
            parse_url(bad)


def test_secrets_stay_out_of_repr() -> None:
    secret = SecretKey.generate()
    text = secret.raw.hex()
    keys = IndexKeys(secret, secret)
    assert text not in repr(secret) + repr(keys) + repr(Invite("00" * 32, keys)) + str(secret)


def test_schema() -> None:
    config = Config({"year": "integer", "day": "date", "at": "timestamp", "a.b": "keyword", "link": "reference"})
    config.validate()
    config.check_fields({"year": [2026, None], "day": "2026-02-28", "at": "2026-01-02T03:04:05+01:00", "a": {"b": "x"}})
    for bad in (
        {"year": 1.0},
        {"year": True},
        {"day": "2026-02-30"},
        {"at": "yesterday"},
        {"a": [{"b": 1}]},
        {"link": "x"},
    ):
        with pytest.raises(ProtocolError, match="must have the type"):
            config.check_fields(bad)
    with pytest.raises(ProtocolError):
        Config({"size": "integer"}).validate()
