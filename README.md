# Nova for Python

[![PyPI](https://img.shields.io/pypi/v/tensorworks-nova)](https://pypi.org/project/tensorworks-nova/)

Read, publish and serve [Nova](https://github.com/tensorworks-net/nova) indexes from your own program. An index is a
signed catalog of files that peers share with each other. This is a typed library without a command line. It needs no
installed Nova.

```sh
pip install tensorworks-nova
```

It needs Python 3.10 or later. The API can still change before 1.0.

## Read an index

```python
from tensorworks_nova import Client

with Client(seeds=["192.0.2.1:47480"]) as client:
    index = client.open("INDEX_ID")
    for entry in index.search("rain oslo"):
        index.download(entry, "downloads/")  # an existing folder
```

Signatures, history and every byte of the files are checked before you get them, so you don't have to trust the peers.

## Publish an index

```python
from tensorworks_nova import DirectoryStore, Draft, Server, SigningKey

store = DirectoryStore("nova-data")
key = SigningKey.generate()
key.save("key.json", passphrase="a passphrase")

draft = Draft.create(store, "Field recordings")
draft.add_file("rain.flac", fields={"place": "Oslo"})
version = draft.publish(key)

with Server(store, udp_port=47480) as server:
    print(version.index_id)
    server.wait()
```

The [examples](https://github.com/tensorworks-net/nova-python/tree/main/examples) are complete programs. Try them on one
computer:

```sh
python examples/publish.py --name "My files" README.md
python examples/read.py --seed 127.0.0.1:47480 INDEX_ID
```

## What it does and what it doesn't

| | |
| --- | --- |
| Read | Entries, folders, history, links between indexes, files in full or in part |
| Search | By words, locally, over all entries of an index |
| Publish | Files, folders, metadata with a schema, and edits of an existing index |
| Keys | One key, or [several with separate roles](https://github.com/tensorworks-net/nova-python/blob/main/docs/publishing-keys.md) |
| Private indexes | Peering keys, encryption and invites |
| Find peers | By address, through a seed, or on the local network |
| Transfer | Small objects many at a time, and everything compressed when that is faster |

These parts of Nova are **not** included: finding peers through the public libp2p network, NAT traversal, bridges to
BitTorrent and others, preservation groups, search on remote peers, and SPARQL. To read a public index over the internet
you therefore need the address of a node or seed that has it.

The API is blocking and uses threads. There is no asyncio version. Call it with `asyncio.to_thread`.

## Guides

- [Get started](https://github.com/tensorworks-net/nova-python/blob/main/docs/getting-started.md)
- [Publish and edit](https://github.com/tensorworks-net/nova-python/blob/main/docs/publishing.md)
- [Publishing keys and roles](https://github.com/tensorworks-net/nova-python/blob/main/docs/publishing-keys.md)
- [Private indexes](https://github.com/tensorworks-net/nova-python/blob/main/docs/private-indexes.md)
- [Peers and servers](https://github.com/tensorworks-net/nova-python/blob/main/docs/networking.md)
- [Compatibility](https://github.com/tensorworks-net/nova-python/blob/main/docs/compatibility.md)

There are sister libraries for [TypeScript](https://github.com/tensorworks-net/nova-typescript) and
[Go](https://github.com/tensorworks-net/nova-go).
[MIT license](https://github.com/tensorworks-net/nova-python/blob/main/LICENSE).
