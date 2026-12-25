# Get started

## Connect

A `Client` needs to know at least one place to look for peers.

```python
client = Client(
    peers=["192.0.2.1:40000"],  # TCP address of a node
    seeds=["192.0.2.1:47480"],  # UDP address of a node that introduces others
    lan=True,  # listen on the local network
)
```

It looks for peers when you first use it, and waits for `timeout` at most (5 seconds by default). With `lan` it always waits
that long, because it cannot know how many nodes there are. Call `discover` to look again. Keep the client for as long as you
need it, and close it with `close` or a `with` statement. It can be used from many threads.

## Open

`open` takes an index ID, a `nova:` URL or an invite. It asks all peers for the newest version and checks the whole history.

```python
index = client.open(
    index_id,
    trusted_signer=publisher,  # fails unless this key founded the index
    since=last_seen,  # fails unless the index continues this version
)
```

An index ID already fixes who founded the index. `trusted_signer` protects you if the ID itself came from someone you don't
trust. Save `index.version.id` and pass it as `since` next time. Then a peer cannot give you an older version without you
noticing. Peers can always withhold a new version, so no answer proves that you have the latest one.

## Entries

```python
for entry in index:
    ...
for entry in index.search("synth 1984", where=lambda e: not e.is_folder):
    ...
entry = index.entry(12)  # None if this version has no such entry
```

An entry is a file, a folder (`entry.is_folder`) or another index (`entry.is_index`, with its ID in `entry.index_id`).
`entry.fields` holds the metadata. Whole numbers are `int`, and numbers with a fraction part are `float`, also `2.0`.

`search` reads all entries of the index on this side. It misses nothing, and is slow for very large indexes on distant peers.
Pass a `store` to `Client` to keep what was read for the next time. Entries arrive up to 512 at a time, so the first one can take
a moment on a slow connection.

## Files

```python
path = index.download(entry, "downloads")  # a file, or a folder with all its files

with index.open(entry) as file:  # binary and seekable, fetches only what you read
    file.seek(1_000_000)
    part = file.read(100)
data = index.read_bytes(entry)

files = index.files(folder)
index.download(files[0], "a.txt")
index.download(folder, "some", only=files[:2])
```

If the path is an existing folder, the download goes into it. `download` then replaces characters in names that could lead
outside the folder or that a system does not allow. If you make paths from names yourself, do the same: the publisher chose
them. A file or folder appears under its name only once it is complete and checked.

`entry.source` is set for files that also exist elsewhere, such as in a torrent. If `root` is None as well, they exist only
there, and this package cannot fetch them.

## Errors

All errors derive from `NovaError`. Wrong arguments raise the usual `ValueError`, and files the usual `OSError`.

| Error | Meaning |
| --- | --- |
| `NotFoundError` | No peer has it now. Try again later |
| `NetworkError` | The peers cannot be reached |
| `ProtocolError` | Malformed data, or something that Nova does not allow |
| `VerificationError` | Forged or damaged data, or an index that does not continue `since` |
| `UntrustedSignerError` | Another key than `trusted_signer` founded the index |
| `ConflictError` | Two signed histories exist, or a store has a newer version |
| `PermissionDeniedError` | The signers may not make this change |
| `AccessError` | A peering or encryption key is missing or wrong |
| `KeyFileError` | A key file is damaged, or its passphrase is wrong |
| `PublishError`, `UnchangedError` | A draft cannot be published, or there is nothing to publish |

A bad peer does not cause an error as long as another one has the data.
